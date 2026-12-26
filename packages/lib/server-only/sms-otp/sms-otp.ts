import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { prisma } from '@documenso/prisma';
import { DocumentSigningOrder, EnvelopeType, Prisma, WebhookScope } from '@prisma/client';
import Redis from 'ioredis';

import { DOCUMENSO_ENCRYPTION_KEY } from '../../constants/crypto';
import { AppError, AppErrorCode } from '../../errors/app-error';
import { DOCUMENT_AUDIT_LOG_TYPE } from '../../types/document-audit-logs';
import { DocumentAuth } from '../../types/document-auth';
import { WEBHOOK_V2_EVENT_TYPE, WEBHOOK_VERSION } from '../../types/webhook-v2';
import type { RequestMetadata } from '../../universal/extract-request-metadata';
import { extractDocumentAuthMethods } from '../../utils/document-auth';
import { env } from '../../utils/env';
import { logger } from '../../utils/logger';
import { assertRecipientCanComplete } from '../document/assert-recipient-can-complete';
import { assertRateLimit } from '../rate-limit/rate-limit-middleware';
import { requestSmsOtpRateLimit, verifySmsOtpRateLimit } from '../rate-limit/rate-limits';
import { getIsRecipientsTurnToSign } from '../recipient/get-is-recipient-turn';
import { assertSenderNotDisabled } from '../user/assert-user-not-disabled';
import { type SendWebhookSyncResult, Webhook } from '../webhooks/v2/webhook';

export const SMS_OTP_MAX_DISPATCHES_PER_WINDOW = 3;
export const SMS_OTP_MAX_IP_DISPATCHES_PER_WINDOW = 20;
export const SMS_OTP_DISPATCH_WINDOW_SECONDS = 15 * 60;
export const SMS_OTP_MAX_VERIFY_ATTEMPTS = 5;
export const SMS_OTP_MAX_IP_VERIFY_ATTEMPTS = 50;
export const SMS_OTP_VERIFY_WINDOW_SECONDS = 15 * 60;
export const SMS_OTP_PERIOD_MS = 30_000;
export const SMS_OTP_TTL_MS = 10 * 60 * 1000; // 10 minutes
export const SMS_OTP_WINDOW_STEPS = SMS_OTP_TTL_MS / SMS_OTP_PERIOD_MS; // 20 steps
export const SMS_OTP_DELIVERY_TIMEOUT_MS = 5_000;

const REDIS_ATOMIC_INCR_EXPIRE_LUA = `
local c = redis.call('INCR', KEYS[1])
if c == 1 or redis.call('TTL', KEYS[1]) < 0 then
  redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
end
return c
`;

let sharedRedisClient: Redis | null = null;

const getOptionalRedisClient = (): Redis | null => {
  const redisUrl = env('NEXT_PRIVATE_REDIS_URL')?.trim();

  if (!redisUrl) {
    return null;
  }

  if (!sharedRedisClient) {
    sharedRedisClient = new Redis(redisUrl, {
      maxRetriesPerRequest: 1,
      enableReadyCheck: false,
      lazyConnect: true,
    });
    sharedRedisClient.on('error', (err) => {
      logger.warn({
        msg: 'SMS OTP Redis client error',
        err,
      });
    });
  }

  return sharedRedisClient;
};

export type SmsOtpCounterStore = {
  increment: (key: string, ttlSeconds: number) => Promise<number>;
};

export type SmsOtpDispatchMarkerStore = {
  markDispatched: (envelopeId: string, recipientId: number, counter: number, ttlSeconds: number) => Promise<void>;
  hasDispatchedCounter: (envelopeId: string, recipientId: number, counter: number, now?: number) => Promise<boolean>;
  clearDispatchedCounter: (envelopeId: string, recipientId: number, counter: number) => Promise<void>;
};

export type SmsOtpReplayStore = {
  consumeDigest: (digest: string, expiresAt: Date) => Promise<boolean>;
};

const buildDispatchMarkerDigest = (envelopeId: string, recipientId: number, counter: number): string => {
  return createHash('sha256')
    .update(`sms-otp-dispatch-v1:${envelopeId}:${recipientId}:${counter}`, 'utf8')
    .digest('hex');
};

const createDispatchMarkerStore = (redis: Redis | null): SmsOtpDispatchMarkerStore => {
  const prefix = env('NEXT_PRIVATE_REDIS_PREFIX')?.trim() || 'documenso';

  return {
    markDispatched: async (
      envelopeId: string,
      recipientId: number,
      counter: number,
      ttlSeconds: number,
    ): Promise<void> => {
      const digest = buildDispatchMarkerDigest(envelopeId, recipientId, counter);

      if (redis) {
        try {
          await redis.set(`${prefix}:sms-otp:dispatch:${digest}`, '1', 'EX', ttlSeconds);
          return;
        } catch (err) {
          logger.error({
            msg: 'Failed to store SMS OTP dispatch marker in Redis',
            err,
          });
          throw new AppError(AppErrorCode.UNKNOWN_ERROR, {
            message: 'Service temporarily unavailable',
            statusCode: 503,
          });
        }
      }

      const expiresAt = new Date(Date.now() + ttlSeconds * 1000);

      await prisma.consumedRecipientOtp.upsert({
        where: {
          digest,
        },
        create: {
          digest,
          expiresAt,
        },
        update: {
          expiresAt,
        },
      });
    },
    hasDispatchedCounter: async (
      envelopeId: string,
      recipientId: number,
      counter: number,
      now = Date.now(),
    ): Promise<boolean> => {
      const digest = buildDispatchMarkerDigest(envelopeId, recipientId, counter);

      if (redis) {
        try {
          const exists = await redis.exists(`${prefix}:sms-otp:dispatch:${digest}`);
          return exists === 1;
        } catch (err) {
          logger.error({
            msg: 'Failed to read SMS OTP dispatch marker from Redis',
            err,
          });
          throw new AppError(AppErrorCode.UNKNOWN_ERROR, {
            message: 'Service temporarily unavailable',
            statusCode: 503,
          });
        }
      }

      const existing = await prisma.consumedRecipientOtp.findFirst({
        where: {
          digest,
          expiresAt: {
            gt: new Date(now),
          },
        },
        select: {
          id: true,
        },
      });

      return Boolean(existing);
    },
    clearDispatchedCounter: async (envelopeId: string, recipientId: number, counter: number): Promise<void> => {
      const digest = buildDispatchMarkerDigest(envelopeId, recipientId, counter);

      if (redis) {
        try {
          await redis.del(`${prefix}:sms-otp:dispatch:${digest}`);
          return;
        } catch (err) {
          logger.warn({
            msg: 'Failed to delete consumed SMS OTP dispatch marker from Redis',
            err,
          });
          return;
        }
      }

      await prisma.consumedRecipientOtp
        .deleteMany({
          where: {
            digest,
          },
        })
        .catch(() => null);
    },
  };
};

const createRedisCounterStore = (redis: Redis): SmsOtpCounterStore => {
  const prefix = env('NEXT_PRIVATE_REDIS_PREFIX')?.trim() || 'documenso';

  return {
    increment: async (key: string, ttlSeconds: number): Promise<number> => {
      const fullKey = `${prefix}:sms-otp:${key}`;
      const result = await redis.eval(REDIS_ATOMIC_INCR_EXPIRE_LUA, 1, fullKey, String(ttlSeconds));

      return Number(result);
    },
  };
};

const prismaReplayStore: SmsOtpReplayStore = {
  consumeDigest: async (digest: string, expiresAt: Date): Promise<boolean> => {
    try {
      await prisma.consumedRecipientOtp.create({
        data: {
          digest,
          expiresAt,
        },
      });

      return true;
    } catch (error) {
      if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002') {
        return false;
      }

      throw error;
    }
  },
};

/**
 * Masks a phone number or recipient destination so raw phone numbers are never
 * written to Postgres or DocumentAuditLog entries.
 */
export const maskSmsDestination = (destination?: string | null): string => {
  const trimmed = destination?.trim();

  if (!trimmed) {
    return 'sms:***-****';
  }

  // Opaque external references (e.g. `ref:recipient_42`) carry no raw phone digits.
  if (/^ref:[A-Za-z0-9_-]{1,60}$/.test(trimmed)) {
    return trimmed;
  }

  const digits = trimmed.replace(/\D/g, '');

  if (digits.length >= 4) {
    return `***${digits.slice(-4)}`;
  }

  return '***';
};

const deriveSmsOtpSecret = (
  envelopeId: string,
  recipientId: number,
  encryptionKey: string = DOCUMENSO_ENCRYPTION_KEY ?? '',
  recipientToken?: string,
): Buffer => {
  if (!encryptionKey) {
    throw new Error('Missing DOCUMENSO_ENCRYPTION_KEY');
  }

  const tokenPart = recipientToken
    ? `|tfp:${createHash('sha256').update(recipientToken, 'utf8').digest('hex').slice(0, 32)}`
    : '';

  return createHmac('sha256', encryptionKey)
    .update(`sms-otp|v1|recipient:${recipientId}|envelope:${envelopeId}${tokenPart}`, 'utf8')
    .digest();
};

const computeHotp6Digit = (secret: Buffer, counter: number): string => {
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter));

  const digest = createHmac('sha256', secret).update(counterBuf).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);

  return String(binary % 1_000_000).padStart(6, '0');
};

const constantTimeHashEqual = (a: string, b: string): boolean => {
  const digestA = createHash('sha256').update(a, 'utf8').digest();
  const digestB = createHash('sha256').update(b, 'utf8').digest();

  return timingSafeEqual(digestA, digestB);
};

export const generateSmsOtpCode = ({
  envelopeId,
  recipientId,
  recipientToken,
  now = Date.now(),
  encryptionKey,
}: {
  envelopeId: string;
  recipientId: number;
  recipientToken?: string;
  now?: number;
  encryptionKey?: string;
}): { code: string; counter: number; expiresAt: Date } => {
  const secret = deriveSmsOtpSecret(envelopeId, recipientId, encryptionKey, recipientToken);
  const counter = Math.floor(now / SMS_OTP_PERIOD_MS);

  return {
    code: computeHotp6Digit(secret, counter),
    counter,
    expiresAt: new Date(now + SMS_OTP_TTL_MS),
  };
};

export const enforceSmsOtpDispatchRateLimit = async ({
  recipientId,
  ipAddress,
  counterStore,
}: {
  recipientId?: number;
  ipAddress: string;
  counterStore?: SmsOtpCounterStore;
}): Promise<void> => {
  const redisClient = getOptionalRedisClient();
  const store = counterStore ?? (redisClient ? createRedisCounterStore(redisClient) : null);

  if (store) {
    let ipCount: number;

    try {
      ipCount = await store.increment(`dispatch:ip:${ipAddress}`, SMS_OTP_DISPATCH_WINDOW_SECONDS);
    } catch (err) {
      logger.error({
        msg: 'SMS OTP dispatch rate-limit store error',
        err,
      });
      throw new AppError(AppErrorCode.UNKNOWN_ERROR, {
        message: 'Service temporarily unavailable',
        statusCode: 503,
      });
    }

    if (ipCount > SMS_OTP_MAX_IP_DISPATCHES_PER_WINDOW) {
      throw new AppError(AppErrorCode.TOO_MANY_REQUESTS, {
        message: 'Too many SMS verification code requests. Please wait 15 minutes before trying again.',
        statusCode: 429,
      });
    }

    if (recipientId !== undefined) {
      let count: number;

      try {
        count = await store.increment(`dispatch:recipient:${recipientId}`, SMS_OTP_DISPATCH_WINDOW_SECONDS);
      } catch (err) {
        logger.error({
          msg: 'SMS OTP dispatch rate-limit store error',
          err,
        });
        throw new AppError(AppErrorCode.UNKNOWN_ERROR, {
          message: 'Service temporarily unavailable',
          statusCode: 503,
        });
      }

      if (count > SMS_OTP_MAX_DISPATCHES_PER_WINDOW) {
        throw new AppError(AppErrorCode.TOO_MANY_REQUESTS, {
          message: 'Too many SMS verification code requests. Please wait 15 minutes before trying again.',
          statusCode: 429,
        });
      }
    }

    return;
  }

  assertRateLimit(
    await requestSmsOtpRateLimit.check({
      ip: ipAddress,
      identifier: recipientId !== undefined ? String(recipientId) : undefined,
    }),
  );
};

export const enforceSmsOtpVerifyRateLimit = async ({
  recipientId,
  ipAddress,
  counterStore,
}: {
  recipientId: number;
  ipAddress: string;
  counterStore?: SmsOtpCounterStore;
}): Promise<void> => {
  const redisClient = getOptionalRedisClient();
  const store = counterStore ?? (redisClient ? createRedisCounterStore(redisClient) : null);

  if (store) {
    let ipCount: number;
    let count: number;

    try {
      ipCount = await store.increment(`verify:ip:${ipAddress}`, SMS_OTP_VERIFY_WINDOW_SECONDS);
      count = await store.increment(`verify:recipient:${recipientId}`, SMS_OTP_VERIFY_WINDOW_SECONDS);
    } catch (err) {
      logger.error({
        msg: 'SMS OTP verification rate-limit store error',
        err,
      });
      throw new AppError(AppErrorCode.UNKNOWN_ERROR, {
        message: 'Service temporarily unavailable',
        statusCode: 503,
      });
    }

    if (ipCount > SMS_OTP_MAX_IP_VERIFY_ATTEMPTS || count > SMS_OTP_MAX_VERIFY_ATTEMPTS) {
      throw new AppError(AppErrorCode.TOO_MANY_REQUESTS, {
        message: 'Too many failed verification attempts. Please request a new code later.',
        statusCode: 429,
      });
    }

    return;
  }

  assertRateLimit(
    await verifySmsOtpRateLimit.check({
      ip: ipAddress,
      identifier: String(recipientId),
    }),
  );
};

/**
 * Verifies a 6-digit SMS OTP code using constant-time SHA-256 digest comparison,
 * enforcing max 5 verification attempts per window and single-use replay protection.
 */
export const verifySmsOtpCode = async ({
  envelopeId,
  recipientId,
  recipientToken,
  code,
  ipAddress = 'unknown',
  now = Date.now(),
  encryptionKey,
  counterStore,
  skipRateLimit = false,
  requireActiveDispatch = true,
  dispatchMarkerStore,
  replayStore = prismaReplayStore,
}: {
  envelopeId: string;
  recipientId: number;
  recipientToken?: string;
  code: string;
  ipAddress?: string;
  now?: number;
  encryptionKey?: string;
  counterStore?: SmsOtpCounterStore;
  skipRateLimit?: boolean;
  requireActiveDispatch?: boolean;
  dispatchMarkerStore?: SmsOtpDispatchMarkerStore;
  replayStore?: SmsOtpReplayStore;
}): Promise<boolean> => {
  if (!skipRateLimit) {
    await enforceSmsOtpVerifyRateLimit({
      recipientId,
      ipAddress,
      counterStore,
    });
  }

  const normalizedCode = code.trim();

  if (!/^\d{6}$/.test(normalizedCode)) {
    return false;
  }

  const markerStore = requireActiveDispatch
    ? (dispatchMarkerStore ?? createDispatchMarkerStore(getOptionalRedisClient()))
    : null;

  const secret = deriveSmsOtpSecret(envelopeId, recipientId, encryptionKey, recipientToken);
  const currentCounter = Math.floor(now / SMS_OTP_PERIOD_MS);

  for (let step = 0; step < SMS_OTP_WINDOW_STEPS; step += 1) {
    const candidateCounter = currentCounter - step;
    const expectedCode = computeHotp6Digit(secret, candidateCounter);

    if (constantTimeHashEqual(expectedCode, normalizedCode)) {
      if (markerStore) {
        const wasDispatched = await markerStore.hasDispatchedCounter(envelopeId, recipientId, candidateCounter, now);

        if (!wasDispatched) {
          continue;
        }
      }

      const replayDigest = createHash('sha256')
        .update(`sms-otp-v1:${envelopeId}:${recipientId}:${candidateCounter}:${expectedCode}`, 'utf8')
        .digest('hex');

      const consumed = await replayStore.consumeDigest(replayDigest, new Date(now + SMS_OTP_TTL_MS));

      if (consumed && markerStore) {
        await markerStore.clearDispatchedCounter(envelopeId, recipientId, candidateCounter);
      }

      return consumed;
    }
  }

  return false;
};

type SmsOtpWebhookTarget = {
  id: string;
  webhookUrl: string;
  secret: string | null;
};

export const findSmsOtpWebhook = async (teamId: number): Promise<SmsOtpWebhookTarget | null> => {
  const team = await prisma.team.findUnique({
    where: {
      id: teamId,
    },
    select: {
      organisationId: true,
    },
  });

  if (!team) {
    return null;
  }

  const baseWhere = {
    enabled: true,
    version: WEBHOOK_VERSION.V2,
    events: {
      has: WEBHOOK_V2_EVENT_TYPE.OTP_DISPATCH,
    },
  };

  const select = {
    id: true,
    webhookUrl: true,
    secret: true,
  };

  const orderBy = {
    createdAt: 'asc' as const,
  };

  const teamWebhook = await prisma.webhook.findFirst({
    where: {
      ...baseWhere,
      scope: WebhookScope.TEAM,
      teamId,
    },
    select,
    orderBy,
  });

  if (teamWebhook) {
    return teamWebhook;
  }

  const orgWebhook = await prisma.webhook.findFirst({
    where: {
      ...baseWhere,
      scope: WebhookScope.ORGANISATION,
      organisationId: team.organisationId,
    },
    select,
    orderBy,
  });

  if (orgWebhook) {
    return orgWebhook;
  }

  return await prisma.webhook.findFirst({
    where: {
      ...baseWhere,
      scope: WebhookScope.INSTANCE,
    },
    select,
    orderBy,
  });
};

export type DispatchSmsOtpOptions = {
  envelopeId: string;
  recipientId: number;
  recipientToken?: string;
  recipientEmail: string;
  recipientName: string;
  locale: string;
  destinationMaskedOrRef: string;
  webhook: SmsOtpWebhookTarget;
  ipAddress: string;
  skipRateLimit?: boolean;
  allowEmailFallback?: boolean;
  now?: number;
  encryptionKey?: string;
  counterStore?: SmsOtpCounterStore;
  dispatchMarkerStore?: SmsOtpDispatchMarkerStore;
  sendSync?: (options: {
    webhook: SmsOtpWebhookTarget;
    data: {
      envelopeId: string;
      recipientId: number;
      channel: 'sms';
      destinationMaskedOrRef: string;
      code: string;
      expiresAt: string;
      locale: string;
    };
    timeoutMs: number;
  }) => Promise<SendWebhookSyncResult>;
  sendEmailFallback?: () => Promise<void>;
  writeAuditLog?: (entry: {
    type: typeof DOCUMENT_AUDIT_LOG_TYPE.SMS_OTP_SENT;
    data: {
      recipientEmail: string;
      recipientName: string;
      recipientId: number;
      channel: 'sms';
      destinationMasked: string;
      fallbackToEmail: boolean;
    };
  }) => Promise<void>;
};

export const dispatchSmsOtp = async ({
  envelopeId,
  recipientId,
  recipientToken,
  recipientEmail,
  recipientName,
  locale,
  destinationMaskedOrRef,
  webhook,
  ipAddress,
  skipRateLimit = false,
  allowEmailFallback = false,
  now = Date.now(),
  encryptionKey,
  counterStore,
  dispatchMarkerStore,
  sendSync,
  sendEmailFallback,
  writeAuditLog,
}: DispatchSmsOtpOptions): Promise<{
  expiresAt: Date;
  channel: 'sms' | 'email_fallback';
  destinationMasked: string;
}> => {
  if (!skipRateLimit) {
    await enforceSmsOtpDispatchRateLimit({
      recipientId,
      ipAddress,
      counterStore,
    });
  }

  const { code, counter, expiresAt } = generateSmsOtpCode({
    envelopeId,
    recipientId,
    recipientToken,
    now,
    encryptionKey,
  });

  const destinationMasked = maskSmsDestination(destinationMaskedOrRef);

  const deliver =
    sendSync ??
    (async ({ webhook: target, data, timeoutMs }) =>
      Webhook.sendSync({
        webhook: target,
        type: WEBHOOK_V2_EVENT_TYPE.OTP_DISPATCH,
        data,
        timeoutMs,
      }));

  const deliveryResult = await deliver({
    webhook,
    data: {
      envelopeId,
      recipientId,
      channel: 'sms',
      destinationMaskedOrRef,
      code,
      expiresAt: expiresAt.toISOString(),
      locale,
    },
    timeoutMs: SMS_OTP_DELIVERY_TIMEOUT_MS,
  });

  if (!deliveryResult.success) {
    logger.warn({
      msg: 'SMS OTP webhook delivery failed',
      webhookId: webhook.id,
      eventId: deliveryResult.eventId,
      envelopeId,
      recipientId,
      responseCode: deliveryResult.responseCode,
    });

    if (allowEmailFallback && sendEmailFallback) {
      await sendEmailFallback();

      return {
        expiresAt,
        channel: 'email_fallback',
        destinationMasked,
      };
    }

    throw new AppError(AppErrorCode.EXTERNAL_2FA_DELIVERY_FAILED, {
      message: 'The verification code could not be sent',
      statusCode: 502,
    });
  }

  const markerStore = dispatchMarkerStore ?? createDispatchMarkerStore(getOptionalRedisClient());
  await markerStore.markDispatched(envelopeId, recipientId, counter, Math.ceil(SMS_OTP_TTL_MS / 1000));

  if (writeAuditLog) {
    await writeAuditLog({
      type: DOCUMENT_AUDIT_LOG_TYPE.SMS_OTP_SENT,
      data: {
        recipientEmail,
        recipientName,
        recipientId,
        channel: 'sms',
        destinationMasked,
        fallbackToEmail: false,
      },
    });
  }

  return {
    expiresAt,
    channel: 'sms',
    destinationMasked,
  };
};

export const requestRecipientSmsOtp = async ({
  token,
  requestMetadata,
}: {
  token: string;
  requestMetadata?: RequestMetadata;
}) => {
  const ipAddress = requestMetadata?.ipAddress ?? 'unknown';

  const recipient = await prisma.recipient.findFirst({
    where: {
      token,
      envelope: {
        type: EnvelopeType.DOCUMENT,
        deletedAt: null,
        shreddedAt: null,
      },
    },
    include: {
      envelope: {
        select: {
          id: true,
          status: true,
          expiresAt: true,
          shreddedAt: true,
          authOptions: true,
          userId: true,
          teamId: true,
          documentMeta: {
            select: {
              signingOrder: true,
              language: true,
            },
          },
        },
      },
    },
  });

  if (!recipient) {
    await enforceSmsOtpDispatchRateLimit({
      ipAddress,
    });

    throw new AppError(AppErrorCode.NOT_FOUND, {
      message: 'Document not found',
    });
  }

  await enforceSmsOtpDispatchRateLimit({
    recipientId: recipient.id,
    ipAddress,
  });

  const { envelope } = recipient;

  await assertSenderNotDisabled({
    userId: envelope.userId,
  });

  assertRecipientCanComplete(envelope, recipient);

  if (envelope.documentMeta?.signingOrder === DocumentSigningOrder.SEQUENTIAL) {
    const isRecipientsTurn = await getIsRecipientsTurnToSign({
      token: recipient.token,
    });

    if (!isRecipientsTurn) {
      throw new AppError(AppErrorCode.RECIPIENT_OUT_OF_TURN, {
        message: 'It is not your turn to sign this document',
        statusCode: 400,
      });
    }
  }

  const { derivedRecipientAccessAuth } = extractDocumentAuthMethods({
    documentAuth: envelope.authOptions,
    recipientAuth: recipient.authOptions,
  });

  const allowsOtpAccess =
    derivedRecipientAccessAuth.includes(DocumentAuth.EXTERNAL_TWO_FACTOR_AUTH) ||
    derivedRecipientAccessAuth.includes(DocumentAuth.TWO_FACTOR_AUTH);

  if (!allowsOtpAccess) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, {
      message: 'OTP authentication is not enabled for this recipient',
    });
  }

  const webhook = await findSmsOtpWebhook(envelope.teamId);

  if (!webhook) {
    logger.warn({
      msg: 'SMS OTP requested for team without configured otp.dispatch webhook',
      teamId: envelope.teamId,
      envelopeId: envelope.id,
      recipientId: recipient.id,
    });

    throw new AppError(AppErrorCode.EXTERNAL_2FA_DELIVERY_FAILED, {
      message: 'The verification code could not be sent',
      statusCode: 502,
    });
  }

  const allowEmailFallback =
    derivedRecipientAccessAuth.includes(DocumentAuth.TWO_FACTOR_AUTH) &&
    env('NEXT_PRIVATE_SMS_OTP_ALLOW_EMAIL_FALLBACK') !== 'false';

  const destinationMaskedOrRef = `ref:recipient_${recipient.id}`;

  return await dispatchSmsOtp({
    envelopeId: envelope.id,
    recipientId: recipient.id,
    recipientToken: recipient.token,
    recipientEmail: recipient.email,
    recipientName: recipient.name,
    locale: envelope.documentMeta?.language ?? 'en',
    destinationMaskedOrRef,
    webhook,
    ipAddress,
    skipRateLimit: true,
    allowEmailFallback,
    sendEmailFallback: async () => {
      const { send2FATokenEmail } = await import('../2fa/email/send-2fa-token-email');

      await send2FATokenEmail({
        token: recipient.token,
        envelopeId: envelope.id,
      });
    },
    writeAuditLog: async (entry) => {
      const { createDocumentAuditLogData } = await import('../../utils/document-audit-logs');

      await prisma.documentAuditLog.create({
        data: createDocumentAuditLogData({
          type: entry.type,
          envelopeId: envelope.id,
          requestMetadata,
          data: entry.data,
        }),
      });
    },
  });
};
