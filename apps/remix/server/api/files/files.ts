import { getOptionalNonEmbedSession } from '@documenso/auth/server/lib/session/embed-session-restrictions';
import { getOptionalSession } from '@documenso/auth/server/lib/utils/get-session';
import { APP_DOCUMENT_UPLOAD_SIZE_LIMIT, NEXT_PUBLIC_WEBAPP_URL } from '@documenso/lib/constants/app';
import { shouldUseSecureCookies } from '@documenso/lib/constants/auth';
import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { validateTwoFactorTokenFromEmail } from '@documenso/lib/server-only/2fa/email/validate-2fa-token-from-email';
import {
  assertSignerAttachmentParseable,
  buildSignerAttachmentTenantPrefix,
  SIGNER_ATTACHMENT_MAX_BYTES,
  SIGNER_ATTACHMENT_MAX_COUNT_PER_ENVELOPE,
  SIGNER_ATTACHMENT_MAX_TOTAL_BYTES_PER_ENVELOPE,
  validateSignerAttachment,
} from '@documenso/lib/server-only/attachment/validate-signer-attachment';
import {
  buildRecipientPinSetCookieHeader,
  createRecipientPinSessionCookieValue,
  resolveEffectiveAccessPinHash,
  verifyAccessPin,
  verifyRecipientPinSessionCookie,
} from '@documenso/lib/server-only/auth/access-pin';
import { assertEnvelopeAccessPolicy } from '@documenso/lib/server-only/auth/enforce-access-policy';
import { assertRecipientAccess2FA } from '@documenso/lib/server-only/document/assert-recipient-access-2fa';
import {
  buildRecipientOtpSetCookieHeader,
  createRecipientOtpSessionCookieValue,
} from '@documenso/lib/server-only/document/recipient-access-otp-session';
import { verifyEmbeddingPresignToken } from '@documenso/lib/server-only/embedding-presign/verify-embedding-presign-token';
import { lockEnvelope } from '@documenso/lib/server-only/envelope/lock-envelope';
import { isEnvelopeExpired } from '@documenso/lib/server-only/envelope/scheduling-policy';
import { isRecipientIdvRequired } from '@documenso/lib/server-only/idv/identity-verification-provider';
import { createStripeIdentityProvider } from '@documenso/lib/server-only/idv/stripe-identity-adapter';
import {
  applyPresignWatermarkToPdf,
  parseWatermarkConfig,
} from '@documenso/lib/server-only/pdf/apply-presign-watermark';
import { assertRateLimit } from '@documenso/lib/server-only/rate-limit/rate-limit-middleware';
import {
  startRecipientIdvRateLimit,
  verifyAccess2FACodeRateLimit,
  verifyAccessPinRateLimit,
} from '@documenso/lib/server-only/rate-limit/rate-limits';
import { getIsRecipientsTurnToSign } from '@documenso/lib/server-only/recipient/get-is-recipient-turn';
import { findSmsOtpWebhook, maskSmsDestination, verifySmsOtpCode } from '@documenso/lib/server-only/sms-otp/sms-otp';
import { assertSenderNotDisabled } from '@documenso/lib/server-only/user/assert-user-not-disabled';
import { DOCUMENT_AUDIT_LOG_TYPE } from '@documenso/lib/types/document-audit-logs';
import { DocumentAuth } from '@documenso/lib/types/document-auth';
import { getStorageProvider } from '@documenso/lib/universal/upload/providers';
import { putFileServerSide, putNormalizedPdfFileServerSide } from '@documenso/lib/universal/upload/put-file.server';
import { createDocumentAuditLogData } from '@documenso/lib/utils/document-audit-logs';
import { extractDocumentAuthMethods } from '@documenso/lib/utils/document-auth';
import { isRecipientExpired } from '@documenso/lib/utils/recipients';
import { prisma } from '@documenso/prisma';
import { sValidator } from '@hono/standard-validator';
import {
  DocumentDataType,
  DocumentSigningOrder,
  DocumentStatus,
  EnvelopeType,
  IdvVerificationStatus,
  type Prisma,
  RecipientRole,
  SigningStatus,
} from '@prisma/client';
import { Hono } from 'hono';
import { z } from 'zod';

import type { HonoEnv } from '../../router';
import { assertTokenFileAccess } from './assert-token-file-access';
import { checkEnvelopeFileAccess, handleEnvelopeItemFileRequest, resolveFileUploadAuth } from './files.helpers';
import {
  ZGetEnvelopeItemFileDownloadRequestParamsSchema,
  ZGetEnvelopeItemFileRequestParamsSchema,
  ZGetEnvelopeItemFileRequestQuerySchema,
  ZGetEnvelopeItemFileTokenDownloadRequestParamsSchema,
  ZGetEnvelopeItemFileTokenRequestParamsSchema,
  ZUploadPdfRequestSchema,
  ZUploadPdfResponseSchema,
} from './files.types';
import getDataContentImageRoute from './routes/get-data-content-image';
import getDataContentImageByTokenRoute from './routes/get-data-content-image-by-token';
import getEnvelopeItemPdfRoute from './routes/get-envelope-item-pdf';
import getEnvelopeItemPdfByTokenRoute from './routes/get-envelope-item-pdf-by-token';

export const filesRoute = new Hono<HonoEnv>()
  /**
   * Uploads a document file to the appropriate storage location and creates
   * a document data record.
   */
  .post('/upload-pdf', sValidator('form', ZUploadPdfRequestSchema), async (c) => {
    try {
      const uploadAuth = await resolveFileUploadAuth(c);

      if (!uploadAuth) {
        return c.json({ error: 'Unauthorized' }, 401);
      }

      const { file } = c.req.valid('form');

      if (!file) {
        return c.json({ error: 'No file provided' }, 400);
      }

      // Todo: (RR7) This is new.
      // Add file size validation.
      // Convert MB to bytes (1 MB = 1024 * 1024 bytes)
      const MAX_FILE_SIZE = APP_DOCUMENT_UPLOAD_SIZE_LIMIT * 1024 * 1024;

      if (file.size > MAX_FILE_SIZE) {
        return c.json({ error: 'File too large' }, 400);
      }

      const { documentData } = await putNormalizedPdfFileServerSide(
        file,
        uploadAuth.teamId
          ? {
              tenant: {
                teamId: uploadAuth.teamId,
              },
            }
          : undefined,
      );

      // Parsed so the response cannot drift from the shape `putPdfFile` reads
      // on the client, and so the file bytes are stripped rather than sent back.
      return c.json(ZUploadPdfResponseSchema.parse(documentData));
    } catch (error) {
      console.error('Upload failed:', error);
      return c.json({ error: 'Upload failed' }, 500);
    }
  })
  .get(
    '/envelope/:envelopeId/envelopeItem/:envelopeItemId',
    sValidator('param', ZGetEnvelopeItemFileRequestParamsSchema),
    sValidator('query', ZGetEnvelopeItemFileRequestQuerySchema),
    async (c) => {
      const { envelopeId, envelopeItemId } = c.req.valid('param');
      const { token } = c.req.query();

      const session = await getOptionalNonEmbedSession(c);

      let userId = session.user?.id;
      let scopedTeamId: number | undefined;

      if (token) {
        const presignToken = await verifyEmbeddingPresignToken({
          token,
        }).catch(() => undefined);

        userId = presignToken?.userId;
        scopedTeamId = presignToken?.teamId;
      }

      if (!userId) {
        return c.json({ error: 'Unauthorized' }, 401);
      }

      const envelope = await prisma.envelope.findFirst({
        where: {
          id: envelopeId,
        },
        include: {
          envelopeItems: {
            where: {
              id: envelopeItemId,
            },
            include: {
              documentData: true,
            },
          },
        },
      });

      if (!envelope) {
        return c.json({ error: 'Envelope not found' }, 404);
      }

      const [envelopeItem] = envelope.envelopeItems;

      if (!envelopeItem) {
        return c.json({ error: 'Envelope item not found' }, 404);
      }

      const hasAccess = await checkEnvelopeFileAccess({
        userId,
        teamId: envelope.teamId,
        envelopeType: envelope.type,
        templateType: envelope.templateType,
        scopedTeamId,
      });

      if (!hasAccess) {
        return c.json({ error: 'User does not have access to the team that this envelope is associated with' }, 403);
      }

      if (!envelopeItem.documentData) {
        return c.json({ error: 'Document data not found' }, 404);
      }

      return await handleEnvelopeItemFileRequest({
        title: envelopeItem.title,
        status: envelope.status,
        documentData: envelopeItem.documentData,
        version: 'signed',
        isDownload: false,
        context: c,
        cmekContext: {
          teamId: envelope.teamId,
          envelopeId: envelope.id,
        },
      });
    },
  )
  .get(
    '/envelope/:envelopeId/envelopeItem/:envelopeItemId/download/:version?',
    sValidator('param', ZGetEnvelopeItemFileDownloadRequestParamsSchema),
    async (c) => {
      const logger = c.get('logger');

      try {
        const { envelopeId, envelopeItemId, version } = c.req.valid('param');

        const session = await getOptionalNonEmbedSession(c);

        if (!session.user) {
          return c.json({ error: 'Unauthorized' }, 401);
        }

        const envelope = await prisma.envelope.findFirst({
          where: {
            id: envelopeId,
          },
          include: {
            envelopeItems: {
              where: {
                id: envelopeItemId,
              },
              include: {
                documentData: true,
              },
            },
            recipients: {
              select: {
                role: true,
                signingStatus: true,
              },
            },
          },
        });

        if (!envelope) {
          return c.json({ error: 'Envelope not found' }, 404);
        }

        const [envelopeItem] = envelope.envelopeItems;

        if (!envelopeItem) {
          return c.json({ error: 'Envelope item not found' }, 404);
        }

        const hasDownloadAccess = await checkEnvelopeFileAccess({
          userId: session.user.id,
          teamId: envelope.teamId,
          envelopeType: envelope.type,
          templateType: envelope.templateType,
        });

        if (!hasDownloadAccess) {
          return c.json(
            {
              error: 'User does not have access to the team that this envelope is associated with',
            },
            403,
          );
        }

        if (!envelopeItem.documentData) {
          return c.json({ error: 'Document data not found' }, 404);
        }

        const baseOptions = {
          title: envelopeItem.title,
          documentData: envelopeItem.documentData,
          isDownload: true,
          context: c,
          cmekContext: {
            teamId: envelope.teamId,
            envelopeId: envelope.id,
          },
        } as const;

        if (version === 'pending') {
          return await handleEnvelopeItemFileRequest({
            ...baseOptions,
            version,
            envelopeItemId: envelopeItem.id,
            envelope,
          });
        }

        return await handleEnvelopeItemFileRequest({
          ...baseOptions,
          version,
          status: envelope.status,
        });
      } catch (error) {
        logger.error(error);

        if (error instanceof AppError) {
          const { status, body } = AppError.toRestAPIError(error);

          return c.json({ error: body.message, code: error.code }, status);
        }

        return c.json({ error: 'Internal server error' }, 500);
      }
    },
  )
  .post(
    '/token/:token/verify-otp',
    sValidator(
      'param',
      z.object({
        token: z.string().min(1),
      }),
    ),
    sValidator(
      'json',
      z.object({
        code: z.string().min(1).max(32),
        method: z.enum(['email', 'authenticator', 'external', 'sms']).default('email'),
      }),
    ),
    async (c) => {
      const { token } = c.req.valid('param');
      const { code, method } = c.req.valid('json');
      const { requestMetadata } = c.get('context');

      const recipient = await prisma.recipient.findFirst({
        where: {
          token,
        },
        select: {
          id: true,
          token: true,
          name: true,
          email: true,
          envelopeId: true,
          authOptions: true,
          signingStatus: true,
          expiresAt: true,
          envelope: {
            select: {
              id: true,
              userId: true,
              type: true,
              teamId: true,
              status: true,
              expiresAt: true,
              deletedAt: true,
              shreddedAt: true,
              authOptions: true,
              accessPolicyJson: true,
              team: {
                select: {
                  organisation: {
                    select: {
                      organisationGlobalSettings: {
                        select: {
                          accessPolicyJson: true,
                        },
                      },
                    },
                  },
                },
              },
            },
          },
        },
      });

      if (
        !recipient ||
        recipient.envelope.deletedAt !== null ||
        recipient.envelope.shreddedAt !== null ||
        (recipient.envelope.type === EnvelopeType.DOCUMENT && recipient.envelope.status === DocumentStatus.DRAFT)
      ) {
        return c.json({ error: 'Not found' }, 404);
      }

      try {
        await assertSenderNotDisabled({ userId: recipient.envelope.userId });
      } catch (error) {
        if (error instanceof AppError) {
          const { status, body } = AppError.toRestAPIError(error);
          return c.json({ error: body.message, code: error.code }, error.statusCode === 413 ? 413 : status);
        }

        return c.json({ error: 'Forbidden' }, 403);
      }

      try {
        await assertEnvelopeAccessPolicy({
          envelopeId: recipient.envelope.id,
          orgAccessPolicy: recipient.envelope.team.organisation.organisationGlobalSettings.accessPolicyJson,
          envelopeAccessPolicy: recipient.envelope.accessPolicyJson,
          getHeader: (headerName) => c.req.header(headerName),
          remoteAddress: requestMetadata?.socketRemoteAddress ?? null,
          recipient: {
            id: recipient.id,
            email: recipient.email,
            name: recipient.name,
          },
        });
      } catch (error) {
        if (error instanceof AppError && error.code === AppErrorCode.FORBIDDEN) {
          c.header('Cache-Control', 'private, no-store');
          return c.json(
            { error: 'Access denied by network or geographic access policy', code: 'ACCESS_POLICY_BLOCKED' },
            403,
          );
        }

        throw error;
      }

      const session = await getOptionalSession(c);
      const { derivedRecipientAccessAuth } = extractDocumentAuthMethods({
        documentAuth: recipient.envelope.authOptions,
        recipientAuth: recipient.authOptions,
      });

      const isTerminalExternal2FA =
        derivedRecipientAccessAuth.includes(DocumentAuth.EXTERNAL_TWO_FACTOR_AUTH) &&
        !derivedRecipientAccessAuth.includes(DocumentAuth.TWO_FACTOR_AUTH) &&
        (recipient.envelope.status !== DocumentStatus.PENDING ||
          recipient.signingStatus !== SigningStatus.NOT_SIGNED ||
          isEnvelopeExpired(recipient.envelope) ||
          isRecipientExpired(recipient));

      try {
        if (method === 'sms') {
          const allowsSmsOtp =
            recipient.envelope.type === EnvelopeType.DOCUMENT &&
            (derivedRecipientAccessAuth.includes(DocumentAuth.EXTERNAL_TWO_FACTOR_AUTH) ||
              derivedRecipientAccessAuth.includes(DocumentAuth.TWO_FACTOR_AUTH));

          if (!allowsSmsOtp) {
            throw new AppError(AppErrorCode.INVALID_REQUEST, {
              message: 'Verification method unavailable',
            });
          }

          const smsWebhook = await findSmsOtpWebhook(recipient.envelope.teamId);

          if (!smsWebhook) {
            throw new AppError(AppErrorCode.INVALID_REQUEST, {
              message: 'Verification method unavailable',
            });
          }

          // Share the unified per-recipient verification attempt counter across all OTP methods.
          assertRateLimit(
            await verifyAccess2FACodeRateLimit.check({
              ip: requestMetadata?.ipAddress ?? 'unknown',
              identifier: String(recipient.id),
            }),
          );

          const isValidSmsOtp = await verifySmsOtpCode({
            envelopeId: recipient.envelope.id,
            recipientId: recipient.id,
            recipientToken: token,
            code,
            ipAddress: requestMetadata?.ipAddress ?? 'unknown',
            skipRateLimit: true,
          });

          if (!isValidSmsOtp) {
            await prisma.documentAuditLog.create({
              data: createDocumentAuditLogData({
                type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_ACCESS_AUTH_2FA_FAILED,
                envelopeId: recipient.envelope.id,
                user: {
                  email: recipient.email,
                  name: recipient.name,
                },
                requestMetadata,
                data: {
                  recipientId: recipient.id,
                  recipientName: recipient.name,
                  recipientEmail: recipient.email,
                  method: 'external',
                },
              }),
            });

            throw new AppError(AppErrorCode.TWO_FACTOR_AUTH_FAILED, {
              message: 'Invalid SMS verification code',
            });
          }

          await prisma.documentAuditLog.create({
            data: createDocumentAuditLogData({
              type: DOCUMENT_AUDIT_LOG_TYPE.SMS_OTP_VERIFIED,
              envelopeId: recipient.envelope.id,
              user: {
                email: recipient.email,
                name: recipient.name,
              },
              requestMetadata,
              data: {
                recipientId: recipient.id,
                recipientName: recipient.name,
                recipientEmail: recipient.email,
                channel: 'sms',
                destinationMasked: maskSmsDestination(`ref:recipient_${recipient.id}`),
              },
            }),
          });
        } else if (method === 'email' && isTerminalExternal2FA) {
          assertRateLimit(
            await verifyAccess2FACodeRateLimit.check({
              ip: requestMetadata?.ipAddress ?? 'unknown',
              identifier: String(recipient.id),
            }),
          );

          const isValidEmailFallback = await validateTwoFactorTokenFromEmail({
            envelopeId: recipient.envelope.id,
            email: recipient.email,
            code,
            window: 20,
          });

          const auditLogData = {
            recipientId: recipient.id,
            recipientName: recipient.name,
            recipientEmail: recipient.email,
            method: 'email' as const,
          };

          if (!isValidEmailFallback) {
            await prisma.documentAuditLog.create({
              data: createDocumentAuditLogData({
                type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_ACCESS_AUTH_2FA_FAILED,
                envelopeId: recipient.envelope.id,
                user: {
                  email: recipient.email,
                  name: recipient.name,
                },
                requestMetadata,
                data: auditLogData,
              }),
            });

            throw new AppError(AppErrorCode.TWO_FACTOR_AUTH_FAILED, {
              message: 'Invalid 2FA authentication',
            });
          }

          await prisma.documentAuditLog.create({
            data: createDocumentAuditLogData({
              type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_ACCESS_AUTH_2FA_VALIDATED,
              envelopeId: recipient.envelope.id,
              user: {
                email: recipient.email,
                name: recipient.name,
              },
              requestMetadata,
              data: auditLogData,
            }),
          });
        } else {
          const accessAuthOptions =
            method === 'external'
              ? {
                  type: DocumentAuth.EXTERNAL_TWO_FACTOR_AUTH,
                  token: code,
                }
              : {
                  type: DocumentAuth.TWO_FACTOR_AUTH,
                  token: code,
                  method,
                };

          await assertRecipientAccess2FA({
            envelope: recipient.envelope,
            recipient,
            accessAuthOptions,
            userId: session.isAuthenticated ? session.user.id : undefined,
            requestMetadata,
          });
        }
      } catch (error) {
        if (error instanceof AppError) {
          const { status, body } = AppError.toRestAPIError(error);
          return c.json({ error: body.message, code: error.code }, error.statusCode === 413 ? 413 : status);
        }

        return c.json({ error: 'Service temporarily unavailable' }, 503);
      }

      const cookieValue = createRecipientOtpSessionCookieValue({
        envelopeId: recipient.envelopeId,
        recipientId: recipient.id,
        recipientToken: token,
        existingCookieHeader: c.req.header('cookie'),
      });

      const isSecure = shouldUseSecureCookies();

      c.header('Set-Cookie', buildRecipientOtpSetCookieHeader(cookieValue, { isSecure }));
      c.header('Cache-Control', 'private, no-store');

      return c.json({ verified: true }, 200);
    },
  )
  .post(
    '/token/:token/verify-pin',
    sValidator(
      'param',
      z.object({
        token: z.string().min(1),
      }),
    ),
    sValidator(
      'json',
      z.object({
        pin: z.string().min(1).max(64),
      }),
    ),
    async (c) => {
      const { token } = c.req.valid('param');
      const { pin } = c.req.valid('json');

      if (token.startsWith('qr_')) {
        return c.json({ error: 'PIN verification is not valid for QR tokens' }, 403);
      }

      const recipient = await prisma.recipient.findFirst({
        where: {
          token,
        },
        select: {
          id: true,
          email: true,
          name: true,
          envelopeId: true,
          signingStatus: true,
          expiresAt: true,
          accessPinHash: true,
          envelope: {
            select: {
              id: true,
              userId: true,
              type: true,
              status: true,
              expiresAt: true,
              deletedAt: true,
              shreddedAt: true,
              accessPinHash: true,
              accessPolicyJson: true,
              team: {
                select: {
                  organisation: {
                    select: {
                      organisationGlobalSettings: {
                        select: {
                          accessPolicyJson: true,
                        },
                      },
                    },
                  },
                },
              },
            },
          },
        },
      });

      if (
        !recipient ||
        recipient.envelope.type !== EnvelopeType.DOCUMENT ||
        recipient.envelope.status === DocumentStatus.DRAFT ||
        recipient.envelope.deletedAt !== null ||
        recipient.envelope.shreddedAt !== null
      ) {
        return c.json({ error: 'Invalid signing token' }, 404);
      }

      try {
        await assertSenderNotDisabled({ userId: recipient.envelope.userId });
      } catch (error) {
        if (error instanceof AppError) {
          const { status, body } = AppError.toRestAPIError(error);
          return c.json({ error: body.message, code: error.code }, error.statusCode === 413 ? 413 : status);
        }

        return c.json({ error: 'Forbidden' }, 403);
      }

      const isActioned =
        recipient.envelope.status === DocumentStatus.COMPLETED ||
        recipient.signingStatus === SigningStatus.SIGNED ||
        recipient.signingStatus === SigningStatus.REJECTED;

      if (!isActioned && (isEnvelopeExpired(recipient.envelope) || isRecipientExpired(recipient))) {
        c.header('Cache-Control', 'private, no-store');
        return c.json({ error: 'Envelope has expired' }, 410);
      }

      const requestMetadata = c.get('context').requestMetadata;

      try {
        await assertEnvelopeAccessPolicy({
          envelopeId: recipient.envelope.id,
          orgAccessPolicy: recipient.envelope.team.organisation.organisationGlobalSettings.accessPolicyJson,
          envelopeAccessPolicy: recipient.envelope.accessPolicyJson,
          getHeader: (headerName) => c.req.header(headerName),
          remoteAddress: requestMetadata.socketRemoteAddress ?? null,
          recipient: {
            id: recipient.id,
            email: recipient.email,
            name: recipient.name,
          },
        });
      } catch (error) {
        if (error instanceof AppError && error.code === AppErrorCode.FORBIDDEN) {
          c.header('Cache-Control', 'private, no-store');
          return c.json(
            { error: 'Access denied by network or geographic access policy', code: 'ACCESS_POLICY_BLOCKED' },
            403,
          );
        }

        throw error;
      }

      const effectivePinHash = resolveEffectiveAccessPinHash({
        envelopeAccessPinHash: recipient.envelope.accessPinHash,
        recipientAccessPinHash: recipient.accessPinHash,
      });

      if (!effectivePinHash) {
        return c.json({ verified: true }, 200);
      }

      // Enforce 5 attempts / 15 min per recipient + IP; return 403 ACCESS_PIN_LOCKED when exhausted.
      try {
        const rateResult = await verifyAccessPinRateLimit.check({
          ip: requestMetadata.ipAddress ?? 'unknown',
          identifier: `${recipient.envelopeId}:${recipient.id}`,
        });

        assertRateLimit(rateResult);
      } catch (error) {
        if (error instanceof AppError && error.code === AppErrorCode.TOO_MANY_REQUESTS) {
          c.header('Cache-Control', 'private, no-store');
          return c.json(
            { error: 'Too many invalid PIN attempts. Please try again later.', code: 'ACCESS_PIN_LOCKED' },
            403,
          );
        }

        return c.json({ error: 'Service temporarily unavailable' }, 503);
      }

      if (!verifyAccessPin(pin, effectivePinHash)) {
        await prisma.documentAuditLog.create({
          data: createDocumentAuditLogData({
            type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_ACCESS_PIN_FAILED,
            envelopeId: recipient.envelope.id,
            user: {
              email: recipient.email,
              name: recipient.name,
            },
            requestMetadata,
            data: {
              recipientId: recipient.id,
              recipientEmail: recipient.email,
              recipientName: recipient.name,
              lockedOut: false,
            },
          }),
        });

        c.header('Cache-Control', 'private, no-store');
        return c.json({ error: 'Invalid access PIN', code: 'INVALID_ACCESS_PIN' }, 403);
      }

      await prisma.documentAuditLog.create({
        data: createDocumentAuditLogData({
          type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_ACCESS_PIN_VERIFIED,
          envelopeId: recipient.envelope.id,
          user: {
            email: recipient.email,
            name: recipient.name,
          },
          requestMetadata,
          data: {
            recipientId: recipient.id,
            recipientEmail: recipient.email,
            recipientName: recipient.name,
          },
        }),
      });

      const cookieValue = createRecipientPinSessionCookieValue({
        envelopeId: recipient.envelopeId,
        recipientId: recipient.id,
        pinHash: effectivePinHash,
        recipientToken: token,
        existingCookieHeader: c.req.header('cookie'),
      });

      c.header('Set-Cookie', buildRecipientPinSetCookieHeader(cookieValue, { isSecure: shouldUseSecureCookies() }));
      c.header('Cache-Control', 'private, no-store');

      return c.json({ verified: true }, 200);
    },
  )
  .post(
    '/token/:token/idv/start',
    sValidator(
      'param',
      z.object({
        token: z.string().min(1),
      }),
    ),
    async (c) => {
      const { token } = c.req.valid('param');

      if (token.startsWith('qr_')) {
        return c.json({ error: 'IDV is not valid for QR tokens' }, 403);
      }

      const recipient = await prisma.recipient.findFirst({
        where: {
          token,
        },
        select: {
          id: true,
          email: true,
          name: true,
          envelopeId: true,
          signingStatus: true,
          expiresAt: true,
          accessPinHash: true,
          requireIdv: true,
          idvStatus: true,
          idvSessionId: true,
          envelope: {
            select: {
              id: true,
              userId: true,
              type: true,
              status: true,
              expiresAt: true,
              deletedAt: true,
              shreddedAt: true,
              accessPinHash: true,
              requireIdv: true,
              accessPolicyJson: true,
              team: {
                select: {
                  organisation: {
                    select: {
                      organisationGlobalSettings: {
                        select: {
                          accessPolicyJson: true,
                        },
                      },
                    },
                  },
                },
              },
            },
          },
        },
      });

      if (
        !recipient ||
        recipient.envelope.type !== EnvelopeType.DOCUMENT ||
        recipient.envelope.status === DocumentStatus.DRAFT ||
        recipient.envelope.deletedAt !== null ||
        recipient.envelope.shreddedAt !== null
      ) {
        return c.json({ error: 'Invalid signing token' }, 404);
      }

      const requestMetadata = c.get('context').requestMetadata;

      try {
        await assertEnvelopeAccessPolicy({
          envelopeId: recipient.envelope.id,
          orgAccessPolicy: recipient.envelope.team.organisation.organisationGlobalSettings.accessPolicyJson,
          envelopeAccessPolicy: recipient.envelope.accessPolicyJson,
          getHeader: (headerName) => c.req.header(headerName),
          remoteAddress: requestMetadata.socketRemoteAddress ?? null,
          recipient: {
            id: recipient.id,
            email: recipient.email,
            name: recipient.name,
          },
        });
      } catch (error) {
        if (error instanceof AppError && error.code === AppErrorCode.FORBIDDEN) {
          c.header('Cache-Control', 'private, no-store');
          return c.json(
            { error: 'Access denied by network or geographic access policy', code: 'ACCESS_POLICY_BLOCKED' },
            403,
          );
        }

        throw error;
      }

      const effectivePinHash = resolveEffectiveAccessPinHash({
        envelopeAccessPinHash: recipient.envelope.accessPinHash,
        recipientAccessPinHash: recipient.accessPinHash,
      });

      if (
        effectivePinHash &&
        !verifyRecipientPinSessionCookie({
          cookieHeader: c.req.header('cookie'),
          envelopeId: recipient.envelope.id,
          recipientId: recipient.id,
          pinHash: effectivePinHash,
          recipientToken: token,
        })
      ) {
        c.header('Cache-Control', 'private, no-store');
        return c.json(
          {
            error: 'Document access PIN verification is required before starting IDV',
            code: 'RECIPIENT_ACCESS_PIN_REQUIRED',
          },
          403,
        );
      }

      if (
        !isRecipientIdvRequired({
          envelopeRequireIdv: recipient.envelope.requireIdv,
          recipientRequireIdv: recipient.requireIdv,
        })
      ) {
        return c.json({ required: false, status: recipient.idvStatus }, 200);
      }

      if (recipient.idvStatus === IdvVerificationStatus.VERIFIED) {
        return c.json({ required: true, status: IdvVerificationStatus.VERIFIED, alreadyVerified: true }, 200);
      }

      if (
        recipient.envelope.status !== DocumentStatus.PENDING ||
        recipient.signingStatus !== SigningStatus.NOT_SIGNED ||
        isEnvelopeExpired(recipient.envelope) ||
        isRecipientExpired(recipient)
      ) {
        return c.json({ error: 'Envelope is no longer eligible for identity verification' }, 403);
      }

      try {
        await assertSenderNotDisabled({ userId: recipient.envelope.userId });
      } catch (error) {
        if (error instanceof AppError) {
          const { status, body } = AppError.toRestAPIError(error);
          return c.json({ error: body.message, code: error.code }, error.statusCode === 413 ? 413 : status);
        }

        return c.json({ error: 'Forbidden' }, 403);
      }

      try {
        assertRateLimit(
          await startRecipientIdvRateLimit.check({
            ip: requestMetadata.ipAddress ?? 'unknown',
            identifier: `${recipient.envelopeId}:${recipient.id}`,
          }),
        );
      } catch (error) {
        if (error instanceof AppError) {
          const { status, body } = AppError.toRestAPIError(error);
          return c.json({ error: body.message, code: error.code }, status);
        }

        return c.json({ error: 'Service temporarily unavailable' }, 503);
      }

      try {
        const provider = createStripeIdentityProvider();
        const returnUrl = `${NEXT_PUBLIC_WEBAPP_URL()}/sign/${encodeURIComponent(token)}`;
        const session = await provider.createVerificationSession({
          envelopeId: recipient.envelope.id,
          recipientId: recipient.id,
          recipientEmail: recipient.email,
          returnUrl,
        });

        const idvOutcome = await prisma.$transaction(async (tx) => {
          const lockedEnvelope = await lockEnvelope(tx, recipient.envelope.id);
          const lockedRecipient = await tx.recipient.findFirst({
            where: {
              id: recipient.id,
              envelopeId: recipient.envelope.id,
              token,
            },
            select: {
              signingStatus: true,
              expiresAt: true,
            },
          });

          if (
            !lockedRecipient ||
            lockedEnvelope.shreddedAt !== null ||
            lockedEnvelope.deletedAt !== null ||
            lockedEnvelope.status !== DocumentStatus.PENDING ||
            lockedRecipient.signingStatus !== SigningStatus.NOT_SIGNED ||
            isEnvelopeExpired(lockedEnvelope) ||
            isRecipientExpired(lockedRecipient)
          ) {
            return {
              outcome: 'INELIGIBLE' as const,
            };
          }

          // Optimistic CAS on idvSessionId prevents concurrent double-clicks from overwriting an active session.
          const updated = await tx.recipient.updateMany({
            where: {
              id: recipient.id,
              signingStatus: SigningStatus.NOT_SIGNED,
              idvStatus: {
                not: IdvVerificationStatus.VERIFIED,
              },
              idvSessionId: recipient.idvSessionId,
            },
            data: {
              idvProvider: session.provider,
              idvSessionId: session.sessionId,
              idvStatus: session.status,
            },
          });

          if (updated.count === 1) {
            await tx.documentAuditLog.create({
              data: createDocumentAuditLogData({
                type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_IDV_SESSION_CREATED,
                envelopeId: recipient.envelope.id,
                user: {
                  email: recipient.email,
                  name: recipient.name,
                },
                requestMetadata,
                data: {
                  recipientId: recipient.id,
                  recipientEmail: recipient.email,
                  recipientName: recipient.name,
                  provider: session.provider,
                  sessionId: session.sessionId,
                },
              }),
            });

            return {
              outcome: 'CREATED' as const,
            };
          }

          const currentRecipient = await tx.recipient.findUnique({
            where: {
              id: recipient.id,
            },
            select: {
              signingStatus: true,
              idvStatus: true,
              idvSessionId: true,
            },
          });

          if (currentRecipient?.idvStatus === IdvVerificationStatus.VERIFIED) {
            return {
              outcome: 'ALREADY_VERIFIED' as const,
            };
          }

          if (
            currentRecipient &&
            currentRecipient.signingStatus === SigningStatus.NOT_SIGNED &&
            currentRecipient.idvSessionId !== recipient.idvSessionId
          ) {
            return {
              outcome: 'CONFLICT' as const,
            };
          }

          return {
            outcome: 'INELIGIBLE' as const,
          };
        });

        c.header('Cache-Control', 'private, no-store');

        if (idvOutcome.outcome === 'ALREADY_VERIFIED') {
          return c.json({ required: true, status: IdvVerificationStatus.VERIFIED, alreadyVerified: true }, 200);
        }

        if (idvOutcome.outcome === 'CONFLICT') {
          return c.json({ error: 'An identity verification session is already being initialized' }, 409);
        }

        if (idvOutcome.outcome === 'INELIGIBLE') {
          return c.json({ error: 'Envelope is no longer eligible for identity verification' }, 403);
        }

        return c.json(
          {
            provider: session.provider,
            sessionId: session.sessionId,
            redirectUrl: session.redirectUrl,
            status: session.status,
          },
          201,
        );
      } catch (error) {
        if (error instanceof AppError) {
          const { status, body } = AppError.toRestAPIError(error);
          return c.json({ error: body.message, code: error.code }, status);
        }

        return c.json({ error: 'Failed to start identity verification' }, 502);
      }
    },
  )
  .post(
    '/token/:token/signer-attachments',
    sValidator(
      'param',
      z.object({
        token: z.string().min(1),
      }),
    ),
    async (c) => {
      const { token } = c.req.valid('param');

      if (token.startsWith('qr_')) {
        return c.json({ error: 'QR tokens cannot upload attachments' }, 403);
      }

      const accessCheck = await assertTokenFileAccess(c, token);

      if (!accessCheck.allowed) {
        return accessCheck.response;
      }

      const recipient = await prisma.recipient.findFirst({
        where: {
          token,
        },
        select: {
          id: true,
          envelopeId: true,
          role: true,
          signingStatus: true,
          expiresAt: true,
          envelope: {
            select: {
              id: true,
              userId: true,
              type: true,
              status: true,
              expiresAt: true,
              deletedAt: true,
              shreddedAt: true,
              teamId: true,
              documentMeta: {
                select: {
                  signingOrder: true,
                },
              },
              team: {
                select: {
                  organisationId: true,
                },
              },
            },
          },
        },
      });

      if (
        !recipient ||
        recipient.envelope.type !== EnvelopeType.DOCUMENT ||
        recipient.envelope.deletedAt !== null ||
        recipient.envelope.shreddedAt !== null
      ) {
        return c.json({ error: 'Envelope not found' }, 404);
      }

      if (recipient.role === RecipientRole.CC || recipient.role === RecipientRole.VIEWER) {
        return c.json({ error: 'Only signing recipients can upload attachments' }, 403);
      }

      if (
        recipient.envelope.status !== DocumentStatus.PENDING ||
        recipient.signingStatus !== SigningStatus.NOT_SIGNED ||
        isEnvelopeExpired(recipient.envelope) ||
        isRecipientExpired(recipient)
      ) {
        return c.json({ error: 'Envelope is no longer accepting signer uploads' }, 403);
      }

      try {
        await assertSenderNotDisabled({ userId: recipient.envelope.userId });
      } catch (error) {
        if (error instanceof AppError) {
          const { status, body } = AppError.toRestAPIError(error);
          return c.json({ error: body.message, code: error.code }, error.statusCode === 413 ? 413 : status);
        }

        return c.json({ error: 'Forbidden' }, 403);
      }

      if (recipient.envelope.documentMeta?.signingOrder === DocumentSigningOrder.SEQUENTIAL) {
        const isTurn = await getIsRecipientsTurnToSign({ token });

        if (!isTurn) {
          return c.json({ error: 'It is not yet your turn to sign this envelope' }, 403);
        }
      }

      const formData = await c.req.formData().catch(() => null);

      if (!formData) {
        return c.json({ error: 'Invalid multipart form data' }, 400);
      }

      const uploaded = formData.get('file');

      if (!(uploaded instanceof File)) {
        return c.json({ error: 'Attachment file is required' }, 400);
      }

      if (uploaded.size > SIGNER_ATTACHMENT_MAX_BYTES) {
        return c.json({ error: 'File exceeds maximum allowed attachment size of 15 MB' }, 413);
      }

      const rawLabel = formData.get('label');
      const label =
        typeof rawLabel === 'string' && rawLabel.trim().length > 0
          ? rawLabel.trim().slice(0, 120)
          : uploaded.name.slice(0, 120) || 'Attachment';

      const rawMerge = formData.get('mergeIntoSealedPdf');
      const mergeIntoSealedPdf = rawMerge === 'true' || rawMerge === '1';

      try {
        const bytes = Buffer.from(await uploaded.arrayBuffer());
        const validated = validateSignerAttachment({
          bytes,
          fileName: uploaded.name || 'attachment',
        });

        await assertSignerAttachmentParseable(validated);

        // Fast-fail quota pre-check before uploading bytes to object storage; re-verified under lockEnvelope below.
        const preCheckStats = await prisma.envelopeSignerAttachment.aggregate({
          where: {
            envelopeId: recipient.envelope.id,
          },
          _count: {
            id: true,
          },
          _sum: {
            byteLength: true,
          },
        });

        if (preCheckStats._count.id >= SIGNER_ATTACHMENT_MAX_COUNT_PER_ENVELOPE) {
          throw new AppError(AppErrorCode.INVALID_BODY, {
            message: `Maximum of ${SIGNER_ATTACHMENT_MAX_COUNT_PER_ENVELOPE} signer attachments per envelope exceeded`,
            statusCode: 400,
          });
        }

        if (
          (preCheckStats._sum.byteLength ?? 0) + validated.byteLength >
          SIGNER_ATTACHMENT_MAX_TOTAL_BYTES_PER_ENVELOPE
        ) {
          throw new AppError(AppErrorCode.INVALID_BODY, {
            message: 'Total signer attachment size limit for this envelope exceeded',
            statusCode: 413,
          });
        }

        const tenantPrefixOverride = buildSignerAttachmentTenantPrefix({
          organisationId: recipient.envelope.team.organisationId,
          teamId: recipient.envelope.teamId,
        });

        const stored = await putFileServerSide(
          {
            name: validated.fileName,
            type: validated.mimeType,
            arrayBuffer: async () => Promise.resolve(validated.bytes),
          },
          {
            tenant: {
              organisationId: recipient.envelope.team.organisationId,
              teamId: recipient.envelope.teamId,
            },
            tenantPrefixOverride,
            cmekContext: {
              organisationId: recipient.envelope.team.organisationId,
              envelopeId: recipient.envelope.id,
            },
          },
        );

        let created;

        try {
          created = await prisma.$transaction(async (tx) => {
            const lockedEnvelope = await lockEnvelope(tx, recipient.envelope.id);
            const lockedRecipient = await tx.recipient.findFirst({
              where: {
                id: recipient.id,
                envelopeId: recipient.envelope.id,
                token,
              },
              select: {
                id: true,
                signingStatus: true,
                expiresAt: true,
              },
            });

            if (
              !lockedRecipient ||
              lockedEnvelope.deletedAt !== null ||
              lockedEnvelope.shreddedAt !== null ||
              lockedEnvelope.status !== DocumentStatus.PENDING ||
              lockedRecipient.signingStatus !== SigningStatus.NOT_SIGNED ||
              isEnvelopeExpired(lockedEnvelope) ||
              isRecipientExpired(lockedRecipient)
            ) {
              throw new AppError(AppErrorCode.FORBIDDEN, {
                message: 'Envelope is no longer accepting signer uploads',
                statusCode: 403,
              });
            }

            const existingStats = await tx.envelopeSignerAttachment.aggregate({
              where: {
                envelopeId: recipient.envelope.id,
              },
              _count: {
                id: true,
              },
              _sum: {
                byteLength: true,
              },
            });

            const existingCount = existingStats._count.id;
            const existingBytes = existingStats._sum.byteLength ?? 0;

            if (existingCount >= SIGNER_ATTACHMENT_MAX_COUNT_PER_ENVELOPE) {
              throw new AppError(AppErrorCode.INVALID_BODY, {
                message: `Maximum of ${SIGNER_ATTACHMENT_MAX_COUNT_PER_ENVELOPE} signer attachments per envelope exceeded`,
                statusCode: 400,
              });
            }

            if (existingBytes + validated.byteLength > SIGNER_ATTACHMENT_MAX_TOTAL_BYTES_PER_ENVELOPE) {
              throw new AppError(AppErrorCode.INVALID_BODY, {
                message: 'Total signer attachment size limit for this envelope exceeded',
                statusCode: 413,
              });
            }

            return await tx.envelopeSignerAttachment.create({
              data: {
                envelopeId: recipient.envelope.id,
                recipientId: recipient.id,
                label,
                fileName: validated.fileName,
                mimeType: validated.mimeType,
                byteLength: validated.byteLength,
                sha256: validated.sha256,
                storageType: stored.type,
                storageKey: stored.data,
                mergeIntoSealedPdf,
              },
            });
          });
        } catch (txError) {
          if (stored.type === DocumentDataType.S3_PATH) {
            await getStorageProvider()
              .deleteFile(stored.data)
              .catch(() => {
                // Best-effort orphan cleanup when persistence transaction fails.
              });
          }

          throw txError;
        }

        return c.json(
          {
            id: created.id,
            envelopeId: created.envelopeId,
            recipientId: created.recipientId,
            label: created.label,
            fileName: created.fileName,
            mimeType: created.mimeType,
            byteLength: created.byteLength,
            sha256: created.sha256,
            storageType: created.storageType,
            storageKey: created.storageType === 'S3_PATH' ? created.storageKey : null,
            mergeIntoSealedPdf: created.mergeIntoSealedPdf,
            createdAt: created.createdAt.toISOString(),
          },
          201,
        );
      } catch (error) {
        if (error instanceof AppError) {
          const { status, body } = AppError.toRestAPIError(error);
          return c.json({ error: body.message, code: error.code }, error.statusCode === 413 ? 413 : status);
        }

        return c.json({ error: 'Attachment upload failed' }, 500);
      }
    },
  )
  .get(
    '/token/:token/envelopeItem/:envelopeItemId',
    sValidator('param', ZGetEnvelopeItemFileTokenRequestParamsSchema),
    async (c) => {
      const { token, envelopeItemId } = c.req.valid('param');

      const accessCheck = await assertTokenFileAccess(c, token);

      if (!accessCheck.allowed) {
        return accessCheck.response;
      }

      const isQrToken = token.startsWith('qr_');

      let envelopeWhereQuery: Prisma.EnvelopeItemWhereUniqueInput = {
        id: envelopeItemId,
        envelope: {
          deletedAt: null,
          shreddedAt: null,
          NOT: {
            type: EnvelopeType.DOCUMENT,
            status: DocumentStatus.DRAFT,
          },
          recipients: {
            some: {
              token,
            },
          },
        },
      };

      if (isQrToken) {
        envelopeWhereQuery = {
          id: envelopeItemId,
          envelope: {
            deletedAt: null,
            shreddedAt: null,
            status: DocumentStatus.COMPLETED,
            qrToken: token,
          },
        };
      }

      const envelopeItem = await prisma.envelopeItem.findUnique({
        where: envelopeWhereQuery,
        include: {
          envelope: {
            include: {
              recipients: {
                where: {
                  token,
                },
                select: {
                  email: true,
                  signingStatus: true,
                  expiresAt: true,
                },
                take: 1,
              },
            },
          },
          documentData: true,
        },
      });

      if (!envelopeItem) {
        return c.json({ error: 'Envelope item not found' }, 404);
      }

      if (!envelopeItem.documentData) {
        return c.json({ error: 'Document data not found' }, 404);
      }

      if (!isQrToken) {
        try {
          await assertSenderNotDisabled({ userId: envelopeItem.envelope.userId });
        } catch {
          c.header('Cache-Control', 'private, no-store');
          return c.json({ error: 'Envelope unavailable' }, 403);
        }

        const recipient = envelopeItem.envelope.recipients[0];
        const isSignedOrCompleted =
          envelopeItem.envelope.status === DocumentStatus.COMPLETED ||
          recipient?.signingStatus === SigningStatus.SIGNED;

        if (
          !isSignedOrCompleted &&
          (isEnvelopeExpired(envelopeItem.envelope) || (recipient && isRecipientExpired(recipient)))
        ) {
          c.header('Cache-Control', 'private, no-store');
          return c.json({ error: 'Envelope has expired' }, 410);
        }
      }

      const rawWatermarkConfig = envelopeItem.envelope.watermarkConfigJson;
      const watermarkConfig = parseWatermarkConfig(rawWatermarkConfig);

      if (
        envelopeItem.envelope.status !== DocumentStatus.COMPLETED &&
        rawWatermarkConfig !== null &&
        rawWatermarkConfig !== undefined &&
        !watermarkConfig
      ) {
        c.header('Cache-Control', 'private, no-store');
        return c.json({ error: 'Invalid pre-sign watermark configuration', code: 'WATERMARK_FAILED' }, 500);
      }

      const shouldWatermark =
        envelopeItem.envelope.status !== DocumentStatus.COMPLETED && Boolean(watermarkConfig?.enabled);
      const recipientEmail = envelopeItem.envelope.recipients[0]?.email ?? null;
      const requestMetadata = c.get('context')?.requestMetadata;
      const viewerIp = requestMetadata?.ipAddress ?? requestMetadata?.socketRemoteAddress ?? null;

      const response = await handleEnvelopeItemFileRequest({
        title: envelopeItem.title,
        status: envelopeItem.envelope.status,
        documentData: envelopeItem.documentData,
        version: 'signed',
        isDownload: false,
        context: c,
        noStoreCache: shouldWatermark,
        transformPdf: shouldWatermark
          ? async (pdfBytes) =>
              await applyPresignWatermarkToPdf({
                pdfBytes,
                config: watermarkConfig,
                envelopeStatus: envelopeItem.envelope.status,
                recipientEmail,
                viewerIp,
              })
          : undefined,
        cmekContext: {
          teamId: envelopeItem.envelope.teamId,
          envelopeId: envelopeItem.envelope.id,
        },
      });

      if (accessCheck.requiresAuth) {
        response.headers.set('Cache-Control', 'private, no-store');
      }

      return response;
    },
  )
  .get(
    '/token/:token/envelopeItem/:envelopeItemId/download/:version?',
    sValidator('param', ZGetEnvelopeItemFileTokenDownloadRequestParamsSchema),
    async (c) => {
      const { token, envelopeItemId, version } = c.req.valid('param');

      const accessCheck = await assertTokenFileAccess(c, token);

      if (!accessCheck.allowed) {
        return accessCheck.response;
      }

      const isQrToken = token.startsWith('qr_');

      let envelopeWhereQuery: Prisma.EnvelopeItemWhereUniqueInput = {
        id: envelopeItemId,
        envelope: {
          deletedAt: null,
          shreddedAt: null,
          NOT: {
            type: EnvelopeType.DOCUMENT,
            status: DocumentStatus.DRAFT,
          },
          recipients: {
            some: {
              token,
            },
          },
        },
      };

      if (isQrToken) {
        envelopeWhereQuery = {
          id: envelopeItemId,
          envelope: {
            deletedAt: null,
            shreddedAt: null,
            status: DocumentStatus.COMPLETED,
            qrToken: token,
          },
        };
      }

      const envelopeItem = await prisma.envelopeItem.findUnique({
        where: envelopeWhereQuery,
        include: {
          envelope: {
            include: {
              recipients: {
                where: {
                  token,
                },
                select: {
                  email: true,
                  signingStatus: true,
                  expiresAt: true,
                },
                take: 1,
              },
            },
          },
          documentData: true,
        },
      });

      if (!envelopeItem) {
        return c.json({ error: 'Envelope item not found' }, 404);
      }

      if (!envelopeItem.documentData) {
        return c.json({ error: 'Document data not found' }, 404);
      }

      if (!isQrToken) {
        try {
          await assertSenderNotDisabled({ userId: envelopeItem.envelope.userId });
        } catch {
          c.header('Cache-Control', 'private, no-store');
          return c.json({ error: 'Envelope unavailable' }, 403);
        }

        const recipient = envelopeItem.envelope.recipients[0];
        const isSignedOrCompleted =
          envelopeItem.envelope.status === DocumentStatus.COMPLETED ||
          recipient?.signingStatus === SigningStatus.SIGNED;

        if (
          !isSignedOrCompleted &&
          (isEnvelopeExpired(envelopeItem.envelope) || (recipient && isRecipientExpired(recipient)))
        ) {
          c.header('Cache-Control', 'private, no-store');
          return c.json({ error: 'Envelope has expired' }, 410);
        }
      }

      const rawWatermarkConfig = envelopeItem.envelope.watermarkConfigJson;
      const watermarkConfig = parseWatermarkConfig(rawWatermarkConfig);

      if (
        envelopeItem.envelope.status !== DocumentStatus.COMPLETED &&
        rawWatermarkConfig !== null &&
        rawWatermarkConfig !== undefined &&
        !watermarkConfig
      ) {
        c.header('Cache-Control', 'private, no-store');
        return c.json({ error: 'Invalid pre-sign watermark configuration', code: 'WATERMARK_FAILED' }, 500);
      }

      const shouldWatermark =
        envelopeItem.envelope.status !== DocumentStatus.COMPLETED && Boolean(watermarkConfig?.enabled);
      const recipientEmail = envelopeItem.envelope.recipients[0]?.email ?? null;
      const requestMetadata = c.get('context')?.requestMetadata;
      const viewerIp = requestMetadata?.ipAddress ?? requestMetadata?.socketRemoteAddress ?? null;

      const response = await handleEnvelopeItemFileRequest({
        title: envelopeItem.title,
        status: envelopeItem.envelope.status,
        documentData: envelopeItem.documentData,
        version,
        isDownload: true,
        context: c,
        noStoreCache: shouldWatermark,
        transformPdf: shouldWatermark
          ? async (pdfBytes) =>
              await applyPresignWatermarkToPdf({
                pdfBytes,
                config: watermarkConfig,
                envelopeStatus: envelopeItem.envelope.status,
                recipientEmail,
                viewerIp,
              })
          : undefined,
        cmekContext: {
          teamId: envelopeItem.envelope.teamId,
          envelopeId: envelopeItem.envelope.id,
        },
      });

      if (accessCheck.requiresAuth) {
        response.headers.set('Cache-Control', 'private, no-store');
      }

      return response;
    },
  );

// PDF routes for both tokens and auth based
// Is different to the other file endpoints since it uses documentDataId for hard caching.
filesRoute.route('/', getEnvelopeItemPdfRoute);
filesRoute.route('/', getEnvelopeItemPdfByTokenRoute);

// Content image routes for both tokens and auth based, hard cached by dataContentId.
filesRoute.route('/', getDataContentImageRoute);
filesRoute.route('/', getDataContentImageByTokenRoute);
