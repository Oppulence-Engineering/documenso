import { prisma } from '@documenso/prisma';
import { DocumentStatus, EnvelopeType, RecipientRole, SigningStatus, WebhookScope } from '@prisma/client';

import { AppError, genericErrorCodeToTrpcErrorCodeMap } from '../../errors/app-error';
import { type TWebhookV2EventData, WEBHOOK_V2_EVENT_TYPE, WEBHOOK_VERSION } from '../../types/webhook-v2';
import { sendDocument } from '../document/send-document';
import { Webhook } from '../webhooks/v2/webhook';
import { lockEnvelope } from './lock-envelope';
import { isEnvelopeExpired, shouldDispatchScheduledEnvelope } from './scheduling-policy';

export type ProcessScheduledAndExpiredResult = {
  scheduledDispatched: number;
  expiredProcessed: number;
  webhooksDelivered: number;
};

export const processScheduledAndExpiredEnvelopes = async ({
  now = new Date(),
  limit = 100,
}: {
  now?: Date;
  limit?: number;
} = {}): Promise<ProcessScheduledAndExpiredResult> => {
  let scheduledDispatched = 0;
  let expiredProcessed = 0;
  let webhooksDelivered = 0;

  const dueDrafts = await prisma.envelope.findMany({
    where: {
      type: EnvelopeType.DOCUMENT,
      status: DocumentStatus.DRAFT,
      deletedAt: null,
      shreddedAt: null,
      scheduledSendAt: {
        lte: now,
      },
      OR: [
        {
          expiresAt: null,
        },
        {
          expiresAt: {
            gt: now,
          },
        },
      ],
    },
    orderBy: [
      {
        scheduledSendAt: 'asc',
      },
      {
        id: 'asc',
      },
    ],
    select: {
      id: true,
      userId: true,
      teamId: true,
      status: true,
      scheduledSendAt: true,
      expiresAt: true,
    },
    take: limit,
  });

  for (const envelope of dueDrafts) {
    if (!shouldDispatchScheduledEnvelope(envelope, now)) {
      continue;
    }

    // Atomically claim the scheduledSendAt slot so concurrent sweeps never double-dispatch.
    const claimed = await prisma.envelope.updateMany({
      where: {
        id: envelope.id,
        status: DocumentStatus.DRAFT,
        deletedAt: null,
        shreddedAt: null,
        scheduledSendAt: envelope.scheduledSendAt,
      },
      data: {
        scheduledSendAt: null,
      },
    });

    if (claimed.count !== 1) {
      continue;
    }

    try {
      await sendDocument({
        id: {
          type: 'envelopeId',
          id: envelope.id,
        },
        userId: envelope.userId,
        teamId: envelope.teamId,
        requestMetadata: {
          source: 'app',
          auth: null,
          requestMetadata: {},
        },
      });

      scheduledDispatched += 1;
    } catch (error) {
      // Check explicit statusCode first, then mapped AppErrorCode status, then REST fallback so custom 4xx codes never loop forever.
      const resolvedStatus =
        error instanceof AppError
          ? typeof error.statusCode === 'number'
            ? error.statusCode
            : (genericErrorCodeToTrpcErrorCodeMap[error.code]?.status ?? AppError.toRestAPIError(error).status)
          : null;
      const isPermanentClientError =
        resolvedStatus !== null &&
        resolvedStatus >= 400 &&
        resolvedStatus < 500 &&
        resolvedStatus !== 409 &&
        resolvedStatus !== 429;

      // Only restore scheduledSendAt for transient errors so permanently invalid drafts cannot starve future sweeps.
      if (!isPermanentClientError) {
        await prisma.envelope
          .updateMany({
            where: {
              id: envelope.id,
              status: DocumentStatus.DRAFT,
              scheduledSendAt: null,
            },
            data: {
              scheduledSendAt: envelope.scheduledSendAt,
            },
          })
          .catch(() => undefined);
      }
    }
  }

  const expiredEnvelopes = await prisma.envelope.findMany({
    where: {
      type: EnvelopeType.DOCUMENT,
      status: DocumentStatus.PENDING,
      deletedAt: null,
      shreddedAt: null,
      expiresAt: {
        lte: now,
      },
      recipients: {
        some: {
          signingStatus: SigningStatus.NOT_SIGNED,
          role: {
            not: RecipientRole.CC,
          },
          expirationNotifiedAt: null,
        },
      },
    },
    select: {
      id: true,
      externalId: true,
      title: true,
      teamId: true,
      expiresAt: true,
      team: {
        select: {
          organisationId: true,
        },
      },
    },
    take: limit,
  });

  for (const envelope of expiredEnvelopes) {
    if (!envelope.expiresAt) {
      continue;
    }

    let expiryResult: {
      updatedCount: number;
      effectiveExpiresAt: Date | null;
    };

    try {
      expiryResult = await prisma.$transaction(async (tx) => {
        const locked = await lockEnvelope(tx, envelope.id);

        if (
          locked.deletedAt !== null ||
          locked.shreddedAt !== null ||
          locked.status !== DocumentStatus.PENDING ||
          !isEnvelopeExpired(locked, now)
        ) {
          return {
            updatedCount: 0,
            effectiveExpiresAt: null,
          };
        }

        const effectiveExpiresAt = locked.expiresAt ?? envelope.expiresAt;

        if (!effectiveExpiresAt) {
          return {
            updatedCount: 0,
            effectiveExpiresAt: null,
          };
        }

        const updated = await tx.recipient.updateMany({
          where: {
            envelopeId: envelope.id,
            signingStatus: SigningStatus.NOT_SIGNED,
            role: {
              not: RecipientRole.CC,
            },
            expirationNotifiedAt: null,
          },
          data: {
            expiresAt: effectiveExpiresAt,
            expirationNotifiedAt: now,
          },
        });

        return {
          updatedCount: updated.count,
          effectiveExpiresAt,
        };
      });
    } catch {
      continue;
    }

    if (expiryResult.updatedCount === 0 || !expiryResult.effectiveExpiresAt) {
      continue;
    }

    expiredProcessed += 1;

    const payload: TWebhookV2EventData[typeof WEBHOOK_V2_EVENT_TYPE.ENVELOPE_EXPIRED] = {
      envelopeId: envelope.id,
      externalId: envelope.externalId,
      title: envelope.title,
      expiresAt: expiryResult.effectiveExpiresAt.toISOString(),
      expiredAt: now.toISOString(),
    };

    const receivers = await prisma.webhook.findMany({
      where: {
        enabled: true,
        version: WEBHOOK_VERSION.V2,
        events: {
          has: WEBHOOK_V2_EVENT_TYPE.ENVELOPE_EXPIRED,
        },
        OR: [
          {
            scope: WebhookScope.TEAM,
            teamId: envelope.teamId,
          },
          {
            scope: WebhookScope.ORGANISATION,
            organisationId: envelope.team.organisationId,
          },
          {
            scope: WebhookScope.INSTANCE,
          },
        ],
      },
      select: {
        id: true,
        webhookUrl: true,
        secret: true,
      },
    });

    if (receivers.length > 0) {
      const results = await Promise.allSettled(
        receivers.map((webhook) =>
          Webhook.sendSync({
            webhook,
            type: WEBHOOK_V2_EVENT_TYPE.ENVELOPE_EXPIRED,
            data: payload,
            timeoutMs: 5000,
          }),
        ),
      );

      webhooksDelivered += results.filter((result) => result.status === 'fulfilled' && result.value.success).length;
    }
  }

  return {
    scheduledDispatched,
    expiredProcessed,
    webhooksDelivered,
  };
};
