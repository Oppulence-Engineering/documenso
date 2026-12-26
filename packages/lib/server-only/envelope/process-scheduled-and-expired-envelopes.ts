import { prisma } from '@documenso/prisma';
import { DocumentStatus, EnvelopeType, SigningStatus, WebhookScope } from '@prisma/client';

import { type TWebhookV2EventData, WEBHOOK_V2_EVENT_TYPE, WEBHOOK_VERSION } from '../../types/webhook-v2';
import { sendDocument } from '../document/send-document';
import { Webhook } from '../webhooks/v2/webhook';
import { shouldDispatchScheduledEnvelope } from './scheduling-policy';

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
    },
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

      await prisma.envelope.update({
        where: {
          id: envelope.id,
        },
        data: {
          scheduledSendAt: null,
        },
      });

      scheduledDispatched += 1;
    } catch {
      // Leave scheduledSendAt set so a subsequent sweep can retry or inspect.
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

    await prisma.recipient.updateMany({
      where: {
        envelopeId: envelope.id,
        signingStatus: SigningStatus.NOT_SIGNED,
        expirationNotifiedAt: null,
      },
      data: {
        expiresAt: envelope.expiresAt,
        expirationNotifiedAt: now,
      },
    });

    expiredProcessed += 1;

    const payload: TWebhookV2EventData[typeof WEBHOOK_V2_EVENT_TYPE.ENVELOPE_EXPIRED] = {
      envelopeId: envelope.id,
      externalId: envelope.externalId,
      title: envelope.title,
      expiresAt: envelope.expiresAt.toISOString(),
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
