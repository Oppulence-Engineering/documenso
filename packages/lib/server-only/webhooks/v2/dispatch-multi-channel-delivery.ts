import { prisma } from '@documenso/prisma';
import { type Prisma, WebhookScope } from '@prisma/client';
import { z } from 'zod';

import { NEXT_PUBLIC_WEBAPP_URL } from '../../../constants/app';
import { type TWebhookV2EventData, WEBHOOK_V2_EVENT_TYPE, WEBHOOK_VERSION } from '../../../types/webhook-v2';
import { type SendWebhookSyncResult, Webhook } from './webhook';

export const ZDistributionChannelSchema = z.enum(['email', 'webhook_dispatch']);

export const ZDistributionChannelsSchema = z
  .array(ZDistributionChannelSchema)
  .min(1)
  .max(4)
  .transform((channels) => Array.from(new Set(channels)));

export type DistributionChannel = z.infer<typeof ZDistributionChannelSchema>;

export const shouldDispatchViaEmail = (channels?: ReadonlyArray<string> | null): boolean => {
  if (!channels || channels.length === 0) {
    return true;
  }

  return channels.includes('email');
};

export const shouldDispatchViaWebhook = (channels?: ReadonlyArray<string> | null): boolean => {
  if (!channels || channels.length === 0) {
    return false;
  }

  return channels.includes('webhook_dispatch');
};

export type DeliveryDispatchWebhookPayload = TWebhookV2EventData[typeof WEBHOOK_V2_EVENT_TYPE.DELIVERY_DISPATCH];

export const buildDeliveryDispatchPayload = ({
  envelope,
  recipient,
  deliveryKind,
  signingBaseUrl,
  locale = 'en',
}: {
  envelope: {
    id: string;
    externalId: string | null;
    title: string;
    metadata?: unknown;
  };
  recipient: {
    id: number;
    email: string;
    name: string;
    role: string;
    token: string;
    expiresAt?: Date | null;
  };
  deliveryKind: 'INVITE' | 'REMINDER' | 'REASSIGNED';
  signingBaseUrl?: string;
  locale?: string;
}): DeliveryDispatchWebhookPayload => {
  let baseUrl = signingBaseUrl ?? NEXT_PUBLIC_WEBAPP_URL();

  while (baseUrl.endsWith('/')) {
    baseUrl = baseUrl.slice(0, -1);
  }
  const signingUrl = `${baseUrl}/sign/${recipient.token}`;
  const metadata =
    envelope.metadata && typeof envelope.metadata === 'object' && !Array.isArray(envelope.metadata)
      ? (envelope.metadata as Record<string, Prisma.InputJsonValue>)
      : null;

  return {
    envelopeId: envelope.id,
    externalId: envelope.externalId,
    title: envelope.title,
    recipientId: recipient.id,
    recipientEmail: recipient.email,
    recipientName: recipient.name,
    recipientRole: recipient.role,
    deliveryKind,
    signingUrl,
    token: recipient.token,
    expiresAt: recipient.expiresAt ? recipient.expiresAt.toISOString() : null,
    locale,
    metadata,
  };
};

export const dispatchMultiChannelDelivery = async ({
  envelope,
  teamId,
  organisationId,
  recipient,
  deliveryKind,
  signingBaseUrl,
  locale = 'en',
  sendWebhookEvent,
}: {
  envelope: {
    id: string;
    externalId: string | null;
    title: string;
    metadata?: unknown;
  };
  teamId: number;
  organisationId?: string | null;
  recipient: {
    id: number;
    email: string;
    name: string;
    role: string;
    token: string;
    expiresAt?: Date | null;
  };
  deliveryKind: 'INVITE' | 'REMINDER' | 'REASSIGNED';
  signingBaseUrl?: string;
  locale?: string;
  sendWebhookEvent?: (options: {
    webhook: { id: string; webhookUrl: string; secret: string | null };
    data: DeliveryDispatchWebhookPayload;
  }) => Promise<SendWebhookSyncResult>;
}): Promise<{ delivered: number; attempted: number }> => {
  let resolvedOrgId = organisationId ?? null;

  if (!resolvedOrgId) {
    const team = await prisma.team.findUnique({
      where: {
        id: teamId,
      },
      select: {
        organisationId: true,
      },
    });
    resolvedOrgId = team?.organisationId ?? null;
  }

  const receivers = await prisma.webhook.findMany({
    where: {
      enabled: true,
      version: WEBHOOK_VERSION.V2,
      events: {
        has: WEBHOOK_V2_EVENT_TYPE.DELIVERY_DISPATCH,
      },
      OR: [
        {
          scope: WebhookScope.TEAM,
          teamId,
        },
        ...(resolvedOrgId
          ? [
              {
                scope: WebhookScope.ORGANISATION,
                organisationId: resolvedOrgId,
              },
            ]
          : []),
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

  if (receivers.length === 0) {
    return {
      delivered: 0,
      attempted: 0,
    };
  }

  const payload = buildDeliveryDispatchPayload({
    envelope,
    recipient,
    deliveryKind,
    signingBaseUrl,
    locale,
  });

  const dispatch =
    sendWebhookEvent ??
    (async ({ webhook, data }) =>
      await Webhook.sendSync({
        webhook,
        type: WEBHOOK_V2_EVENT_TYPE.DELIVERY_DISPATCH,
        data,
        timeoutMs: 5000,
      }));

  const results = await Promise.allSettled(
    receivers.map((webhook) =>
      dispatch({
        webhook,
        data: payload,
      }),
    ),
  );

  const delivered = results.filter((result) => result.status === 'fulfilled' && result.value.success).length;

  return {
    delivered,
    attempted: receivers.length,
  };
};
