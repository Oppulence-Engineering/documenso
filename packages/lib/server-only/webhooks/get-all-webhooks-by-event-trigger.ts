import { prisma } from '@documenso/prisma';
import { WebhookScope, type WebhookTriggerEvents } from '@prisma/client';

import { mapWebhookTriggerEventToV2Type } from '../../types/webhook-v2';

export type GetAllWebhooksByEventTriggerOptions = {
  event: WebhookTriggerEvents;
  teamId: number;
};

/**
 * Every webhook that should receive `event` for something that happened in `teamId`:
 * the team's own webhooks, its organisation's webhooks and all instance webhooks.
 * Supports both V1 `eventTriggers` and Standard Webhooks V2 `events` subscriptions.
 */
export const getAllWebhooksByEventTrigger = async ({ event, teamId }: GetAllWebhooksByEventTriggerOptions) => {
  const team = await prisma.team.findUnique({
    where: {
      id: teamId,
    },
    select: {
      organisationId: true,
    },
  });

  if (!team) {
    return [];
  }

  const v2EventType = mapWebhookTriggerEventToV2Type(event);

  return prisma.webhook.findMany({
    where: {
      enabled: true,
      AND: [
        {
          OR: [
            {
              eventTriggers: {
                has: event,
              },
            },
            {
              events: {
                has: v2EventType,
              },
            },
          ],
        },
        {
          OR: [
            {
              scope: WebhookScope.TEAM,
              teamId,
            },
            {
              scope: WebhookScope.ORGANISATION,
              organisationId: team.organisationId,
            },
            {
              scope: WebhookScope.INSTANCE,
            },
          ],
        },
      ],
    },
  });
};
