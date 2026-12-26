import { randomUUID } from 'node:crypto';
import type { WebhookTriggerEvents } from '@prisma/client';

import { jobs } from '../../../jobs/client';
import { logger } from '../../../utils/logger';
import { getAllWebhooksByEventTrigger } from '../get-all-webhooks-by-event-trigger';

export type TriggerWebhookOptions = {
  event: WebhookTriggerEvents;
  data: Record<string, unknown>;
  teamId: number;
};

export const triggerWebhook = async ({ event, data, teamId }: TriggerWebhookOptions) => {
  try {
    const registeredWebhooks = await getAllWebhooksByEventTrigger({ event, teamId });

    if (registeredWebhooks.length === 0) {
      logger.debug({ msg: 'No webhooks registered for event', event, teamId });
      return;
    }

    const results = await Promise.allSettled(
      registeredWebhooks.map(async (webhook) => {
        const eventId = `msg_${randomUUID().replace(/-/g, '')}`;

        await jobs.triggerJob({
          name: 'internal.execute-webhook',
          payload: {
            event,
            webhookId: webhook.id,
            data,
            teamId,
            eventId,
          },
        });
      }),
    );

    for (let index = 0; index < results.length; index += 1) {
      const settled = results[index];
      if (settled.status === 'rejected') {
        logger.error({
          msg: 'Failed to enqueue webhook delivery job',
          event,
          teamId,
          webhookId: registeredWebhooks[index]?.id,
          err: settled.reason,
        });
      }
    }
  } catch (err) {
    console.error(err);
    throw new Error(`Failed to trigger webhook`);
  }
};
