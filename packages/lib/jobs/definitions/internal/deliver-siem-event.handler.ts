import { prisma } from '@documenso/prisma';
import { type Prisma, WebhookScope } from '@prisma/client';
import pMap from 'p-map';

import { matchesSiemCategoryFilter } from '../../../server-only/siem/siem-event-stream';
import { Webhook } from '../../../server-only/webhooks/v2/webhook';
import { WEBHOOK_V2_EVENT_TYPE, WEBHOOK_VERSION } from '../../../types/webhook-v2';
import type { JobRunIO } from '../../client/_internal/job';
import type { TDeliverSiemEventJobPayload } from './deliver-siem-event';

const SIEM_DELIVERY_CONCURRENCY = 5;

export const run = async ({ payload, io }: { payload: TDeliverSiemEventJobPayload; io: JobRunIO }) => {
  const { event, targetScope } = payload;

  const scopeFilters: Prisma.WebhookWhereInput[] = [];

  if (targetScope !== 'INSTANCE' && event.organisationId) {
    scopeFilters.push({
      scope: WebhookScope.ORGANISATION,
      organisationId: event.organisationId,
    });
  }

  if (targetScope !== 'ORGANISATION') {
    scopeFilters.push({
      scope: WebhookScope.INSTANCE,
    });
  }

  if (scopeFilters.length === 0) {
    return;
  }

  const webhooks = await prisma.webhook.findMany({
    where: {
      enabled: true,
      version: WEBHOOK_VERSION.V2,
      events: {
        has: WEBHOOK_V2_EVENT_TYPE.SIEM_AUDIT_EVENT,
      },
      OR: scopeFilters,
    },
    select: {
      id: true,
      webhookUrl: true,
      secret: true,
      siemCategories: true,
    },
  });

  const eligible = webhooks.filter((wh) => matchesSiemCategoryFilter(event.category, wh.siemCategories));

  if (eligible.length === 0) {
    return;
  }

  const failures: string[] = [];

  await pMap(
    eligible,
    async (webhook) => {
      try {
        await io.runTask(`deliver-siem-${event.eventId}-${webhook.id}`, async () => {
          const result = await Webhook.sendSync({
            webhook,
            type: WEBHOOK_V2_EVENT_TYPE.SIEM_AUDIT_EVENT,
            eventId: event.eventId,
            data: {
              ...event,
              // eslint-disable-next-line @typescript-eslint/consistent-type-assertions
              sanitizedMetadata: event.sanitizedMetadata as Record<string, Prisma.InputJsonValue>,
            },
            timeoutMs: 5000,
          });

          if (!result.success) {
            throw new Error(`webhook=${webhook.id} status=${result.responseCode ?? 'timeout'}`);
          }
        });
      } catch (err) {
        failures.push(err instanceof Error ? err.message : `webhook=${webhook.id} failed`);
      }
    },
    {
      concurrency: SIEM_DELIVERY_CONCURRENCY,
    },
  );

  if (failures.length > 0) {
    // Throw so BullMQ retries only failed webhook tasks with backoff and dead-letters to `documenso-siem-dlq`.
    throw new Error(`SIEM webhook delivery failed: ${failures.join(', ')}`);
  }
};
