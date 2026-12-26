import { prisma } from '@documenso/prisma';
import { type Prisma, WebhookScope } from '@prisma/client';

import { matchesSiemCategoryFilter } from '../../../server-only/siem/siem-event-stream';
import { Webhook } from '../../../server-only/webhooks/v2/webhook';
import { WEBHOOK_V2_EVENT_TYPE, WEBHOOK_VERSION } from '../../../types/webhook-v2';
import type { JobRunIO } from '../../client/_internal/job';
import type { TDeliverSiemEventJobPayload } from './deliver-siem-event';

export const run = async ({ payload, io }: { payload: TDeliverSiemEventJobPayload; io: JobRunIO }) => {
  const { event } = payload;

  await io.runTask(`deliver-siem-${event.eventId}`, async () => {
    const webhooks = await prisma.webhook.findMany({
      where: {
        enabled: true,
        version: WEBHOOK_VERSION.V2,
        events: {
          has: WEBHOOK_V2_EVENT_TYPE.SIEM_AUDIT_EVENT,
        },
        OR: [
          ...(event.organisationId
            ? [
                {
                  scope: WebhookScope.ORGANISATION,
                  organisationId: event.organisationId,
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
        siemCategories: true,
      },
    });

    const eligible = webhooks.filter((wh) => matchesSiemCategoryFilter(event.category, wh.siemCategories));

    if (eligible.length === 0) {
      return;
    }

    const failures: string[] = [];

    for (const webhook of eligible) {
      const result = await Webhook.sendSync({
        webhook,
        type: WEBHOOK_V2_EVENT_TYPE.SIEM_AUDIT_EVENT,
        data: {
          ...event,
          // eslint-disable-next-line @typescript-eslint/consistent-type-assertions
          sanitizedMetadata: event.sanitizedMetadata as Record<string, Prisma.InputJsonValue>,
        },
        timeoutMs: 5000,
      });

      if (!result.success) {
        failures.push(`webhook=${webhook.id} status=${result.responseCode ?? 'timeout'}`);
      }
    }

    if (failures.length > 0) {
      // Throw so BullMQ retries with backoff and dead-letters to `documenso-siem-dlq` on final attempt.
      throw new Error(`SIEM webhook delivery failed: ${failures.join(', ')}`);
    }
  });
};
