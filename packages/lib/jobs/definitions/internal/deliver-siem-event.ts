import { z } from 'zod';

import { ZSiemAuditEventPayloadSchema } from '../../../server-only/siem/siem-event-stream';
import type { JobDefinition } from '../../client/_internal/job';

const DELIVER_SIEM_EVENT_JOB_ID = 'internal.deliver-siem-event';

const ZDeliverSiemEventJobPayloadSchema = z.object({
  event: ZSiemAuditEventPayloadSchema,
  targetScope: z.enum(['ORGANISATION', 'INSTANCE']).optional(),
});

export type TDeliverSiemEventJobPayload = z.infer<typeof ZDeliverSiemEventJobPayloadSchema>;

export const DELIVER_SIEM_EVENT_JOB_DEFINITION = {
  id: DELIVER_SIEM_EVENT_JOB_ID,
  name: 'Deliver Real-Time SIEM Audit Event',
  version: '1.0.0',
  queue: 'siem',
  retry: {
    maxAttempts: 3,
    backoffDelayMs: 2000,
  },
  trigger: {
    name: DELIVER_SIEM_EVENT_JOB_ID,
    schema: ZDeliverSiemEventJobPayloadSchema,
  },
  handler: async ({ payload, io }) => {
    const handler = await import('./deliver-siem-event.handler');

    await handler.run({ payload, io });
  },
} as const satisfies JobDefinition<typeof DELIVER_SIEM_EVENT_JOB_ID, TDeliverSiemEventJobPayload>;
