import { WebhookTriggerEvents } from '@prisma/client';
import { z } from 'zod';

import { ZRequestMetadataSchema } from '../../../universal/extract-request-metadata';
import type { JobDefinition } from '../../client/_internal/job';

const EXECUTE_WEBHOOK_JOB_DEFINITION_ID = 'internal.execute-webhook';

/**
 * 10 attempts with exponential backoff starting at 169s span ~24 hours total:
 * sum_{k=0..8} 169_000 * 2^k = 169_000 * 511 = 86,359,000 ms (~23.99h).
 */
export const WEBHOOK_MAX_RETRY_ATTEMPTS = 10;
export const WEBHOOK_BACKOFF_DELAY_MS = 169_000;

const EXECUTE_WEBHOOK_JOB_DEFINITION_SCHEMA = z.object({
  event: z.nativeEnum(WebhookTriggerEvents),
  webhookId: z.string(),
  data: z.unknown(),
  // Preserved across BullMQ retries and manual DLQ replays so receivers stay idempotent on `webhook-id`.
  eventId: z.string().optional(),
  // Optional so jobs queued before this field existed still parse.
  eventTimestamp: z.string().datetime().optional(),
  teamId: z.number().optional(),
  requestMetadata: ZRequestMetadataSchema.optional(),
});

export type TExecuteWebhookJobDefinition = z.infer<typeof EXECUTE_WEBHOOK_JOB_DEFINITION_SCHEMA>;

export const EXECUTE_WEBHOOK_JOB_DEFINITION = {
  id: EXECUTE_WEBHOOK_JOB_DEFINITION_ID,
  name: 'Execute Webhook',
  version: '1.0.0',
  retry: {
    maxAttempts: WEBHOOK_MAX_RETRY_ATTEMPTS,
    backoffDelayMs: WEBHOOK_BACKOFF_DELAY_MS,
  },
  trigger: {
    name: EXECUTE_WEBHOOK_JOB_DEFINITION_ID,
    schema: EXECUTE_WEBHOOK_JOB_DEFINITION_SCHEMA,
  },
  handler: async ({ payload, io }) => {
    const handler = await import('./execute-webhook.handler');

    await handler.run({ payload, io });
  },
} as const satisfies JobDefinition<typeof EXECUTE_WEBHOOK_JOB_DEFINITION_ID, TExecuteWebhookJobDefinition>;
