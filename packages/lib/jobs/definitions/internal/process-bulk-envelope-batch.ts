import { z } from 'zod';

import { ZRequestMetadataSchema } from '../../../universal/extract-request-metadata';
import type { JobDefinition } from '../../client/_internal/job';

const PROCESS_BULK_ENVELOPE_BATCH_JOB_ID = 'internal.process-bulk-envelope-batch';

const PROCESS_BULK_ENVELOPE_BATCH_SCHEMA = z.object({
  batchId: z.string().min(1),
  requestMetadata: ZRequestMetadataSchema.optional(),
});

export type TProcessBulkEnvelopeBatchJobDefinition = z.infer<typeof PROCESS_BULK_ENVELOPE_BATCH_SCHEMA>;

export const PROCESS_BULK_ENVELOPE_BATCH_JOB_DEFINITION = {
  id: PROCESS_BULK_ENVELOPE_BATCH_JOB_ID,
  name: 'Process Bulk Envelope Batch',
  version: '1.0.0',
  trigger: {
    name: PROCESS_BULK_ENVELOPE_BATCH_JOB_ID,
    schema: PROCESS_BULK_ENVELOPE_BATCH_SCHEMA,
  },
  handler: async ({ payload, io }) => {
    const handler = await import('./process-bulk-envelope-batch.handler');

    await handler.run({ payload, io });
  },
} as const satisfies JobDefinition<typeof PROCESS_BULK_ENVELOPE_BATCH_JOB_ID, TProcessBulkEnvelopeBatchJobDefinition>;
