import { z } from 'zod';

import type { JobDefinition } from '../../client/_internal/job';

const ARCHIVE_SEALED_ENVELOPE_JOB_DEFINITION_ID = 'internal.archive-sealed-envelope';

const ARCHIVE_SEALED_ENVELOPE_JOB_DEFINITION_SCHEMA = z.object({
  envelopeId: z.string().min(1),
});

export type TArchiveSealedEnvelopeJobDefinition = z.infer<typeof ARCHIVE_SEALED_ENVELOPE_JOB_DEFINITION_SCHEMA>;

export const ARCHIVE_SEALED_ENVELOPE_JOB_DEFINITION = {
  id: ARCHIVE_SEALED_ENVELOPE_JOB_DEFINITION_ID,
  name: 'Archive Sealed Envelope',
  version: '1.0.0',
  retry: {
    maxAttempts: 5,
    backoffDelayMs: 15_000,
  },
  trigger: {
    name: ARCHIVE_SEALED_ENVELOPE_JOB_DEFINITION_ID,
    schema: ARCHIVE_SEALED_ENVELOPE_JOB_DEFINITION_SCHEMA,
  },
  handler: async ({ payload, io }) => {
    const handler = await import('./archive-sealed-envelope.handler');

    await handler.run({ payload, io });
  },
} as const satisfies JobDefinition<
  typeof ARCHIVE_SEALED_ENVELOPE_JOB_DEFINITION_ID,
  TArchiveSealedEnvelopeJobDefinition
>;
