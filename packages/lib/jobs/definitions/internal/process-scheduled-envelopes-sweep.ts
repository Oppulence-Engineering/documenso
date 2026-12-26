import { z } from 'zod';

import type { JobDefinition } from '../../client/_internal/job';

const PROCESS_SCHEDULED_ENVELOPES_SWEEP_JOB_DEFINITION_ID = 'internal.process-scheduled-envelopes-sweep';

const PROCESS_SCHEDULED_ENVELOPES_SWEEP_JOB_DEFINITION_SCHEMA = z.object({}).optional();

export type TProcessScheduledEnvelopesSweepJobDefinition = z.infer<
  typeof PROCESS_SCHEDULED_ENVELOPES_SWEEP_JOB_DEFINITION_SCHEMA
>;

export const PROCESS_SCHEDULED_ENVELOPES_SWEEP_JOB_DEFINITION = {
  id: PROCESS_SCHEDULED_ENVELOPES_SWEEP_JOB_DEFINITION_ID,
  name: 'Process Scheduled and Expired Envelopes Sweep',
  version: '1.0.0',
  trigger: {
    name: PROCESS_SCHEDULED_ENVELOPES_SWEEP_JOB_DEFINITION_ID,
    schema: PROCESS_SCHEDULED_ENVELOPES_SWEEP_JOB_DEFINITION_SCHEMA,
    cron: '*/5 * * * *',
  },
  handler: async ({ payload, io }) => {
    const handler = await import('./process-scheduled-envelopes-sweep.handler');

    await handler.run({ payload, io });
  },
} as const satisfies JobDefinition<
  typeof PROCESS_SCHEDULED_ENVELOPES_SWEEP_JOB_DEFINITION_ID,
  TProcessScheduledEnvelopesSweepJobDefinition
>;
