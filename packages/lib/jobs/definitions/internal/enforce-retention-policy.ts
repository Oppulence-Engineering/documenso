import type { JobDefinition } from '../../client/_internal/job';

const ENFORCE_RETENTION_POLICY_JOB_ID = 'internal.enforce-retention-policy';

export const ENFORCE_RETENTION_POLICY_JOB_DEFINITION = {
  id: ENFORCE_RETENTION_POLICY_JOB_ID,
  name: 'Enforce Retention Policy & GDPR Crypto-Shredding',
  version: '1.0.0',
  trigger: {
    name: ENFORCE_RETENTION_POLICY_JOB_ID,
    cron: '0 2 * * *',
  },
  handler: async ({ io }) => {
    const handler = await import('./enforce-retention-policy.handler');

    await handler.run({ io });
  },
} as const satisfies JobDefinition<typeof ENFORCE_RETENTION_POLICY_JOB_ID>;
