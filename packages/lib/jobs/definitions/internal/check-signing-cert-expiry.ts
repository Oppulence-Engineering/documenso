import type { JobDefinition } from '../../client/_internal/job';

const CHECK_SIGNING_CERT_EXPIRY_JOB_ID = 'internal.check-signing-cert-expiry';

export const CHECK_SIGNING_CERT_EXPIRY_JOB_DEFINITION = {
  id: CHECK_SIGNING_CERT_EXPIRY_JOB_ID,
  name: 'Check Signing Certificate Expiry',
  version: '1.0.0',
  trigger: {
    name: CHECK_SIGNING_CERT_EXPIRY_JOB_ID,
    cron: '0 6 * * *',
  },
  handler: async ({ io }) => {
    const handler = await import('./check-signing-cert-expiry.handler');

    await handler.run({ io });
  },
} as const satisfies JobDefinition<typeof CHECK_SIGNING_CERT_EXPIRY_JOB_ID>;
