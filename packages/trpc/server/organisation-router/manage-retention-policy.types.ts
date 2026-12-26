import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc-instance';

export const upsertOrganisationRetentionPolicyMeta: TrpcRouteMeta = {
  openapi: {
    method: 'POST',
    path: '/organisation/retention-policy/upsert',
    summary: 'Configure organisation automated retention & GDPR crypto-shredding policy',
    description:
      'Sets the number of days after which non-held envelopes are automatically PII-scrubbed and crypto-shredded.',
    tags: ['Organisation'],
  },
};

export const ZUpsertOrganisationRetentionPolicyRequestSchema = z.object({
  organisationId: z.string().min(1),
  retentionDays: z.number().int().min(1).max(36500),
  enabled: z.boolean(),
});

export const ZUpsertOrganisationRetentionPolicyResponseSchema = z.object({
  id: z.string(),
  organisationId: z.string(),
  retentionDays: z.number().int(),
  enabled: z.boolean(),
});
