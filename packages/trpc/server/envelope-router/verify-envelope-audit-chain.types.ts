import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc-instance';

export const verifyEnvelopeAuditChainMeta: TrpcRouteMeta = {
  openapi: {
    method: 'GET',
    path: '/envelope/{envelopeId}/audit-chain/verify',
    summary: 'Verify per-envelope SHA-256 audit log hash chain',
    description:
      'Verifies cryptographic continuity of all DocumentAuditLog entries for an envelope and returns the terminal chain head digest.',
    tags: ['Envelope'],
  },
};

export const ZVerifyEnvelopeAuditChainRequestSchema = z.object({
  envelopeId: z.string().min(1),
});

export const ZVerifyEnvelopeAuditChainResponseSchema = z.object({
  valid: z.boolean(),
  eventCount: z.number().int().nonnegative(),
  headSha256: z.string().nullable(),
  brokenAtSequence: z.number().int().positive().optional(),
  reason: z.string().optional(),
});
