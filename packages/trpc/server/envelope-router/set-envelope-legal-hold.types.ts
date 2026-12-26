import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc-instance';

export const setEnvelopeLegalHoldMeta: TrpcRouteMeta = {
  openapi: {
    method: 'POST',
    path: '/envelope/{envelopeId}/legal-hold',
    summary: 'Enable or release legal hold lock on an envelope',
    description:
      'Places or releases a statutory legal-hold lock on an envelope. Held envelopes fail closed with 409 Conflict on delete, cancel, or GDPR shredding.',
    tags: ['Envelope'],
  },
};

export const ZSetEnvelopeLegalHoldRequestSchema = z.object({
  envelopeId: z.string().min(1),
  enabled: z.boolean(),
  reason: z.string().trim().max(500).optional().nullable(),
});

export const ZSetEnvelopeLegalHoldResponseSchema = z.object({
  id: z.string(),
  legalHold: z.boolean(),
  legalHoldReason: z.string().nullable(),
  legalHoldSetByUserId: z.number().int().nullable(),
  legalHoldSetAt: z.string().nullable(),
});
