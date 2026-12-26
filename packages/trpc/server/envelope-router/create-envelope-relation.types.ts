import { EnvelopeRelationType } from '@prisma/client';
import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc-instance';

export const createEnvelopeRelationMeta: TrpcRouteMeta = {
  openapi: {
    method: 'POST',
    path: '/envelope/{envelopeId}/relations',
    summary: 'Create a relationship link between two envelopes',
    description:
      'Links two envelopes within the same organisation and team (AMENDS, SUPERSEDES, EXHIBIT_OF, PARENT_OF, RELATED) with cycle prevention on PARENT_OF and SUPERSEDES.',
    tags: ['Envelope'],
  },
};

export const ZCreateEnvelopeRelationRequestSchema = z.object({
  envelopeId: z.string().min(1),
  targetEnvelopeId: z.string().min(1),
  relationType: z.nativeEnum(EnvelopeRelationType),
  effectiveAt: z.string().datetime().optional(),
});

export const ZCreateEnvelopeRelationResponseSchema = z.object({
  id: z.string(),
  sourceEnvelopeId: z.string(),
  targetEnvelopeId: z.string(),
  relationType: z.nativeEnum(EnvelopeRelationType),
  effectiveAt: z.string().nullable(),
  createdAt: z.string(),
});
