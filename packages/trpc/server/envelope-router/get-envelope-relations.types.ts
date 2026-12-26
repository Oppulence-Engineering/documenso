import { DocumentStatus, EnvelopeRelationType } from '@prisma/client';
import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc-instance';

export const getEnvelopeRelationsMeta: TrpcRouteMeta = {
  openapi: {
    method: 'GET',
    path: '/envelope/{envelopeId}/relations',
    summary: 'List relationship links for an envelope',
    description:
      'Returns paginated linked envelopes (outgoing and/or incoming) with status, manifest digest, and post-seal hash.',
    tags: ['Envelope'],
  },
};

export const ZGetEnvelopeRelationsRequestSchema = z.object({
  envelopeId: z.string().min(1),
  direction: z.enum(['outgoing', 'incoming', 'both']).optional().default('both'),
  relationType: z.nativeEnum(EnvelopeRelationType).optional(),
  page: z.coerce.number().int().min(1).optional().default(1),
  perPage: z.coerce.number().int().min(1).max(100).optional().default(25),
});

export const ZEnvelopeRelationNodeSchema = z.object({
  id: z.string(),
  secondaryId: z.string(),
  externalId: z.string().nullable(),
  title: z.string(),
  status: z.nativeEnum(DocumentStatus),
  manifestSha256: z.string().nullable(),
  postSealSha256: z.string().nullable(),
  completedAt: z.string().nullable(),
  updatedAt: z.string(),
});

export const ZEnvelopeRelationItemSchema = z.object({
  id: z.string(),
  direction: z.enum(['outgoing', 'incoming']),
  relationType: z.nativeEnum(EnvelopeRelationType),
  sourceEnvelopeId: z.string(),
  targetEnvelopeId: z.string(),
  effectiveAt: z.string().nullable(),
  createdAt: z.string(),
  linkedEnvelope: ZEnvelopeRelationNodeSchema,
});

export const ZGetEnvelopeRelationsResponseSchema = z.object({
  data: z.array(ZEnvelopeRelationItemSchema),
  count: z.number().int().nonnegative(),
  currentPage: z.number().int().positive(),
  perPage: z.number().int().positive(),
  totalPages: z.number().int().nonnegative(),
});
