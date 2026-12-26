import { DocumentStatus, EnvelopeType } from '@prisma/client';
import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc-instance';

export const getEnvelopeChangesMeta: TrpcRouteMeta = {
  openapi: {
    method: 'GET',
    path: '/envelope/changes',
    summary: 'List envelope changes with deterministic keyset cursor pagination',
    description:
      'Returns envelopes updated since a timestamp ordered deterministically by (updatedAt, id) scoped to the caller token (INSTANCE, ORGANISATION, or TEAM).',
    tags: ['Envelope'],
  },
};

export const ZGetEnvelopeChangesRequestSchema = z.object({
  since: z.string().datetime().optional(),
  cursor: z.string().min(1).max(512).optional(),
  limit: z.coerce.number().int().min(1).max(100).optional().default(50),
  type: z.nativeEnum(EnvelopeType).optional(),
});

export const ZEnvelopeChangeItemSchema = z.object({
  id: z.string(),
  secondaryId: z.string(),
  externalId: z.string().nullable(),
  type: z.nativeEnum(EnvelopeType),
  status: z.nativeEnum(DocumentStatus),
  teamId: z.number().int(),
  manifestSha256: z.string().nullable(),
  metadata: z.record(z.string(), z.unknown()).nullable(),
  updatedAt: z.string(),
  completedAt: z.string().nullable(),
  deletedAt: z.string().nullable(),
});

export const ZGetEnvelopeChangesResponseSchema = z.object({
  items: z.array(ZEnvelopeChangeItemSchema),
  nextCursor: z.string().nullable(),
  hasMore: z.boolean(),
});
