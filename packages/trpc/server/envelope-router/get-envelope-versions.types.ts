import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc';

export const getEnvelopeVersionsMeta: TrpcRouteMeta = {
  openapi: {
    method: 'GET',
    path: '/envelope/{envelopeId}/versions',
    summary: 'List versioned redline snapshots for an envelope',
    description:
      'Returns immutable PDF version snapshots recorded across in-place redline replacements for each envelope item.',
    tags: ['Envelope'],
  },
};

export const ZGetEnvelopeVersionsRequestSchema = z.object({
  envelopeId: z.string().min(1),
  envelopeItemId: z.string().min(1).optional(),
});

export const ZEnvelopeItemVersionSchema = z.object({
  id: z.string(),
  envelopeId: z.string(),
  envelopeItemId: z.string(),
  versionNumber: z.number().int().positive(),
  documentDataId: z.string(),
  sha256: z.string(),
  pageCount: z.number().int().positive(),
  changeSummary: z.string().nullable(),
  createdByUserId: z.number().int().nullable(),
  createdAt: z.string(),
});

export const ZGetEnvelopeVersionsResponseSchema = z.object({
  envelopeId: z.string(),
  versions: z.array(ZEnvelopeItemVersionSchema),
});
