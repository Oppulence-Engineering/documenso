import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc';

export const diffEnvelopeVersionsMeta: TrpcRouteMeta = {
  openapi: {
    method: 'GET',
    path: '/envelope/{envelopeId}/versions/diff',
    summary: 'Compare two envelope item versions and linked comment resolutions',
    description:
      'Compares SHA-256 digest, page count delta, and revision comments resolved or rejected between two item versions.',
    tags: ['Envelope'],
  },
};

export const ZDiffEnvelopeVersionsRequestSchema = z.object({
  envelopeId: z.string().min(1),
  envelopeItemId: z.string().min(1),
  fromVersion: z.coerce.number().int().positive(),
  toVersion: z.coerce.number().int().positive(),
});

export const ZDiffEnvelopeVersionsResponseSchema = z.object({
  envelopeId: z.string(),
  envelopeItemId: z.string(),
  fromVersionNumber: z.number().int().positive(),
  toVersionNumber: z.number().int().positive(),
  sha256Changed: z.boolean(),
  fromSha256: z.string(),
  toSha256: z.string(),
  fromPageCount: z.number().int().positive(),
  toPageCount: z.number().int().positive(),
  pageCountDelta: z.number().int(),
  resolvedCommentIds: z.array(z.string()),
  rejectedCommentIds: z.array(z.string()),
  openCommentCount: z.number().int().nonnegative(),
});
