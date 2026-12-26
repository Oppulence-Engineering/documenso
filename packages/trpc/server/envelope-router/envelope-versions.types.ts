import { RevisionCommentStatus } from '@prisma/client';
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

export const resolveEnvelopeRevisionCommentsMeta: TrpcRouteMeta = {
  openapi: {
    method: 'POST',
    path: '/envelope/{envelopeId}/revision-comments/resolve',
    summary: 'Resolve, reject, or reopen inline revision comments',
    description:
      'Updates the lifecycle status of one or more inline revision comments on an envelope and optionally links them to the redline version that addressed them.',
    tags: ['Envelope'],
  },
};

export const ZResolveEnvelopeRevisionCommentsRequestSchema = z.object({
  envelopeId: z.string().min(1),
  commentIds: z.array(z.string().min(1)).min(1).max(100),
  status: z.nativeEnum(RevisionCommentStatus),
  resolvedInVersion: z.number().int().positive().nullable().optional(),
});

export const ZResolveEnvelopeRevisionCommentsResponseSchema = z.object({
  envelopeId: z.string(),
  updatedCount: z.number().int().nonnegative(),
  comments: z.array(
    z.object({
      id: z.string(),
      parentCommentId: z.string().nullable(),
      status: z.nativeEnum(RevisionCommentStatus),
      resolvedInVersion: z.number().int().nullable(),
      resolvedByUserId: z.number().int().nullable(),
      resolvedAt: z.string().nullable(),
    }),
  ),
});
