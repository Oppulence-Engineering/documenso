import { RevisionCommentStatus } from '@prisma/client';
import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc';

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
