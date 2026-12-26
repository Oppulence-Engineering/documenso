import { ZRevisionCommentBBoxSchema } from '@documenso/lib/server-only/envelope/revision-comments';
import { RevisionCommentStatus } from '@prisma/client';
import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc-instance';

export const getEnvelopeRevisionCommentsMeta: TrpcRouteMeta = {
  openapi: {
    method: 'GET',
    path: '/envelope/{envelopeId}/revision-comments',
    summary: 'List inline revision comments for an envelope',
    description:
      'Returns paginated normalized page-region negotiation comments and optional superseding envelope link.',
    tags: ['Envelope'],
  },
};

export const ZGetEnvelopeRevisionCommentsRequestSchema = z.object({
  envelopeId: z.string().min(1),
  page: z.coerce.number().int().min(1).optional().default(1),
  perPage: z.coerce.number().int().min(1).max(100).optional().default(50),
});

export const ZGetEnvelopeRevisionCommentsResponseSchema = z.object({
  envelopeId: z.string(),
  allowNegotiation: z.boolean(),
  supersededByEnvelopeId: z.string().nullable(),
  count: z.number().int().nonnegative(),
  currentPage: z.number().int().positive(),
  perPage: z.number().int().positive(),
  totalPages: z.number().int().nonnegative(),
  comments: z.array(
    z.object({
      id: z.string(),
      recipientId: z.number().int(),
      envelopeItemId: z.string().nullable(),
      parentCommentId: z.string().nullable(),
      status: z.nativeEnum(RevisionCommentStatus),
      resolvedInVersion: z.number().int().nullable(),
      resolvedByUserId: z.number().int().nullable(),
      resolvedAt: z.string().nullable(),
      page: z.number().int().min(1),
      bbox: ZRevisionCommentBBoxSchema,
      text: z.string(),
      createdAt: z.string(),
    }),
  ),
});
