import { ZRevisionCommentBBoxSchema } from '@documenso/lib/server-only/envelope/revision-comments';
import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc-instance';

export const getEnvelopeRevisionCommentsMeta: TrpcRouteMeta = {
  openapi: {
    method: 'GET',
    path: '/envelope/{envelopeId}/revision-comments',
    summary: 'List inline revision comments for an envelope',
    description: 'Returns normalized page-region negotiation comments and optional superseding envelope link.',
    tags: ['Envelope'],
  },
};

export const ZGetEnvelopeRevisionCommentsRequestSchema = z.object({
  envelopeId: z.string().min(1),
});

export const ZGetEnvelopeRevisionCommentsResponseSchema = z.object({
  envelopeId: z.string(),
  allowNegotiation: z.boolean(),
  supersededByEnvelopeId: z.string().nullable(),
  comments: z.array(
    z.object({
      id: z.string(),
      recipientId: z.number().int(),
      envelopeItemId: z.string().nullable(),
      page: z.number().int().min(1),
      bbox: ZRevisionCommentBBoxSchema,
      text: z.string(),
      createdAt: z.string(),
    }),
  ),
});
