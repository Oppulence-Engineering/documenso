import {
  ZRevisionCommentBBoxSchema,
  ZSubmitRevisionCommentsInputSchema,
} from '@documenso/lib/server-only/envelope/revision-comments';
import { RevisionCommentStatus } from '@prisma/client';
import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc-instance';

export const submitEnvelopeRevisionCommentsMeta: TrpcRouteMeta = {
  allowEmbedSession: true,
  openapi: {
    method: 'POST',
    path: '/envelope/revision-comments/submit',
    summary: 'Submit inline page-region revision comments as a signer',
    description:
      'Persists normalized [page, x, y, w, h] comments without rejecting the envelope, logs to DocumentAuditLog, and delivers signed envelope.revision_requested webhooks. Returns 403 when negotiation is disabled.',
    tags: ['Envelope'],
  },
};

export const ZSubmitEnvelopeRevisionCommentsRequestSchema = ZSubmitRevisionCommentsInputSchema;

export const ZSubmitEnvelopeRevisionCommentsResponseSchema = z.object({
  envelopeId: z.string(),
  recipientId: z.number().int(),
  webhooksDelivered: z.number().int().nonnegative(),
  comments: z.array(
    z.object({
      id: z.string(),
      envelopeItemId: z.string().nullable(),
      parentCommentId: z.string().nullable(),
      status: z.nativeEnum(RevisionCommentStatus),
      page: z.number().int().min(1),
      bbox: ZRevisionCommentBBoxSchema,
      text: z.string(),
    }),
  ),
});
