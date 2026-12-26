import { EnvelopeEngagementEventType } from '@prisma/client';
import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc';

export const recordEnvelopeEngagementMeta: TrpcRouteMeta = {
  allowEmbedSession: true,
  openapi: {
    method: 'POST',
    path: '/envelope/engagement/record',
    summary: 'Record page-level engagement telemetry',
    description:
      'Records an anonymous, recipient-token-authenticated engagement event (open, page dwell, download, print) for buyer-intent analytics.',
    tags: ['Envelope'],
  },
};

export const ZRecordEnvelopeEngagementRequestSchema = z.object({
  token: z.string().min(1),
  eventType: z.nativeEnum(EnvelopeEngagementEventType),
  page: z.number().int().min(1).max(10_000).optional(),
  dwellMs: z.number().int().min(0).max(3_600_000).optional(),
  deviceCategory: z.enum(['desktop', 'mobile', 'tablet', 'other']).optional(),
  sessionId: z.string().min(1).max(128).optional(),
});

export const ZRecordEnvelopeEngagementResponseSchema = z.object({
  recorded: z.boolean(),
  eventId: z.string().nullable(),
  envelopeId: z.string(),
  webhooksDelivered: z.number().int().nonnegative(),
});
