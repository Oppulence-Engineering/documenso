import { EnvelopeEngagementEventType } from '@prisma/client';
import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc';

export const recordEnvelopeEngagementMeta: TrpcRouteMeta = {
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

export const getEnvelopeEngagementMeta: TrpcRouteMeta = {
  openapi: {
    method: 'GET',
    path: '/envelope/{envelopeId}/engagement',
    summary: 'Get envelope engagement & buyer-intent telemetry',
    description:
      'Returns aggregated opens, unique sessions, per-page dwell metrics, per-recipient activity, and a 0-100 buyer intent score for an envelope.',
    tags: ['Envelope'],
  },
};

export const ZGetEnvelopeEngagementRequestSchema = z.object({
  envelopeId: z.string().min(1),
});

export const ZGetEnvelopeEngagementResponseSchema = z.object({
  envelopeId: z.string(),
  totalEvents: z.number().int().nonnegative(),
  totalOpens: z.number().int().nonnegative(),
  uniqueSessions: z.number().int().nonnegative(),
  totalDwellMs: z.number().int().nonnegative(),
  totalDownloads: z.number().int().nonnegative(),
  totalPrints: z.number().int().nonnegative(),
  intentScore: z.number().int().min(0).max(100),
  lastActivityAt: z.string().nullable(),
  perPageMetrics: z.array(
    z.object({
      page: z.number().int().min(1),
      viewCount: z.number().int().nonnegative(),
      totalDwellMs: z.number().int().nonnegative(),
      avgDwellMs: z.number().int().nonnegative(),
      uniqueSessions: z.number().int().nonnegative(),
    }),
  ),
  perRecipientMetrics: z.array(
    z.object({
      recipientId: z.number().int(),
      openCount: z.number().int().nonnegative(),
      pageViewCount: z.number().int().nonnegative(),
      totalDwellMs: z.number().int().nonnegative(),
      downloadCount: z.number().int().nonnegative(),
      printCount: z.number().int().nonnegative(),
      lastActivityAt: z.string(),
    }),
  ),
});
