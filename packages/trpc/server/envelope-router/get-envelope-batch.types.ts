import { EnvelopeBatchItemStatus, EnvelopeBatchStatus } from '@prisma/client';
import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc-instance';

export const getEnvelopeBatchMeta: TrpcRouteMeta = {
  openapi: {
    method: 'GET',
    path: '/envelope/batch/{batchId}',
    summary: 'Get asynchronous bulk envelope batch status and per-item results',
    description:
      'Returns the status, counts, and per-item { externalId, itemIdempotencyKey, envelopeId, status, error } summary for a bulk template-use batch.',
    tags: ['Envelope'],
  },
};

export const ZGetEnvelopeBatchRequestSchema = z.object({
  batchId: z.string().min(1),
});

export const ZGetEnvelopeBatchResponseSchema = z.object({
  batchId: z.string(),
  templateEnvelopeId: z.string(),
  status: z.nativeEnum(EnvelopeBatchStatus),
  totalItems: z.number().int().nonnegative(),
  succeededItems: z.number().int().nonnegative(),
  failedItems: z.number().int().nonnegative(),
  createdAt: z.string(),
  completedAt: z.string().nullable(),
  items: z.array(
    z.object({
      id: z.string(),
      itemIndex: z.number().int().nonnegative(),
      externalId: z.string().nullable(),
      itemIdempotencyKey: z.string().nullable(),
      envelopeId: z.string().nullable(),
      status: z.nativeEnum(EnvelopeBatchItemStatus),
      error: z.string().nullable(),
    }),
  ),
});
