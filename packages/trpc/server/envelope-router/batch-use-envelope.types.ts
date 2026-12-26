import { ENVELOPE_BATCH_MAX_ITEMS } from '@documenso/lib/jobs/definitions/internal/process-bulk-envelope-batch.helpers';
import { ZEnvelopeManifestSha256Schema, ZEnvelopeMetadataSchema } from '@documenso/lib/types/envelope-metadata';
import { ZFieldMetaPrefillFieldsSchema } from '@documenso/lib/types/field-meta';
import { ZRecipientSigningOrderSchema } from '@documenso/lib/types/recipient';
import { EnvelopeBatchStatus } from '@prisma/client';
import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc-instance';

export const batchUseEnvelopeMeta: TrpcRouteMeta = {
  openapi: {
    method: 'POST',
    path: '/envelope/batch-use',
    summary: 'Enqueue an asynchronous bulk template-use batch (up to 250 items)',
    description:
      'Accepts up to 250 recipient-set items with optional itemIdempotencyKey and request-level Idempotency-Key header, returns 202 Accepted with batchId, and processes items asynchronously with bounded per-organisation concurrency.',
    tags: ['Envelope'],
  },
};

export const ZBatchUseEnvelopeItemSchema = z.object({
  externalId: z.string().max(255).optional(),
  itemIdempotencyKey: z.string().trim().min(1).max(128).optional(),
  // Intentionally allow raw string email at batch admission so 1 malformed email
  // in a 50-item batch isolates cleanly to that item instead of rejecting valid siblings.
  recipients: z
    .array(
      z.object({
        id: z.number().int(),
        email: z.string().max(255),
        name: z.string().max(255).optional(),
        signingOrder: ZRecipientSigningOrderSchema.optional(),
      }),
    )
    .min(1),
  folderId: z.string().optional(),
  prefillFields: z.array(ZFieldMetaPrefillFieldsSchema).optional(),
  metadata: ZEnvelopeMetadataSchema.optional(),
  manifestSha256: ZEnvelopeManifestSha256Schema.nullish(),
});

export const ZBatchUseEnvelopeRequestSchema = z.object({
  envelopeId: z.string().min(1).describe('The ID of the template envelope to use.'),
  distributeDocument: z.boolean().optional().default(false),
  items: z.array(ZBatchUseEnvelopeItemSchema).min(1).max(ENVELOPE_BATCH_MAX_ITEMS),
});

export const ZBatchUseEnvelopeResponseSchema = z.object({
  batchId: z.string(),
  status: z.nativeEnum(EnvelopeBatchStatus),
  totalItems: z.number().int().nonnegative(),
  queuedItems: z.number().int().nonnegative(),
  deduplicatedItems: z.number().int().nonnegative(),
  deduplicatedBatch: z.boolean(),
});
