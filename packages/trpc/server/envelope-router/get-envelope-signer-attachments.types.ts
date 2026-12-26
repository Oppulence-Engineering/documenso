import { DocumentDataType } from '@prisma/client';
import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc-instance';

export const getEnvelopeSignerAttachmentsMeta: TrpcRouteMeta = {
  openapi: {
    method: 'GET',
    path: '/envelope/{envelopeId}/signer-attachments',
    summary: 'List signer-uploaded binary attachments for an envelope',
    description:
      'Returns storage metadata, detected MIME types, and SHA-256 checksums for all binary attachments uploaded by signers on this envelope.',
    tags: ['Envelope'],
  },
};

export const ZGetEnvelopeSignerAttachmentsRequestSchema = z.object({
  envelopeId: z.string().min(1),
});

export const ZEnvelopeSignerAttachmentItemSchema = z.object({
  id: z.string(),
  envelopeId: z.string(),
  recipientId: z.number().int(),
  label: z.string(),
  fileName: z.string(),
  mimeType: z.string(),
  byteLength: z.number().int().nonnegative(),
  sha256: z.string(),
  storageType: z.nativeEnum(DocumentDataType),
  storageKey: z.string().nullable(),
  mergeIntoSealedPdf: z.boolean(),
  createdAt: z.string(),
});

export const ZGetEnvelopeSignerAttachmentsResponseSchema = z.object({
  data: z.array(ZEnvelopeSignerAttachmentItemSchema),
});
