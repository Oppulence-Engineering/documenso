import { ZCompileDocumentSourceSchema } from '@documenso/lib/server-only/document-conversion/compile-source';
import { z } from 'zod';

import { ZDocumentTitleSchema } from '../document-router/schema';
import type { TrpcRouteMeta } from '../trpc';
import { ZCreateEnvelopePayloadSchema } from './create-envelope.types';

export const compileEnvelopeMeta: TrpcRouteMeta = {
  openapi: {
    method: 'POST',
    path: '/envelope/compile',
    summary: 'Compile Typst, HTML, DOCX, or PDF sources into an envelope',
    description:
      'Compiles one or more Typst/HTML/DOCX/PDF sources via hardened conversion adapters and atomically creates a V2 envelope.',
    tags: ['Envelope'],
  },
};

export const ZCompileEnvelopeRequestSchema = ZCreateEnvelopePayloadSchema.extend({
  sources: z.array(ZCompileDocumentSourceSchema).min(1).max(20),
});

export const ZCompileEnvelopeResponseSchema = z.object({
  id: z.string(),
});

export const compileReplaceEnvelopeItemMeta: TrpcRouteMeta = {
  openapi: {
    method: 'POST',
    path: '/envelope/{envelopeId}/item/{envelopeItemId}/replace',
    summary: 'Compile and replace an envelope item PDF in-place',
    description:
      'Compiles a Typst, HTML, DOCX, or PDF source and replaces an existing mutable envelope item PDF while snapshotting the previous version.',
    tags: ['Envelope'],
  },
};

export const ZCompileReplaceEnvelopeItemRequestSchema = z.object({
  envelopeId: z.string().min(1),
  envelopeItemId: z.string().min(1),
  source: ZCompileDocumentSourceSchema,
  title: ZDocumentTitleSchema.optional(),
  changeSummary: z.string().max(500).optional(),
});

export const ZCompileReplaceEnvelopeItemResponseSchema = z.object({
  envelopeId: z.string(),
  envelopeItemId: z.string(),
  documentDataId: z.string(),
  title: z.string(),
  sha256: z.string(),
  versionNumber: z.number().int().positive().optional(),
});
