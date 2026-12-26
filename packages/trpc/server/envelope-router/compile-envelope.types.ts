import { ZCompileDocumentSourceSchema } from '@documenso/lib/server-only/document-conversion/compile-source';
import { z } from 'zod';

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
