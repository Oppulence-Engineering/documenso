import { ZEnvelopeSealProofSchema } from '@documenso/lib/types/seal-proof';
import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc-instance';

export const getEnvelopeSealProofMeta: TrpcRouteMeta = {
  openapi: {
    method: 'GET',
    path: '/envelope/{envelopeId}/seal-proof',
    summary: 'Get detached post-seal verification JSON proof for a completed envelope',
    description:
      'Returns the detached cryptographic proof record containing pre-seal and post-seal SHA-256 digests, signing certificate thumbprint, and RFC 3161 TSA metadata.',
    tags: ['Envelope'],
  },
};

export const ZGetEnvelopeSealProofRequestSchema = z.object({
  envelopeId: z.string(),
});

export const ZGetEnvelopeSealProofResponseSchema = ZEnvelopeSealProofSchema;
