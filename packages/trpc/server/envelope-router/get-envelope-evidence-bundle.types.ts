import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc';

export const getEnvelopeEvidenceBundleMeta: TrpcRouteMeta = {
  openapi: {
    method: 'GET',
    path: '/envelope/{envelopeId}/evidence-bundle',
    summary: 'Export cryptographic evidence bundle ZIP for an envelope',
    description:
      'Packages sealed PDFs, completion certificate, detached SHA-256 seal proof, verified audit-chain JSON, Bates index, and manifest.sha256 into a deterministic ZIP archive.',
    tags: ['Envelope'],
  },
};

export const ZGetEnvelopeEvidenceBundleRequestSchema = z.object({
  envelopeId: z.string().min(1),
  batesPrefix: z
    .string()
    .regex(/^[A-Za-z0-9_-]{1,16}$/)
    .optional()
    .default('DOC'),
  redactPii: z.preprocess((val) => {
    if (typeof val === 'boolean') {
      return val;
    }

    if (typeof val === 'string') {
      return val.toLowerCase() === 'true' || val === '1';
    }

    return false;
  }, z.boolean().optional().default(false)),
});

export const ZGetEnvelopeEvidenceBundleResponseSchema = z.object({
  envelopeId: z.string(),
  filename: z.string(),
  contentType: z.literal('application/zip'),
  zipBase64: z.string(),
  zipSha256: z.string(),
  manifestSha256: z.string(),
  fileCount: z.number().int().positive(),
  batesIndex: z.array(
    z.object({
      batesNumber: z.string(),
      path: z.string(),
      sha256: z.string(),
      byteLength: z.number().int().nonnegative(),
    }),
  ),
});
