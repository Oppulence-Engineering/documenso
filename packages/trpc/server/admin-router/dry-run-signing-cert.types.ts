import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc-instance';

export const dryRunSigningCertMeta: TrpcRouteMeta = {
  openapi: {
    method: 'POST',
    path: '/admin/signing-cert/dry-run',
    summary: 'Dry-run sign a synthetic PDF with the staged or active signing key',
    description:
      'Signs a 1-page synthetic PDF with the configured staged (or active) key slot and verifies it with pdfsig without disrupting live sealing traffic.',
    tags: ['Admin'],
  },
};

export const ZDryRunSigningCertRequestSchema = z.object({
  slot: z.enum(['active', 'staged']).default('staged'),
});

export const ZDryRunSigningCertResponseSchema = z.object({
  verified: z.boolean(),
  slot: z.enum(['active', 'staged']),
  certSubject: z.string().nullable(),
  certThumbprintSha256: z.string().nullable(),
  tsaUrl: z.string().nullable(),
  sealedAt: z.string(),
  pdfsigChecked: z.boolean(),
  pdfsigOutput: z.string().nullable(),
});
