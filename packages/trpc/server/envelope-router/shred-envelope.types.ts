import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc-instance';

export const shredEnvelopeMeta: TrpcRouteMeta = {
  openapi: {
    method: 'POST',
    path: '/envelope/{envelopeId}/shred',
    summary: 'Crypto-shred PII and encryption keys for a non-held envelope',
    description:
      'Scrubs recipient/field/audit PII, destroys wrapped DEKs, deletes hot-tier storage blobs, and returns a verifiable ShredCertificate. Fails closed with 409 Conflict if legalHold is active.',
    tags: ['Envelope'],
  },
};

export const ZShredEnvelopeRequestSchema = z.object({
  envelopeId: z.string().min(1),
});

export const ZShredCertificateResponseSchema = z.object({
  id: z.string(),
  organisationId: z.string(),
  teamId: z.number().int(),
  envelopeId: z.string(),
  envelopeSecondaryId: z.string(),
  shreddedAt: z.string(),
  deletedObjectKeysCount: z.number().int().nonnegative(),
  dekDestroyed: z.boolean(),
  recipientCount: z.number().int().nonnegative(),
  certificateSha256: z.string(),
  executedBy: z.string(),
});

export const getEnvelopeShredCertificateMeta: TrpcRouteMeta = {
  openapi: {
    method: 'GET',
    path: '/envelope/{envelopeId}/shred-certificate',
    summary: 'Retrieve verifiable crypto-shredding receipt for an envelope',
    description: 'Returns the redacted ShredCertificate for a previously crypto-shredded envelope.',
    tags: ['Envelope'],
  },
};

export const ZGetEnvelopeShredCertificateRequestSchema = z.object({
  envelopeId: z.string().min(1),
});
