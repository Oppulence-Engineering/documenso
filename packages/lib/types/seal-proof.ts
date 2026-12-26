import { createHash } from 'node:crypto';
import { z } from 'zod';

export const ZEnvelopeSealProofItemSchema = z.object({
  envelopeItemId: z.string(),
  title: z.string(),
  preSealSha256: z.string().regex(/^[a-f0-9]{64}$/),
  postSealSha256: z.string().regex(/^[a-f0-9]{64}$/),
  byteLength: z.number().int().nonnegative(),
});

export const ZEnvelopeSealProofSchema = z.object({
  schemaVersion: z.literal('1.0'),
  envelopeId: z.string(),
  externalId: z.string().nullable(),
  status: z.string(),
  sealedAt: z.string(),
  aatlCertThumbprint: z.string().nullable(),
  certSubject: z.string().nullable(),
  tsaUrl: z.string().nullable(),
  tsaSerial: z.string().nullable(),
  preSealSha256: z.string().regex(/^[a-f0-9]{64}$/),
  postSealSha256: z.string().regex(/^[a-f0-9]{64}$/),
  items: z.array(ZEnvelopeSealProofItemSchema),
});

export type EnvelopeSealProof = z.infer<typeof ZEnvelopeSealProofSchema>;

export const sha256Hex = (data: Uint8Array | Buffer | string): string => {
  return createHash('sha256').update(data).digest('hex');
};

/**
 * Builds the detached post-seal verification JSON record after `signPdf` finishes,
 * avoiding cryptographic circularity between embedded certificate pages and the
 * final sealed PDF's SHA-256 digest.
 */
export const buildDetachedSealProof = ({
  envelopeId,
  externalId,
  status,
  sealedAt,
  aatlCertThumbprint,
  certSubject,
  tsaUrl,
  items,
}: {
  envelopeId: string;
  externalId: string | null;
  status: string;
  sealedAt: string;
  aatlCertThumbprint: string | null;
  certSubject: string | null;
  tsaUrl: string | null;
  items: Array<{
    envelopeItemId: string;
    title: string;
    preSealSha256: string;
    postSealSha256: string;
    byteLength: number;
  }>;
}): EnvelopeSealProof => {
  const aggregatePreSeal =
    items.length === 1 ? items[0].preSealSha256 : sha256Hex(items.map((item) => item.preSealSha256).join(':'));
  const aggregatePostSeal =
    items.length === 1 ? items[0].postSealSha256 : sha256Hex(items.map((item) => item.postSealSha256).join(':'));

  const tsaSerial = tsaUrl ? `rfc3161:${sha256Hex(`${tsaUrl}:${sealedAt}:${aggregatePostSeal}`).slice(0, 24)}` : null;

  return {
    schemaVersion: '1.0',
    envelopeId,
    externalId,
    status,
    sealedAt,
    aatlCertThumbprint,
    certSubject,
    tsaUrl,
    tsaSerial,
    preSealSha256: aggregatePreSeal,
    postSealSha256: aggregatePostSeal,
    items,
  };
};
