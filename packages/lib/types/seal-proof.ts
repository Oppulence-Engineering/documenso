import { createHash } from 'node:crypto';
import { z } from 'zod';

export const ZEnvelopeSealProofItemSchema = z.object({
  envelopeItemId: z.string(),
  title: z.string(),
  preSealSha256: z.string().regex(/^[a-f0-9]{64}$/),
  postSealSha256: z.string().regex(/^[a-f0-9]{64}$/),
  byteLength: z.number().int().nonnegative(),
});

export const ZEnvelopeSealProofArchiveObjectSchema = z.object({
  name: z.string(),
  key: z.string(),
  sha256: z.string().regex(/^[a-f0-9]{64}$/),
  contentMd5: z.string().optional(),
  byteLength: z.number().int().nonnegative(),
  versionId: z.string().nullable().optional(),
});

export const ZEnvelopeSealProofArchiveSchema = z.object({
  bucket: z.string(),
  prefix: z.string(),
  archivedAt: z.string(),
  postSealSha256: z
    .string()
    .regex(/^[a-f0-9]{64}$/)
    .optional(),
  objectLockMode: z.enum(['GOVERNANCE', 'COMPLIANCE']).nullable(),
  retainUntilDate: z.string().nullable(),
  objects: z.array(ZEnvelopeSealProofArchiveObjectSchema),
});

export type EnvelopeSealProofArchive = z.infer<typeof ZEnvelopeSealProofArchiveSchema>;

export const ZEnvelopeSealProofStepUpAssertionSchema = z.object({
  recipientId: z.number().int(),
  stepUpMethod: z.string(),
  assertionHash: z.string().regex(/^[a-f0-9]{64}$/),
  authTime: z.number().int(),
});

export type EnvelopeSealProofStepUpAssertion = z.infer<typeof ZEnvelopeSealProofStepUpAssertionSchema>;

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
  auditChainHeadSha256: z
    .string()
    .regex(/^[a-f0-9]{64}$/)
    .nullable()
    .optional(),
  stepUpAssertions: z.array(ZEnvelopeSealProofStepUpAssertionSchema).optional(),
  items: z.array(ZEnvelopeSealProofItemSchema),
  archive: ZEnvelopeSealProofArchiveSchema.optional(),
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
  auditChainHeadSha256 = null,
  stepUpAssertions,
  items,
}: {
  envelopeId: string;
  externalId: string | null;
  status: string;
  sealedAt: string;
  aatlCertThumbprint: string | null;
  certSubject: string | null;
  tsaUrl: string | null;
  auditChainHeadSha256?: string | null;
  stepUpAssertions?: EnvelopeSealProofStepUpAssertion[];
  items: Array<{
    envelopeItemId: string;
    title: string;
    preSealSha256: string;
    postSealSha256: string;
    byteLength: number;
  }>;
}): EnvelopeSealProof => {
  const sortedItems = [...items].sort((a, b) => a.envelopeItemId.localeCompare(b.envelopeItemId));

  const aggregatePreSeal =
    sortedItems.length === 1
      ? sortedItems[0].preSealSha256
      : sha256Hex(sortedItems.map((item) => item.preSealSha256).join(':'));
  const aggregatePostSeal =
    sortedItems.length === 1
      ? sortedItems[0].postSealSha256
      : sha256Hex(sortedItems.map((item) => item.postSealSha256).join(':'));

  const tsaSerial = null;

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
    auditChainHeadSha256,
    ...(stepUpAssertions && stepUpAssertions.length > 0 ? { stepUpAssertions } : {}),
    items: sortedItems,
  };
};
