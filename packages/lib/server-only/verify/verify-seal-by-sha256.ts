import { prisma } from '@documenso/prisma';
import { RecipientRole } from '@prisma/client';

import { ZEnvelopeSealProofSchema } from '../../types/seal-proof';

const SHA256_HEX_REGEX = /^[a-f0-9]{64}$/;

export type PublicSealVerificationResult =
  | {
      verified: true;
      sha256: string;
      envelopeUuid: string;
      completedAt: string;
      aatlCertThumbprint: string | null;
      tsaSerial: string | null;
      tsaUrl: string | null;
      signerCount: number;
      status: string;
    }
  | {
      verified: false;
      sha256: string;
      envelopeUuid: null;
      completedAt: null;
      aatlCertThumbprint: null;
      tsaSerial: null;
      tsaUrl: null;
      signerCount: 0;
      status: null;
    };

export const normalizeSha256Hex = (input: string): string | null => {
  const normalized = input.trim().toLowerCase();

  if (!SHA256_HEX_REGEX.test(normalized)) {
    return null;
  }

  return normalized;
};

export type SealProofLookupRecord = {
  envelopeId: string;
  proof: unknown;
  envelope: {
    completedAt: Date | null;
    status: string;
    recipients: Array<{ role: RecipientRole }>;
  };
};

/**
 * Pure mapper converting a matched `EnvelopeSealProof` database row into a strictly
 * redacted public verification response containing zero PII, signer identities,
 * field values, or PDF bytes.
 */
export const formatPublicSealVerification = (
  sha256: string,
  record: SealProofLookupRecord | null,
): PublicSealVerificationResult => {
  if (!record) {
    return {
      verified: false,
      sha256,
      envelopeUuid: null,
      completedAt: null,
      aatlCertThumbprint: null,
      tsaSerial: null,
      tsaUrl: null,
      signerCount: 0,
      status: null,
    };
  }

  const parsed = ZEnvelopeSealProofSchema.safeParse(record.proof);

  if (!parsed.success) {
    return {
      verified: false,
      sha256,
      envelopeUuid: null,
      completedAt: null,
      aatlCertThumbprint: null,
      tsaSerial: null,
      tsaUrl: null,
      signerCount: 0,
      status: null,
    };
  }

  const proof = parsed.data;
  const signerCount = record.envelope.recipients.filter(
    (recipient) => recipient.role === RecipientRole.SIGNER || recipient.role === RecipientRole.APPROVER,
  ).length;

  return {
    verified: true,
    sha256,
    envelopeUuid: record.envelopeId,
    completedAt: record.envelope.completedAt?.toISOString() ?? proof.sealedAt,
    aatlCertThumbprint: proof.aatlCertThumbprint,
    tsaSerial: proof.tsaSerial,
    tsaUrl: proof.tsaUrl,
    signerCount,
    status: proof.status,
  };
};

/**
 * Looks up a detached post-seal proof record by exact post-seal SHA-256 digest
 * (matching either the envelope aggregate hash or any individual sealed item PDF hash).
 */
export const verifySealBySha256 = async (
  rawSha256: string,
  lookupRecord?: (sha256: string) => Promise<SealProofLookupRecord | null>,
): Promise<PublicSealVerificationResult | null> => {
  const normalized = normalizeSha256Hex(rawSha256);

  if (!normalized) {
    return null;
  }

  const record = lookupRecord
    ? await lookupRecord(normalized)
    : await prisma.envelopeSealProof.findFirst({
        where: {
          OR: [
            {
              postSealSha256: normalized,
            },
            {
              itemHashes: {
                has: normalized,
              },
            },
          ],
        },
        select: {
          envelopeId: true,
          proof: true,
          envelope: {
            select: {
              completedAt: true,
              status: true,
              recipients: {
                select: {
                  role: true,
                },
              },
            },
          },
        },
      });

  return formatPublicSealVerification(normalized, record);
};
