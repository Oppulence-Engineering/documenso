import crypto from 'node:crypto';

import { type Prisma, prisma } from '@documenso/prisma';
import type { RecipientAttestationType } from '@prisma/client';

export const DEFAULT_IDV_ATTESTATION_TTL_DAYS = 90;

export const hashRecipientEmailForAttestation = (organisationId: string, recipientEmail: string): string => {
  return crypto
    .createHash('sha256')
    .update(`${organisationId.trim()}:${recipientEmail.trim().toLowerCase()}`, 'utf8')
    .digest('hex');
};

export const isAttestationActive = (
  attestation: {
    expiresAt: Date | null;
  },
  now: Date = new Date(),
): boolean => {
  if (!attestation.expiresAt) {
    return true;
  }

  return attestation.expiresAt.getTime() > now.getTime();
};

export type RecordRecipientAttestationOptions = {
  tx?: Prisma.TransactionClient;
  organisationId: string;
  envelopeId?: string | null;
  recipientEmail: string;
  attestationType: RecipientAttestationType;
  provider: string;
  providerSessionRef?: string | null;
  artifactSha256?: string | null;
  verifiedAt?: Date;
  expiresAt?: Date | null;
  ttlDays?: number | null;
};

export const recordRecipientAttestation = async ({
  tx,
  organisationId,
  envelopeId = null,
  recipientEmail,
  attestationType,
  provider,
  providerSessionRef = null,
  artifactSha256 = null,
  verifiedAt = new Date(),
  expiresAt,
  ttlDays,
}: RecordRecipientAttestationOptions) => {
  const client = tx ?? prisma;
  const recipientEmailHash = hashRecipientEmailForAttestation(organisationId, recipientEmail);

  const resolvedExpiresAt =
    expiresAt !== undefined
      ? expiresAt
      : typeof ttlDays === 'number' && ttlDays > 0
        ? new Date(verifiedAt.getTime() + ttlDays * 24 * 60 * 60 * 1000)
        : null;

  return await client.recipientAttestation.create({
    data: {
      organisationId,
      envelopeId,
      recipientEmailHash,
      attestationType,
      provider,
      providerSessionRef,
      artifactSha256,
      verifiedAt,
      expiresAt: resolvedExpiresAt,
    },
  });
};

export type ListOrganisationRecipientAttestationsOptions = {
  organisationId: string;
  recipientEmail?: string;
  envelopeId?: string;
  attestationType?: RecipientAttestationType;
  includeExpired?: boolean;
  limit?: number;
};

export const listOrganisationRecipientAttestations = async ({
  organisationId,
  recipientEmail,
  envelopeId,
  attestationType,
  includeExpired = false,
  limit = 100,
}: ListOrganisationRecipientAttestationsOptions) => {
  const now = new Date();
  const recipientEmailHash = recipientEmail
    ? hashRecipientEmailForAttestation(organisationId, recipientEmail)
    : undefined;

  const boundedLimit = Math.min(Math.max(1, limit), 200);

  const rows = await prisma.recipientAttestation.findMany({
    where: {
      organisationId,
      ...(recipientEmailHash
        ? {
            recipientEmailHash,
          }
        : {}),
      ...(envelopeId
        ? {
            envelopeId,
          }
        : {}),
      ...(attestationType
        ? {
            attestationType,
          }
        : {}),
      ...(!includeExpired
        ? {
            OR: [
              {
                expiresAt: null,
              },
              {
                expiresAt: {
                  gt: now,
                },
              },
            ],
          }
        : {}),
    },
    orderBy: {
      verifiedAt: 'desc',
    },
    take: boundedLimit,
  });

  return rows.map((row) => ({
    id: row.id,
    organisationId: row.organisationId,
    envelopeId: row.envelopeId,
    recipientEmailHash: row.recipientEmailHash,
    attestationType: row.attestationType,
    provider: row.provider,
    providerSessionRef: row.providerSessionRef,
    artifactSha256: row.artifactSha256,
    verifiedAt: row.verifiedAt.toISOString(),
    expiresAt: row.expiresAt ? row.expiresAt.toISOString() : null,
    active: isAttestationActive(row, now),
  }));
};
