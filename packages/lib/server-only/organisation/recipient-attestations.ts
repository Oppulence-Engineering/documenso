import crypto from 'node:crypto';

import { prisma } from '@documenso/prisma';
import type { Prisma, RecipientAttestationType } from '@prisma/client';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { env } from '../../utils/env';

export const DEFAULT_IDV_ATTESTATION_TTL_DAYS = 90;

const ATTESTATION_HKDF_SALT = 'documenso-attestation-email-salt-v1';
const ATTESTATION_HKDF_INFO = 'documenso:attestation-email:v1';

const deriveAttestationHashKey = (): Buffer => {
  const secret =
    env('NEXT_PRIVATE_ENCRYPTION_SECONDARY_KEY')?.trim() ||
    env('NEXT_PRIVATE_ENCRYPTION_KEY')?.trim() ||
    (process.env.NODE_ENV === 'test' ? 'test-attestation-hmac-key-only' : '');

  if (!secret) {
    throw new AppError(AppErrorCode.UNKNOWN_ERROR, {
      message: 'Server encryption secret is not configured for recipient attestation hashing',
      statusCode: 500,
    });
  }

  return Buffer.from(
    crypto.hkdfSync('sha256', Buffer.from(secret, 'utf8'), ATTESTATION_HKDF_SALT, ATTESTATION_HKDF_INFO, 32),
  );
};

export const hashRecipientEmailForAttestation = (organisationId: string, recipientEmail: string): string => {
  const key = deriveAttestationHashKey();

  return crypto
    .createHmac('sha256', key)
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
