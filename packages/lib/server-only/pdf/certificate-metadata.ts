import { NEXT_PUBLIC_WEBAPP_URL } from '../../constants/app';
import type { TDocumentAuditLogBaseSchema } from '../../types/document-audit-logs';
import { ZEnvelopeSealProofSchema } from '../../types/seal-proof';

export type CertificateAuthMode =
  | 'NONE'
  | 'ACCOUNT'
  | 'EMAIL_OTP'
  | 'SMS_OTP'
  | 'PASSKEY'
  | 'PASSWORD'
  | 'EXTERNAL_IDV';

export type EsignConsentSummary = {
  consentedAtIso: string | null;
  ipAddress: string | null;
  userAgent: string | null;
};

export type CertificateIntegrityMetadata = {
  envelopeId: string;
  completedAtIso: string | null;
  preSealDocumentSha256: string | null;
  verifyUrl: string;
  postSealVerificationNote: string;
};

export const POST_SEAL_VERIFICATION_NOTE =
  "Post-seal cryptographic verification is checked against the sealed PDF's PAdES-B-LTA signature and detached proof JSON.";

export const buildCertificateVerifyUrl = (envelopeId: string, webappUrl = NEXT_PUBLIC_WEBAPP_URL()): string => {
  const normalizedBase = webappUrl.replace(/\/+$/, '');

  return `${normalizedBase}/verify?id=${encodeURIComponent(envelopeId)}`;
};

export const resolveRecipientAuthMode = ({
  actionAuthMethod,
  usedSmsOtp,
  usedExternal2FA,
  accessAuthMethod,
}: {
  actionAuthMethod?: string | null;
  usedSmsOtp?: boolean;
  usedExternal2FA?: boolean;
  accessAuthMethod?: string | null;
}): CertificateAuthMode => {
  if (actionAuthMethod === 'PASSKEY') {
    return 'PASSKEY';
  }

  if (actionAuthMethod === 'TWO_FACTOR_AUTH') {
    return 'EMAIL_OTP';
  }

  if (actionAuthMethod === 'PASSWORD') {
    return 'PASSWORD';
  }

  if (actionAuthMethod === 'ACCOUNT') {
    return 'ACCOUNT';
  }

  if (usedSmsOtp) {
    return 'SMS_OTP';
  }

  if (usedExternal2FA || accessAuthMethod === 'EXTERNAL_TWO_FACTOR_AUTH') {
    return 'EXTERNAL_IDV';
  }

  if (accessAuthMethod === 'TWO_FACTOR_AUTH') {
    return 'EMAIL_OTP';
  }

  if (accessAuthMethod === 'ACCOUNT') {
    return 'ACCOUNT';
  }

  return 'NONE';
};

export const buildEsignConsentSummary = ({
  completedLog,
}: {
  openedLog?: Pick<TDocumentAuditLogBaseSchema, 'createdAt' | 'ipAddress' | 'userAgent'> | null;
  completedLog?:
    | (Pick<TDocumentAuditLogBaseSchema, 'createdAt' | 'ipAddress' | 'userAgent'> & {
        data?: {
          esignConsent?: {
            accepted?: boolean;
            consentedAtIso?: string;
          };
        } | null;
      })
    | null;
}): EsignConsentSummary => {
  // Never infer ESIGN consent from an open/view event; only completed signers have consented.
  if (!completedLog) {
    return {
      consentedAtIso: null,
      ipAddress: null,
      userAgent: null,
    };
  }

  const explicitConsentedAt =
    completedLog.data?.esignConsent?.accepted && completedLog.data.esignConsent.consentedAtIso
      ? completedLog.data.esignConsent.consentedAtIso
      : null;

  return {
    consentedAtIso: explicitConsentedAt ?? completedLog.createdAt.toISOString(),
    ipAddress: completedLog.ipAddress ?? null,
    userAgent: completedLog.userAgent ?? null,
  };
};

export const extractPreSealSha256FromProof = (rawProof: unknown): string | null => {
  const parsed = ZEnvelopeSealProofSchema.safeParse(rawProof);

  if (!parsed.success) {
    return null;
  }

  return parsed.data.preSealSha256;
};

export const buildCertificateIntegrityMetadata = ({
  envelopeId,
  completedAt,
  preSealDocumentSha256,
  webappUrl,
}: {
  envelopeId: string;
  completedAt?: Date | null;
  preSealDocumentSha256?: string | null;
  webappUrl?: string;
}): CertificateIntegrityMetadata => ({
  envelopeId,
  completedAtIso: completedAt ? completedAt.toISOString() : null,
  preSealDocumentSha256: preSealDocumentSha256 ?? null,
  verifyUrl: buildCertificateVerifyUrl(envelopeId, webappUrl),
  postSealVerificationNote: POST_SEAL_VERIFICATION_NOTE,
});
