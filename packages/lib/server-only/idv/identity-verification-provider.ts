import { IdvVerificationStatus } from '@prisma/client';

export type CreateIdvSessionInput = {
  envelopeId: string;
  recipientId: number;
  recipientEmail: string;
  returnUrl: string;
};

export type CreatedIdvSession = {
  provider: string;
  sessionId: string;
  redirectUrl: string;
  status: IdvVerificationStatus;
};

export type ParsedIdvWebhookEvent = {
  eventId: string | null;
  provider: string;
  sessionId: string;
  status: IdvVerificationStatus;
  verifiedAt: Date | null;
  metadata?: {
    envelopeId?: string;
    recipientId?: number;
  };
};

/**
 * Pluggable external biometric Identity Verification (IDV) provider contract.
 * Implementations MUST only store verification status & session reference —
 * never raw government ID images or biometric templates.
 */
export type IdentityVerificationProvider = {
  readonly providerName: string;
  createVerificationSession: (input: CreateIdvSessionInput) => Promise<CreatedIdvSession>;
  verifyWebhookSignature: (input: {
    rawBody: string;
    signatureHeader: string;
    webhookSecret: string;
    nowSeconds?: number;
  }) => boolean;
  parseWebhookEvent: (rawBody: string) => ParsedIdvWebhookEvent | null;
};

export const isRecipientIdvRequired = ({
  envelopeRequireIdv,
  recipientRequireIdv,
}: {
  envelopeRequireIdv: boolean;
  recipientRequireIdv: boolean;
}): boolean => {
  return Boolean(envelopeRequireIdv || recipientRequireIdv);
};

export const isRecipientIdvSatisfied = ({
  envelopeRequireIdv,
  recipientRequireIdv,
  idvStatus,
}: {
  envelopeRequireIdv: boolean;
  recipientRequireIdv: boolean;
  idvStatus: IdvVerificationStatus;
}): boolean => {
  if (!isRecipientIdvRequired({ envelopeRequireIdv, recipientRequireIdv })) {
    return true;
  }

  return idvStatus === IdvVerificationStatus.VERIFIED;
};
