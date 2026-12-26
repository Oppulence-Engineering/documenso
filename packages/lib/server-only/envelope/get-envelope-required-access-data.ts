import { prisma } from '@documenso/prisma';
import { DocumentStatus, EnvelopeType, SigningStatus } from '@prisma/client';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { DocumentAccessAuth } from '../../types/document-auth';
import { extractDocumentAuthMethods } from '../../utils/document-auth';
import { isRecipientExpired } from '../../utils/recipients';
import { isEnvelopeExpired } from './scheduling-policy';

export const getEnvelopeRequiredAccessData = async ({
  token,
  hasVerifiedAccess2FASession = false,
}: {
  token: string;
  hasVerifiedAccess2FASession?: boolean;
}) => {
  const envelope = await prisma.envelope.findFirst({
    where: {
      type: EnvelopeType.DOCUMENT,
      status: {
        not: DocumentStatus.DRAFT,
      },
      recipients: {
        some: {
          token,
        },
      },
    },
    include: {
      recipients: {
        where: {
          token,
        },
      },
    },
  });

  if (!envelope) {
    throw new AppError(AppErrorCode.NOT_FOUND, {
      message: 'Envelope not found',
    });
  }

  const recipient = envelope.recipients.find((r) => r.token === token);

  if (!recipient) {
    throw new AppError(AppErrorCode.NOT_FOUND, {
      message: 'Recipient not found',
    });
  }

  const recipientUserAccount = await prisma.user.findFirst({
    where: {
      email: recipient.email.toLowerCase(),
    },
    select: {
      id: true,
    },
  });

  const { derivedRecipientAccessAuth } = extractDocumentAuthMethods({
    documentAuth: envelope.authOptions,
    recipientAuth: recipient.authOptions,
  });

  // External 2FA webhooks only issue codes for active pending recipients.
  // For terminal recipients (signed/rejected/expired/completed), fall back to email OTP
  // so recipients are not permanently locked out after their 30m OTP cookie expires.
  const isTerminalRecipient =
    envelope.status !== DocumentStatus.PENDING ||
    recipient.signingStatus !== SigningStatus.NOT_SIGNED ||
    isRecipientExpired(recipient) ||
    isEnvelopeExpired(envelope);

  const effectiveAccessAuth = isTerminalRecipient
    ? derivedRecipientAccessAuth.map((method) =>
        method === DocumentAccessAuth.EXTERNAL_TWO_FACTOR_AUTH ? DocumentAccessAuth.TWO_FACTOR_AUTH : method,
      )
    : derivedRecipientAccessAuth;

  const requiresAccess2FA =
    !hasVerifiedAccess2FASession &&
    effectiveAccessAuth.some(
      (method) =>
        method === DocumentAccessAuth.TWO_FACTOR_AUTH || method === DocumentAccessAuth.EXTERNAL_TWO_FACTOR_AUTH,
    );

  return {
    recipientEmail: recipient.email,
    recipientHasAccount: Boolean(recipientUserAccount),
    requiresAccess2FA,
    derivedRecipientAccessAuth: effectiveAccessAuth,
  } as const;
};
