import { prisma } from '@documenso/prisma';
import { EnvelopeType } from '@prisma/client';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { isRecipientAuthorized } from './is-recipient-authorized';
import { verifyRecipientOtpSessionCookie } from './recipient-access-otp-session';

export type AssertRecipientTokenAccessOptions = {
  token: string;
  cookieHeader: string | null | undefined;
  userId?: number;
};

/**
 * Enforces recipient pre-view ACCESS authentication (`ACCOUNT`, `TWO_FACTOR_AUTH`,
 * `EXTERNAL_TWO_FACTOR_AUTH`) for token-based tRPC/API routes before returning
 * envelope metadata, items, attachments, or accepting token-scoped mutations.
 */
export const assertRecipientTokenAccess = async ({
  token,
  cookieHeader,
  userId,
}: AssertRecipientTokenAccessOptions) => {
  const recipient = await prisma.recipient.findFirst({
    where: {
      token,
    },
    include: {
      envelope: {
        select: {
          id: true,
          type: true,
          authOptions: true,
        },
      },
    },
  });

  if (!recipient) {
    throw new AppError(AppErrorCode.NOT_FOUND, {
      message: 'Recipient not found',
      statusCode: 404,
    });
  }

  const hasVerifiedAccess2FASession = verifyRecipientOtpSessionCookie({
    cookieHeader,
    envelopeId: recipient.envelope.id,
    recipientId: recipient.id,
  });

  const isAuthorized = await isRecipientAuthorized({
    type: 'ACCESS',
    documentAuthOptions: recipient.envelope.authOptions,
    recipient,
    userId,
    hasVerifiedAccess2FASession,
    isDirectTemplate: recipient.envelope.type === EnvelopeType.TEMPLATE,
  });

  if (!isAuthorized) {
    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'Recipient access authentication is required',
      statusCode: 403,
    });
  }

  return {
    recipient,
    hasVerifiedAccess2FASession,
  };
};
