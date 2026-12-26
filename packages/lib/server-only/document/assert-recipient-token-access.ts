import { prisma } from '@documenso/prisma';
import { EnvelopeType } from '@prisma/client';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { resolveEffectiveAccessPinHash, verifyRecipientPinSessionCookie } from '../auth/access-pin';
import { assertEnvelopeAccessPolicy } from '../auth/enforce-access-policy';
import { isRecipientIdvSatisfied } from '../idv/identity-verification-provider';
import { isRecipientAuthorized } from './is-recipient-authorized';
import { verifyRecipientOtpSessionCookie } from './recipient-access-otp-session';

export type AssertRecipientTokenAccessPolicyOptions = {
  token: string;
  getHeader?: (headerName: string) => string | undefined | null;
  socketRemoteAddress?: string | null;
};

/**
 * Enforces organisation + envelope network/geo access policy for pre-auth recipient
 * token endpoints (OTP request, OTP verification, signing status polling).
 */
export const assertRecipientTokenAccessPolicy = async ({
  token,
  getHeader,
  socketRemoteAddress,
}: AssertRecipientTokenAccessPolicyOptions) => {
  const recipient = await prisma.recipient.findFirst({
    where: {
      token,
    },
    select: {
      id: true,
      email: true,
      name: true,
      envelope: {
        select: {
          id: true,
          accessPolicyJson: true,
          team: {
            select: {
              organisation: {
                select: {
                  organisationGlobalSettings: {
                    select: {
                      accessPolicyJson: true,
                    },
                  },
                },
              },
            },
          },
        },
      },
    },
  });

  if (!recipient) {
    return null;
  }

  await assertEnvelopeAccessPolicy({
    envelopeId: recipient.envelope.id,
    orgAccessPolicy: recipient.envelope.team.organisation.organisationGlobalSettings.accessPolicyJson,
    envelopeAccessPolicy: recipient.envelope.accessPolicyJson,
    getHeader: getHeader ?? (() => undefined),
    remoteAddress: socketRemoteAddress ?? null,
    recipient: {
      id: recipient.id,
      email: recipient.email,
      name: recipient.name,
    },
  });

  return recipient;
};

export type AssertRecipientTokenAccessOptions = {
  token: string;
  cookieHeader: string | null | undefined;
  userId?: number;
  getHeader?: (headerName: string) => string | undefined | null;
  socketRemoteAddress?: string | null;
};

/**
 * Enforces recipient pre-view ACCESS authentication (`ACCOUNT`, `TWO_FACTOR_AUTH`,
 * `EXTERNAL_TWO_FACTOR_AUTH`), network/geo policy, access PIN, and biometric IDV
 * for token-based tRPC/API routes before returning envelope metadata or accepting
 * token-scoped mutations.
 */
export const assertRecipientTokenAccess = async ({
  token,
  cookieHeader,
  userId,
  getHeader,
  socketRemoteAddress,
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
          accessPinHash: true,
          requireIdv: true,
          accessPolicyJson: true,
          team: {
            select: {
              organisation: {
                select: {
                  organisationGlobalSettings: {
                    select: {
                      accessPolicyJson: true,
                    },
                  },
                },
              },
            },
          },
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

  await assertEnvelopeAccessPolicy({
    envelopeId: recipient.envelope.id,
    orgAccessPolicy: recipient.envelope.team.organisation.organisationGlobalSettings.accessPolicyJson,
    envelopeAccessPolicy: recipient.envelope.accessPolicyJson,
    getHeader: getHeader ?? (() => undefined),
    remoteAddress: socketRemoteAddress ?? null,
    recipient: {
      id: recipient.id,
      email: recipient.email,
      name: recipient.name,
    },
  });

  const effectivePinHash = resolveEffectiveAccessPinHash({
    envelopeAccessPinHash: recipient.envelope.accessPinHash,
    recipientAccessPinHash: recipient.accessPinHash,
  });

  if (effectivePinHash) {
    const hasVerifiedPin = verifyRecipientPinSessionCookie({
      cookieHeader,
      envelopeId: recipient.envelope.id,
      recipientId: recipient.id,
      pinHash: effectivePinHash,
      recipientToken: recipient.token,
    });

    if (!hasVerifiedPin) {
      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'Document access PIN verification is required',
        statusCode: 403,
      });
    }
  }

  if (
    !isRecipientIdvSatisfied({
      envelopeRequireIdv: recipient.envelope.requireIdv,
      recipientRequireIdv: recipient.requireIdv,
      idvStatus: recipient.idvStatus,
    })
  ) {
    throw new AppError(AppErrorCode.FORBIDDEN, {
      message: 'Identity verification is required before accessing this document',
      statusCode: 403,
    });
  }

  const hasVerifiedAccess2FASession = verifyRecipientOtpSessionCookie({
    cookieHeader,
    envelopeId: recipient.envelope.id,
    recipientId: recipient.id,
    recipientToken: recipient.token,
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
