import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import {
  resolveEffectiveAccessPinHash,
  verifyRecipientPinSessionCookie,
} from '@documenso/lib/server-only/auth/access-pin';
import { assertEnvelopeAccessPolicy } from '@documenso/lib/server-only/auth/enforce-access-policy';
import { isRecipientIdvSatisfied } from '@documenso/lib/server-only/idv/identity-verification-provider';
import { prisma } from '@documenso/prisma';
import { DocumentStatus, EnvelopeType, type IdvVerificationStatus } from '@prisma/client';

import { getOptionalLoaderContext } from './get-loader-session';

export type RecipientPageAccessChallenge =
  | {
      status: 'ALLOWED';
    }
  | {
      status: 'PIN_REQUIRED';
      token: string;
      recipientEmail: string;
    }
  | {
      status: 'IDV_REQUIRED';
      token: string;
      recipientEmail: string;
      idvStatus: IdvVerificationStatus;
    };

/**
 * Enforces organisation/envelope network & geo access policy, shared Argon2id
 * access PIN, and biometric IDV pre-view gates on recipient-facing Remix loaders.
 *
 * When `returnChallenge` is `true`, PIN/IDV gates return a challenge descriptor
 * so `/sign/:token` can render an interactive gate UI with HTTP 403 and zero
 * document payload. Otherwise, missing PIN/IDV throws a 403 Response directly.
 */
export const enforceRecipientTokenPageAccess = async ({
  token,
  request,
  returnChallenge = false,
}: {
  token: string;
  request: Request;
  returnChallenge?: boolean;
}): Promise<RecipientPageAccessChallenge> => {
  const recipient = await prisma.recipient.findFirst({
    where: {
      token,
      envelope: {
        type: EnvelopeType.DOCUMENT,
        status: {
          not: DocumentStatus.DRAFT,
        },
        shreddedAt: null,
      },
    },
    select: {
      id: true,
      email: true,
      name: true,
      envelopeId: true,
      accessPinHash: true,
      requireIdv: true,
      idvStatus: true,
      envelope: {
        select: {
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
    throw new Response('Not Found', { status: 404 });
  }

  const { requestMetadata } = getOptionalLoaderContext();

  try {
    await assertEnvelopeAccessPolicy({
      envelopeId: recipient.envelopeId,
      orgAccessPolicy: recipient.envelope.team.organisation.organisationGlobalSettings.accessPolicyJson,
      envelopeAccessPolicy: recipient.envelope.accessPolicyJson,
      getHeader: (headerName) => request.headers.get(headerName),
      remoteAddress: requestMetadata?.socketRemoteAddress ?? null,
      recipient: {
        id: recipient.id,
        email: recipient.email,
        name: recipient.name,
      },
    });
  } catch (error) {
    if (error instanceof AppError && error.code === AppErrorCode.FORBIDDEN) {
      throw new Response('Access denied by network or geographic access policy.', {
        status: 403,
        headers: {
          'Cache-Control': 'private, no-store',
        },
      });
    }

    throw error;
  }

  const effectivePinHash = resolveEffectiveAccessPinHash({
    envelopeAccessPinHash: recipient.envelope.accessPinHash,
    recipientAccessPinHash: recipient.accessPinHash,
  });

  if (effectivePinHash) {
    const hasVerifiedPin = verifyRecipientPinSessionCookie({
      cookieHeader: request.headers.get('cookie'),
      envelopeId: recipient.envelopeId,
      recipientId: recipient.id,
      pinHash: effectivePinHash,
      recipientToken: token,
    });

    if (!hasVerifiedPin) {
      if (returnChallenge) {
        return {
          status: 'PIN_REQUIRED',
          token,
          recipientEmail: recipient.email,
        };
      }

      throw new Response('Document access PIN verification is required.', {
        status: 403,
        headers: {
          'Cache-Control': 'private, no-store',
        },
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
    if (returnChallenge) {
      return {
        status: 'IDV_REQUIRED',
        token,
        recipientEmail: recipient.email,
        idvStatus: recipient.idvStatus,
      };
    }

    throw new Response('Identity verification is required before viewing this document.', {
      status: 403,
      headers: {
        'Cache-Control': 'private, no-store',
      },
    });
  }

  return {
    status: 'ALLOWED',
  };
};

/**
 * Enforces organisation & template-level CIDR / ISO-3166 country access policy
 * on direct template links (`/d/:token` and `/embed/direct/:token`).
 */
export const enforceDirectTemplateAccessPolicy = async ({
  directToken,
  request,
}: {
  directToken: string;
  request: Request;
}): Promise<void> => {
  const directLink = await prisma.templateDirectLink.findFirst({
    where: {
      token: directToken,
      enabled: true,
    },
    select: {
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

  if (!directLink) {
    return;
  }

  const { requestMetadata } = getOptionalLoaderContext();

  try {
    await assertEnvelopeAccessPolicy({
      envelopeId: directLink.envelope.id,
      orgAccessPolicy: directLink.envelope.team.organisation.organisationGlobalSettings.accessPolicyJson,
      envelopeAccessPolicy: directLink.envelope.accessPolicyJson,
      getHeader: (headerName) => request.headers.get(headerName),
      remoteAddress: requestMetadata?.socketRemoteAddress ?? null,
    });
  } catch (error) {
    if (error instanceof AppError && error.code === AppErrorCode.FORBIDDEN) {
      throw new Response('Access denied by network or geographic access policy.', {
        status: 403,
        headers: {
          'Cache-Control': 'private, no-store',
        },
      });
    }

    throw error;
  }
};
