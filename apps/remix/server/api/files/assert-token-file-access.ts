import { getOptionalSession } from '@documenso/auth/server/lib/utils/get-session';
import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import {
  resolveEffectiveAccessPinHash,
  verifyRecipientPinSessionCookie,
} from '@documenso/lib/server-only/auth/access-pin';
import { assertEnvelopeAccessPolicy } from '@documenso/lib/server-only/auth/enforce-access-policy';
import { verifyRecipientOtpSessionCookie } from '@documenso/lib/server-only/document/recipient-access-otp-session';
import { isRecipientIdvSatisfied } from '@documenso/lib/server-only/idv/identity-verification-provider';
import { DocumentAccessAuth } from '@documenso/lib/types/document-auth';
import { extractDocumentAuthMethods } from '@documenso/lib/utils/document-auth';
import { prisma } from '@documenso/prisma';
import { EnvelopeType } from '@prisma/client';
import type { Context } from 'hono';

import type { HonoEnv } from '../../router';

export type TokenFileAccessResult =
  | {
      allowed: true;
      requiresAuth: boolean;
    }
  | {
      allowed: false;
      response: Response;
    };

/**
 * Enforces pre-view ACCESS authentication (ACCOUNT, TWO_FACTOR_AUTH, and
 * EXTERNAL_TWO_FACTOR_AUTH) on all `/api/files/token/:token/*` byte-streaming
 * endpoints. QR verification tokens (`qr_*`) for completed certificates remain
 * exempt.
 *
 * Returns a `403` JSON response with `Cache-Control: private, no-store` and
 * zero PDF/image bytes whenever required access authentication has not been
 * satisfied.
 */
export const assertTokenFileAccess = async (c: Context<HonoEnv>, token: string): Promise<TokenFileAccessResult> => {
  if (token.startsWith('qr_')) {
    return {
      allowed: true,
      requiresAuth: false,
    };
  }

  const recipient = await prisma.recipient.findFirst({
    where: {
      token,
    },
    select: {
      id: true,
      email: true,
      name: true,
      envelopeId: true,
      authOptions: true,
      accessPinHash: true,
      requireIdv: true,
      idvStatus: true,
      envelope: {
        select: {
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
    return {
      allowed: true,
      requiresAuth: false,
    };
  }

  const hasAccessPolicy = Boolean(
    recipient.envelope.accessPolicyJson ||
      recipient.envelope.team.organisation.organisationGlobalSettings.accessPolicyJson,
  );

  try {
    await assertEnvelopeAccessPolicy({
      envelopeId: recipient.envelopeId,
      orgAccessPolicy: recipient.envelope.team.organisation.organisationGlobalSettings.accessPolicyJson,
      envelopeAccessPolicy: recipient.envelope.accessPolicyJson,
      getHeader: (headerName) => c.req.header(headerName),
      remoteAddress: c.get('context')?.requestMetadata?.socketRemoteAddress ?? null,
      recipient: {
        id: recipient.id,
        email: recipient.email,
        name: recipient.name,
      },
    });
  } catch (error) {
    if (error instanceof AppError && error.code === AppErrorCode.FORBIDDEN) {
      c.header('Cache-Control', 'private, no-store');
      return {
        allowed: false,
        response: c.json(
          {
            error: 'Access denied by network or geographic access policy',
            code: 'ACCESS_POLICY_BLOCKED',
          },
          403,
        ),
      };
    }

    throw error;
  }

  const effectivePinHash = resolveEffectiveAccessPinHash({
    envelopeAccessPinHash: recipient.envelope.accessPinHash,
    recipientAccessPinHash: recipient.accessPinHash,
  });

  if (effectivePinHash) {
    const hasVerifiedPin = verifyRecipientPinSessionCookie({
      cookieHeader: c.req.header('cookie'),
      envelopeId: recipient.envelopeId,
      recipientId: recipient.id,
      pinHash: effectivePinHash,
      recipientToken: token,
    });

    if (!hasVerifiedPin) {
      c.header('Cache-Control', 'private, no-store');
      return {
        allowed: false,
        response: c.json(
          {
            error: 'Document access PIN verification required before accessing document files',
            code: 'RECIPIENT_ACCESS_PIN_REQUIRED',
          },
          403,
        ),
      };
    }
  }

  if (
    !isRecipientIdvSatisfied({
      envelopeRequireIdv: recipient.envelope.requireIdv,
      recipientRequireIdv: recipient.requireIdv,
      idvStatus: recipient.idvStatus,
    })
  ) {
    c.header('Cache-Control', 'private, no-store');
    return {
      allowed: false,
      response: c.json(
        {
          error: 'Identity verification is required before accessing document files',
          code: 'RECIPIENT_IDV_REQUIRED',
        },
        403,
      ),
    };
  }

  const { derivedRecipientAccessAuth } = extractDocumentAuthMethods({
    documentAuth: recipient.envelope.authOptions,
    recipientAuth: recipient.authOptions,
  });

  if (derivedRecipientAccessAuth.length === 0) {
    return {
      allowed: true,
      requiresAuth: Boolean(
        hasAccessPolicy || effectivePinHash || recipient.envelope.requireIdv || recipient.requireIdv,
      ),
    };
  }

  const requires2FA = derivedRecipientAccessAuth.some(
    (method) => method === DocumentAccessAuth.TWO_FACTOR_AUTH || method === DocumentAccessAuth.EXTERNAL_TWO_FACTOR_AUTH,
  );

  if (requires2FA) {
    const hasVerifiedOtpSession = verifyRecipientOtpSessionCookie({
      cookieHeader: c.req.header('cookie'),
      envelopeId: recipient.envelopeId,
      recipientId: recipient.id,
      recipientToken: token,
    });

    if (!hasVerifiedOtpSession) {
      c.header('Cache-Control', 'private, no-store');
      return {
        allowed: false,
        response: c.json(
          {
            error: 'Recipient OTP authentication required before accessing document files',
            code: 'RECIPIENT_ACCESS_OTP_REQUIRED',
          },
          403,
        ),
      };
    }
  }

  if (derivedRecipientAccessAuth.includes(DocumentAccessAuth.ACCOUNT)) {
    const session = await getOptionalSession(c);
    const isDirectTemplate = recipient.envelope.type === EnvelopeType.TEMPLATE;

    if (
      !session.isAuthenticated ||
      (!isDirectTemplate && session.user.email.toLowerCase() !== recipient.email.toLowerCase())
    ) {
      c.header('Cache-Control', 'private, no-store');
      return {
        allowed: false,
        response: c.json(
          {
            error: 'Account authentication required before accessing document files',
            code: 'RECIPIENT_ACCESS_ACCOUNT_REQUIRED',
          },
          403,
        ),
      };
    }
  }

  return {
    allowed: true,
    requiresAuth: true,
  };
};
