import { prisma } from '@documenso/prisma';
import type { Envelope, Recipient } from '@prisma/client';
import { verifyAuthenticationResponse } from '@simplewebauthn/server';
import { isoBase64URL } from '@simplewebauthn/server/helpers';
import { match } from 'ts-pattern';
import { AppError, AppErrorCode } from '../../errors/app-error';
import type { TDocumentAuth, TDocumentAuthMethods } from '../../types/document-auth';
import { DocumentAuth } from '../../types/document-auth';
import type { TAuthenticationResponseJSONSchema } from '../../types/webauthn';
import { getAuthenticatorOptions } from '../../utils/authenticator';
import { extractDocumentAuthMethods } from '../../utils/document-auth';
import { validateTwoFactorTokenFromEmail } from '../2fa/email/validate-2fa-token-from-email';
import { verifyTwoFactorAuthenticationToken } from '../2fa/verify-2fa-token';
import { verifyPassword } from '../2fa/verify-password';
import { External2FA } from '../external-2fa/external-2fa';
import { findSmsOtpWebhook, verifySmsOtpCode } from '../sms-otp/sms-otp';

type IsRecipientAuthorizedOptions = {
  // !: Probably find a better name than 'ACCESS_2FA' if requirements change.
  type: 'ACCESS' | 'ACCESS_2FA' | 'ACTION';
  documentAuthOptions: Envelope['authOptions'];
  recipient: Pick<Recipient, 'id' | 'authOptions' | 'email' | 'envelopeId'> & {
    token?: string;
  };
  teamId?: number;

  /**
   * The ID of the user who initiated the request.
   */
  userId?: number;

  /**
   * The auth details to check.
   *
   * Optional because there are scenarios where no auth options are required such as
   * using the user ID.
   */
  authOptions?: TDocumentAuthMethods;

  /**
   * Whether the caller holds a verified signed HttpOnly recipient OTP session cookie
   * scoped strictly to `(recipient.envelopeId, recipient.id)`.
   */
  hasVerifiedAccess2FASession?: boolean;

  /**
   * Direct templates use a placeholder recipient email (`direct.link@documenso.com`),
   * so ACCOUNT access auth only requires any authenticated user session.
   */
  isDirectTemplate?: boolean;
};

const getUserById = async (id: number) => {
  return await prisma.user.findFirst({
    where: {
      id,
    },
    select: {
      id: true,
      email: true,
    },
  });
};

const getUserByEmail = async (email: string) => {
  return await prisma.user.findFirst({
    where: {
      email,
    },
    select: {
      id: true,
    },
  });
};

/**
 * Whether the recipient is authorized to perform the requested operation on a
 * document, given the provided auth options.
 *
 * @returns True if the recipient can perform the requested operation.
 */
export const isRecipientAuthorized = async ({
  type,
  documentAuthOptions,
  recipient,
  teamId,
  userId,
  authOptions,
  hasVerifiedAccess2FASession = false,
  isDirectTemplate = false,
}: IsRecipientAuthorizedOptions): Promise<boolean> => {
  const { derivedRecipientAccessAuth, derivedRecipientActionAuth } = extractDocumentAuthMethods({
    documentAuth: documentAuthOptions,
    recipientAuth: recipient.authOptions,
  });

  const authMethods: TDocumentAuth[] = match(type)
    .with('ACCESS', () => derivedRecipientAccessAuth)
    .with('ACCESS_2FA', () =>
      // Account access is checked separately; it cannot substitute for a required code at completion.
      derivedRecipientAccessAuth.filter(
        (method) => method === DocumentAuth.TWO_FACTOR_AUTH || method === DocumentAuth.EXTERNAL_TWO_FACTOR_AUTH,
      ),
    )
    .with('ACTION', () => derivedRecipientActionAuth)
    .exhaustive();

  // Early true return when auth is not required.
  if (authMethods.length === 0 || authMethods.some((method) => method === DocumentAuth.EXPLICIT_NONE)) {
    return true;
  }

  // Pre-view ACCESS confidentiality gate: require a verified signed OTP session cookie
  // whenever TWO_FACTOR_AUTH or EXTERNAL_TWO_FACTOR_AUTH is enabled on the envelope/recipient.
  const requires2FAAccess = authMethods.some(
    (method) => method === DocumentAuth.TWO_FACTOR_AUTH || method === DocumentAuth.EXTERNAL_TWO_FACTOR_AUTH,
  );

  if (type === 'ACCESS' && requires2FAAccess) {
    if (!hasVerifiedAccess2FASession) {
      return false;
    }

    if (
      authMethods.every(
        (method) => method === DocumentAuth.TWO_FACTOR_AUTH || method === DocumentAuth.EXTERNAL_TWO_FACTOR_AUTH,
      )
    ) {
      return true;
    }
  }

  // Create auth options when none are passed for account.
  if (!authOptions && authMethods.some((method) => method === DocumentAuth.ACCOUNT)) {
    authOptions = {
      type: DocumentAuth.ACCOUNT,
    };
  }

  // Authentication required does not match provided method.
  if (!authOptions || !authMethods.includes(authOptions.type)) {
    return false;
  }

  return await match(authOptions)
    .with({ type: DocumentAuth.ACCOUNT }, async () => {
      if (!userId) {
        return false;
      }

      if (isDirectTemplate) {
        return true;
      }

      const recipientUser = await getUserByEmail(recipient.email);

      if (!recipientUser) {
        return false;
      }

      return recipientUser.id === userId;
    })
    .with({ type: DocumentAuth.PASSKEY }, async ({ authenticationResponse, tokenReference }) => {
      if (!userId) {
        return false;
      }

      const user = await getUserById(userId);

      if (!user || (!isDirectTemplate && user.email.toLowerCase() !== recipient.email.toLowerCase())) {
        return false;
      }

      return await isPasskeyAuthValid({
        userId,
        authenticationResponse,
        tokenReference,
      });
    })
    .with({ type: DocumentAuth.TWO_FACTOR_AUTH }, async ({ token, method }) => {
      if (type === 'ACCESS') {
        return hasVerifiedAccess2FASession;
      }

      if (type === 'ACCESS_2FA' && method === 'sms') {
        if (teamId === undefined || !(await findSmsOtpWebhook(teamId))) {
          return false;
        }

        return await verifySmsOtpCode({
          envelopeId: recipient.envelopeId,
          recipientId: recipient.id,
          recipientToken: recipient.token,
          code: token,
          skipRateLimit: true,
        });
      }

      if (type === 'ACCESS_2FA' && method === 'email') {
        return await validateTwoFactorTokenFromEmail({
          envelopeId: recipient.envelopeId,
          email: recipient.email,
          code: token,
          window: 20, // 10 minutes worth of 30s tokens (single-use)
        });
      }

      if (!userId) {
        return false;
      }

      const user = await prisma.user.findFirst({
        where: {
          id: userId,
        },
      });

      // Should not be possible.
      if (!user) {
        throw new AppError(AppErrorCode.NOT_FOUND, {
          message: 'User not found',
        });
      }

      // Bind authenticator TOTP strictly to the recipient's own email so another signed-in
      // user cannot unlock or complete a victim's 2FA-gated document with their own TOTP device.
      if (user.email.toLowerCase() !== recipient.email.toLowerCase()) {
        return false;
      }

      // For ACTION auth or authenticator method, use TOTP
      return await verifyTwoFactorAuthenticationToken({
        user,
        totpCode: token,
        window: 10, // 5 minutes worth of tokens
      });
    })
    .with({ type: DocumentAuth.EXTERNAL_TWO_FACTOR_AUTH }, async ({ token, method }) => {
      if (type === 'ACCESS') {
        return hasVerifiedAccess2FASession;
      }

      if (type === 'ACCESS_2FA' && method === 'sms') {
        if (teamId === undefined || !(await findSmsOtpWebhook(teamId))) {
          return false;
        }

        return await verifySmsOtpCode({
          envelopeId: recipient.envelopeId,
          recipientId: recipient.id,
          recipientToken: recipient.token,
          code: token,
          skipRateLimit: true,
        });
      }

      return await External2FA.validateCode({
        envelopeId: recipient.envelopeId,
        recipientId: recipient.id,
        recipientToken: recipient.token,
        code: token,
      });
    })
    .with({ type: DocumentAuth.PASSWORD }, async ({ password }) => {
      if (!userId) {
        return false;
      }

      const user = await getUserById(userId);

      if (!user || (!isDirectTemplate && user.email.toLowerCase() !== recipient.email.toLowerCase())) {
        return false;
      }

      return await verifyPassword({
        userId,
        password,
      });
    })
    .with({ type: DocumentAuth.EXPLICIT_NONE }, () => {
      return true;
    })
    .exhaustive();
};

type VerifyPasskeyOptions = {
  /**
   * The ID of the user who initiated the request.
   */
  userId: number;

  /**
   * The secondary ID of the verification token.
   */
  tokenReference: string;

  /**
   * The response from the passkey authenticator.
   */
  authenticationResponse: TAuthenticationResponseJSONSchema;
};

/**
 * Whether the provided passkey authenticator response is valid and the user is
 * authenticated.
 */
const isPasskeyAuthValid = async (options: VerifyPasskeyOptions): Promise<boolean> => {
  return verifyPasskey(options)
    .then(() => true)
    .catch(() => false);
};

/**
 * Verifies whether the provided passkey authenticator is valid and the user is
 * authenticated.
 *
 * Will throw an error if the user should not be authenticated.
 */
const verifyPasskey = async ({
  userId,
  tokenReference,
  authenticationResponse,
}: VerifyPasskeyOptions): Promise<void> => {
  const passkey = await prisma.passkey.findFirst({
    where: {
      credentialId: new Uint8Array(Buffer.from(authenticationResponse.id, 'base64')),
      userId,
    },
  });

  if (!passkey) {
    throw new AppError(AppErrorCode.NOT_FOUND, {
      message: 'Passkey not found',
    });
  }

  const verificationToken = await prisma.verificationToken
    .delete({
      where: {
        userId,
        secondaryId: tokenReference,
      },
    })
    .catch(() => null);

  if (!verificationToken) {
    throw new AppError(AppErrorCode.NOT_FOUND, {
      message: 'Token not found',
    });
  }

  if (verificationToken.expires < new Date()) {
    throw new AppError(AppErrorCode.EXPIRED_CODE, {
      message: 'Token expired',
    });
  }

  const { rpId, origin } = getAuthenticatorOptions();

  const verification = await verifyAuthenticationResponse({
    response: authenticationResponse,
    expectedChallenge: verificationToken.token,
    expectedOrigin: origin,
    expectedRPID: rpId,
    credential: {
      id: isoBase64URL.fromBuffer(passkey.credentialId),
      publicKey: new Uint8Array(passkey.credentialPublicKey),
      counter: Number(passkey.counter),
    },
  }).catch(() => null); // May want to log this for insights.

  if (verification?.verified !== true) {
    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'User is not authorized',
    });
  }

  await prisma.passkey.update({
    where: {
      id: passkey.id,
    },
    data: {
      lastUsedAt: new Date(),
      counter: verification.authenticationInfo.newCounter,
    },
  });
};
