import { createHash } from 'node:crypto';
import { prisma } from '@documenso/prisma';
import { Prisma } from '@prisma/client';
import { generateHOTP } from 'oslo/otp';

import { generateTwoFactorCredentialsFromEmail } from './generate-2fa-credentials-from-email';

export type ValidateTwoFactorTokenFromEmailOptions = {
  envelopeId: string;
  email: string;
  code: string;
  period?: number;
  /**
   * 20 * 30s = 10-minute OTP validity window.
   */
  window?: number;
  /**
   * Consume the OTP atomically on first successful verification to prevent replay.
   */
  consumeSingleUse?: boolean;
};

export const buildConsumedOtpDigest = ({
  envelopeId,
  email,
  counter,
  code,
}: {
  envelopeId: string;
  email: string;
  counter: number;
  code: string;
}): string => {
  return createHash('sha256')
    .update(`email-otp-v1:${envelopeId}:${email.toLowerCase()}:${counter}:${code}`, 'utf8')
    .digest('hex');
};

export const validateTwoFactorTokenFromEmail = async ({
  envelopeId,
  email,
  code,
  period = 30_000,
  window = 20,
  consumeSingleUse = true,
}: ValidateTwoFactorTokenFromEmailOptions) => {
  const { secret } = generateTwoFactorCredentialsFromEmail({ email, envelopeId });

  let now = Date.now();

  for (let i = 0; i < window; i++) {
    const counter = Math.floor(now / period);

    const hotp = await generateHOTP(secret, counter);

    if (code === hotp) {
      if (!consumeSingleUse) {
        return true;
      }

      const digest = buildConsumedOtpDigest({
        envelopeId,
        email,
        counter,
        code,
      });

      try {
        await prisma.consumedRecipientOtp.create({
          data: {
            digest,
            expiresAt: new Date(Date.now() + window * period),
          },
        });

        return true;
      } catch (error) {
        if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002') {
          // Single-use OTP was already consumed; reject replay.
          return false;
        }

        throw error;
      }
    }

    now -= period;
  }

  return false;
};
