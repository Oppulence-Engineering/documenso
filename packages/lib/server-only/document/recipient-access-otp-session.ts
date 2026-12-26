import { createHash, createHmac, timingSafeEqual } from 'node:crypto';

import { env } from '../../utils/env';

export const RECIPIENT_OTP_SESSION_COOKIE_NAME = 'documenso_recipient_otp_access';
export const DEFAULT_RECIPIENT_OTP_SESSION_TTL_MS = 30 * 60 * 1000;

type RecipientOtpSessionPayload = {
  envelopeId: string;
  recipientId: number;
  exp: number;
};

const deriveSigningKey = (secretOverride?: string): Buffer => {
  const baseSecret =
    secretOverride ?? env('NEXT_PRIVATE_ENCRYPTION_KEY') ?? env('NEXT_PRIVATE_ENCRYPTION_SECONDARY_KEY') ?? '';

  if (!baseSecret) {
    throw new Error('NEXT_PRIVATE_ENCRYPTION_KEY is required to sign recipient OTP session cookies');
  }

  return createHash('sha256').update(`recipient-access-otp-session-v1:${baseSecret}`, 'utf8').digest();
};

const signPayload = (encodedPayload: string, key: Buffer): string => {
  return createHmac('sha256', key).update(encodedPayload, 'utf8').digest('base64url');
};

/**
 * Creates a short-lived HMAC-signed cookie token bound strictly to `(envelopeId, recipientId)`.
 */
export const createRecipientOtpSessionCookieValue = ({
  envelopeId,
  recipientId,
  ttlMs = DEFAULT_RECIPIENT_OTP_SESSION_TTL_MS,
  nowMs = Date.now(),
  secret,
}: {
  envelopeId: string;
  recipientId: number;
  ttlMs?: number;
  nowMs?: number;
  secret?: string;
}): string => {
  const payload: RecipientOtpSessionPayload = {
    envelopeId,
    recipientId,
    exp: nowMs + ttlMs,
  };

  const encodedPayload = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const signature = signPayload(encodedPayload, deriveSigningKey(secret));

  return `${encodedPayload}.${signature}`;
};

export const extractCookieValue = (cookieHeader: string | null | undefined, cookieName: string): string | null => {
  if (!cookieHeader) {
    return null;
  }

  for (const part of cookieHeader.split(';')) {
    const [rawName, ...rest] = part.trim().split('=');
    if (rawName === cookieName) {
      try {
        return decodeURIComponent(rest.join('='));
      } catch {
        return null;
      }
    }
  }

  return null;
};

/**
 * Verifies the HttpOnly signed recipient OTP access cookie against the target
 * `(envelopeId, recipientId)`. Fails closed on missing, expired, tampered, or
 * differently-scoped cookies.
 */
export const verifyRecipientOtpSessionCookie = ({
  cookieHeader,
  envelopeId,
  recipientId,
  nowMs = Date.now(),
  secret,
}: {
  cookieHeader: string | null | undefined;
  envelopeId: string;
  recipientId: number;
  nowMs?: number;
  secret?: string;
}): boolean => {
  const rawToken = extractCookieValue(cookieHeader, RECIPIENT_OTP_SESSION_COOKIE_NAME);

  if (!rawToken) {
    return false;
  }

  const dotIndex = rawToken.indexOf('.');

  if (dotIndex <= 0 || dotIndex === rawToken.length - 1) {
    return false;
  }

  const encodedPayload = rawToken.slice(0, dotIndex);
  const providedSig = rawToken.slice(dotIndex + 1);

  let expectedSig: string;
  try {
    expectedSig = signPayload(encodedPayload, deriveSigningKey(secret));
  } catch {
    return false;
  }

  const providedBuf = Buffer.from(providedSig, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');

  if (providedBuf.length !== expectedBuf.length || !timingSafeEqual(providedBuf, expectedBuf)) {
    return false;
  }

  try {
    const parsed = JSON.parse(
      Buffer.from(encodedPayload, 'base64url').toString('utf8'),
    ) as Partial<RecipientOtpSessionPayload>;

    if (
      parsed.envelopeId !== envelopeId ||
      parsed.recipientId !== recipientId ||
      typeof parsed.exp !== 'number' ||
      parsed.exp <= nowMs
    ) {
      return false;
    }

    return true;
  } catch {
    return false;
  }
};

export const buildRecipientOtpSetCookieHeader = (
  cookieValue: string,
  options: { isSecure?: boolean; ttlSeconds?: number } = {},
): string => {
  const ttlSeconds = options.ttlSeconds ?? Math.floor(DEFAULT_RECIPIENT_OTP_SESSION_TTL_MS / 1000);
  const isSecure = options.isSecure ?? process.env.NODE_ENV === 'production';

  const parts = [
    `${RECIPIENT_OTP_SESSION_COOKIE_NAME}=${encodeURIComponent(cookieValue)}`,
    'Path=/',
    'HttpOnly',
    `Max-Age=${ttlSeconds}`,
    isSecure ? 'SameSite=None' : 'SameSite=Lax',
  ];

  if (isSecure) {
    parts.push('Secure');
    // CHIPS Partitioned attribute allows the OTP cookie to persist inside cross-site signing iframes.
    parts.push('Partitioned');
  }

  return parts.join('; ');
};
