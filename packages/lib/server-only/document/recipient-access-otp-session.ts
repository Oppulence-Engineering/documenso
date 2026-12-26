import { createHash, createHmac, timingSafeEqual } from 'node:crypto';

import { shouldUseSecureCookies } from '../../constants/auth';
import { env } from '../../utils/env';

export const RECIPIENT_OTP_SESSION_COOKIE_NAME = 'documenso_recipient_otp_access';
export const DEFAULT_RECIPIENT_OTP_SESSION_TTL_MS = 30 * 60 * 1000;
const MAX_OTP_SESSION_GRANTS = 10;

type RecipientOtpGrant = {
  envelopeId: string;
  recipientId: number;
  exp: number;
  tfp?: string;
};

const computeRecipientTokenFingerprint = (recipientToken: string): string => {
  return createHash('sha256')
    .update(`recipient-otp-token-v1:${recipientToken}`, 'utf8')
    .digest('base64url')
    .slice(0, 22);
};

type RecipientOtpSessionPayload =
  | RecipientOtpGrant
  | {
      grants: RecipientOtpGrant[];
    };

const deriveSigningKey = (secretOverride?: string): Buffer => {
  const baseSecret =
    secretOverride?.trim() ||
    env('NEXT_PRIVATE_ENCRYPTION_KEY')?.trim() ||
    env('NEXT_PRIVATE_ENCRYPTION_SECONDARY_KEY')?.trim() ||
    '';

  if (!baseSecret) {
    throw new Error('NEXT_PRIVATE_ENCRYPTION_KEY is required to sign recipient OTP session cookies');
  }

  return createHash('sha256').update(`recipient-access-otp-session-v1:${baseSecret}`, 'utf8').digest();
};

const signPayload = (encodedPayload: string, key: Buffer): string => {
  return createHmac('sha256', key).update(encodedPayload, 'utf8').digest('base64url');
};

const parseVerifiedGrants = ({
  cookieHeader,
  nowMs,
  secret,
}: {
  cookieHeader: string | null | undefined;
  nowMs: number;
  secret?: string;
}): RecipientOtpGrant[] => {
  const rawToken = extractCookieValue(cookieHeader, RECIPIENT_OTP_SESSION_COOKIE_NAME);

  if (!rawToken) {
    return [];
  }

  const dotIndex = rawToken.indexOf('.');

  if (dotIndex <= 0 || dotIndex === rawToken.length - 1) {
    return [];
  }

  const encodedPayload = rawToken.slice(0, dotIndex);
  const providedSig = rawToken.slice(dotIndex + 1);

  let expectedSig: string;
  try {
    expectedSig = signPayload(encodedPayload, deriveSigningKey(secret));
  } catch {
    return [];
  }

  const providedBuf = Buffer.from(providedSig, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');

  if (providedBuf.length !== expectedBuf.length || !timingSafeEqual(providedBuf, expectedBuf)) {
    return [];
  }

  try {
    const parsed = JSON.parse(
      Buffer.from(encodedPayload, 'base64url').toString('utf8'),
    ) as Partial<RecipientOtpSessionPayload>;

    const rawGrants =
      'grants' in parsed && Array.isArray(parsed.grants) ? parsed.grants : [parsed as Partial<RecipientOtpGrant>];

    return rawGrants.filter(
      (grant): grant is RecipientOtpGrant =>
        typeof grant?.envelopeId === 'string' &&
        typeof grant?.recipientId === 'number' &&
        typeof grant?.exp === 'number' &&
        (grant.tfp === undefined || typeof grant.tfp === 'string') &&
        grant.exp > nowMs,
    );
  } catch {
    return [];
  }
};

/**
 * Creates a short-lived HMAC-signed cookie token bound strictly to `(envelopeId, recipientId)`.
 * When `existingCookieHeader` is provided, valid unexpired grants for other envelopes are preserved
 * (capped at 10 entries) so multi-envelope signing sessions do not overwrite prior OTP grants.
 */
export const createRecipientOtpSessionCookieValue = ({
  envelopeId,
  recipientId,
  recipientToken,
  ttlMs = DEFAULT_RECIPIENT_OTP_SESSION_TTL_MS,
  nowMs = Date.now(),
  secret,
  existingCookieHeader,
}: {
  envelopeId: string;
  recipientId: number;
  recipientToken?: string;
  ttlMs?: number;
  nowMs?: number;
  secret?: string;
  existingCookieHeader?: string | null;
}): string => {
  const existingGrants = existingCookieHeader
    ? parseVerifiedGrants({
        cookieHeader: existingCookieHeader,
        nowMs,
        secret,
      }).filter((grant) => !(grant.envelopeId === envelopeId && grant.recipientId === recipientId))
    : [];

  const nextGrant: RecipientOtpGrant = {
    envelopeId,
    recipientId,
    exp: nowMs + ttlMs,
    ...(recipientToken ? { tfp: computeRecipientTokenFingerprint(recipientToken) } : {}),
  };

  const grants = [...existingGrants, nextGrant].slice(-MAX_OTP_SESSION_GRANTS);
  const payload: RecipientOtpSessionPayload = grants.length === 1 ? nextGrant : { grants };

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
  recipientToken,
  nowMs = Date.now(),
  secret,
}: {
  cookieHeader: string | null | undefined;
  envelopeId: string;
  recipientId: number;
  recipientToken?: string;
  nowMs?: number;
  secret?: string;
}): boolean => {
  const grants = parseVerifiedGrants({
    cookieHeader,
    nowMs,
    secret,
  });

  const expectedTfp = recipientToken ? computeRecipientTokenFingerprint(recipientToken) : undefined;

  return grants.some((grant) => {
    if (grant.envelopeId !== envelopeId || grant.recipientId !== recipientId) {
      return false;
    }

    if (expectedTfp !== undefined) {
      if (typeof grant.tfp !== 'string') {
        return false;
      }

      const providedBuf = Buffer.from(grant.tfp, 'utf8');
      const expectedBuf = Buffer.from(expectedTfp, 'utf8');

      return providedBuf.length === expectedBuf.length && timingSafeEqual(providedBuf, expectedBuf);
    }

    return true;
  });
};

export const buildRecipientOtpSetCookieHeader = (
  cookieValue: string,
  options: { isSecure?: boolean; ttlSeconds?: number } = {},
): string => {
  const ttlSeconds = options.ttlSeconds ?? Math.floor(DEFAULT_RECIPIENT_OTP_SESSION_TTL_MS / 1000);
  const isSecure = options.isSecure ?? shouldUseSecureCookies();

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
