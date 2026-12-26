import { createHash, createHmac, hkdfSync, randomBytes, timingSafeEqual } from 'node:crypto';
import { argon2id } from '@noble/hashes/argon2';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { env } from '../../utils/env';

export const ACCESS_PIN_MIN_LENGTH = 4;
export const ACCESS_PIN_MAX_LENGTH = 64;
export const RECIPIENT_PIN_SESSION_COOKIE_NAME = 'documenso_recipient_pin_session';

// OWASP 2024 recommended Argon2id baseline (19 MiB, 2 iterations, 1 lane, 32-byte key).
const ARGON2ID_MEMORY_KIB = 19_456;
const ARGON2ID_ITERATIONS = 2;
const ARGON2ID_PARALLELISM = 1;
const ARGON2ID_DK_LEN = 32;
const ARGON2ID_SALT_BYTES = 16;

const MAX_PIN_SESSION_TTL_SECONDS = 2 * 60 * 60; // 2 hours
const MAX_PIN_SESSION_GRANTS = 10;

type PinSessionGrant = {
  eid: string;
  rid: number;
  fp: string;
  exp: number;
  tfp?: string;
};

const computePinTokenFingerprint = (recipientToken: string): string => {
  return createHash('sha256')
    .update(`recipient-pin-token-v1:${recipientToken}`, 'utf8')
    .digest('base64url')
    .slice(0, 22);
};

/**
 * Hashes a shared document/recipient access-code PIN using RFC 9106 Argon2id.
 * Returns a PHC-formatted string (`$argon2id$v=19$m=...,t=...,p=...$salt$hash`).
 */
export const hashAccessPin = (rawPin: string): string => {
  const normalized = rawPin.trim();

  if (normalized.length < ACCESS_PIN_MIN_LENGTH || normalized.length > ACCESS_PIN_MAX_LENGTH) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: `Access PIN must be between ${ACCESS_PIN_MIN_LENGTH} and ${ACCESS_PIN_MAX_LENGTH} characters`,
      statusCode: 400,
    });
  }

  const salt = randomBytes(ARGON2ID_SALT_BYTES);
  const derived = argon2id(Buffer.from(normalized, 'utf8'), salt, {
    m: ARGON2ID_MEMORY_KIB,
    t: ARGON2ID_ITERATIONS,
    p: ARGON2ID_PARALLELISM,
    dkLen: ARGON2ID_DK_LEN,
  });

  const saltB64 = salt.toString('base64').replace(/=+$/, '');
  const hashB64 = Buffer.from(derived).toString('base64').replace(/=+$/, '');

  return `$argon2id$v=19$m=${ARGON2ID_MEMORY_KIB},t=${ARGON2ID_ITERATIONS},p=${ARGON2ID_PARALLELISM}$${saltB64}$${hashB64}`;
};

/**
 * Verifies a candidate PIN against an Argon2id PHC hash in constant time.
 */
export const verifyAccessPin = (candidatePin: string, storedPhcHash: string): boolean => {
  const normalized = candidatePin.trim();

  if (!normalized || !storedPhcHash.startsWith('$argon2id$v=19$')) {
    return false;
  }

  const parts = storedPhcHash.split('$');

  if (parts.length !== 6) {
    return false;
  }

  const paramsMatch = /^m=(\d+),t=(\d+),p=(\d+)$/.exec(parts[3]);

  if (!paramsMatch) {
    return false;
  }

  const m = Number.parseInt(paramsMatch[1], 10);
  const t = Number.parseInt(paramsMatch[2], 10);
  const p = Number.parseInt(paramsMatch[3], 10);

  // Enforce safe upper bounds against DoS from tampered parameter strings.
  if (m < 1024 || m > 131_072 || t < 1 || t > 10 || p < 1 || p > 4) {
    return false;
  }

  const salt = Buffer.from(parts[4], 'base64');
  const expectedHash = Buffer.from(parts[5], 'base64');

  if (salt.byteLength < 8 || expectedHash.byteLength < 16 || expectedHash.byteLength > 64) {
    return false;
  }

  const derived = Buffer.from(
    argon2id(Buffer.from(normalized, 'utf8'), salt, {
      m,
      t,
      p,
      dkLen: expectedHash.byteLength,
    }),
  );

  if (derived.byteLength !== expectedHash.byteLength) {
    return false;
  }

  return timingSafeEqual(derived, expectedHash);
};

export const resolveEffectiveAccessPinHash = ({
  envelopeAccessPinHash,
  recipientAccessPinHash,
}: {
  envelopeAccessPinHash: string | null | undefined;
  recipientAccessPinHash: string | null | undefined;
}): string | null => {
  return recipientAccessPinHash || envelopeAccessPinHash || null;
};

const derivePinCookieKey = (overrideSecret?: string): Buffer => {
  const master =
    overrideSecret?.trim() ||
    env('NEXT_PRIVATE_ENCRYPTION_KEY')?.trim() ||
    env('NEXT_PRIVATE_ENCRYPTION_SECONDARY_KEY')?.trim() ||
    env('NEXTAUTH_SECRET')?.trim() ||
    '';

  if (!master) {
    throw new AppError(AppErrorCode.UNKNOWN_ERROR, {
      message: 'Server signing secret is not configured for recipient PIN sessions',
      statusCode: 500,
    });
  }

  return Buffer.from(
    hkdfSync(
      'sha256',
      Buffer.from(master, 'utf8'),
      Buffer.from('documenso-recipient-pin-session-v1', 'utf8'),
      Buffer.from('cookie-hmac', 'utf8'),
      32,
    ),
  );
};

const computePinHashFingerprint = (pinHash: string): string => {
  return createHash('sha256').update(pinHash, 'utf8').digest('hex').slice(0, 16);
};

const signPinSessionPayload = (payloadB64: string, overrideSecret?: string): string => {
  return createHmac('sha256', derivePinCookieKey(overrideSecret)).update(payloadB64, 'utf8').digest('base64url');
};

const extractCookie = (cookieHeader: string | null | undefined, name: string): string | null => {
  if (!cookieHeader) {
    return null;
  }

  for (const part of cookieHeader.split(';')) {
    const eqIndex = part.indexOf('=');

    if (eqIndex === -1) {
      continue;
    }

    const key = part.slice(0, eqIndex).trim();

    if (key === name) {
      return part.slice(eqIndex + 1).trim();
    }
  }

  return null;
};

const parseVerifiedPinGrants = ({
  cookieHeader,
  nowSeconds,
  overrideSecret,
}: {
  cookieHeader: string | null | undefined;
  nowSeconds: number;
  overrideSecret?: string;
}): PinSessionGrant[] => {
  const raw = extractCookie(cookieHeader, RECIPIENT_PIN_SESSION_COOKIE_NAME);

  if (!raw) {
    return [];
  }

  const dotIndex = raw.indexOf('.');

  if (dotIndex <= 0 || dotIndex === raw.length - 1) {
    return [];
  }

  const payloadB64 = raw.slice(0, dotIndex);
  const sig = raw.slice(dotIndex + 1);
  const expectedSig = signPinSessionPayload(payloadB64, overrideSecret);

  const sigBuf = Buffer.from(sig, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');

  if (sigBuf.byteLength !== expectedBuf.byteLength || !timingSafeEqual(sigBuf, expectedBuf)) {
    return [];
  }

  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as
      | { grants?: unknown }
      | { eid?: unknown; rid?: unknown; fp?: unknown; exp?: unknown };

    const rawGrants: unknown[] = 'grants' in parsed && Array.isArray(parsed.grants) ? parsed.grants : [parsed];

    return rawGrants.filter(
      (entry): entry is PinSessionGrant =>
        typeof entry === 'object' &&
        entry !== null &&
        typeof (entry as PinSessionGrant).eid === 'string' &&
        typeof (entry as PinSessionGrant).rid === 'number' &&
        typeof (entry as PinSessionGrant).fp === 'string' &&
        typeof (entry as PinSessionGrant).exp === 'number' &&
        ((entry as PinSessionGrant).tfp === undefined || typeof (entry as PinSessionGrant).tfp === 'string') &&
        (entry as PinSessionGrant).exp >= nowSeconds,
    );
  } catch {
    return [];
  }
};

export const createRecipientPinSessionCookieValue = ({
  envelopeId,
  recipientId,
  pinHash,
  recipientToken,
  existingCookieHeader,
  nowSeconds = Math.floor(Date.now() / 1000),
  overrideSecret,
}: {
  envelopeId: string;
  recipientId: number;
  pinHash: string;
  recipientToken?: string;
  existingCookieHeader?: string | null;
  nowSeconds?: number;
  overrideSecret?: string;
}): string => {
  const existing = parseVerifiedPinGrants({
    cookieHeader: existingCookieHeader,
    nowSeconds,
    overrideSecret,
  }).filter((grant) => !(grant.eid === envelopeId && grant.rid === recipientId));

  const nextGrant: PinSessionGrant = {
    eid: envelopeId,
    rid: recipientId,
    fp: computePinHashFingerprint(pinHash),
    exp: nowSeconds + MAX_PIN_SESSION_TTL_SECONDS,
    ...(recipientToken ? { tfp: computePinTokenFingerprint(recipientToken) } : {}),
  };

  const grants = [...existing, nextGrant].slice(-MAX_PIN_SESSION_GRANTS);
  const payloadB64 = Buffer.from(JSON.stringify({ grants }), 'utf8').toString('base64url');
  const sig = signPinSessionPayload(payloadB64, overrideSecret);

  return `${payloadB64}.${sig}`;
};

export const verifyRecipientPinSessionCookie = ({
  cookieHeader,
  envelopeId,
  recipientId,
  pinHash,
  recipientToken,
  nowSeconds = Math.floor(Date.now() / 1000),
  overrideSecret,
}: {
  cookieHeader: string | null | undefined;
  envelopeId: string;
  recipientId: number;
  pinHash: string;
  recipientToken?: string;
  nowSeconds?: number;
  overrideSecret?: string;
}): boolean => {
  const grants = parseVerifiedPinGrants({
    cookieHeader,
    nowSeconds,
    overrideSecret,
  });

  if (grants.length === 0) {
    return false;
  }

  const expectedFp = computePinHashFingerprint(pinHash);
  const expectedTfp = recipientToken ? computePinTokenFingerprint(recipientToken) : undefined;

  return grants.some((grant) => {
    if (grant.eid !== envelopeId || grant.rid !== recipientId || grant.fp !== expectedFp || grant.exp < nowSeconds) {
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

export const buildRecipientPinSetCookieHeader = (cookieValue: string, { isSecure }: { isSecure: boolean }): string => {
  const directives = [
    `${RECIPIENT_PIN_SESSION_COOKIE_NAME}=${cookieValue}`,
    'Path=/',
    'HttpOnly',
    `Max-Age=${MAX_PIN_SESSION_TTL_SECONDS}`,
  ];

  // Cross-site embedded signing iframes require SameSite=None; Secure; Partitioned.
  if (isSecure) {
    directives.push('SameSite=None', 'Secure', 'Partitioned');
  } else {
    directives.push('SameSite=Lax');
  }

  return directives.join('; ');
};
