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

  // ['', 'argon2id', 'v=19', 'm=...,t=...,p=...', saltB64, hashB64]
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

const derivePinCookieKey = (): Buffer => {
  const master = env('NEXT_PRIVATE_ENCRYPTION_KEY') || env('NEXTAUTH_SECRET') || 'documenso-dev-pin-cookie-key';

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

const signPinSessionPayload = (payloadB64: string): string => {
  return createHmac('sha256', derivePinCookieKey()).update(payloadB64, 'utf8').digest('base64url');
};

export const createRecipientPinSessionCookieValue = ({
  envelopeId,
  recipientId,
  pinHash,
  nowSeconds = Math.floor(Date.now() / 1000),
}: {
  envelopeId: string;
  recipientId: number;
  pinHash: string;
  nowSeconds?: number;
}): string => {
  const payload = {
    eid: envelopeId,
    rid: recipientId,
    fp: computePinHashFingerprint(pinHash),
    exp: nowSeconds + MAX_PIN_SESSION_TTL_SECONDS,
  };

  const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = signPinSessionPayload(payloadB64);

  return `${payloadB64}.${sig}`;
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

export const verifyRecipientPinSessionCookie = ({
  cookieHeader,
  envelopeId,
  recipientId,
  pinHash,
  nowSeconds = Math.floor(Date.now() / 1000),
}: {
  cookieHeader: string | null | undefined;
  envelopeId: string;
  recipientId: number;
  pinHash: string;
  nowSeconds?: number;
}): boolean => {
  const raw = extractCookie(cookieHeader, RECIPIENT_PIN_SESSION_COOKIE_NAME);

  if (!raw) {
    return false;
  }

  const dotIndex = raw.indexOf('.');

  if (dotIndex <= 0 || dotIndex === raw.length - 1) {
    return false;
  }

  const payloadB64 = raw.slice(0, dotIndex);
  const sig = raw.slice(dotIndex + 1);
  const expectedSig = signPinSessionPayload(payloadB64);

  const sigBuf = Buffer.from(sig, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');

  if (sigBuf.byteLength !== expectedBuf.byteLength || !timingSafeEqual(sigBuf, expectedBuf)) {
    return false;
  }

  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as {
      eid?: unknown;
      rid?: unknown;
      fp?: unknown;
      exp?: unknown;
    };

    if (
      parsed.eid !== envelopeId ||
      parsed.rid !== recipientId ||
      parsed.fp !== computePinHashFingerprint(pinHash) ||
      typeof parsed.exp !== 'number' ||
      parsed.exp < nowSeconds
    ) {
      return false;
    }

    return true;
  } catch {
    return false;
  }
};

export const buildRecipientPinSetCookieHeader = (cookieValue: string, { isSecure }: { isSecure: boolean }): string => {
  const directives = [
    `${RECIPIENT_PIN_SESSION_COOKIE_NAME}=${cookieValue}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${MAX_PIN_SESSION_TTL_SECONDS}`,
  ];

  if (isSecure) {
    directives.push('Secure');
  }

  return directives.join('; ');
};
