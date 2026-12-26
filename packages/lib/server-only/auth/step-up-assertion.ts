import { createHash, hkdfSync } from 'node:crypto';
import { createRemoteJWKSet, importSPKI, type JWTPayload, jwtVerify, SignJWT } from 'jose';
import { z } from 'zod';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { env } from '../../utils/env';

export const STEP_UP_MAX_AGE_SECONDS = 300;
export const STEP_UP_MAX_CLOCK_SKEW_SECONDS = 30;
const STEP_UP_RECEIPT_TYP = 'documenso-step-up+jwt';
const ALLOWED_ASYMMETRIC_OIDC_ALGS = new Set(['RS256', 'ES256', 'PS256']);

const remoteJwksCache = new Map<string, ReturnType<typeof createRemoteJWKSet>>();

const getCachedRemoteJwks = (jwksUrl: string) => {
  const existing = remoteJwksCache.get(jwksUrl);

  if (existing) {
    return existing;
  }

  const created = createRemoteJWKSet(new URL(jwksUrl));
  remoteJwksCache.set(jwksUrl, created);
  return created;
};

export const ZStepUpMethodSchema = z.enum(['OIDC_JWT', 'WEBAUTHN_PASSKEY', 'MFA_TOTP']);

export type StepUpMethod = z.infer<typeof ZStepUpMethodSchema>;

export const ZStepUpAssertionInputSchema = z.object({
  method: ZStepUpMethodSchema,
  assertion: z.string().min(16).max(8192),
});

export type StepUpAssertionInput = z.infer<typeof ZStepUpAssertionInputSchema>;

export type VerifiedStepUpAssertion = {
  stepUpMethod: StepUpMethod;
  assertionHash: string;
  authTime: number;
  verifiedAtIso: string;
};

export const isStepUpAuthCounselCleared = (): boolean => {
  return env('NEXT_PRIVATE_STEP_UP_AUTH_COUNSEL_CLEARED') === 'true';
};

export const assertStepUpAuthCounselCleared = (): void => {
  if (!isStepUpAuthCounselCleared()) {
    throw new AppError(AppErrorCode.FORBIDDEN, {
      message: 'Step-up authentication is disabled pending counsel clearance',
      statusCode: 403,
    });
  }
};

const deriveStepUpReceiptKey = (overrideKey?: Uint8Array): Uint8Array => {
  if (overrideKey) {
    return overrideKey;
  }

  const master = env('NEXT_PRIVATE_ENCRYPTION_KEY') || env('NEXTAUTH_SECRET');

  if (!master) {
    throw new AppError(AppErrorCode.UNKNOWN_ERROR, {
      message: 'Server signing key is not configured for step-up authentication',
      statusCode: 500,
    });
  }

  const derived = hkdfSync(
    'sha256',
    Buffer.from(master, 'utf8'),
    Buffer.from('documenso-step-up-receipt-v1', 'utf8'),
    Buffer.from('hmac-key', 'utf8'),
    32,
  );

  return new Uint8Array(derived);
};

export const issueStepUpAssertionReceipt = async ({
  email,
  envelopeId,
  recipientId,
  method,
  authTimeSeconds = Math.floor(Date.now() / 1000),
  signingKey,
}: {
  email: string;
  envelopeId: string;
  recipientId: number;
  method: Exclude<StepUpMethod, 'OIDC_JWT'>;
  authTimeSeconds?: number;
  signingKey?: Uint8Array;
}): Promise<string> => {
  assertStepUpAuthCounselCleared();

  const normalizedEmail = email.trim().toLowerCase();

  if (!normalizedEmail) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, {
      message: 'Recipient email is required to issue a step-up receipt',
      statusCode: 400,
    });
  }

  const key = deriveStepUpReceiptKey(signingKey);

  return await new SignJWT({
    eid: envelopeId,
    rid: recipientId,
    method,
    auth_time: authTimeSeconds,
  })
    .setProtectedHeader({ alg: 'HS256', typ: STEP_UP_RECEIPT_TYP })
    .setSubject(normalizedEmail)
    .setIssuedAt(authTimeSeconds)
    .setExpirationTime(authTimeSeconds + STEP_UP_MAX_AGE_SECONDS)
    .sign(key);
};

const extractAndValidateAuthTime = (payload: JWTPayload, nowSeconds: number): number => {
  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) {
    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'Step-up assertion is missing an expiration claim',
      statusCode: 401,
    });
  }

  const rawAuthTime = payload.auth_time;

  if (typeof rawAuthTime !== 'number' || !Number.isFinite(rawAuthTime) || !Number.isInteger(rawAuthTime)) {
    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'Step-up assertion is missing a valid auth_time claim',
      statusCode: 401,
    });
  }

  if (rawAuthTime > nowSeconds + STEP_UP_MAX_CLOCK_SKEW_SECONDS) {
    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'Step-up assertion auth_time is in the future',
      statusCode: 401,
    });
  }

  if (nowSeconds - rawAuthTime > STEP_UP_MAX_AGE_SECONDS) {
    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'Step-up authentication expired',
      statusCode: 401,
    });
  }

  return rawAuthTime;
};

type VerifyOidcJwtOptions = {
  token: string;
  nowSeconds: number;
  oidcVerificationKey?: Parameters<typeof jwtVerify>[1];
  expectedIssuer?: string;
  expectedAudience?: string;
};

const verifyOidcAssertionJwt = async ({
  token,
  nowSeconds,
  oidcVerificationKey,
  expectedIssuer,
  expectedAudience,
}: VerifyOidcJwtOptions): Promise<JWTPayload> => {
  const issuer = expectedIssuer ?? env('NEXT_PRIVATE_STEP_UP_OIDC_ISSUER') ?? undefined;
  const audience = expectedAudience ?? env('NEXT_PRIVATE_STEP_UP_OIDC_AUDIENCE') ?? undefined;

  if (!issuer || !audience) {
    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'OIDC step-up issuer and audience must be configured',
      statusCode: 401,
    });
  }

  const currentDate = new Date(nowSeconds * 1000);

  const verifyOptions = {
    currentDate,
    clockTolerance: STEP_UP_MAX_CLOCK_SKEW_SECONDS,
    issuer,
    audience,
  };

  if (oidcVerificationKey) {
    const isSymmetric = oidcVerificationKey instanceof Uint8Array;
    const { payload } = await jwtVerify(token, oidcVerificationKey, {
      ...verifyOptions,
      algorithms: isSymmetric ? ['HS256'] : ['RS256', 'ES256', 'PS256'],
    });
    return payload;
  }

  const jwksUrl = env('NEXT_PRIVATE_STEP_UP_OIDC_JWKS_URL');

  if (jwksUrl) {
    const jwks = getCachedRemoteJwks(jwksUrl);
    const { payload } = await jwtVerify(token, jwks, {
      ...verifyOptions,
      algorithms: ['RS256', 'ES256', 'PS256'],
    });
    return payload;
  }

  const publicKeyPem = env('NEXT_PRIVATE_STEP_UP_OIDC_PUBLIC_KEY_PEM');

  if (publicKeyPem) {
    const alg = env('NEXT_PRIVATE_STEP_UP_OIDC_ALG') || 'RS256';

    if (!ALLOWED_ASYMMETRIC_OIDC_ALGS.has(alg)) {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'Unsupported OIDC step-up signature algorithm',
        statusCode: 401,
      });
    }

    const key = await importSPKI(publicKeyPem, alg);
    const { payload } = await jwtVerify(token, key, {
      ...verifyOptions,
      algorithms: [alg],
    });
    return payload;
  }

  const hs256Secret = env('NEXT_PRIVATE_STEP_UP_OIDC_HS256_SECRET');

  if (hs256Secret) {
    const { payload } = await jwtVerify(token, new TextEncoder().encode(hs256Secret), {
      ...verifyOptions,
      algorithms: ['HS256'],
    });
    return payload;
  }

  throw new AppError(AppErrorCode.UNAUTHORIZED, {
    message: 'OIDC step-up verification key is not configured',
    statusCode: 401,
  });
};

export type VerifyStepUpAssertionOptions = {
  assertionInput: StepUpAssertionInput | undefined;
  expectedEmail: string;
  expectedEnvelopeId: string;
  expectedRecipientId: number;
  nowSeconds?: number;
  oidcVerificationKey?: Parameters<typeof jwtVerify>[1];
  receiptSigningKey?: Uint8Array;
  expectedIssuer?: string;
  expectedAudience?: string;
};

/**
 * Verifies a fresh (`<= 300s` `auth_time`) signed step-up assertion bound to the
 * signing recipient and returns a tamper-evident SHA-256 assertion hash suitable
 * for immutable audit logs and detached seal proofs.
 */
export const verifyStepUpAssertion = async ({
  assertionInput,
  expectedEmail,
  expectedEnvelopeId,
  expectedRecipientId,
  nowSeconds = Math.floor(Date.now() / 1000),
  oidcVerificationKey,
  receiptSigningKey,
  expectedIssuer,
  expectedAudience,
}: VerifyStepUpAssertionOptions): Promise<VerifiedStepUpAssertion> => {
  assertStepUpAuthCounselCleared();

  if (!assertionInput) {
    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'Fresh step-up authentication is required before signing',
      statusCode: 401,
    });
  }

  const normalizedExpectedEmail = expectedEmail.trim().toLowerCase();

  if (!normalizedExpectedEmail) {
    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'Recipient email is required for step-up authentication',
      statusCode: 401,
    });
  }

  const token = assertionInput.assertion.trim();

  let payload: JWTPayload;

  try {
    if (assertionInput.method === 'OIDC_JWT') {
      payload = await verifyOidcAssertionJwt({
        token,
        nowSeconds,
        oidcVerificationKey,
        expectedIssuer,
        expectedAudience,
      });

      const claimEmail = typeof payload.email === 'string' ? payload.email.trim().toLowerCase() : null;

      if (payload.email_verified !== true || !claimEmail || claimEmail !== normalizedExpectedEmail) {
        throw new AppError(AppErrorCode.UNAUTHORIZED, {
          message: 'Step-up assertion identity does not match verified recipient email',
          statusCode: 401,
        });
      }
    } else {
      const key = deriveStepUpReceiptKey(receiptSigningKey);
      const verified = await jwtVerify(token, key, {
        algorithms: ['HS256'],
        typ: STEP_UP_RECEIPT_TYP,
        currentDate: new Date(nowSeconds * 1000),
        clockTolerance: STEP_UP_MAX_CLOCK_SKEW_SECONDS,
      });

      payload = verified.payload;

      if (
        payload.method !== assertionInput.method ||
        payload.sub !== normalizedExpectedEmail ||
        payload.eid !== expectedEnvelopeId ||
        payload.rid !== expectedRecipientId
      ) {
        throw new AppError(AppErrorCode.UNAUTHORIZED, {
          message: 'Step-up assertion binding mismatch',
          statusCode: 401,
        });
      }
    }
  } catch (err) {
    if (err instanceof AppError) {
      throw err;
    }

    if (err instanceof Error && err.name === 'JWTExpired') {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'Step-up authentication expired',
        statusCode: 401,
      });
    }

    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'Invalid step-up authentication assertion',
      statusCode: 401,
    });
  }

  const authTime = extractAndValidateAuthTime(payload, nowSeconds);
  const assertionHash = createHash('sha256').update(token, 'utf8').digest('hex');

  return {
    stepUpMethod: assertionInput.method,
    assertionHash,
    authTime,
    verifiedAtIso: new Date(nowSeconds * 1000).toISOString(),
  };
};
