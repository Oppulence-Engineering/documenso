import { generateKeyPair, SignJWT } from 'jose';
import { afterEach, describe, expect, it } from 'vitest';

import { issueStepUpAssertionReceipt, STEP_UP_MAX_AGE_SECONDS, verifyStepUpAssertion } from './step-up-assertion';

const RECEIPT_KEY = new Uint8Array(32).fill(7);

describe('step-up authentication assertion gate (F021 / #21)', () => {
  const originalFlag = process.env.NEXT_PRIVATE_STEP_UP_AUTH_COUNSEL_CLEARED;

  afterEach(() => {
    if (originalFlag === undefined) {
      delete process.env.NEXT_PRIVATE_STEP_UP_AUTH_COUNSEL_CLEARED;
    } else {
      process.env.NEXT_PRIVATE_STEP_UP_AUTH_COUNSEL_CLEARED = originalFlag;
    }
  });

  it('fails closed with 403 on both receipt issuance and verification when counsel clearance env flag is not enabled', async () => {
    delete process.env.NEXT_PRIVATE_STEP_UP_AUTH_COUNSEL_CLEARED;

    const now = 1_766_800_000;

    await expect(
      issueStepUpAssertionReceipt({
        email: 'signer@example.com',
        envelopeId: 'env_1',
        recipientId: 10,
        method: 'WEBAUTHN_PASSKEY',
        authTimeSeconds: now - 10,
        signingKey: RECEIPT_KEY,
      }),
    ).rejects.toMatchObject({ statusCode: 403 });

    process.env.NEXT_PRIVATE_STEP_UP_AUTH_COUNSEL_CLEARED = 'true';
    const receipt = await issueStepUpAssertionReceipt({
      email: 'signer@example.com',
      envelopeId: 'env_1',
      recipientId: 10,
      method: 'WEBAUTHN_PASSKEY',
      authTimeSeconds: now - 10,
      signingKey: RECEIPT_KEY,
    });
    delete process.env.NEXT_PRIVATE_STEP_UP_AUTH_COUNSEL_CLEARED;

    await expect(
      verifyStepUpAssertion({
        assertionInput: { method: 'WEBAUTHN_PASSKEY', assertion: receipt },
        expectedEmail: 'signer@example.com',
        expectedEnvelopeId: 'env_1',
        expectedRecipientId: 10,
        nowSeconds: now,
        receiptSigningKey: RECEIPT_KEY,
      }),
    ).rejects.toMatchObject({ statusCode: 403 });
  });

  it('rejects stale OIDC assertion (> 300s old), missing exp, unverified email, and empty expectedEmail with 401', async () => {
    process.env.NEXT_PRIVATE_STEP_UP_AUTH_COUNSEL_CLEARED = 'true';

    const { publicKey, privateKey } = await generateKeyPair('ES256');
    const now = 1_766_800_000;

    const staleJwt = await new SignJWT({
      email: 'signer@example.com',
      email_verified: true,
      auth_time: now - (STEP_UP_MAX_AGE_SECONDS + 1),
    })
      .setProtectedHeader({ alg: 'ES256' })
      .setIssuer('https://idp.example.com')
      .setAudience('documenso-signing')
      .setIssuedAt(now - 301)
      .setExpirationTime(now + 3600)
      .sign(privateKey);

    await expect(
      verifyStepUpAssertion({
        assertionInput: { method: 'OIDC_JWT', assertion: staleJwt },
        expectedEmail: 'signer@example.com',
        expectedEnvelopeId: 'env_1',
        expectedRecipientId: 10,
        nowSeconds: now,
        oidcVerificationKey: () => publicKey,
        expectedIssuer: 'https://idp.example.com',
        expectedAudience: 'documenso-signing',
      }),
    ).rejects.toMatchObject({
      statusCode: 401,
      message: 'Step-up authentication expired',
    });

    // Unverified email claim must be rejected even if fresh.
    const unverifiedEmailJwt = await new SignJWT({
      email: 'signer@example.com',
      email_verified: false,
      auth_time: now - 10,
    })
      .setProtectedHeader({ alg: 'ES256' })
      .setIssuer('https://idp.example.com')
      .setAudience('documenso-signing')
      .setIssuedAt(now - 10)
      .setExpirationTime(now + 600)
      .sign(privateKey);

    await expect(
      verifyStepUpAssertion({
        assertionInput: { method: 'OIDC_JWT', assertion: unverifiedEmailJwt },
        expectedEmail: 'signer@example.com',
        expectedEnvelopeId: 'env_1',
        expectedRecipientId: 10,
        nowSeconds: now,
        oidcVerificationKey: () => publicKey,
        expectedIssuer: 'https://idp.example.com',
        expectedAudience: 'documenso-signing',
      }),
    ).rejects.toMatchObject({ statusCode: 401 });

    // Missing exp claim must fail closed.
    const noExpJwt = await new SignJWT({
      email: 'signer@example.com',
      email_verified: true,
      auth_time: now - 10,
    })
      .setProtectedHeader({ alg: 'ES256' })
      .setIssuer('https://idp.example.com')
      .setAudience('documenso-signing')
      .setIssuedAt(now - 10)
      .sign(privateKey);

    await expect(
      verifyStepUpAssertion({
        assertionInput: { method: 'OIDC_JWT', assertion: noExpJwt },
        expectedEmail: 'signer@example.com',
        expectedEnvelopeId: 'env_1',
        expectedRecipientId: 10,
        nowSeconds: now,
        oidcVerificationKey: () => publicKey,
        expectedIssuer: 'https://idp.example.com',
        expectedAudience: 'documenso-signing',
      }),
    ).rejects.toMatchObject({ statusCode: 401 });
  });

  it('accepts fresh <= 300s OIDC & Passkey assertions, returns SHA-256 assertionHash, and blocks identity mismatch', async () => {
    process.env.NEXT_PRIVATE_STEP_UP_AUTH_COUNSEL_CLEARED = 'true';

    const { publicKey, privateKey } = await generateKeyPair('ES256');
    const now = 1_766_800_000;

    const freshJwt = await new SignJWT({
      email: 'Signer@Example.com',
      email_verified: true,
      auth_time: now - 45,
    })
      .setProtectedHeader({ alg: 'ES256' })
      .setIssuer('https://idp.example.com')
      .setAudience('documenso-signing')
      .setIssuedAt(now - 45)
      .setExpirationTime(now + 600)
      .sign(privateKey);

    const verified = await verifyStepUpAssertion({
      assertionInput: { method: 'OIDC_JWT', assertion: freshJwt },
      expectedEmail: 'signer@example.com',
      expectedEnvelopeId: 'env_1',
      expectedRecipientId: 10,
      nowSeconds: now,
      oidcVerificationKey: () => publicKey,
      expectedIssuer: 'https://idp.example.com',
      expectedAudience: 'documenso-signing',
    });

    expect(verified.stepUpMethod).toBe('OIDC_JWT');
    expect(verified.authTime).toBe(now - 45);
    expect(verified.assertionHash).toMatch(/^[a-f0-9]{64}$/);

    // Replaying the valid OIDC JWT for another recipient must fail with 401.
    await expect(
      verifyStepUpAssertion({
        assertionInput: { method: 'OIDC_JWT', assertion: freshJwt },
        expectedEmail: 'victim@example.com',
        expectedEnvelopeId: 'env_1',
        expectedRecipientId: 11,
        nowSeconds: now,
        oidcVerificationKey: () => publicKey,
        expectedIssuer: 'https://idp.example.com',
        expectedAudience: 'documenso-signing',
      }),
    ).rejects.toMatchObject({ statusCode: 401 });

    // Empty expectedEmail must fail closed.
    await expect(
      verifyStepUpAssertion({
        assertionInput: { method: 'OIDC_JWT', assertion: freshJwt },
        expectedEmail: '   ',
        expectedEnvelopeId: 'env_1',
        expectedRecipientId: 10,
        nowSeconds: now,
        oidcVerificationKey: () => publicKey,
        expectedIssuer: 'https://idp.example.com',
        expectedAudience: 'documenso-signing',
      }),
    ).rejects.toMatchObject({ statusCode: 401 });

    // Fresh Passkey receipt bound to (email, envelopeId, recipientId) succeeds and rejects cross-envelope replay.
    const passkeyReceipt = await issueStepUpAssertionReceipt({
      email: 'signer@example.com',
      envelopeId: 'env_1',
      recipientId: 10,
      method: 'WEBAUTHN_PASSKEY',
      authTimeSeconds: now - 12,
      signingKey: RECEIPT_KEY,
    });

    const verifiedPasskey = await verifyStepUpAssertion({
      assertionInput: { method: 'WEBAUTHN_PASSKEY', assertion: passkeyReceipt },
      expectedEmail: 'signer@example.com',
      expectedEnvelopeId: 'env_1',
      expectedRecipientId: 10,
      nowSeconds: now,
      receiptSigningKey: RECEIPT_KEY,
    });
    expect(verifiedPasskey.stepUpMethod).toBe('WEBAUTHN_PASSKEY');
    expect(verifiedPasskey.assertionHash).toMatch(/^[a-f0-9]{64}$/);

    await expect(
      verifyStepUpAssertion({
        assertionInput: { method: 'WEBAUTHN_PASSKEY', assertion: passkeyReceipt },
        expectedEmail: 'signer@example.com',
        expectedEnvelopeId: 'env_other',
        expectedRecipientId: 10,
        nowSeconds: now,
        receiptSigningKey: RECEIPT_KEY,
      }),
    ).rejects.toMatchObject({ statusCode: 401 });
  });
});
