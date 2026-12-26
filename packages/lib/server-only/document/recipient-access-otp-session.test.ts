import { describe, expect, it } from 'vitest';

import {
  buildRecipientOtpSetCookieHeader,
  createRecipientOtpSessionCookieValue,
  RECIPIENT_OTP_SESSION_COOKIE_NAME,
  verifyRecipientOtpSessionCookie,
} from './recipient-access-otp-session';

describe('recipient-access-otp-session', () => {
  const secret = 'test-encryption-key-for-otp-session';

  it('verifies a valid cookie strictly scoped to (envelopeId, recipientId)', () => {
    const now = 1_700_000_000_000;
    const value = createRecipientOtpSessionCookieValue({
      envelopeId: 'env_123',
      recipientId: 42,
      nowMs: now,
      secret,
    });

    const cookieHeader = `${RECIPIENT_OTP_SESSION_COOKIE_NAME}=${encodeURIComponent(value)}`;

    expect(
      verifyRecipientOtpSessionCookie({
        cookieHeader,
        envelopeId: 'env_123',
        recipientId: 42,
        nowMs: now + 60_000,
        secret,
      }),
    ).toBe(true);

    // Must fail for different recipient or different envelope.
    expect(
      verifyRecipientOtpSessionCookie({
        cookieHeader,
        envelopeId: 'env_123',
        recipientId: 43,
        nowMs: now + 60_000,
        secret,
      }),
    ).toBe(false);

    expect(
      verifyRecipientOtpSessionCookie({
        cookieHeader,
        envelopeId: 'env_999',
        recipientId: 42,
        nowMs: now + 60_000,
        secret,
      }),
    ).toBe(false);
  });

  it('rejects expired and tampered cookies', () => {
    const now = 1_700_000_000_000;
    const value = createRecipientOtpSessionCookieValue({
      envelopeId: 'env_123',
      recipientId: 42,
      ttlMs: 10 * 60 * 1000,
      nowMs: now,
      secret,
    });

    expect(
      verifyRecipientOtpSessionCookie({
        cookieHeader: `${RECIPIENT_OTP_SESSION_COOKIE_NAME}=${encodeURIComponent(value)}`,
        envelopeId: 'env_123',
        recipientId: 42,
        nowMs: now + 11 * 60 * 1000,
        secret,
      }),
    ).toBe(false);

    const tampered = `${value.slice(0, -2)}AA`;

    expect(
      verifyRecipientOtpSessionCookie({
        cookieHeader: `${RECIPIENT_OTP_SESSION_COOKIE_NAME}=${encodeURIComponent(tampered)}`,
        envelopeId: 'env_123',
        recipientId: 42,
        nowMs: now + 1000,
        secret,
      }),
    ).toBe(false);
  });

  it('preserves prior valid envelope grants when minting a new grant for multisign', () => {
    const now = 1_700_000_000_000;
    const firstValue = createRecipientOtpSessionCookieValue({
      envelopeId: 'env_1',
      recipientId: 10,
      nowMs: now,
      secret,
    });
    const firstHeader = `${RECIPIENT_OTP_SESSION_COOKIE_NAME}=${encodeURIComponent(firstValue)}`;

    const mergedValue = createRecipientOtpSessionCookieValue({
      envelopeId: 'env_2',
      recipientId: 20,
      nowMs: now + 5_000,
      secret,
      existingCookieHeader: firstHeader,
    });
    const mergedHeader = `${RECIPIENT_OTP_SESSION_COOKIE_NAME}=${encodeURIComponent(mergedValue)}`;

    expect(
      verifyRecipientOtpSessionCookie({
        cookieHeader: mergedHeader,
        envelopeId: 'env_1',
        recipientId: 10,
        nowMs: now + 10_000,
        secret,
      }),
    ).toBe(true);

    expect(
      verifyRecipientOtpSessionCookie({
        cookieHeader: mergedHeader,
        envelopeId: 'env_2',
        recipientId: 20,
        nowMs: now + 10_000,
        secret,
      }),
    ).toBe(true);

    expect(
      verifyRecipientOtpSessionCookie({
        cookieHeader: mergedHeader,
        envelopeId: 'env_3',
        recipientId: 30,
        nowMs: now + 10_000,
        secret,
      }),
    ).toBe(false);
  });

  it('invalidates OTP session cookie when recipientToken rotates on reassignment', () => {
    const now = 1_700_000_000_000;
    const value = createRecipientOtpSessionCookieValue({
      envelopeId: 'env_reassign',
      recipientId: 55,
      recipientToken: 'tok_original_signer',
      nowMs: now,
      secret,
    });
    const cookieHeader = `${RECIPIENT_OTP_SESSION_COOKIE_NAME}=${encodeURIComponent(value)}`;

    expect(
      verifyRecipientOtpSessionCookie({
        cookieHeader,
        envelopeId: 'env_reassign',
        recipientId: 55,
        recipientToken: 'tok_original_signer',
        nowMs: now + 1000,
        secret,
      }),
    ).toBe(true);

    expect(
      verifyRecipientOtpSessionCookie({
        cookieHeader,
        envelopeId: 'env_reassign',
        recipientId: 55,
        recipientToken: 'tok_rotated_signer',
        nowMs: now + 1000,
        secret,
      }),
    ).toBe(false);
  });

  it('formats HttpOnly Set-Cookie header with Secure + SameSite=None in HTTPS', () => {
    const header = buildRecipientOtpSetCookieHeader('abc.def', { isSecure: true, ttlSeconds: 600 });
    expect(header).toContain('HttpOnly');
    expect(header).toContain('Secure');
    expect(header).toContain('SameSite=None');
    expect(header).toContain('Max-Age=600');
  });
});
