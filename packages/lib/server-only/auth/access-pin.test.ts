import { describe, expect, it } from 'vitest';

import {
  createRecipientPinSessionCookieValue,
  hashAccessPin,
  RECIPIENT_PIN_SESSION_COOKIE_NAME,
  verifyAccessPin,
  verifyRecipientPinSessionCookie,
} from './access-pin';

const TEST_COOKIE_SECRET = 'test-pin-cookie-secret-32-bytes-minimum';

describe('Argon2id shared access-code PIN (F024 / #22)', () => {
  it('hashes PINs with Argon2id PHC format, verifies matches, rejects mismatches, and never exposes plaintext', () => {
    const pin = '849201';
    const hash1 = hashAccessPin(pin);
    const hash2 = hashAccessPin(pin);

    expect(hash1).toMatch(/^\$argon2id\$v=19\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$/);
    expect(hash1).not.toContain(pin);
    expect(hash1).not.toBe(hash2);

    expect(verifyAccessPin(pin, hash1)).toBe(true);
    expect(verifyAccessPin('000000', hash1)).toBe(false);
    expect(verifyAccessPin(pin, '$bcrypt$invalid')).toBe(false);
  }, 15_000);

  it('binds signed multi-grant PIN cookies strictly to (envelopeId, recipientId, pinHash) and rejects expired or rotated cookies', () => {
    const pinHash = hashAccessPin('4321');
    const pinHash2 = hashAccessPin('5678');
    const rotatedHash = hashAccessPin('9876');
    const now = 1_766_800_000;

    const cookieVal1 = createRecipientPinSessionCookieValue({
      envelopeId: 'env_pin_1',
      recipientId: 42,
      pinHash,
      nowSeconds: now,
      overrideSecret: TEST_COOKIE_SECRET,
    });
    const header1 = `${RECIPIENT_PIN_SESSION_COOKIE_NAME}=${cookieVal1}`;

    // Adding a second envelope preserves the first grant (multi-sign support).
    const cookieVal2 = createRecipientPinSessionCookieValue({
      envelopeId: 'env_pin_2',
      recipientId: 43,
      pinHash: pinHash2,
      nowSeconds: now,
      existingCookieHeader: header1,
      overrideSecret: TEST_COOKIE_SECRET,
    });
    const header = `${RECIPIENT_PIN_SESSION_COOKIE_NAME}=${cookieVal2}`;

    expect(
      verifyRecipientPinSessionCookie({
        cookieHeader: header,
        envelopeId: 'env_pin_1',
        recipientId: 42,
        pinHash,
        nowSeconds: now + 60,
        overrideSecret: TEST_COOKIE_SECRET,
      }),
    ).toBe(true);

    expect(
      verifyRecipientPinSessionCookie({
        cookieHeader: header,
        envelopeId: 'env_pin_2',
        recipientId: 43,
        pinHash: pinHash2,
        nowSeconds: now + 60,
        overrideSecret: TEST_COOKIE_SECRET,
      }),
    ).toBe(true);

    // Wrong envelope or wrong recipient must fail
    expect(
      verifyRecipientPinSessionCookie({
        cookieHeader: header,
        envelopeId: 'env_pin_other',
        recipientId: 42,
        pinHash,
        nowSeconds: now + 60,
        overrideSecret: TEST_COOKIE_SECRET,
      }),
    ).toBe(false);

    // Rotating the PIN invalidates existing cookies immediately
    expect(
      verifyRecipientPinSessionCookie({
        cookieHeader: header,
        envelopeId: 'env_pin_1',
        recipientId: 42,
        pinHash: rotatedHash,
        nowSeconds: now + 60,
        overrideSecret: TEST_COOKIE_SECRET,
      }),
    ).toBe(false);

    // Expired cookie fails
    expect(
      verifyRecipientPinSessionCookie({
        cookieHeader: header,
        envelopeId: 'env_pin_1',
        recipientId: 42,
        pinHash,
        nowSeconds: now + 3 * 3600,
        overrideSecret: TEST_COOKIE_SECRET,
      }),
    ).toBe(false);

    // Rotating recipientToken (reassignment) invalidates existing PIN session cookie
    const tokenBoundVal = createRecipientPinSessionCookieValue({
      envelopeId: 'env_pin_1',
      recipientId: 42,
      pinHash,
      recipientToken: 'tok_before_reassign',
      nowSeconds: now,
      overrideSecret: TEST_COOKIE_SECRET,
    });
    const tokenBoundHeader = `${RECIPIENT_PIN_SESSION_COOKIE_NAME}=${tokenBoundVal}`;

    expect(
      verifyRecipientPinSessionCookie({
        cookieHeader: tokenBoundHeader,
        envelopeId: 'env_pin_1',
        recipientId: 42,
        pinHash,
        recipientToken: 'tok_before_reassign',
        nowSeconds: now + 60,
        overrideSecret: TEST_COOKIE_SECRET,
      }),
    ).toBe(true);

    expect(
      verifyRecipientPinSessionCookie({
        cookieHeader: tokenBoundHeader,
        envelopeId: 'env_pin_1',
        recipientId: 42,
        pinHash,
        recipientToken: 'tok_after_reassign',
        nowSeconds: now + 60,
        overrideSecret: TEST_COOKIE_SECRET,
      }),
    ).toBe(false);
  }, 15_000);
});
