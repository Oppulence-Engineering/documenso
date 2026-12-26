import { describe, expect, it } from 'vitest';

import {
  createRecipientPinSessionCookieValue,
  hashAccessPin,
  RECIPIENT_PIN_SESSION_COOKIE_NAME,
  verifyAccessPin,
  verifyRecipientPinSessionCookie,
} from './access-pin';

describe('Argon2id shared access-code PIN (F024 / #22)', () => {
  it('hashes PINs with Argon2id PHC format, verifies matches, rejects mismatches, and never exposes plaintext', () => {
    const pin = '849201';
    const hash1 = hashAccessPin(pin);
    const hash2 = hashAccessPin(pin);

    expect(hash1).toMatch(/^\$argon2id\$v=19\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$/);
    expect(hash1).not.toContain(pin);
    expect(hash1).not.toBe(hash2); // unique random salt per hash

    expect(verifyAccessPin(pin, hash1)).toBe(true);
    expect(verifyAccessPin('000000', hash1)).toBe(false);
    expect(verifyAccessPin(pin, '$bcrypt$invalid')).toBe(false);
  });

  it('binds signed PIN session cookies strictly to (envelopeId, recipientId, pinHash) and rejects expired or rotated cookies', () => {
    const pinHash = hashAccessPin('4321');
    const rotatedHash = hashAccessPin('9876');
    const now = 1_766_800_000;

    const cookieVal = createRecipientPinSessionCookieValue({
      envelopeId: 'env_pin_1',
      recipientId: 42,
      pinHash,
      nowSeconds: now,
    });
    const header = `${RECIPIENT_PIN_SESSION_COOKIE_NAME}=${cookieVal}`;

    expect(
      verifyRecipientPinSessionCookie({
        cookieHeader: header,
        envelopeId: 'env_pin_1',
        recipientId: 42,
        pinHash,
        nowSeconds: now + 60,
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
      }),
    ).toBe(false);
  });
});
