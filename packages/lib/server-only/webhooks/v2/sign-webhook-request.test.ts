import { describe, expect, it } from 'vitest';

import {
  generateWebhookSecret,
  isValidWebhookV2Secret,
  signWebhookRequest,
  verifyWebhookRequest,
} from './sign-webhook-request';

describe('isValidWebhookV2Secret', () => {
  it('accepts canonical base64 secrets >= 16 bytes and rejects malformed or short secrets', () => {
    expect(isValidWebhookV2Secret('whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw')).toBe(true);
    expect(isValidWebhookV2Secret(generateWebhookSecret())).toBe(true);
    // 25 chars (length % 4 === 1) is invalid RFC 4648 base64
    expect(isValidWebhookV2Secret('whsec_AAAAAAAAAAAAAAAAAAAAAAAA=')).toBe(false);
    // Too short (< 16 decoded bytes)
    expect(isValidWebhookV2Secret('whsec_c2hvcnQ=')).toBe(false);
    expect(isValidWebhookV2Secret('whsec_not!valid!base64')).toBe(false);
    expect(isValidWebhookV2Secret('plain-v1-secret')).toBe(false);
  });
});

describe('signWebhookRequest', () => {
  // The reference vector from the Standard Webhooks libraries.
  const vector = {
    secret: 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw',
    id: 'msg_p5jXN8AQM9LWM0D4loKWxJek',
    timestamp: 1614265330,
    body: '{"test": 2432232314}',
  };

  it('produces the signature that Standard Webhooks libraries expect', () => {
    expect(signWebhookRequest(vector)).toEqual({
      'webhook-id': 'msg_p5jXN8AQM9LWM0D4loKWxJek',
      'webhook-timestamp': '1614265330',
      'webhook-signature': 'v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=',
    });
  });

  it('signs the ID, the timestamp and the body', () => {
    const { 'webhook-signature': signature } = signWebhookRequest(vector);

    const changed = [
      { ...vector, id: 'msg_other' },
      { ...vector, timestamp: vector.timestamp + 1 },
      { ...vector, body: '{"test": 2432232315}' },
      { ...vector, secret: generateWebhookSecret() },
    ];

    for (const options of changed) {
      expect(signWebhookRequest(options)['webhook-signature']).not.toBe(signature);
    }
  });

  it('refuses a secret that is not a version 2 signing secret', () => {
    expect(() => signWebhookRequest({ ...vector, secret: 'my-v1-secret' })).toThrow();
  });
});

describe('verifyWebhookRequest', () => {
  const secret = 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw';
  const id = 'msg_p5jXN8AQM9LWM0D4loKWxJek';
  const timestamp = 1700000000;
  const body = '{"event":"DOCUMENT_COMPLETED","id":"env_123"}';

  it('accepts a valid Standard Webhooks V2 request within the 5-minute window', () => {
    const headers = signWebhookRequest({ secret, id, timestamp, body });

    expect(
      verifyWebhookRequest({
        secret,
        headers,
        body,
        nowSeconds: timestamp + 60,
      }),
    ).toEqual({
      valid: true,
      id,
      timestamp,
    });
  });

  it('rejects a 1-byte body mutation', () => {
    const headers = signWebhookRequest({ secret, id, timestamp, body });
    const mutatedBody = '{"event":"DOCUMENT_COMPLETED","id":"env_124"}';

    expect(
      verifyWebhookRequest({
        secret,
        headers,
        body: mutatedBody,
        nowSeconds: timestamp,
      }),
    ).toEqual({
      valid: false,
      reason: 'signature_mismatch',
    });
  });

  it('rejects timestamps older than 5 minutes (replay window)', () => {
    const headers = signWebhookRequest({ secret, id, timestamp, body });

    expect(
      verifyWebhookRequest({
        secret,
        headers,
        body,
        nowSeconds: timestamp + 301,
      }),
    ).toEqual({
      valid: false,
      reason: 'timestamp_out_of_tolerance',
    });
  });

  it('supports space-delimited multi-signature secret rotation', () => {
    const rotated = signWebhookRequest({ secret, id, timestamp, body });
    const headers = {
      ...rotated,
      'webhook-signature': `v1,invalidSignatureBase64Placeholder= ${rotated['webhook-signature']}`,
    };

    expect(
      verifyWebhookRequest({
        secret,
        headers,
        body,
        nowSeconds: timestamp,
      }),
    ).toMatchObject({ valid: true });
  });
});
