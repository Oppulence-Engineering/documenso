import crypto from 'node:crypto';
import {
  generateWebhookSecret,
  signWebhookRequest,
  verifyWebhookRequest,
} from '@documenso/lib/server-only/webhooks/v2/sign-webhook-request';
import { expect, test } from '@playwright/test';

test.describe('Drill 3 — Standard Webhooks V2 Tamper, Skew & Replay (F009)', () => {
  test('valid whsec_ signature passes, 1-byte mutation fails, >5m skew fails, and replay preserves webhook-id', () => {
    const secret = generateWebhookSecret();
    expect(secret.startsWith('whsec_')).toBe(true);

    const webhookId = `msg_${crypto.randomBytes(12).toString('hex')}`;
    const nowSeconds = Math.floor(Date.now() / 1000);
    const body = JSON.stringify({
      event: 'DOCUMENT_COMPLETED',
      createdAt: new Date(nowSeconds * 1000).toISOString(),
      payload: {
        envelopeId: 'envelope_drill_3',
        status: 'COMPLETED',
      },
    });

    const signedHeaders = signWebhookRequest({
      body,
      secret,
      id: webhookId,
      timestamp: nowSeconds,
    });

    expect(signedHeaders['webhook-id']).toBe(webhookId);
    expect(signedHeaders['webhook-signature']).toMatch(/^v1,/);
    expect('X-Documenso-Secret' in signedHeaders).toBe(false);

    // 1. Valid request succeeds.
    expect(
      verifyWebhookRequest({
        body,
        secret,
        headers: signedHeaders,
        nowSeconds,
      }),
    ).toEqual({
      valid: true,
      id: webhookId,
      timestamp: nowSeconds,
    });

    // 2. 1-byte body mutation fails.
    const tamperedBody = body.replace('COMPLETED', 'COMPLETeD');
    expect(
      verifyWebhookRequest({
        body: tamperedBody,
        secret,
        headers: signedHeaders,
        nowSeconds,
      }),
    ).toEqual({
      valid: false,
      reason: 'signature_mismatch',
    });

    // 3. Timestamp outside 5-minute replay tolerance fails.
    expect(
      verifyWebhookRequest({
        body,
        secret,
        headers: signedHeaders,
        nowSeconds: nowSeconds + 301,
      }),
    ).toEqual({
      valid: false,
      reason: 'timestamp_out_of_tolerance',
    });

    // 4. DLQ replay re-signs with a fresh timestamp while preserving the exact webhook-id.
    const replayNow = nowSeconds + 600;
    const replayedHeaders = signWebhookRequest({
      body,
      secret,
      id: webhookId,
      timestamp: replayNow,
    });

    expect(replayedHeaders['webhook-id']).toBe(webhookId);
    expect(
      verifyWebhookRequest({
        body,
        secret,
        headers: replayedHeaders,
        nowSeconds: replayNow,
      }),
    ).toEqual({
      valid: true,
      id: webhookId,
      timestamp: replayNow,
    });
  });
});
