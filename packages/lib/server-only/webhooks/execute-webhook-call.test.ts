import { describe, expect, it } from 'vitest';

import { WEBHOOK_VERSION } from '../../types/webhook-v2';
import { buildWebhookRequestHeaders } from './execute-webhook-call';
import { generateWebhookSecret, verifyWebhookRequest } from './v2/sign-webhook-request';

describe('buildWebhookRequestHeaders', () => {
  it('emits Standard Webhooks V2 headers with zero plaintext secret header for V2 webhooks', () => {
    const secret = generateWebhookSecret();
    const body = JSON.stringify({ event: 'DOCUMENT_COMPLETED', payload: { id: 1 } });
    const eventId = 'msg_stable_replay_id_123';
    const timestamp = 1700000000;

    const { headers, eventId: returnedId } = buildWebhookRequestHeaders({
      version: WEBHOOK_VERSION.V2,
      secret,
      body,
      eventId,
      timestamp,
    });

    expect(returnedId).toBe(eventId);
    expect(headers['X-Documenso-Secret']).toBeUndefined();
    expect(headers['x-documenso-secret']).toBeUndefined();
    expect(headers['webhook-id']).toBe(eventId);
    expect(headers['webhook-timestamp']).toBe(String(timestamp));
    expect(headers['webhook-signature']).toMatch(/^v1,/);
    expect(JSON.stringify(headers)).not.toContain(secret);

    expect(
      verifyWebhookRequest({
        secret,
        headers,
        body,
        nowSeconds: timestamp,
      }),
    ).toEqual({
      valid: true,
      id: eventId,
      timestamp,
    });
  });

  it('auto-promotes whsec_ secrets to V2 signing even when version defaults to V1', () => {
    const secret = generateWebhookSecret();
    const body = '{"ok":true}';

    const { headers } = buildWebhookRequestHeaders({
      secret,
      body,
      eventId: 'msg_auto_v2',
      timestamp: 1700000000,
    });

    expect(headers['X-Documenso-Secret']).toBeUndefined();
    expect(headers['webhook-signature']).toMatch(/^v1,/);
  });

  it('preserves legacy X-Documenso-Secret only for V1 non-whsec secrets', () => {
    const { headers } = buildWebhookRequestHeaders({
      version: WEBHOOK_VERSION.V1,
      secret: 'legacy-plain-secret',
      body: '{"ok":true}',
    });

    expect(headers['X-Documenso-Secret']).toBe('legacy-plain-secret');
    expect(headers['webhook-signature']).toBeUndefined();
  });
});
