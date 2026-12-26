import { describe, expect, it } from 'vitest';

import {
  isWebhookV2ReplayableEventType,
  WEBHOOK_V2_EVENT_TYPE,
  WEBHOOK_V2_REDACTED_FIELDS,
} from '../../../types/webhook-v2';
import {
  buildDeliveryDispatchPayload,
  shouldDispatchViaEmail,
  shouldDispatchViaWebhook,
  ZDistributionChannelsSchema,
} from './dispatch-multi-channel-delivery';

describe('multi-channel delivery.dispatch webhook hook', () => {
  it('defaults to email delivery when channels are omitted and supports webhook_dispatch-only mode', () => {
    expect(shouldDispatchViaEmail(undefined)).toBe(true);
    expect(shouldDispatchViaEmail([])).toBe(true);
    expect(shouldDispatchViaWebhook(undefined)).toBe(false);

    expect(shouldDispatchViaEmail(['webhook_dispatch'])).toBe(false);
    expect(shouldDispatchViaWebhook(['webhook_dispatch'])).toBe(true);

    expect(ZDistributionChannelsSchema.parse(['email', 'webhook_dispatch', 'email'])).toEqual([
      'email',
      'webhook_dispatch',
    ]);
  });

  it('builds a clean delivery.dispatch payload and enforces credential redaction & non-replayability', () => {
    const payload = buildDeliveryDispatchPayload({
      envelope: {
        id: 'env_123',
        externalId: 'deal_456',
        title: 'Enterprise MSA',
        metadata: {
          accountId: 'acct_1',
        },
      },
      recipient: {
        id: 42,
        email: 'cfo@acme.com',
        name: 'Pat CFO',
        role: 'SIGNER',
        token: 'tok_secret_xyz',
        expiresAt: new Date('2026-12-31T23:59:59.000Z'),
      },
      deliveryKind: 'INVITE',
      signingBaseUrl: 'https://sign.example.com/',
      locale: 'en',
    });

    expect(payload.signingUrl).toBe('https://sign.example.com/sign/tok_secret_xyz');
    expect(payload.token).toBe('tok_secret_xyz');
    expect(payload.deliveryKind).toBe('INVITE');
    expect(payload.metadata).toEqual({ accountId: 'acct_1' });

    expect(WEBHOOK_V2_REDACTED_FIELDS[WEBHOOK_V2_EVENT_TYPE.DELIVERY_DISPATCH]).toEqual(['signingUrl', 'token']);
    expect(isWebhookV2ReplayableEventType(WEBHOOK_V2_EVENT_TYPE.DELIVERY_DISPATCH)).toBe(false);
  });
});
