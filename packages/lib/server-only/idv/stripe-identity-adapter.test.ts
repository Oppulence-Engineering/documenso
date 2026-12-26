import { createHmac } from 'node:crypto';
import { IdvVerificationStatus } from '@prisma/client';
import { describe, expect, it } from 'vitest';

import { isRecipientIdvSatisfied } from './identity-verification-provider';
import { parseStripeIdvWebhookEvent, verifyStripeWebhookSignature } from './stripe-identity-adapter';

describe('Stripe Identity biometric IDV adapter (F022 / #22)', () => {
  it('verifies valid Stripe-Signature headers and rejects tampered or stale (>300s) signatures', () => {
    const secret = 'whsec_test_stripe_identity_secret_12345';
    const now = 1_766_800_000;
    const rawBody = JSON.stringify({
      type: 'identity.verification_session.verified',
      created: now - 5,
      data: {
        object: {
          id: 'vs_1QTestSession123',
          status: 'verified',
        },
      },
    });

    const sig = createHmac('sha256', secret).update(`${now}.${rawBody}`, 'utf8').digest('hex');

    expect(
      verifyStripeWebhookSignature({
        rawBody,
        signatureHeader: `t=${now},v1=${sig}`,
        webhookSecret: secret,
        nowSeconds: now + 30,
      }),
    ).toBe(true);

    // Tampered body fails
    expect(
      verifyStripeWebhookSignature({
        rawBody: `${rawBody} `,
        signatureHeader: `t=${now},v1=${sig}`,
        webhookSecret: secret,
        nowSeconds: now + 30,
      }),
    ).toBe(false);

    // Stale >300s replay fails
    expect(
      verifyStripeWebhookSignature({
        rawBody,
        signatureHeader: `t=${now - 400},v1=${createHmac('sha256', secret)
          .update(`${now - 400}.${rawBody}`, 'utf8')
          .digest('hex')}`,
        webhookSecret: secret,
        nowSeconds: now,
      }),
    ).toBe(false);
  });

  it('maps verified and failed webhook events storing only session ref & status (zero raw ID images) and rejects mismatched object.status', () => {
    const verifiedEvent = parseStripeIdvWebhookEvent(
      JSON.stringify({
        id: 'evt_verified_1',
        type: 'identity.verification_session.verified',
        created: 1_766_800_000,
        data: {
          object: {
            id: 'vs_verified_1',
            status: 'verified',
            metadata: {
              envelopeId: 'env_1',
              recipientId: '42',
            },
            last_verification_report: { document: { files: ['file_should_not_be_extracted'] } },
          },
        },
      }),
    );

    expect(verifiedEvent).toEqual({
      eventId: 'evt_verified_1',
      provider: 'stripe_identity',
      sessionId: 'vs_verified_1',
      status: IdvVerificationStatus.VERIFIED,
      verifiedAt: new Date(1_766_800_000 * 1000),
      metadata: {
        envelopeId: 'env_1',
        recipientId: 42,
      },
    });

    // Verified event type with non-verified object.status must fail closed.
    expect(
      parseStripeIdvWebhookEvent(
        JSON.stringify({
          id: 'evt_spoofed_1',
          type: 'identity.verification_session.verified',
          data: {
            object: {
              id: 'vs_spoofed_1',
              status: 'requires_input',
            },
          },
        }),
      ),
    ).toBeNull();

    const failedEvent = parseStripeIdvWebhookEvent(
      JSON.stringify({
        id: 'evt_failed_1',
        type: 'identity.verification_session.canceled',
        data: {
          object: {
            id: 'vs_failed_1',
            status: 'canceled',
          },
        },
      }),
    );

    expect(failedEvent).toEqual({
      eventId: 'evt_failed_1',
      provider: 'stripe_identity',
      sessionId: 'vs_failed_1',
      status: IdvVerificationStatus.FAILED,
      verifiedAt: null,
      metadata: undefined,
    });

    expect(
      isRecipientIdvSatisfied({
        envelopeRequireIdv: true,
        recipientRequireIdv: false,
        idvStatus: IdvVerificationStatus.PENDING,
      }),
    ).toBe(false);

    expect(
      isRecipientIdvSatisfied({
        envelopeRequireIdv: true,
        recipientRequireIdv: false,
        idvStatus: IdvVerificationStatus.VERIFIED,
      }),
    ).toBe(true);
  });
});
