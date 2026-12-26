import { createSign, generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';

import { WEBHOOK_V2_EVENT_TYPE } from '../../types/webhook-v2';
import { generateWebhookSecret, signWebhookRequest, verifyWebhookRequest } from '../webhooks/v2/sign-webhook-request';
import {
  buildSnsCanonicalStringToSign,
  handleSesSnsWebhook,
  isValidAwsSnsUrl,
  parseSesBounceNotification,
  type SnsEnvelope,
  verifySnsMessageSignature,
} from './ses-sns-bounce';

const { privateKey, publicKey } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
});

const PUBLIC_KEY_PEM = publicKey
  .export({
    type: 'spki',
    format: 'pem',
  })
  .toString();

const signSnsEnvelope = (envelope: Omit<SnsEnvelope, 'Signature'>): SnsEnvelope => {
  const canonical = buildSnsCanonicalStringToSign({
    ...envelope,
    Signature: '',
  });
  const signer = createSign(envelope.SignatureVersion === '2' ? 'RSA-SHA256' : 'RSA-SHA1');
  signer.update(canonical, 'utf8');
  signer.end();

  return {
    ...envelope,
    Signature: signer.sign(privateKey, 'base64'),
  };
};

describe('AWS SES SNS bounce webhook ingestion', () => {
  it('validates official AWS SNS SigningCertURL and rejects forged or SSRF URLs', () => {
    expect(isValidAwsSnsUrl('https://sns.us-east-1.amazonaws.com/SimpleNotificationService-123456.pem', true)).toBe(
      true,
    );
    expect(isValidAwsSnsUrl('http://sns.us-east-1.amazonaws.com/SimpleNotificationService-123456.pem', true)).toBe(
      false,
    );
    expect(isValidAwsSnsUrl('https://sns.us-east-1.amazonaws.com.evil.example/cert.pem', true)).toBe(false);
    expect(isValidAwsSnsUrl('https://sns.s3.amazonaws.com/SimpleNotificationService-123456.pem', true)).toBe(false);
    expect(isValidAwsSnsUrl('https://169.254.169.254/latest/meta-data/cert.pem', true)).toBe(false);
    expect(isValidAwsSnsUrl('https://sns.us-east-1.amazonaws.com/cert.txt', true)).toBe(false);
    expect(
      isValidAwsSnsUrl(
        'https://sns.eu-west-1.amazonaws.com/SimpleNotificationService-123456.pem',
        true,
        'sns.us-east-1.amazonaws.com',
      ),
    ).toBe(false);
  });

  it('verifies a signed SNS hard-bounce payload and emits a Standard Webhooks V2 signed envelope.email_bounced event', async () => {
    const sesBounceMessage = JSON.stringify({
      notificationType: 'Bounce',
      mail: {
        timestamp: '2026-12-26T10:00:00.000Z',
        messageId: 'ses-msg-bounce-1',
        headers: [
          {
            name: 'X-Documenso-Envelope-Id',
            value: 'envelope_hardbounce_1',
          },
          {
            name: 'X-Documenso-Team-Id',
            value: '99',
          },
        ],
      },
      bounce: {
        bounceType: 'Permanent',
        bounceSubType: 'General',
        feedbackId: 'feedback-hard-001',
        timestamp: '2026-12-26T10:00:05.000Z',
        bouncedRecipients: [
          {
            emailAddress: 'nonexistent@invalid.example',
            action: 'failed',
            status: '5.1.1',
            diagnosticCode: 'smtp; 550 5.1.1 user unknown',
          },
        ],
      },
    });

    const signedEnvelope = signSnsEnvelope({
      Type: 'Notification',
      MessageId: 'sns-msg-001',
      TopicArn: 'arn:aws:sns:us-east-1:123456789012:documenso-ses-bounces',
      Subject: 'Amazon SES Email Event Notification',
      Message: sesBounceMessage,
      Timestamp: '2026-12-26T10:00:06.000Z',
      SignatureVersion: '2',
      SigningCertURL: 'https://sns.us-east-1.amazonaws.com/SimpleNotificationService-test.pem',
    });

    expect(verifySnsMessageSignature(signedEnvelope, PUBLIC_KEY_PEM)).toBe(true);

    const receiverSecret = generateWebhookSecret();
    const emittedDeliveries: Array<{
      headers: Record<string, string>;
      body: string;
    }> = [];

    const testNowMs = Date.parse('2026-12-26T10:00:10.000Z');
    const seenMessageIds = new Set<string>();
    const dedupMessageId = async (messageId: string) => {
      if (seenMessageIds.has(messageId)) {
        return false;
      }
      seenMessageIds.add(messageId);
      return true;
    };

    const result = await handleSesSnsWebhook(JSON.stringify(signedEnvelope), {
      allowedTopicArns: ['arn:aws:sns:us-east-1:123456789012:documenso-ses-bounces'],
      nowMs: testNowMs,
      dedupMessageId,
      fetchCertificate: async () => PUBLIC_KEY_PEM,
      findReceivers: async (teamId) => {
        expect(teamId).toBe(99);
        return {
          organisationId: 'org_acme',
          receivers: [
            {
              id: 'wh_bounce_1',
              webhookUrl: 'https://hooks.acme.example/documenso',
              secret: receiverSecret,
            },
          ],
        };
      },
      sendBounceEvent: async ({ webhook, data }) => {
        const eventId = 'evt_bounce_test_1';
        const nowSeconds = Math.floor(Date.now() / 1000);
        const body = JSON.stringify({
          id: eventId,
          type: WEBHOOK_V2_EVENT_TYPE.ENVELOPE_EMAIL_BOUNCED,
          timestamp: data.timestamp,
          data,
        });
        const headers = signWebhookRequest({
          secret: webhook.secret ?? '',
          id: eventId,
          timestamp: nowSeconds,
          body,
        });

        emittedDeliveries.push({
          headers,
          body,
        });

        return {
          eventId,
          success: true,
          responseCode: 200,
        };
      },
    });

    expect(result).toEqual({
      ok: true,
      action: 'dispatched',
      dispatchedCount: 1,
      failedCount: 0,
    });
    expect(emittedDeliveries).toHaveLength(1);

    const verification = verifyWebhookRequest({
      secret: receiverSecret,
      headers: emittedDeliveries[0].headers,
      body: emittedDeliveries[0].body,
    });
    expect(verification.valid).toBe(true);

    const parsedBody = JSON.parse(emittedDeliveries[0].body);
    expect(parsedBody.type).toBe('envelope.email_bounced');
    expect(parsedBody.data).toEqual({
      envelopeId: 'envelope_hardbounce_1',
      teamId: 99,
      organisationId: 'org_acme',
      recipientEmail: 'nonexistent@invalid.example',
      bounceType: 'Permanent',
      bounceSubType: 'General',
      diagnosticCode: 'smtp; 550 5.1.1 user unknown',
      notificationType: 'Bounce',
      feedbackId: 'feedback-hard-001',
      timestamp: '2026-12-26T10:00:05.000Z',
    });
    const replayResult = await handleSesSnsWebhook(JSON.stringify(signedEnvelope), {
      allowedTopicArns: ['arn:aws:sns:us-east-1:123456789012:documenso-ses-bounces'],
      nowMs: testNowMs,
      dedupMessageId,
      fetchCertificate: async () => PUBLIC_KEY_PEM,
      findReceivers: async () => {
        throw new Error('should not dispatch on replayed SNS MessageId');
      },
    });
    expect(replayResult).toEqual({
      ok: true,
      action: 'ignored',
      dispatchedCount: 0,
      failedCount: 0,
    });
  });

  it('allows retrying SubscriptionConfirmation with the same MessageId after a transient confirm failure', async () => {
    const testNowMs = Date.parse('2026-12-26T10:00:10.000Z');
    const signedSub = signSnsEnvelope({
      Type: 'SubscriptionConfirmation',
      MessageId: 'sns-sub-retry-001',
      TopicArn: 'arn:aws:sns:us-east-1:123456789012:documenso-ses-bounces',
      Message: 'You have chosen to subscribe to the topic.',
      Timestamp: '2026-12-26T10:00:05.000Z',
      SignatureVersion: '2',
      SigningCertURL: 'https://sns.us-east-1.amazonaws.com/SimpleNotificationService-test.pem',
      SubscribeURL:
        'https://sns.us-east-1.amazonaws.com/?Action=ConfirmSubscription&TopicArn=arn%3Aaws%3Asns%3Aus-east-1%3A123456789012%3Adocumenso-ses-bounces&Token=tok123',
      Token: 'tok123',
    });

    const seen = new Set<string>();
    const dedupMessageId = async (messageId: string) => {
      if (seen.has(messageId)) {
        return false;
      }
      seen.add(messageId);
      return true;
    };
    const releaseMessageId = async (messageId: string) => {
      seen.delete(messageId);
    };

    let attempt = 0;

    await expect(
      handleSesSnsWebhook(JSON.stringify(signedSub), {
        allowedTopicArns: ['arn:aws:sns:us-east-1:123456789012:documenso-ses-bounces'],
        nowMs: testNowMs,
        dedupMessageId,
        releaseMessageId,
        fetchCertificate: async () => PUBLIC_KEY_PEM,
        confirmSubscription: async () => {
          attempt += 1;
          throw new Error('Transient 503');
        },
      }),
    ).rejects.toThrow('Transient 503');

    const retryResult = await handleSesSnsWebhook(JSON.stringify(signedSub), {
      allowedTopicArns: ['arn:aws:sns:us-east-1:123456789012:documenso-ses-bounces'],
      nowMs: testNowMs,
      dedupMessageId,
      releaseMessageId,
      fetchCertificate: async () => PUBLIC_KEY_PEM,
      confirmSubscription: async () => {
        attempt += 1;
      },
    });

    expect(attempt).toBe(2);
    expect(retryResult).toEqual({
      ok: true,
      action: 'subscription_confirmed',
      dispatchedCount: 0,
      failedCount: 0,
    });

    const replayAfterSuccess = await handleSesSnsWebhook(JSON.stringify(signedSub), {
      allowedTopicArns: ['arn:aws:sns:us-east-1:123456789012:documenso-ses-bounces'],
      nowMs: testNowMs,
      dedupMessageId,
      releaseMessageId,
      fetchCertificate: async () => PUBLIC_KEY_PEM,
      confirmSubscription: async () => {
        attempt += 1;
      },
    });

    expect(attempt).toBe(2);
    expect(replayAfterSuccess).toEqual({
      ok: true,
      action: 'ignored',
      dispatchedCount: 0,
      failedCount: 0,
    });
  });

  it('rejects tampered SNS signatures, disallowed TopicArns, and ignores transient soft bounces', async () => {
    const transientMessage = JSON.stringify({
      notificationType: 'Bounce',
      bounce: {
        bounceType: 'Transient',
        bounceSubType: 'MailboxFull',
        bouncedRecipients: [
          {
            emailAddress: 'full@recipient.example',
          },
        ],
      },
    });

    expect(parseSesBounceNotification(transientMessage, '2026-12-26T10:00:00.000Z')).toEqual([]);

    const signed = signSnsEnvelope({
      Type: 'Notification',
      MessageId: 'sns-msg-tampered',
      TopicArn: 'arn:aws:sns:us-east-1:123456789012:documenso-ses-bounces',
      Message: transientMessage,
      Timestamp: '2026-12-26T10:00:00.000Z',
      SignatureVersion: '2',
      SigningCertURL: 'https://sns.us-east-1.amazonaws.com/SimpleNotificationService-test.pem',
    });

    const testNowMs = Date.parse('2026-12-26T10:00:10.000Z');

    const unconfiguredTopicResult = await handleSesSnsWebhook(JSON.stringify(signed), {
      allowedTopicArns: [],
      nowMs: testNowMs,
      fetchCertificate: async () => PUBLIC_KEY_PEM,
    });

    expect(unconfiguredTopicResult).toEqual({
      ok: false,
      status: 403,
      error: 'SNS webhook is not configured with allowed TopicArns',
    });

    const tamperedResult = await handleSesSnsWebhook(
      JSON.stringify({
        ...signed,
        Message: '{"tampered":true}',
      }),
      {
        allowedTopicArns: ['arn:aws:sns:us-east-1:123456789012:documenso-ses-bounces'],
        nowMs: testNowMs,
        fetchCertificate: async () => PUBLIC_KEY_PEM,
      },
    );

    expect(tamperedResult).toEqual({
      ok: false,
      status: 401,
      error: 'Invalid SNS message signature',
    });

    const staleResult = await handleSesSnsWebhook(JSON.stringify(signed), {
      allowedTopicArns: ['arn:aws:sns:us-east-1:123456789012:documenso-ses-bounces'],
      nowMs: Date.parse('2026-12-26T12:00:00.000Z'),
      fetchCertificate: async () => PUBLIC_KEY_PEM,
    });

    expect(staleResult).toEqual({
      ok: false,
      status: 401,
      error: 'SNS message timestamp is outside the allowed replay window',
    });

    const wrongTopicResult = await handleSesSnsWebhook(JSON.stringify(signed), {
      allowedTopicArns: ['arn:aws:sns:us-east-1:123456789012:other-topic'],
      nowMs: testNowMs,
      fetchCertificate: async () => PUBLIC_KEY_PEM,
    });

    expect(wrongTopicResult).toEqual({
      ok: false,
      status: 403,
      error: 'SNS TopicArn is not allowed',
    });
  });
});
