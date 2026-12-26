import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

import {
  isWebhookV2ReplayableEventType,
  WEBHOOK_V2_EVENT_TYPE,
  WEBHOOK_V2_REDACTED_FIELDS,
} from '../../types/webhook-v2';
import { generateWebhookSecret, signWebhookRequest, verifyWebhookRequest } from '../webhooks/v2/sign-webhook-request';
import {
  dispatchSmsOtp,
  generateSmsOtpCode,
  maskSmsDestination,
  SMS_OTP_TTL_MS,
  type SmsOtpCounterStore,
  type SmsOtpDispatchMarkerStore,
  type SmsOtpReplayStore,
  verifySmsOtpCode,
} from './sms-otp';

const createInMemoryDispatchMarkerStore = (): SmsOtpDispatchMarkerStore => {
  const active = new Set<string>();

  return {
    markDispatched: async (envelopeId: string, recipientId: number, counter: number) => {
      active.add(`${envelopeId}:${recipientId}:${counter}`);
    },
    hasDispatchedCounter: async (envelopeId: string, recipientId: number, counter: number) => {
      return active.has(`${envelopeId}:${recipientId}:${counter}`);
    },
    clearDispatchedCounter: async (envelopeId: string, recipientId: number, counter: number) => {
      active.delete(`${envelopeId}:${recipientId}:${counter}`);
    },
  };
};

const TEST_ENCRYPTION_KEY = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

const createInMemoryCounterStore = (): SmsOtpCounterStore => {
  const counts = new Map<string, number>();

  return {
    increment: async (key: string) => {
      const next = (counts.get(key) ?? 0) + 1;
      counts.set(key, next);
      return next;
    },
  };
};

const createInMemoryReplayStore = (): SmsOtpReplayStore => {
  const consumed = new Set<string>();

  return {
    consumeDigest: async (digest: string) => {
      if (consumed.has(digest)) {
        return false;
      }

      consumed.add(digest);
      return true;
    },
  };
};

describe('Pluggable SMS OTP delivery webhook & rate limiting', () => {
  it('adds zero third-party telephony vendor SDKs to workspace package.json files', () => {
    const bannedPackages = ['twilio', 'vonage', '@vonage/server-sdk', 'plivo', 'sinch', 'telnyx', 'messagebird'];

    const rootDir = path.resolve(import.meta.dirname, '../../../..');
    const packageFiles = [
      path.join(rootDir, 'package.json'),
      path.join(rootDir, 'packages/lib/package.json'),
      path.join(rootDir, 'apps/remix/package.json'),
    ];

    for (const filePath of packageFiles) {
      const pkg = JSON.parse(readFileSync(filePath, 'utf-8')) as {
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      };

      const allDeps = {
        ...pkg.dependencies,
        ...pkg.devDependencies,
      };

      for (const banned of bannedPackages) {
        expect(allDeps[banned], `${filePath} must not depend on ${banned}`).toBeUndefined();
      }
    }
  });

  it('dispatches Standard Webhooks V2 signed otp.dispatch event, redacts secrets, and masks audit log destination', async () => {
    expect(WEBHOOK_V2_REDACTED_FIELDS[WEBHOOK_V2_EVENT_TYPE.OTP_DISPATCH]).toEqual(['code', 'destinationMaskedOrRef']);
    expect(isWebhookV2ReplayableEventType(WEBHOOK_V2_EVENT_TYPE.OTP_DISPATCH)).toBe(false);

    const secret = generateWebhookSecret();
    const counterStore = createInMemoryCounterStore();
    const auditLogs: Array<Record<string, unknown>> = [];
    let deliveredBody = '';
    let deliveredHeaders: Record<string, string> = {};
    let dispatchedCode = '';

    const rawPhone = '+14155550199';

    const result = await dispatchSmsOtp({
      envelopeId: 'env_sms_1',
      recipientId: 42,
      recipientEmail: 'signer@example.com',
      recipientName: 'Jane Signer',
      locale: 'en',
      destinationMaskedOrRef: rawPhone,
      webhook: {
        id: 'wh_sms_1',
        webhookUrl: 'https://sms-gateway.example.com/otp',
        secret,
      },
      ipAddress: '203.0.113.10',
      encryptionKey: TEST_ENCRYPTION_KEY,
      counterStore,
      dispatchMarkerStore: createInMemoryDispatchMarkerStore(),
      sendSync: async ({ webhook, data }) => {
        dispatchedCode = data.code;
        const eventId = 'evt_sms_otp_1';
        deliveredBody = JSON.stringify({
          id: eventId,
          type: WEBHOOK_V2_EVENT_TYPE.OTP_DISPATCH,
          timestamp: new Date().toISOString(),
          data,
        });
        deliveredHeaders = signWebhookRequest({
          secret: webhook.secret ?? '',
          id: eventId,
          timestamp: Math.floor(Date.now() / 1000),
          body: deliveredBody,
        });

        return {
          eventId,
          success: true,
          responseCode: 200,
        };
      },
      writeAuditLog: async (entry) => {
        auditLogs.push(entry);
      },
    });

    expect(result.channel).toBe('sms');
    expect(result.destinationMasked).toBe('***0199');
    expect(dispatchedCode).toMatch(/^\d{6}$/);

    const verifiedSig = verifyWebhookRequest({
      secret,
      headers: deliveredHeaders,
      body: deliveredBody,
    });
    expect(verifiedSig.valid).toBe(true);

    // Audit log must NEVER contain plaintext OTP digits or raw phone number.
    const serializedAudit = JSON.stringify(auditLogs);
    expect(serializedAudit).toContain('SMS_OTP_SENT');
    expect(serializedAudit).toContain('***0199');
    expect(serializedAudit).not.toContain(dispatchedCode);
    expect(serializedAudit).not.toContain(rawPhone);
    expect(serializedAudit).not.toContain('415555');
  });

  it('throttles >3 dispatches per (recipientId, 15m) window', async () => {
    const counterStore = createInMemoryCounterStore();
    const webhook = {
      id: 'wh_sms_2',
      webhookUrl: 'https://sms-gateway.example.com/otp',
      secret: generateWebhookSecret(),
    };

    const dispatchMarkerStore = createInMemoryDispatchMarkerStore();

    for (let attempt = 1; attempt <= 3; attempt += 1) {
      await dispatchSmsOtp({
        envelopeId: 'env_sms_2',
        recipientId: 101,
        recipientEmail: 'a@example.com',
        recipientName: 'Alice',
        locale: 'en',
        destinationMaskedOrRef: '+14155550101',
        webhook,
        ipAddress: '203.0.113.11',
        encryptionKey: TEST_ENCRYPTION_KEY,
        counterStore,
        dispatchMarkerStore,
        sendSync: async () => ({
          eventId: `evt_${attempt}`,
          success: true,
          responseCode: 200,
        }),
      });
    }

    await expect(
      dispatchSmsOtp({
        envelopeId: 'env_sms_2',
        recipientId: 101,
        recipientEmail: 'a@example.com',
        recipientName: 'Alice',
        locale: 'en',
        destinationMaskedOrRef: '+14155550101',
        webhook,
        ipAddress: '203.0.113.11',
        encryptionKey: TEST_ENCRYPTION_KEY,
        counterStore,
        dispatchMarkerStore,
        sendSync: async () => ({
          eventId: 'evt_4',
          success: true,
          responseCode: 200,
        }),
      }),
    ).rejects.toMatchObject({
      code: 'TOO_MANY_REQUESTS',
      statusCode: 429,
    });
  });

  it('locks out brute-force verification after 5 invalid codes and enforces single-use + 10m TTL', async () => {
    const now = 1_770_000_000_000;
    const { code, counter } = generateSmsOtpCode({
      envelopeId: 'env_sms_bf',
      recipientId: 202,
      now,
      encryptionKey: TEST_ENCRYPTION_KEY,
    });

    const wrongCode = code === '000000' ? '999999' : '000000';
    const bruteForceStore = createInMemoryCounterStore();
    const replayStore = createInMemoryReplayStore();
    const dispatchMarkerStore = createInMemoryDispatchMarkerStore();
    await dispatchMarkerStore.markDispatched('env_sms_bf', 202, counter, 600);

    // Must reject verification if no SMS OTP was actively dispatched for this recipient.
    const undispatchedAttempt = await verifySmsOtpCode({
      envelopeId: 'env_sms_bf',
      recipientId: 999,
      code,
      now,
      encryptionKey: TEST_ENCRYPTION_KEY,
      counterStore: createInMemoryCounterStore(),
      dispatchMarkerStore,
      replayStore: createInMemoryReplayStore(),
    });
    expect(undispatchedAttempt).toBe(false);

    // Must reject an unissued code from a different counter even when recipient has an active dispatch.
    const unissued = generateSmsOtpCode({
      envelopeId: 'env_sms_bf',
      recipientId: 202,
      now: now + 30_000,
      encryptionKey: TEST_ENCRYPTION_KEY,
    });
    if (unissued.code !== code) {
      const unissuedCounterAttempt = await verifySmsOtpCode({
        envelopeId: 'env_sms_bf',
        recipientId: 202,
        code: unissued.code,
        now: now + 30_000,
        encryptionKey: TEST_ENCRYPTION_KEY,
        counterStore: createInMemoryCounterStore(),
        dispatchMarkerStore,
        replayStore: createInMemoryReplayStore(),
      });
      expect(unissuedCounterAttempt).toBe(false);
    }

    for (let attempt = 1; attempt <= 5; attempt += 1) {
      const ok = await verifySmsOtpCode({
        envelopeId: 'env_sms_bf',
        recipientId: 202,
        code: wrongCode,
        now,
        encryptionKey: TEST_ENCRYPTION_KEY,
        counterStore: bruteForceStore,
        dispatchMarkerStore,
        replayStore,
      });
      expect(ok).toBe(false);
    }

    // 6th attempt must lock out even with the valid code.
    await expect(
      verifySmsOtpCode({
        envelopeId: 'env_sms_bf',
        recipientId: 202,
        code,
        now,
        encryptionKey: TEST_ENCRYPTION_KEY,
        counterStore: bruteForceStore,
        dispatchMarkerStore,
        replayStore,
      }),
    ).rejects.toMatchObject({
      code: 'TOO_MANY_REQUESTS',
      statusCode: 429,
    });

    // Fresh recipient: valid code succeeds once, replay fails, expired (>10m) fails.
    const freshCounter = createInMemoryCounterStore();
    const freshReplay = createInMemoryReplayStore();

    const firstUse = await verifySmsOtpCode({
      envelopeId: 'env_sms_bf',
      recipientId: 202,
      code,
      now: now + 60_000,
      encryptionKey: TEST_ENCRYPTION_KEY,
      counterStore: freshCounter,
      dispatchMarkerStore,
      replayStore: freshReplay,
    });
    expect(firstUse).toBe(true);

    // Cleared dispatch marker blocks immediate reuse, and even if re-marked, replayStore must reject the consumed code.
    const clearedMarkerReplay = await verifySmsOtpCode({
      envelopeId: 'env_sms_bf',
      recipientId: 202,
      code,
      now: now + 61_000,
      encryptionKey: TEST_ENCRYPTION_KEY,
      counterStore: freshCounter,
      dispatchMarkerStore,
      replayStore: createInMemoryReplayStore(),
    });
    expect(clearedMarkerReplay).toBe(false);

    await dispatchMarkerStore.markDispatched('env_sms_bf', 202, counter, 600);
    const replayAttempt = await verifySmsOtpCode({
      envelopeId: 'env_sms_bf',
      recipientId: 202,
      code,
      now: now + 61_000,
      encryptionKey: TEST_ENCRYPTION_KEY,
      counterStore: freshCounter,
      dispatchMarkerStore,
      replayStore: freshReplay,
    });
    expect(replayAttempt).toBe(false);

    const expiredMarkerStore = createInMemoryDispatchMarkerStore();
    await expiredMarkerStore.markDispatched('env_sms_bf', 202, counter, 600);
    const expiredAttempt = await verifySmsOtpCode({
      envelopeId: 'env_sms_bf',
      recipientId: 202,
      code,
      now: now + SMS_OTP_TTL_MS + 60_000,
      encryptionKey: TEST_ENCRYPTION_KEY,
      counterStore: createInMemoryCounterStore(),
      dispatchMarkerStore: expiredMarkerStore,
      replayStore: createInMemoryReplayStore(),
    });
    expect(expiredAttempt).toBe(false);
  });

  it('falls back to Email OTP on SMS delivery failure when permitted by policy', async () => {
    let emailFallbackTriggered = false;
    const webhook = {
      id: 'wh_sms_fail',
      webhookUrl: 'https://sms-gateway.example.com/otp',
      secret: generateWebhookSecret(),
    };

    const result = await dispatchSmsOtp({
      envelopeId: 'env_sms_fb',
      recipientId: 303,
      recipientEmail: 'fallback@example.com',
      recipientName: 'Bob Fallback',
      locale: 'en',
      destinationMaskedOrRef: '+14155550303',
      webhook,
      ipAddress: '203.0.113.12',
      allowEmailFallback: true,
      encryptionKey: TEST_ENCRYPTION_KEY,
      counterStore: createInMemoryCounterStore(),
      sendSync: async () => ({
        eventId: 'evt_fail_1',
        success: false,
        responseCode: 502,
        error: 'Bad gateway',
      }),
      sendEmailFallback: async () => {
        emailFallbackTriggered = true;
      },
    });

    expect(emailFallbackTriggered).toBe(true);
    expect(result.channel).toBe('email_fallback');
    expect(maskSmsDestination('+14155550303')).toBe('***0303');
  });
});
