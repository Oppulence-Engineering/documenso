import { describe, expect, it } from 'vitest';

import {
  type CertExpiryAlertDedupeStore,
  type CertExpiryAlertPayload,
  checkAndDispatchCertExpiryAlerts,
} from './cert-expiry-alert';
import { formatSigningCertPrometheusMetrics } from './cert-expiry-metrics';
import type { SigningCertificateStatus } from './cert-status';

const createMemoryDedupeStore = (): CertExpiryAlertDedupeStore => {
  const sent = new Map<string, string>();
  return {
    async hasSent(key) {
      return sent.has(key);
    },
    async markSent(key, value) {
      sent.set(key, value);
    },
  };
};

describe('cert-expiry-alert & Prometheus exporter', () => {
  it('fires alert webhook exactly once per (thumbprint, threshold) at 60, 30, and 14 days', async () => {
    const dedupeStore = createMemoryDedupeStore();
    const sentAlerts: Array<{ eventId: string; payload: CertExpiryAlertPayload }> = [];

    const notAfter = new Date('2027-06-01T00:00:00.000Z');
    const thumbprint = 'a'.repeat(64);

    const buildStatusForDate = (now: Date): SigningCertificateStatus => {
      const daysToExpiry = Math.floor((notAfter.getTime() - now.getTime()) / (24 * 60 * 60 * 1000));
      return {
        isAvailable: daysToExpiry > 0,
        provider: 'gcloud-hsm',
        slot: 'active',
        status:
          daysToExpiry <= 0 ? 'unavailable' : daysToExpiry < 14 ? 'critical' : daysToExpiry < 60 ? 'warning' : 'ok',
        subject: 'CN=Oppulence AATL',
        issuer: 'CN=DigiCert AATL',
        thumbprintSha256: thumbprint,
        notBefore: '2026-06-01T00:00:00.000Z',
        notAfter: notAfter.toISOString(),
        daysToExpiry,
      };
    };

    const runAtDaysBeforeExpiry = async (days: number) => {
      const now = new Date(notAfter.getTime() - days * 24 * 60 * 60 * 1000);
      return checkAndDispatchCertExpiryAlerts({
        now,
        webhookUrl: 'https://ops.example.com/webhooks/cert-expiry',
        webhookSecret: 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw',
        dedupeStore,
        getStatus: async ({ now: checkNow }) => buildStatusForDate(checkNow),
        dispatchWebhook: async ({ payload, eventId }) => {
          sentAlerts.push({ eventId, payload });
          return { success: true };
        },
      });
    };

    // 90 days remaining -> no alert
    expect((await runAtDaysBeforeExpiry(90)).alerted).toBe(false);
    expect(sentAlerts).toHaveLength(0);

    // 55 days remaining -> 60-day threshold fires once; repeating at 45 days is deduplicated
    expect((await runAtDaysBeforeExpiry(55)).alerted).toBe(true);
    expect((await runAtDaysBeforeExpiry(45)).alerted).toBe(false);
    expect(sentAlerts).toHaveLength(1);
    expect(sentAlerts[0].payload.thresholdDays).toBe(60);

    // 28 days remaining -> 30-day threshold fires once; repeating at 20 days is deduplicated
    expect((await runAtDaysBeforeExpiry(28)).alerted).toBe(true);
    expect((await runAtDaysBeforeExpiry(20)).alerted).toBe(false);
    expect(sentAlerts).toHaveLength(2);
    expect(sentAlerts[1].payload.thresholdDays).toBe(30);

    // 12 days remaining -> 14-day threshold fires once; repeating at 5 days is deduplicated
    expect((await runAtDaysBeforeExpiry(12)).alerted).toBe(true);
    expect((await runAtDaysBeforeExpiry(5)).alerted).toBe(false);
    expect(sentAlerts).toHaveLength(3);
    expect(sentAlerts[2].payload.thresholdDays).toBe(14);
  });

  it('exports Prometheus gauge documenso_signing_cert_days_remaining cleanly', () => {
    const output = formatSigningCertPrometheusMetrics({
      isAvailable: true,
      provider: 'gcloud-hsm',
      slot: 'active',
      status: 'warning',
      subject: 'CN=Oppulence AATL',
      issuer: 'CN=DigiCert',
      thumbprintSha256: 'deadbeef',
      notBefore: '2026-01-01T00:00:00.000Z',
      notAfter: '2027-01-01T00:00:00.000Z',
      daysToExpiry: 42,
    });

    expect(output).toContain('# TYPE documenso_signing_cert_days_remaining gauge');
    expect(output).toContain(
      'documenso_signing_cert_days_remaining{provider="gcloud-hsm",slot="active",status="warning",thumbprint="deadbeef"} 42',
    );
    expect(output).toContain(
      'documenso_signing_cert_available{provider="gcloud-hsm",slot="active",status="warning",thumbprint="deadbeef"} 1',
    );
  });
});
