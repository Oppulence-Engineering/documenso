import { describe, expect, it } from 'vitest';

import {
  anonymizeShreddedRecipientEmail,
  computeShredCertificateSha256,
  isEnvelopeEligibleForRetentionShred,
} from './shred-envelope';

describe('automated retention & GDPR crypto-shredding helpers (F029b / #42)', () => {
  it('guarantees legalHold=true envelopes are NEVER eligible even when retentionExpiresAt is in the past', () => {
    const now = new Date('2026-12-26T00:00:00.000Z');
    const past = new Date('2020-01-01T00:00:00.000Z');

    expect(
      isEnvelopeEligibleForRetentionShred({
        legalHold: true,
        shreddedAt: null,
        retentionExpiresAt: past,
        completedAt: past,
        createdAt: past,
        orgPolicy: { enabled: true, retentionDays: 30 },
        now,
      }),
    ).toBe(false);

    // Non-held expired envelope is eligible
    expect(
      isEnvelopeEligibleForRetentionShred({
        legalHold: false,
        shreddedAt: null,
        retentionExpiresAt: past,
        completedAt: null,
        createdAt: now,
        orgPolicy: null,
        now,
      }),
    ).toBe(true);

    // Already-shredded envelope is skipped
    expect(
      isEnvelopeEligibleForRetentionShred({
        legalHold: false,
        shreddedAt: now,
        retentionExpiresAt: past,
        completedAt: past,
        createdAt: past,
        orgPolicy: { enabled: true, retentionDays: 30 },
        now,
      }),
    ).toBe(false);

    // Org policy expires based on completedAt ?? createdAt + retentionDays
    expect(
      isEnvelopeEligibleForRetentionShred({
        legalHold: false,
        shreddedAt: null,
        retentionExpiresAt: null,
        completedAt: new Date('2026-11-01T00:00:00.000Z'),
        createdAt: new Date('2026-10-01T00:00:00.000Z'),
        orgPolicy: { enabled: true, retentionDays: 30 },
        now,
      }),
    ).toBe(true);

    // Explicit future per-envelope retentionExpiresAt overrides shorter org policy
    expect(
      isEnvelopeEligibleForRetentionShred({
        legalHold: false,
        shreddedAt: null,
        retentionExpiresAt: new Date('2027-06-01T00:00:00.000Z'),
        completedAt: new Date('2026-01-01T00:00:00.000Z'),
        createdAt: new Date('2025-12-01T00:00:00.000Z'),
        orgPolicy: { enabled: true, retentionDays: 30 },
        now,
      }),
    ).toBe(false);
  });

  it('anonymizes recipient emails irreversibly and produces deterministic SHA-256 shred certificates', () => {
    const anon1 = anonymizeShreddedRecipientEmail('Alice@Example.com', 'env_1');
    const anon2 = anonymizeShreddedRecipientEmail('alice@example.com', 'env_1');
    const anonOtherEnv = anonymizeShreddedRecipientEmail('alice@example.com', 'env_2');

    expect(anon1).toMatch(/^shredded\+[a-f0-9]{16}@redacted\.invalid$/);
    expect(anon1).toBe(anon2);
    expect(anon1).not.toBe(anonOtherEnv);
    expect(anon1).not.toContain('alice');

    const certHash = computeShredCertificateSha256({
      organisationId: 'org_1',
      teamId: 10,
      envelopeId: 'env_1',
      envelopeSecondaryId: 'document_1',
      shreddedAtIso: '2026-12-26T02:00:00.000Z',
      deletedObjectKeysCount: 2,
      dekDestroyed: true,
      recipientCount: 3,
      executedBy: 'RETENTION_WORKER',
    });

    expect(certHash).toMatch(/^[a-f0-9]{64}$/);
  });
});
