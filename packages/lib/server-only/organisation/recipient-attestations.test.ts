import { describe, expect, it } from 'vitest';

import { hashRecipientEmailForAttestation, isAttestationActive } from './recipient-attestations';

describe('org-scoped recipient verification attestations', () => {
  it('scopes email hashes deterministically per organisation without cross-tenant correlation', () => {
    const hashOrgA1 = hashRecipientEmailForAttestation('org_a', 'Alice@Acme.com');
    const hashOrgA2 = hashRecipientEmailForAttestation('org_a', '  alice@acme.com ');
    const hashOrgB = hashRecipientEmailForAttestation('org_b', 'alice@acme.com');

    expect(hashOrgA1).toBe(hashOrgA2);
    expect(hashOrgA1).toHaveLength(64);
    expect(hashOrgA1).not.toBe(hashOrgB);
  });

  it('correctly classifies active and expired attestations', () => {
    const now = new Date('2026-12-26T12:00:00.000Z');

    expect(isAttestationActive({ expiresAt: null }, now)).toBe(true);
    expect(isAttestationActive({ expiresAt: new Date('2026-12-27T00:00:00.000Z') }, now)).toBe(true);
    expect(isAttestationActive({ expiresAt: new Date('2026-12-26T12:00:00.000Z') }, now)).toBe(false);
  });
});
