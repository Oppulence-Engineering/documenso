import { describe, expect, it } from 'vitest';

import { buildObjectStorageKey, buildTenantKeyPrefix } from './tenant-key';

describe('tenant object storage keys', () => {
  it('builds org and team prefix when both identifiers are present', () => {
    expect(buildTenantKeyPrefix({ organisationId: 'org_abc123', teamId: 42 })).toBe('org_org_abc123/team_42');
  });

  it('builds single-level prefix when only org or team is present', () => {
    expect(buildTenantKeyPrefix({ organisationId: 'org_abc123' })).toBe('org_org_abc123');
    expect(buildTenantKeyPrefix({ teamId: 7 })).toBe('team_7');
    expect(buildTenantKeyPrefix({})).toBe('');
  });

  it('rejects path-traversal organisationId segments', () => {
    expect(buildTenantKeyPrefix({ organisationId: '../other', teamId: 42 })).toBe('team_42');
  });

  it('prefixes S3/object keys with tenantPrefix when provided', () => {
    const key = buildObjectStorageKey({
      fileName: 'Master Services Agreement.pdf',
      tenantPrefix: 'org_tenant1/team_99',
      randomId: 'fixed1234567',
    });

    expect(key).toBe('org_tenant1/team_99/fixed1234567/master-services-agreement.pdf');
  });

  it('preserves backward-compatible flat key format when no tenant prefix is supplied', () => {
    const key = buildObjectStorageKey({
      fileName: 'contract.pdf',
      randomId: 'fixed1234567',
    });

    expect(key).toBe('fixed1234567/contract.pdf');
  });
});
