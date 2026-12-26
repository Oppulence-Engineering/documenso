import { ReassignmentPolicy } from '@prisma/client';
import { describe, expect, it } from 'vitest';

import { assertReassignmentAllowed, extractEmailDomain } from './reassign-recipient-policy';

describe('governed signer reassignment policy', () => {
  it('blocks reassignment when policy is DISABLED', () => {
    expect(() =>
      assertReassignmentAllowed({
        policy: ReassignmentPolicy.DISABLED,
        currentEmail: 'alice@acme.com',
        newEmail: 'bob@acme.com',
      }),
    ).toThrow(/disabled/i);
  });

  it('enforces exact lowercased email domain match for SAME_EMAIL_DOMAIN', () => {
    expect(() =>
      assertReassignmentAllowed({
        policy: ReassignmentPolicy.SAME_EMAIL_DOMAIN,
        currentEmail: 'Alice@ACME.com',
        newEmail: 'cfo@acme.com',
      }),
    ).not.toThrow();

    expect(() =>
      assertReassignmentAllowed({
        policy: ReassignmentPolicy.SAME_EMAIL_DOMAIN,
        currentEmail: 'alice@acme.com',
        newEmail: 'attacker@evil-acme.com',
      }),
    ).toThrow(/same email domain/i);
  });

  it('allows cross-domain delegation under ANY_EMAIL but rejects identical or malformed emails', () => {
    expect(() =>
      assertReassignmentAllowed({
        policy: ReassignmentPolicy.ANY_EMAIL,
        currentEmail: 'founder@startup.io',
        newEmail: 'outside-counsel@lawfirm.com',
      }),
    ).not.toThrow();

    expect(() =>
      assertReassignmentAllowed({
        policy: ReassignmentPolicy.ANY_EMAIL,
        currentEmail: 'founder@startup.io',
        newEmail: 'FOUNDER@STARTUP.IO',
      }),
    ).toThrow(/differ/i);

    expect(extractEmailDomain('invalid-email')).toBeNull();
    expect(extractEmailDomain('user@sub.domain.co')).toBe('sub.domain.co');
  });
});
