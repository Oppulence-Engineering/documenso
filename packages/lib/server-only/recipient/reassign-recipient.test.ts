import { ReassignmentPolicy } from '@prisma/client';
import { describe, expect, it } from 'vitest';

import { assertReassignmentAllowed, extractEmailDomain, normalizeReassignmentEmail } from './reassign-recipient-policy';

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

  it('enforces exact canonical ASCII domain match for SAME_EMAIL_DOMAIN and blocks spoofing', () => {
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

    expect(() =>
      assertReassignmentAllowed({
        policy: ReassignmentPolicy.SAME_EMAIL_DOMAIN,
        currentEmail: 'alice@acme.com',
        newEmail: 'bob@sub.acme.com',
      }),
    ).toThrow(/same email domain/i);

    expect(() =>
      assertReassignmentAllowed({
        policy: ReassignmentPolicy.SAME_EMAIL_DOMAIN,
        currentEmail: 'alice@acme.com',
        newEmail: 'attacker@evil.com@acme.com',
      }),
    ).toThrow(/valid email/i);
  });

  it('allows cross-domain delegation under ANY_EMAIL but rejects identical, whitespace, or malformed emails', () => {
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
        newEmail: '  FOUNDER@STARTUP.IO  ',
      }),
    ).toThrow(/differ/i);

    expect(() =>
      assertReassignmentAllowed({
        policy: ReassignmentPolicy.ANY_EMAIL,
        currentEmail: 'founder@startup.io',
        newEmail: 'not-an-email',
      }),
    ).toThrow(/valid email/i);

    expect(extractEmailDomain('invalid-email')).toBeNull();
    expect(extractEmailDomain('a@b@acme.com')).toBeNull();
    expect(extractEmailDomain('user@acme.com.')).toBeNull();
    expect(extractEmailDomain('user@sub.domain.co')).toBe('sub.domain.co');
    expect(extractEmailDomain('bob@ac\u00ADme.com')).toBeNull();
    expect(extractEmailDomain('bob\u202E@acme.com')).toBeNull();
    expect(normalizeReassignmentEmail('Bob@ACME\u3002com')).toBe('bob@acme.com');
  });
});
