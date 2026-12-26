import { describe, expect, it } from 'vitest';

import { evaluateAccessPolicy, extractTrustedClientNetworkContext, ipMatchesCidr, isValidCidr } from './access-policy';

describe('CIDR & ISO-3166 geo-fencing access policy engine (F028 / #23)', () => {
  it('matches IPv4, IPv6, and IPv4-mapped IPv6 addresses accurately and rejects invalid CIDRs', () => {
    expect(isValidCidr('10.20.0.0/16')).toBe(true);
    expect(isValidCidr('2001:db8::/32')).toBe(true);
    expect(isValidCidr('10.20.0.0/33')).toBe(false);
    expect(isValidCidr('10.20.0.0/24abc')).toBe(false);
    expect(isValidCidr('10.20.0.0/024')).toBe(false);
    expect(isValidCidr('not-an-ip/24')).toBe(false);

    expect(ipMatchesCidr('10.20.5.9', '10.20.0.0/16')).toBe(true);
    expect(ipMatchesCidr('::ffff:10.20.5.9', '10.20.0.0/16')).toBe(true);
    expect(ipMatchesCidr('192.0.2.5', '::ffff:192.0.2.0/120')).toBe(true);
    expect(ipMatchesCidr('10.21.0.1', '10.20.0.0/16')).toBe(false);
    expect(ipMatchesCidr('2001:db8:abcd::1', '2001:db8::/32')).toBe(true);
    expect(ipMatchesCidr('2001:db9::1', '2001:db8::/32')).toBe(false);
  });

  it('enforces deny-over-allow precedence and fails closed when allowlist cannot be satisfied', () => {
    const policy = {
      allowedCidrs: ['198.51.100.0/24'],
      deniedCidrs: ['198.51.100.42/32'],
      allowedCountries: ['US', 'CA'],
      deniedCountries: ['KP'],
    };

    expect(evaluateAccessPolicy({ policy, ipAddress: '198.51.100.10', countryCode: 'US' })).toEqual({
      allowed: true,
    });

    // Denied host inside allowed subnet is blocked
    expect(evaluateAccessPolicy({ policy, ipAddress: '198.51.100.42', countryCode: 'US' })).toEqual({
      allowed: false,
      reason: 'DENIED_CIDR',
    });

    // Disallowed country is blocked
    expect(evaluateAccessPolicy({ policy, ipAddress: '198.51.100.10', countryCode: 'FR' })).toEqual({
      allowed: false,
      reason: 'NOT_IN_ALLOWED_COUNTRY',
    });

    // Missing country header fails closed when allowedCountries is non-empty
    expect(evaluateAccessPolicy({ policy, ipAddress: '198.51.100.10', countryCode: null })).toEqual({
      allowed: false,
      reason: 'NOT_IN_ALLOWED_COUNTRY',
    });
  });

  it('ignores spoofed X-Forwarded-For / CF-IPCountry from untrusted peers and extracts right-most untrusted hop from trusted proxies', () => {
    const headers = new Map([
      ['x-forwarded-for', '198.51.100.10, 203.0.113.55, 10.0.0.5'],
      ['cf-ipcountry', 'US'],
    ]);
    const getHeader = (name: string) => headers.get(name.toLowerCase()) ?? null;

    // Untrusted peer cannot spoof headers
    expect(
      extractTrustedClientNetworkContext({
        getHeader,
        remoteAddress: '192.0.2.99',
        trustedProxyCidrs: ['10.0.0.0/8'],
      }),
    ).toEqual({
      ipAddress: '192.0.2.99',
      countryCode: null,
    });

    // Trusted proxy ignores spoofed left-most 198.51.100.10 and picks real client 203.0.113.55
    expect(
      extractTrustedClientNetworkContext({
        getHeader,
        remoteAddress: '10.0.0.2',
        trustedProxyCidrs: ['10.0.0.0/8'],
      }),
    ).toEqual({
      ipAddress: '203.0.113.55',
      countryCode: 'US',
    });
  });
});
