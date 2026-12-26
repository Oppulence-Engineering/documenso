import { describe, expect, it } from 'vitest';

import {
  buildEmbedFrameAncestorsDirective,
  normalizeEmbedOrigin,
  resolvePostMessageTargetOrigin,
} from './embed-origins';

describe('normalizeEmbedOrigin', () => {
  it('accepts valid https origins and strips trailing slash', () => {
    expect(normalizeEmbedOrigin('https://app.example.com', { allowLocalhost: false })).toBe('https://app.example.com');
    expect(normalizeEmbedOrigin('https://app.example.com:8443/', { allowLocalhost: false })).toBe(
      'https://app.example.com:8443',
    );
  });

  it('rejects http in production, paths, wildcards, and CSP injection', () => {
    expect(normalizeEmbedOrigin('http://app.example.com', { allowLocalhost: false })).toBeNull();
    expect(normalizeEmbedOrigin('http://localhost:3000', { allowLocalhost: false })).toBeNull();
    expect(normalizeEmbedOrigin('https://app.example.com/path', { allowLocalhost: true })).toBeNull();
    expect(normalizeEmbedOrigin('*', { allowLocalhost: true })).toBeNull();
    expect(normalizeEmbedOrigin("https://a.com; script-src 'unsafe-inline'", { allowLocalhost: true })).toBeNull();
  });

  it('allows http://localhost:* only in non-production', () => {
    expect(normalizeEmbedOrigin('http://localhost:3000', { allowLocalhost: true })).toBe('http://localhost:3000');
    expect(normalizeEmbedOrigin('http://127.0.0.1:4000', { allowLocalhost: true })).toBe('http://127.0.0.1:4000');
  });
});

describe('buildEmbedFrameAncestorsDirective', () => {
  it('returns frame-ancestors with self and configured org origins', () => {
    expect(
      buildEmbedFrameAncestorsDirective({
        allowedOrigins: ['https://portal.tenant-a.com', 'https://app.tenant-a.com'],
        requestParentOrigin: 'https://portal.tenant-a.com',
        selfOrigin: 'https://sign.oppulence.com',
        allowLocalhost: false,
      }),
    ).toBe("frame-ancestors 'self' https://portal.tenant-a.com https://app.tenant-a.com");
  });

  it('fails closed to none when parent origin is outside the org allowlist', () => {
    expect(
      buildEmbedFrameAncestorsDirective({
        allowedOrigins: ['https://portal.tenant-a.com'],
        requestParentOrigin: 'https://evil.attacker.com',
        selfOrigin: 'https://sign.oppulence.com',
        allowLocalhost: false,
      }),
    ).toBe("frame-ancestors 'none'");
  });

  it('keeps wildcard when organisation has not configured embed restrictions', () => {
    expect(buildEmbedFrameAncestorsDirective({ allowedOrigins: [] })).toBe('frame-ancestors *');
  });
});

describe('resolvePostMessageTargetOrigin', () => {
  it('returns matching allowed parent origin and blocks disallowed origins', () => {
    expect(
      resolvePostMessageTargetOrigin({
        allowedOrigins: ['https://portal.tenant-a.com'],
        currentOrigin: 'https://sign.oppulence.com',
        referrer: 'https://portal.tenant-a.com/contracts/123',
        allowLocalhost: false,
      }),
    ).toBe('https://portal.tenant-a.com');

    expect(
      resolvePostMessageTargetOrigin({
        allowedOrigins: ['https://portal.tenant-a.com'],
        currentOrigin: 'https://sign.oppulence.com',
        referrer: 'https://tenant-b.com/phish',
        allowLocalhost: false,
      }),
    ).toBeNull();
  });

  it('never returns wildcard asterisk even when allowlist is empty', () => {
    const resolved = resolvePostMessageTargetOrigin({
      allowedOrigins: [],
      currentOrigin: 'https://sign.oppulence.com',
      referrer: '',
      allowLocalhost: false,
    });

    expect(resolved).toBe('https://sign.oppulence.com');
    expect(resolved).not.toBe('*');
  });
});
