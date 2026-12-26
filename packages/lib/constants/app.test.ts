import { afterEach, describe, expect, it, vi } from 'vitest';

import { getAgplSourceLinkHeader, getAgplSourceUrl, getAppCommitSha, NEXT_PRIVATE_SIGNING_REASON } from './app';

describe('NEXT_PRIVATE_SIGNING_REASON', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('defaults to the Oppulence Sign signing reason', () => {
    vi.stubEnv('NEXT_PRIVATE_SIGNING_REASON', undefined);

    expect(NEXT_PRIVATE_SIGNING_REASON()).toBe('Signed by Oppulence Sign');
  });

  it('uses the default for an empty signing reason', () => {
    vi.stubEnv('NEXT_PRIVATE_SIGNING_REASON', '');

    expect(NEXT_PRIVATE_SIGNING_REASON()).toBe('Signed by Oppulence Sign');
  });

  it('uses the configured signing reason verbatim', () => {
    vi.stubEnv('NEXT_PRIVATE_SIGNING_REASON', 'Signed by Objective');

    expect(NEXT_PRIVATE_SIGNING_REASON()).toBe('Signed by Objective');
  });
});

describe('AGPL-3.0 Section 13 source disclosure helpers', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('falls back to main when APP_COMMIT_SHA is unset', () => {
    vi.stubEnv('APP_COMMIT_SHA', '');
    vi.stubEnv('NEXT_PUBLIC_APP_COMMIT_SHA', '');

    expect(getAppCommitSha()).toBe('main');
    expect(getAgplSourceUrl()).toBe('https://github.com/Oppulence-Engineering/documenso/tree/main');
    expect(getAgplSourceLinkHeader()).toBe(
      '<https://github.com/Oppulence-Engineering/documenso/tree/main>; rel="source"',
    );
  });

  it('uses exact APP_COMMIT_SHA when configured', () => {
    vi.stubEnv('APP_COMMIT_SHA', 'abc123def4567890');

    expect(getAppCommitSha()).toBe('abc123def4567890');
    expect(getAgplSourceUrl()).toBe('https://github.com/Oppulence-Engineering/documenso/tree/abc123def4567890');
    expect(getAgplSourceLinkHeader()).toBe(
      '<https://github.com/Oppulence-Engineering/documenso/tree/abc123def4567890>; rel="source"',
    );
  });

  it('rejects malformed commit sha characters to prevent header injection', () => {
    vi.stubEnv('APP_COMMIT_SHA', 'abc\r\nX-Injected: true');

    expect(getAppCommitSha()).toBe('main');
  });
});
