import { NEXT_PRIVATE_SIGNING_TIMESTAMP_AUTHORITY } from '@documenso/lib/constants/app';
import { env } from '@documenso/lib/utils/env';
import type { DigestAlgorithm, TimestampAuthority } from '@libpdf/core';
import { HttpTimestampAuthority } from '@libpdf/core';

const DEFAULT_TSA_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_RETRIES_PER_URL = 2;

const resolveTsaTimeoutMs = (): number => {
  const raw = env('NEXT_PRIVATE_SIGNING_TSA_TIMEOUT_MS');
  const parsed = raw !== undefined && raw !== '' ? Number(raw) : Number.NaN;

  if (Number.isFinite(parsed) && parsed > 0) {
    return parsed;
  }

  return DEFAULT_TSA_TIMEOUT_MS;
};

export const parseTimestampAuthorityUrls = (raw = NEXT_PRIVATE_SIGNING_TIMESTAMP_AUTHORITY()): string[] => {
  if (!raw) {
    return [];
  }

  return raw
    .split(',')
    .map((url) => url.trim())
    .filter(Boolean);
};

/**
 * Enforces fail-closed RFC 3161 TSA configuration in production so PAdES-B-LTA
 * sealing never silently downgrades to untrusted non-timestamped signatures.
 */
export const assertProductionTsaConfigured = (): void => {
  const isProduction = env('NODE_ENV') === 'production';
  const allowNoTsa = env('NEXT_PRIVATE_SIGNING_ALLOW_NO_TSA') === 'true';

  if (isProduction && !allowNoTsa && parseTimestampAuthorityUrls().length === 0) {
    throw new Error(
      'NEXT_PRIVATE_SIGNING_TIMESTAMP_AUTHORITY is required in production (fail-closed PAdES-B-LTA policy).',
    );
  }
};

export type FailoverTsaOptions = {
  authorities: Array<{ url: string; client: TimestampAuthority }>;
  timeoutMs?: number;
  maxAttemptsPerAuthority?: number;
};

const withTimeout = async <T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> => {
  let timer: ReturnType<typeof setTimeout> | undefined;

  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          reject(new Error(`TSA request timed out after ${timeoutMs}ms (${label})`));
        }, timeoutMs);
      }),
    ]);
  } finally {
    if (timer) {
      clearTimeout(timer);
    }
  }
};

/**
 * Wraps one or more RFC 3161 Timestamp Authority clients with bounded retries
 * and automatic failover across secondary URLs on transient failures/timeouts.
 */
export const createFailoverTimestampAuthority = ({
  authorities,
  timeoutMs = resolveTsaTimeoutMs(),
  maxAttemptsPerAuthority = DEFAULT_MAX_RETRIES_PER_URL,
}: FailoverTsaOptions): TimestampAuthority & { getLastUsedUrl: () => string | null } => {
  let lastUsedUrl: string | null = null;

  return {
    getLastUsedUrl: () => lastUsedUrl,

    async timestamp(digest: Uint8Array, algorithm: DigestAlgorithm): Promise<Uint8Array> {
      const errors: string[] = [];

      for (const authority of authorities) {
        for (let attempt = 1; attempt <= maxAttemptsPerAuthority; attempt += 1) {
          try {
            const token = await withTimeout(authority.client.timestamp(digest, algorithm), timeoutMs, authority.url);
            lastUsedUrl = authority.url;
            return token;
          } catch (error) {
            const message = error instanceof Error ? error.message : String(error);
            errors.push(`${authority.url} (attempt ${attempt}): ${message}`);
          }
        }
      }

      throw new Error(`All configured Timestamp Authorities failed: ${errors.join('; ')}`);
    },
  };
};

export const getTimestampAuthority = (): (TimestampAuthority & { getLastUsedUrl: () => string | null }) | null => {
  const urls = parseTimestampAuthorityUrls();

  if (urls.length === 0) {
    return null;
  }

  const timeoutMs = resolveTsaTimeoutMs();

  return createFailoverTimestampAuthority({
    authorities: urls.map((url) => ({
      url,
      client: new HttpTimestampAuthority(url, { timeout: timeoutMs }),
    })),
    timeoutMs,
  });
};
