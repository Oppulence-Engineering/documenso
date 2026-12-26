import { createHash, scryptSync } from 'node:crypto';

const IDEMPOTENCY_SCOPE_SCRYPT_SALT = 'documenso:idem-scope-v1';
const MAX_SCOPE_KEY_CACHE = 512;
const scopeKeyCache = new Map<string, string>();

export const IDEMPOTENCY_TTL_MS = 24 * 60 * 60 * 1000;

export const IDEMPOTENT_MUTATING_PATHS = new Set([
  '/api/v2/envelope/create',
  '/api/v2/envelope/compile',
  '/api/v2/envelope/use',
  '/api/v2/envelope/batch-use',
  '/api/v2/envelope/distribute',
  '/api/v2/envelope/field/create-many',
  '/api/v2-beta/envelope/create',
  '/api/v2-beta/envelope/compile',
  '/api/v2-beta/envelope/use',
  '/api/v2-beta/envelope/batch-use',
  '/api/v2-beta/envelope/distribute',
  '/api/v2-beta/envelope/field/create-many',
]);

export type IdempotencyRecord = {
  scopeKey: string;
  method: string;
  path: string;
  idempotencyKey: string;
  requestHash: string;
  status: 'IN_PROGRESS' | 'COMPLETED';
  responseStatus: number | null;
  responseBody: string | null;
  contentType: string | null;
  expiresAt: Date;
};

export type IdempotencyStore = {
  tryAcquire: (
    record: Omit<IdempotencyRecord, 'status' | 'responseStatus' | 'responseBody' | 'contentType'>,
  ) => Promise<{ acquired: true; lockAcquiredAt?: Date } | { acquired: false; existing: IdempotencyRecord }>;
  get: (key: {
    scopeKey: string;
    method: string;
    path: string;
    idempotencyKey: string;
  }) => Promise<IdempotencyRecord | null>;
  complete: (
    key: { scopeKey: string; method: string; path: string; idempotencyKey: string },
    response: { status: number; body: string; contentType: string },
    lockAcquiredAt?: Date,
  ) => Promise<void>;
  release: (
    key: { scopeKey: string; method: string; path: string; idempotencyKey: string },
    lockAcquiredAt?: Date,
  ) => Promise<void>;
};

export const isIdempotentEndpoint = (method: string, path: string): boolean => {
  if (method.toUpperCase() !== 'POST') {
    return false;
  }

  const normalizedPath = path.replace(/\/+$/, '');
  return IDEMPOTENT_MUTATING_PATHS.has(normalizedPath);
};

export const computeIdempotencyScopeKey = ({
  authorizationHeader,
  teamIdHeader,
  organisationIdHeader,
}: {
  authorizationHeader: string | null | undefined;
  teamIdHeader?: string | null;
  organisationIdHeader?: string | null;
}): string => {
  const material = `${authorizationHeader ?? ''}|${teamIdHeader ?? ''}|${organisationIdHeader ?? ''}`;
  const cached = scopeKeyCache.get(material);

  if (cached) {
    return cached;
  }

  // Deterministic KDF keeps idempotency scope keys identical across instances without fast hashing credentials.
  const derived = scryptSync(material, IDEMPOTENCY_SCOPE_SCRYPT_SALT, 32).toString('hex');

  if (scopeKeyCache.size >= MAX_SCOPE_KEY_CACHE) {
    const oldestKey = scopeKeyCache.keys().next().value;

    if (oldestKey !== undefined) {
      scopeKeyCache.delete(oldestKey);
    }
  }

  scopeKeyCache.set(material, derived);

  return derived;
};

export const computeRequestBodyHash = (bodyBytes: Uint8Array): string => {
  return createHash('sha256').update(bodyBytes).digest('hex');
};

/**
 * Computes a boundary-independent SHA-256 hash of a `multipart/form-data` payload
 * so retries from clients generating fresh random multipart boundaries still match.
 */
export const computeMultipartFormDataHash = async (formData: FormData): Promise<string> => {
  const hash = createHash('sha256');
  hash.update('multipart-v1:');

  const entries: Array<[string, FormDataEntryValue]> = [];
  for (const [key, value] of formData.entries()) {
    entries.push([key, value]);
  }

  entries.sort(([a], [b]) => a.localeCompare(b));

  for (const [key, value] of entries) {
    hash.update(`k:${key.length}:${key}|`);

    if (typeof value === 'string') {
      hash.update(`s:${Buffer.byteLength(value, 'utf8')}:${value}\n`);
    } else {
      const fileBytes = new Uint8Array(await value.arrayBuffer());
      hash.update(`f:${value.name}:${value.type}:${fileBytes.byteLength}:`);
      hash.update(fileBytes);
      hash.update('\n');
    }
  }

  return hash.digest('hex');
};

export type ExecuteWithIdempotencyResult =
  | {
      kind: 'executed' | 'replayed';
      status: number;
      body: string;
      contentType: string;
    }
  | {
      kind: 'conflict';
      reason: 'payload_mismatch' | 'in_progress';
    };

/**
 * Coordinates atomic idempotency deduplication across concurrent requests.
 * Returns cached response on identical payload hash and `conflict` (HTTP 409)
 * when the same Idempotency-Key is reused with a different request body.
 */
export const executeWithIdempotency = async ({
  store,
  scopeKey,
  method,
  path,
  idempotencyKey,
  requestHash,
  nowMs = Date.now(),
  waitPollMs = 100,
  maxWaitPolls = 8,
  execute,
}: {
  store: IdempotencyStore;
  scopeKey: string;
  method: string;
  path: string;
  idempotencyKey: string;
  requestHash: string;
  nowMs?: number;
  waitPollMs?: number;
  maxWaitPolls?: number;
  execute: () => Promise<{ status: number; body: string; contentType: string }>;
}): Promise<ExecuteWithIdempotencyResult> => {
  const key = { scopeKey, method, path, idempotencyKey };
  const expiresAt = new Date(nowMs + IDEMPOTENCY_TTL_MS);

  const attempt = await store.tryAcquire({
    ...key,
    requestHash,
    expiresAt,
  });

  if (!attempt.acquired) {
    let existing = attempt.existing;

    if (existing.requestHash !== requestHash) {
      return {
        kind: 'conflict',
        reason: 'payload_mismatch',
      };
    }

    if (existing.status === 'IN_PROGRESS') {
      for (let poll = 0; poll < maxWaitPolls; poll += 1) {
        const delayMs = Math.min(waitPollMs * 2 ** poll, 1000);
        await new Promise((resolve) => setTimeout(resolve, delayMs));
        const latest = await store.get(key);

        if (!latest) {
          break;
        }

        existing = latest;

        if (existing.requestHash !== requestHash) {
          return {
            kind: 'conflict',
            reason: 'payload_mismatch',
          };
        }

        if (existing.status === 'COMPLETED') {
          break;
        }
      }
    }

    if (existing.requestHash !== requestHash) {
      return {
        kind: 'conflict',
        reason: 'payload_mismatch',
      };
    }

    if (existing.status === 'COMPLETED' && existing.responseStatus !== null && existing.responseBody !== null) {
      return {
        kind: 'replayed',
        status: existing.responseStatus,
        body: existing.responseBody,
        contentType: existing.contentType ?? 'application/json',
      };
    }

    return {
      kind: 'conflict',
      reason: 'in_progress',
    };
  }

  try {
    const result = await execute();

    // Never cache auth failures (401/403), rate-limit responses (429), or transient server errors (5xx).
    if (result.status >= 500 || result.status === 401 || result.status === 403 || result.status === 429) {
      await store.release(key, attempt.lockAcquiredAt);
    } else {
      await store.complete(key, result, attempt.lockAcquiredAt);
    }

    return {
      kind: 'executed',
      ...result,
    };
  } catch (error) {
    await store.release(key, attempt.lockAcquiredAt);
    throw error;
  }
};
