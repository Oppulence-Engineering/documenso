import { createHash } from 'node:crypto';

export const IDEMPOTENCY_TTL_MS = 24 * 60 * 60 * 1000;

export const IDEMPOTENT_MUTATING_PATHS = new Set([
  '/api/v2/envelope/create',
  '/api/v2/envelope/use',
  '/api/v2/envelope/distribute',
  '/api/v2/envelope/field/create-many',
  '/api/v2-beta/envelope/create',
  '/api/v2-beta/envelope/use',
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
  ) => Promise<{ acquired: true } | { acquired: false; existing: IdempotencyRecord }>;
  get: (key: {
    scopeKey: string;
    method: string;
    path: string;
    idempotencyKey: string;
  }) => Promise<IdempotencyRecord | null>;
  complete: (
    key: { scopeKey: string; method: string; path: string; idempotencyKey: string },
    response: { status: number; body: string; contentType: string },
  ) => Promise<void>;
  release: (key: { scopeKey: string; method: string; path: string; idempotencyKey: string }) => Promise<void>;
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
  return createHash('sha256')
    .update(`idem-scope-v1:${authorizationHeader ?? ''}|${teamIdHeader ?? ''}|${organisationIdHeader ?? ''}`, 'utf8')
    .digest('hex');
};

export const computeRequestBodyHash = (bodyBytes: Uint8Array): string => {
  return createHash('sha256').update(bodyBytes).digest('hex');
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

        if (existing.status === 'COMPLETED') {
          break;
        }
      }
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

    // Never cache auth failures (401/403) or transient server errors (5xx).
    if (result.status >= 500 || result.status === 401 || result.status === 403) {
      await store.release(key);
    } else {
      await store.complete(key, result);
    }

    return {
      kind: 'executed',
      ...result,
    };
  } catch (error) {
    await store.release(key);
    throw error;
  }
};
