import { describe, expect, it } from 'vitest';

import { buildDetachedSealProof, sha256Hex } from '../../types/seal-proof';
import {
  computeIdempotencyScopeKey,
  computeRequestBodyHash,
  executeWithIdempotency,
  type IdempotencyRecord,
  type IdempotencyStore,
  isIdempotentEndpoint,
} from './idempotency';

const createMemoryIdempotencyStore = (): IdempotencyStore => {
  const rows = new Map<string, IdempotencyRecord>();
  const toKey = (k: { scopeKey: string; method: string; path: string; idempotencyKey: string }) =>
    `${k.scopeKey}:${k.method}:${k.path}:${k.idempotencyKey}`;

  return {
    async tryAcquire(record) {
      const k = toKey(record);
      const existing = rows.get(k);
      if (existing && existing.expiresAt.getTime() > Date.now()) {
        return { acquired: false, existing };
      }

      rows.set(k, {
        ...record,
        status: 'IN_PROGRESS',
        responseStatus: null,
        responseBody: null,
        contentType: null,
      });

      return { acquired: true };
    },
    async get(key) {
      return rows.get(toKey(key)) ?? null;
    },
    async complete(key, response) {
      const existing = rows.get(toKey(key));
      if (!existing) {
        return;
      }

      rows.set(toKey(key), {
        ...existing,
        status: 'COMPLETED',
        responseStatus: response.status,
        responseBody: response.body,
        contentType: response.contentType,
      });
    },
    async release(key) {
      rows.delete(toKey(key));
    },
  };
};

describe('HTTP Idempotency-Key deduplication', () => {
  it('executes handler exactly once under concurrent identical POST /api/v2/envelope/create retries', async () => {
    const store = createMemoryIdempotencyStore();
    const scopeKey = computeIdempotencyScopeKey({
      authorizationHeader: 'Bearer api_test_token',
      teamIdHeader: '7',
    });
    const requestHash = computeRequestBodyHash(Buffer.from('{"title":"MSA"}'));

    let createCount = 0;

    const invoke = () =>
      executeWithIdempotency({
        store,
        scopeKey,
        method: 'POST',
        path: '/api/v2/envelope/create',
        idempotencyKey: 'idem-key-001',
        requestHash,
        waitPollMs: 10,
        execute: async () => {
          createCount += 1;
          await new Promise((resolve) => setTimeout(resolve, 25));
          return {
            status: 200,
            body: JSON.stringify({ id: 'envelope_unique_1' }),
            contentType: 'application/json',
          };
        },
      });

    const [first, second] = await Promise.all([invoke(), invoke()]);

    expect(createCount).toBe(1);
    expect([first.kind, second.kind].sort()).toEqual(['executed', 'replayed']);
    expect(first.kind !== 'conflict' && JSON.parse(first.body)).toEqual({ id: 'envelope_unique_1' });
    expect(second.kind !== 'conflict' && JSON.parse(second.body)).toEqual({ id: 'envelope_unique_1' });
  });

  it('returns 409 conflict when same Idempotency-Key is reused with a different payload', async () => {
    const store = createMemoryIdempotencyStore();
    const scopeKey = computeIdempotencyScopeKey({ authorizationHeader: 'Bearer api_test_token' });

    await executeWithIdempotency({
      store,
      scopeKey,
      method: 'POST',
      path: '/api/v2/envelope/create',
      idempotencyKey: 'idem-key-002',
      requestHash: computeRequestBodyHash(Buffer.from('{"title":"Original"}')),
      execute: async () => ({
        status: 200,
        body: JSON.stringify({ id: 'envelope_1' }),
        contentType: 'application/json',
      }),
    });

    const conflict = await executeWithIdempotency({
      store,
      scopeKey,
      method: 'POST',
      path: '/api/v2/envelope/create',
      idempotencyKey: 'idem-key-002',
      requestHash: computeRequestBodyHash(Buffer.from('{"title":"Mutated"}')),
      execute: async () => ({
        status: 200,
        body: JSON.stringify({ id: 'envelope_2' }),
        contentType: 'application/json',
      }),
    });

    expect(conflict).toEqual({
      kind: 'conflict',
      reason: 'payload_mismatch',
    });
  });

  it('matches all mutating v2 envelope endpoints', () => {
    expect(isIdempotentEndpoint('POST', '/api/v2/envelope/create')).toBe(true);
    expect(isIdempotentEndpoint('POST', '/api/v2/envelope/use')).toBe(true);
    expect(isIdempotentEndpoint('POST', '/api/v2/envelope/distribute')).toBe(true);
    expect(isIdempotentEndpoint('POST', '/api/v2/envelope/field/create-many')).toBe(true);
    expect(isIdempotentEndpoint('GET', '/api/v2/envelope/create')).toBe(false);
  });
});

describe('buildDetachedSealProof', () => {
  it('computes exact byte-for-byte preSealSha256 and postSealSha256 digests', () => {
    const preBytes = Buffer.from('%PDF-1.7\npre-seal content');
    const postBytes = Buffer.from('%PDF-1.7\npost-seal signed content with PAdES signature');

    const proof = buildDetachedSealProof({
      envelopeId: 'envelope_abc',
      externalId: 'ext-123',
      status: 'COMPLETED',
      sealedAt: '2026-12-26T00:00:00.000Z',
      aatlCertThumbprint: 'a'.repeat(64),
      certSubject: 'CN=Oppulence AATL',
      tsaUrl: 'https://tsa.example.com',
      items: [
        {
          envelopeItemId: 'item_1',
          title: 'NDA.pdf',
          preSealSha256: sha256Hex(preBytes),
          postSealSha256: sha256Hex(postBytes),
          byteLength: postBytes.byteLength,
        },
      ],
    });

    expect(proof.preSealSha256).toBe(sha256Hex(preBytes));
    expect(proof.postSealSha256).toBe(sha256Hex(postBytes));
    expect(proof.tsaSerial).toMatch(/^rfc3161:/);
  });
});
