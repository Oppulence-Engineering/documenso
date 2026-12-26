import { afterEach, describe, expect, it } from 'vitest';

import { normalizeFieldCoordinates } from '../../utils/field-coordinates';
import {
  computeRequestBodyHash,
  executeWithIdempotency,
  type IdempotencyRecord,
  type IdempotencyStore,
  isIdempotentEndpoint,
} from '../public-api/idempotency';
import { detectFieldsWithZdrProvider, isAiDetectFieldsEnabled, resolveZdrOpenAiCompatibleConfig } from './zdr-provider';

const originalDetectEnabled = process.env.NEXT_PRIVATE_AI_DETECT_FIELDS_ENABLED;

afterEach(() => {
  if (originalDetectEnabled === undefined) {
    delete process.env.NEXT_PRIVATE_AI_DETECT_FIELDS_ENABLED;
  } else {
    process.env.NEXT_PRIVATE_AI_DETECT_FIELDS_ENABLED = originalDetectEnabled;
  }
});

const createInMemoryIdempotencyStore = (): IdempotencyStore => {
  const records = new Map<string, IdempotencyRecord>();

  const toKey = (k: { scopeKey: string; method: string; path: string; idempotencyKey: string }) =>
    `${k.scopeKey}:${k.method}:${k.path}:${k.idempotencyKey}`;

  return {
    tryAcquire: async (record) => {
      const key = toKey(record);
      const existing = records.get(key);

      if (existing) {
        return {
          acquired: false,
          existing,
        };
      }

      records.set(key, {
        ...record,
        status: 'IN_PROGRESS',
        responseStatus: null,
        responseBody: null,
        contentType: null,
      });

      return {
        acquired: true,
      };
    },
    get: async (k) => records.get(toKey(k)) ?? null,
    complete: async (k, response) => {
      const key = toKey(k);
      const existing = records.get(key);

      if (existing) {
        records.set(key, {
          ...existing,
          status: 'COMPLETED',
          responseStatus: response.status,
          responseBody: response.body,
          contentType: response.contentType,
        });
      }
    },
    release: async (k) => {
      records.delete(toKey(k));
    },
  };
};

describe('Field auto-placement: normalized [0..1] bbox adapter, Idempotency-Key & ZDR LLM provider', () => {
  it('converts normalized [0..1] bounding boxes to Documenso [0..100] percentages across multi-page documents', () => {
    const portraitSig = normalizeFieldCoordinates({
      page: 1,
      positionX: 0.125,
      positionY: 0.75,
      width: 0.25,
      height: 0.08,
      coordinateSpace: 'normalized_0_1',
      pageCount: 3,
    });

    expect(portraitSig).toEqual({
      page: 1,
      positionX: 12.5,
      positionY: 75,
      width: 25,
      height: 8,
    });

    const landscapeInitials = normalizeFieldCoordinates({
      page: 3,
      positionX: 0.8,
      positionY: 0.9,
      width: 0.2,
      height: 0.1,
      coordinateSpace: 'normalized_0_1',
      pageCount: 3,
    });

    expect(landscapeInitials).toEqual({
      page: 3,
      positionX: 80,
      positionY: 90,
      width: 20,
      height: 10,
    });
  });

  it('rejects out-of-bounds, zero-size, and invalid page coordinates', () => {
    expect(() =>
      normalizeFieldCoordinates({
        page: 1,
        positionX: 0.9,
        positionY: 0.5,
        width: 0.2,
        height: 0.1,
        coordinateSpace: 'normalized_0_1',
      }),
    ).toThrow(/exceeds page bounds/);

    expect(() =>
      normalizeFieldCoordinates({
        page: 1,
        positionX: 1.2,
        positionY: 0.2,
        width: 0.1,
        height: 0.1,
        coordinateSpace: 'normalized_0_1',
      }),
    ).toThrow(/within \[0, 1\]/);

    expect(() =>
      normalizeFieldCoordinates({
        page: 1,
        positionX: 0.1,
        positionY: 0.1,
        width: 0,
        height: 0.1,
        coordinateSpace: 'normalized_0_1',
      }),
    ).toThrow(/strictly greater than 0/);

    expect(() =>
      normalizeFieldCoordinates({
        page: 0,
        positionX: 10,
        positionY: 10,
        width: 20,
        height: 10,
        coordinateSpace: 'percent',
      }),
    ).toThrow(/positive 1-indexed integer/);
  });

  it('deduplicates retried POST /api/v2/envelope/field/create-many calls with the same Idempotency-Key', async () => {
    expect(isIdempotentEndpoint('POST', '/api/v2/envelope/field/create-many')).toBe(true);
    expect(isIdempotentEndpoint('POST', '/api/v2-beta/envelope/field/create-many')).toBe(true);

    const store = createInMemoryIdempotencyStore();
    let executionCount = 0;

    const payloadBytes = new TextEncoder().encode(
      JSON.stringify({
        envelopeId: 'env_idem_1',
        coordinateSpace: 'normalized_0_1',
        data: [
          {
            recipientId: 1,
            type: 'SIGNATURE',
            page: 1,
            positionX: 0.1,
            positionY: 0.8,
            width: 0.2,
            height: 0.08,
          },
        ],
      }),
    );

    const requestHash = computeRequestBodyHash(payloadBytes);

    const first = await executeWithIdempotency({
      store,
      scopeKey: 'scope_team_1',
      method: 'POST',
      path: '/api/v2/envelope/field/create-many',
      idempotencyKey: 'idem-fields-001',
      requestHash,
      execute: async () => {
        executionCount += 1;
        return {
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            data: [{ id: 501, type: 'SIGNATURE' }],
          }),
        };
      },
    });

    const retry = await executeWithIdempotency({
      store,
      scopeKey: 'scope_team_1',
      method: 'POST',
      path: '/api/v2/envelope/field/create-many',
      idempotencyKey: 'idem-fields-001',
      requestHash,
      execute: async () => {
        executionCount += 1;
        return {
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            data: [{ id: 999, type: 'SIGNATURE' }],
          }),
        };
      },
    });

    expect(executionCount).toBe(1);
    expect(first.kind).toBe('executed');
    expect(retry.kind).toBe('replayed');
    if (first.kind === 'executed' && retry.kind === 'replayed') {
      expect(retry.body).toBe(first.body);
    }
  });

  it('honors NEXT_PRIVATE_AI_DETECT_FIELDS_ENABLED=false kill switch with HTTP 403 and zero outbound calls', async () => {
    process.env.NEXT_PRIVATE_AI_DETECT_FIELDS_ENABLED = 'false';

    expect(isAiDetectFieldsEnabled()).toBe(false);

    let fetchCalled = false;

    await expect(
      detectFieldsWithZdrProvider({
        config: {
          baseUrl: 'https://zdr.example.internal/v1',
          apiKey: 'test-key',
          model: 'zdr-vision-1',
        },
        systemPrompt: 'Detect fields',
        recipientContextMessage: 'Recipients: Alice',
        pageNumber: 1,
        imageBuffer: Buffer.from('fake-jpeg'),
        fetchImpl: async () => {
          fetchCalled = true;
          return new Response('{}', { status: 200 });
        },
      }),
    ).rejects.toMatchObject({
      code: 'UNAUTHORIZED',
      statusCode: 403,
    });

    expect(fetchCalled).toBe(false);
  });

  it('calls configured ZDR OpenAI-compatible endpoint with store=false and X-Zero-Data-Retention header', async () => {
    process.env.NEXT_PRIVATE_AI_DETECT_FIELDS_ENABLED = 'true';

    const config = resolveZdrOpenAiCompatibleConfig((key) => {
      const envMap: Record<string, string> = {
        NEXT_PRIVATE_AI_OPENAI_COMPATIBLE_BASE_URL: 'https://zdr-llm.corp.example/v1/',
        NEXT_PRIVATE_AI_OPENAI_COMPATIBLE_API_KEY: 'sk-zdr-test',
        NEXT_PRIVATE_AI_OPENAI_COMPATIBLE_MODEL: 'qwen-vl-zdr',
      };

      return envMap[key];
    });

    expect(config).toEqual({
      baseUrl: 'https://zdr-llm.corp.example/v1',
      apiKey: 'sk-zdr-test',
      model: 'qwen-vl-zdr',
    });

    let capturedUrl = '';
    let capturedHeaders: Record<string, string> = {};
    let capturedBody: Record<string, unknown> = {};

    const fields = await detectFieldsWithZdrProvider({
      config: config!,
      systemPrompt: 'Detect empty form fields',
      recipientContextMessage: 'Recipient 1: Alice',
      pageNumber: 2,
      imageBuffer: Buffer.from('jpeg-bytes'),
      fetchImpl: async (input, init) => {
        capturedUrl = String(input);
        capturedHeaders = (init?.headers as Record<string, string>) ?? {};
        capturedBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;

        return new Response(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    fields: [
                      {
                        type: 'SIGNATURE',
                        recipientKey: 'recipient_1',
                        box2d: [700, 100, 780, 350],
                        confidence: 'high',
                      },
                    ],
                  }),
                },
              },
            ],
          }),
          {
            status: 200,
            headers: {
              'content-type': 'application/json',
            },
          },
        );
      },
    });

    expect(capturedUrl).toBe('https://zdr-llm.corp.example/v1/chat/completions');
    expect(capturedHeaders['x-zero-data-retention']).toBe('true');
    expect(capturedHeaders.authorization).toBe('Bearer sk-zdr-test');
    expect(capturedBody.store).toBe(false);
    expect(capturedBody.model).toBe('qwen-vl-zdr');
    expect(fields).toHaveLength(1);
    expect(fields[0].type).toBe('SIGNATURE');
  });
});
