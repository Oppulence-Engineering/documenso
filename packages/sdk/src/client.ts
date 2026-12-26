import { randomUUID } from 'node:crypto';

import {
  DOCUMENSO_IDEMPOTENT_MUTATING_PATHS,
  DOCUMENSO_OPENAPI_OPERATIONS,
  DOCUMENSO_OPENAPI_PATH_COUNT,
  DOCUMENSO_OPENAPI_VERSION,
} from './generated/openapi-manifest';
import type { DocumensoApiMethodForPath, DocumensoApiPath, DocumensoApiPaths } from './generated/openapi-types';

export type { DocumensoApiMethodForPath, DocumensoApiPath, DocumensoApiPaths };
export {
  DOCUMENSO_IDEMPOTENT_MUTATING_PATHS,
  DOCUMENSO_OPENAPI_OPERATIONS,
  DOCUMENSO_OPENAPI_PATH_COUNT,
  DOCUMENSO_OPENAPI_VERSION,
};

export type DocumensoApiError = Error & {
  readonly isDocumensoApiError: true;
  readonly status: number;
  readonly code: string;
  readonly path: string;
  readonly method: string;
  readonly body: unknown;
};

export const createDocumensoApiError = ({
  message,
  status,
  code,
  path,
  method,
  body,
}: {
  message: string;
  status: number;
  code: string;
  path: string;
  method: string;
  body: unknown;
}): DocumensoApiError => {
  return Object.assign(new Error(message), {
    name: 'DocumensoApiError',
    isDocumensoApiError: true as const,
    status,
    code,
    path,
    method,
    body,
  });
};

export const isDocumensoApiError = (error: unknown): error is DocumensoApiError => {
  return Boolean(error && typeof error === 'object' && 'isDocumensoApiError' in error);
};

export type DocumensoClientConfig = {
  /**
   * Base URL of the self-hosted Documenso instance (e.g. `https://sign.oppulence.ai`).
   * May include or omit the `/api/v2` suffix.
   */
  baseUrl: string;
  apiToken: string;
  teamId?: number | string;
  organisationId?: string;
  fetch?: typeof fetch;
  defaultTimeoutMs?: number;
  /**
   * Maximum retry attempts on transient 429/5xx/network errors when the request is
   * safe to retry (GET or mutating POST carrying an `Idempotency-Key`). Default: 2.
   */
  maxRetries?: number;
  retryBaseDelayMs?: number;
  autoIdempotencyKey?: boolean;
};

type OperationFor<
  P extends DocumensoApiPath,
  M extends DocumensoApiMethodForPath<P>,
> = DocumensoApiPaths[P][M] extends {
  params: infer Params;
  query: infer Query;
  body: infer Body;
  response: infer Response;
}
  ? {
      params: Params;
      query: Query;
      body: Body;
      response: Response;
    }
  : never;

export type DocumensoRequestOptions<P extends DocumensoApiPath, M extends DocumensoApiMethodForPath<P>> = {
  params?: OperationFor<P, M>['params'] extends never ? undefined : OperationFor<P, M>['params'];
  query?: OperationFor<P, M>['query'] extends never ? undefined : OperationFor<P, M>['query'];
  body?: OperationFor<P, M>['body'] extends never ? undefined : OperationFor<P, M>['body'];
  idempotencyKey?: string;
  headers?: Record<string, string>;
  timeoutMs?: number;
  signal?: AbortSignal;
  teamId?: number | string;
  organisationId?: string;
};

const normalizeApiBaseUrl = (baseUrl: string): string => {
  const trimmed = baseUrl.trim();
  let end = trimmed.length;

  while (end > 0 && trimmed.charCodeAt(end - 1) === 47) {
    end -= 1;
  }

  const withoutTrailingSlashes = trimmed.slice(0, end);

  if (withoutTrailingSlashes.endsWith('/api/v2')) {
    return withoutTrailingSlashes;
  }

  return `${withoutTrailingSlashes}/api/v2`;
};

const interpolatePath = (template: string, params?: Record<string, unknown>): string => {
  return template
    .split('/')
    .map((segment) => {
      if (segment.length >= 3 && segment.startsWith('{') && segment.endsWith('}')) {
        const rawKey = segment.slice(1, -1);
        const value = params?.[rawKey];

        if (value === undefined || value === null || value === '') {
          throw new Error(`Missing required path parameter "${rawKey}" for ${template}`);
        }

        return encodeURIComponent(String(value));
      }

      return segment;
    })
    .join('/');
};

const appendQueryParams = (url: URL, query?: Record<string, unknown>): void => {
  if (!query) {
    return;
  }

  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null) {
      continue;
    }

    if (Array.isArray(value)) {
      for (const item of value) {
        if (item !== undefined && item !== null) {
          url.searchParams.append(key, String(item));
        }
      }
      continue;
    }

    url.searchParams.set(key, String(value));
  }
};

const isTransientStatus = (status: number): boolean => {
  return status === 408 || status === 429 || status === 502 || status === 503 || status === 504;
};

const sleep = (ms: number): Promise<void> => {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
};

export const createDocumensoClient = (config: DocumensoClientConfig) => {
  const apiBase = normalizeApiBaseUrl(config.baseUrl);
  const fetchImpl = config.fetch ?? fetch;
  const defaultTimeoutMs = config.defaultTimeoutMs ?? 30_000;
  const maxRetries = config.maxRetries ?? 2;
  const retryBaseDelayMs = config.retryBaseDelayMs ?? 250;
  const autoIdempotencyKey = config.autoIdempotencyKey ?? true;

  const request = async <P extends DocumensoApiPath, M extends DocumensoApiMethodForPath<P>>(
    method: M,
    path: P,
    options?: DocumensoRequestOptions<P, M>,
  ): Promise<OperationFor<P, M>['response']> => {
    const resolvedPath = interpolatePath(path, options?.params as Record<string, unknown> | undefined);
    const url = new URL(`${apiBase}${resolvedPath}`);
    appendQueryParams(url, options?.query as Record<string, unknown> | undefined);

    const isIdempotentPost = method === 'POST' && DOCUMENSO_IDEMPOTENT_MUTATING_PATHS.has(path);
    const effectiveIdempotencyKey =
      options?.idempotencyKey ?? (autoIdempotencyKey && isIdempotentPost ? randomUUID() : undefined);

    const headers: Record<string, string> = {
      Accept: 'application/json',
      Authorization: `Bearer ${config.apiToken}`,
      ...(options?.headers ?? {}),
    };

    const effectiveTeamId = options?.teamId ?? config.teamId;
    const effectiveOrgId = options?.organisationId ?? config.organisationId;

    if (effectiveTeamId !== undefined) {
      headers['x-team-id'] = String(effectiveTeamId);
    }

    if (effectiveOrgId !== undefined) {
      headers['x-organisation-id'] = effectiveOrgId;
    }

    if (effectiveIdempotencyKey) {
      headers['Idempotency-Key'] = effectiveIdempotencyKey;
    }

    let requestBody: BodyInit | undefined;

    if (options?.body !== undefined) {
      if (typeof FormData !== 'undefined' && options.body instanceof FormData) {
        requestBody = options.body;
      } else {
        headers['Content-Type'] = 'application/json';
        requestBody = JSON.stringify(options.body);
      }
    }

    const canRetry = method === 'GET' || Boolean(effectiveIdempotencyKey);
    const totalAttempts = canRetry ? maxRetries + 1 : 1;

    let lastError: unknown;

    for (let attempt = 0; attempt < totalAttempts; attempt += 1) {
      const timeoutMs = options?.timeoutMs ?? defaultTimeoutMs;
      const timeoutSignal = AbortSignal.timeout(timeoutMs);
      const signal = options?.signal ? AbortSignal.any([options.signal, timeoutSignal]) : timeoutSignal;

      try {
        const response = await fetchImpl(url.toString(), {
          method,
          headers,
          body: requestBody,
          signal,
        });

        const contentType = (response.headers.get('content-type') ?? '').toLowerCase();

        if (!response.ok) {
          const parsedBody = contentType.includes('application/json')
            ? await response.json().catch(() => null)
            : await response.text().catch(() => '');

          const errCode =
            parsedBody && typeof parsedBody === 'object' && 'code' in parsedBody && typeof parsedBody.code === 'string'
              ? parsedBody.code
              : `HTTP_${response.status}`;

          const errMessage =
            parsedBody &&
            typeof parsedBody === 'object' &&
            'message' in parsedBody &&
            typeof parsedBody.message === 'string'
              ? parsedBody.message
              : `Documenso API ${method} ${path} failed with status ${response.status}`;

          const apiErr = createDocumensoApiError({
            message: errMessage,
            status: response.status,
            code: errCode,
            path,
            method,
            body: parsedBody,
          });

          if (attempt + 1 < totalAttempts && isTransientStatus(response.status)) {
            lastError = apiErr;
            await sleep(retryBaseDelayMs * 2 ** attempt);
            continue;
          }

          throw apiErr;
        }

        if (response.status === 204) {
          return undefined as OperationFor<P, M>['response'];
        }

        if (contentType.includes('application/pdf') || contentType.includes('application/octet-stream')) {
          return (await response.arrayBuffer()) as OperationFor<P, M>['response'];
        }

        if (contentType.includes('application/json')) {
          return (await response.json()) as OperationFor<P, M>['response'];
        }

        return (await response.text()) as OperationFor<P, M>['response'];
      } catch (err) {
        if (isDocumensoApiError(err)) {
          throw err;
        }

        if (options?.signal?.aborted || attempt + 1 >= totalAttempts) {
          throw err;
        }

        lastError = err;
        await sleep(retryBaseDelayMs * 2 ** attempt);
      }
    }

    throw lastError;
  };

  type BatchStatusResponse = DocumensoApiPaths['/envelope/batch/{batchId}']['GET']['response'];
  type ChangesQuery = DocumensoApiPaths['/envelope/changes']['GET']['query'];
  type ChangesResponse = DocumensoApiPaths['/envelope/changes']['GET']['response'];

  const envelopes = {
    get: (envelopeId: string, opts?: { teamId?: number | string }) =>
      request('GET', '/envelope/{envelopeId}', {
        params: { envelopeId },
        teamId: opts?.teamId,
      }),

    create: (body: FormData, opts?: { idempotencyKey?: string; teamId?: number | string }) =>
      request('POST', '/envelope/create', {
        body,
        idempotencyKey: opts?.idempotencyKey,
        teamId: opts?.teamId,
      }),

    use: (body: FormData, opts?: { idempotencyKey?: string; teamId?: number | string }) =>
      request('POST', '/envelope/use', {
        body,
        idempotencyKey: opts?.idempotencyKey,
        teamId: opts?.teamId,
      }),

    batchUse: (
      body: DocumensoApiPaths['/envelope/batch-use']['POST']['body'],
      opts?: { idempotencyKey?: string; teamId?: number | string },
    ) =>
      request('POST', '/envelope/batch-use', {
        body,
        idempotencyKey: opts?.idempotencyKey,
        teamId: opts?.teamId,
      }),

    getBatch: (batchId: string, opts?: { teamId?: number | string }) =>
      request('GET', '/envelope/batch/{batchId}', {
        params: { batchId },
        teamId: opts?.teamId,
      }),

    pollBatch: async (
      batchId: string,
      opts?: { pollIntervalMs?: number; timeoutMs?: number; teamId?: number | string },
    ): Promise<BatchStatusResponse> => {
      const pollIntervalMs = opts?.pollIntervalMs ?? 1_000;
      const deadline = Date.now() + (opts?.timeoutMs ?? 120_000);

      while (true) {
        const snapshot = await request('GET', '/envelope/batch/{batchId}', {
          params: { batchId },
          teamId: opts?.teamId,
        });

        if (snapshot.status !== 'QUEUED' && snapshot.status !== 'PROCESSING') {
          return snapshot;
        }

        if (Date.now() >= deadline) {
          throw new Error(`Timed out waiting for batch ${batchId} (last status: ${snapshot.status})`);
        }

        await sleep(pollIntervalMs);
      }
    },

    distribute: (
      body: DocumensoApiPaths['/envelope/distribute']['POST']['body'],
      opts?: { idempotencyKey?: string; teamId?: number | string },
    ) =>
      request('POST', '/envelope/distribute', {
        body,
        idempotencyKey: opts?.idempotencyKey,
        teamId: opts?.teamId,
      }),

    getStructuredValues: (envelopeId: string, opts?: { redactPii?: boolean; teamId?: number | string }) =>
      request('GET', '/envelope/{envelopeId}/structured-values', {
        params: { envelopeId },
        query: opts?.redactPii !== undefined ? { redactPii: opts.redactPii } : undefined,
        teamId: opts?.teamId,
      }),

    getSealProof: (envelopeId: string, opts?: { teamId?: number | string }) =>
      request('GET', '/envelope/{envelopeId}/seal-proof', {
        params: { envelopeId },
        teamId: opts?.teamId,
      }),

    verifyAuditChain: (envelopeId: string, opts?: { teamId?: number | string }) =>
      request('GET', '/envelope/{envelopeId}/audit-chain/verify', {
        params: { envelopeId },
        teamId: opts?.teamId,
      }),

    getChanges: (query?: ChangesQuery, opts?: { teamId?: number | string }) =>
      request('GET', '/envelope/changes', {
        query,
        teamId: opts?.teamId,
      }),

    iterateChanges: async function* (
      initialQuery?: ChangesQuery,
      opts?: { teamId?: number | string; maxPages?: number },
    ): AsyncGenerator<ChangesResponse, void, unknown> {
      let cursor = initialQuery?.cursor;
      const maxPages = opts?.maxPages ?? 1_000;

      for (let page = 0; page < maxPages; page += 1) {
        const result = await request('GET', '/envelope/changes', {
          query: {
            ...initialQuery,
            ...(cursor ? { cursor } : {}),
          },
          teamId: opts?.teamId,
        });

        yield result;

        if (!result.hasMore || !result.nextCursor) {
          break;
        }

        cursor = result.nextCursor;
      }
    },

    createRelation: (
      envelopeId: string,
      body: DocumensoApiPaths['/envelope/{envelopeId}/relations']['POST']['body'],
      opts?: { teamId?: number | string },
    ) =>
      request('POST', '/envelope/{envelopeId}/relations', {
        params: { envelopeId },
        body,
        teamId: opts?.teamId,
      }),

    getRelations: (envelopeId: string, opts?: { teamId?: number | string }) =>
      request('GET', '/envelope/{envelopeId}/relations', {
        params: { envelopeId },
        teamId: opts?.teamId,
      }),

    getRevisionComments: (envelopeId: string, opts?: { teamId?: number | string }) =>
      request('GET', '/envelope/{envelopeId}/revision-comments', {
        params: { envelopeId },
        teamId: opts?.teamId,
      }),

    submitRevisionComments: (
      body: DocumensoApiPaths['/envelope/revision-comments/submit']['POST']['body'],
      opts?: { teamId?: number | string },
    ) =>
      request('POST', '/envelope/revision-comments/submit', {
        body,
        teamId: opts?.teamId,
      }),

    updateItems: (
      body: DocumensoApiPaths['/envelope/item/update-many']['POST']['body'],
      opts?: { teamId?: number | string },
    ) =>
      request('POST', '/envelope/item/update-many', {
        body,
        teamId: opts?.teamId,
      }),

    downloadItem: (envelopeItemId: string, opts?: { teamId?: number | string }) =>
      request('GET', '/envelope/item/{envelopeItemId}/download', {
        params: { envelopeItemId },
        teamId: opts?.teamId,
      }),

    getSignerAttachments: (envelopeId: string, opts?: { teamId?: number | string }) =>
      request('GET', '/envelope/{envelopeId}/signer-attachments', {
        params: { envelopeId },
        teamId: opts?.teamId,
      }),

    setLegalHold: (
      envelopeId: string,
      body: DocumensoApiPaths['/envelope/{envelopeId}/legal-hold']['POST']['body'],
      opts?: { teamId?: number | string },
    ) =>
      request('POST', '/envelope/{envelopeId}/legal-hold', {
        params: { envelopeId },
        body,
        teamId: opts?.teamId,
      }),

    shred: (
      envelopeId: string,
      body: DocumensoApiPaths['/envelope/{envelopeId}/shred']['POST']['body'],
      opts?: { teamId?: number | string },
    ) =>
      request('POST', '/envelope/{envelopeId}/shred', {
        params: { envelopeId },
        body,
        teamId: opts?.teamId,
      }),

    getShredCertificate: (envelopeId: string, opts?: { teamId?: number | string }) =>
      request('GET', '/envelope/{envelopeId}/shred-certificate', {
        params: { envelopeId },
        teamId: opts?.teamId,
      }),

    compile: (
      body: DocumensoApiPaths['/envelope/compile']['POST']['body'],
      opts?: { idempotencyKey?: string; teamId?: number | string },
    ) =>
      request('POST', '/envelope/compile', {
        body,
        idempotencyKey: opts?.idempotencyKey,
        teamId: opts?.teamId,
      }),

    compileReplaceItem: (
      envelopeId: string,
      envelopeItemId: string,
      body: DocumensoApiPaths['/envelope/{envelopeId}/item/{envelopeItemId}/replace']['POST']['body'],
      opts?: { teamId?: number | string },
    ) =>
      request('POST', '/envelope/{envelopeId}/item/{envelopeItemId}/replace', {
        params: { envelopeId, envelopeItemId },
        body,
        teamId: opts?.teamId,
      }),

    getEvidenceBundle: (
      envelopeId: string,
      query?: DocumensoApiPaths['/envelope/{envelopeId}/evidence-bundle']['GET']['query'],
      opts?: { teamId?: number | string },
    ) =>
      request('GET', '/envelope/{envelopeId}/evidence-bundle', {
        params: { envelopeId },
        query,
        teamId: opts?.teamId,
      }),

    recordEngagement: (
      body: DocumensoApiPaths['/envelope/engagement/record']['POST']['body'],
      opts?: { teamId?: number | string },
    ) =>
      request('POST', '/envelope/engagement/record', {
        body,
        teamId: opts?.teamId,
      }),

    getEngagement: (envelopeId: string, opts?: { teamId?: number | string }) =>
      request('GET', '/envelope/{envelopeId}/engagement', {
        params: { envelopeId },
        teamId: opts?.teamId,
      }),

    getVersions: (
      envelopeId: string,
      query?: DocumensoApiPaths['/envelope/{envelopeId}/versions']['GET']['query'],
      opts?: { teamId?: number | string },
    ) =>
      request('GET', '/envelope/{envelopeId}/versions', {
        params: { envelopeId },
        query,
        teamId: opts?.teamId,
      }),

    diffVersions: (
      envelopeId: string,
      query: DocumensoApiPaths['/envelope/{envelopeId}/versions/diff']['GET']['query'],
      opts?: { teamId?: number | string },
    ) =>
      request('GET', '/envelope/{envelopeId}/versions/diff', {
        params: { envelopeId },
        query,
        teamId: opts?.teamId,
      }),

    resolveRevisionComments: (
      envelopeId: string,
      body: DocumensoApiPaths['/envelope/{envelopeId}/revision-comments/resolve']['POST']['body'],
      opts?: { teamId?: number | string },
    ) =>
      request('POST', '/envelope/{envelopeId}/revision-comments/resolve', {
        params: { envelopeId },
        body,
        teamId: opts?.teamId,
      }),

    reassignRecipient: (
      body: DocumensoApiPaths['/envelope/recipient/reassign']['POST']['body'],
      opts?: { teamId?: number | string },
    ) =>
      request('POST', '/envelope/recipient/reassign', {
        body,
        teamId: opts?.teamId,
      }),

    issueStepUpReceipt: (
      body: DocumensoApiPaths['/envelope/recipient/step-up']['POST']['body'],
      opts?: { teamId?: number | string },
    ) =>
      request('POST', '/envelope/recipient/step-up', {
        body,
        teamId: opts?.teamId,
      }),

    setSchedule: (
      envelopeId: string,
      body: DocumensoApiPaths['/envelope/{envelopeId}/schedule']['POST']['body'],
      opts?: { teamId?: number | string },
    ) =>
      request('POST', '/envelope/{envelopeId}/schedule', {
        params: { envelopeId },
        body,
        teamId: opts?.teamId,
      }),
  };

  const organisations = {
    listVerifications: (
      organisationId: string,
      query?: DocumensoApiPaths['/organisation/{organisationId}/verifications']['GET']['query'],
      opts?: { organisationId?: string },
    ) =>
      request('GET', '/organisation/{organisationId}/verifications', {
        params: { organisationId },
        query,
        organisationId: opts?.organisationId ?? organisationId,
      }),
  };

  const webhooks = {
    listDlq: (query?: DocumensoApiPaths['/webhook/dlq']['GET']['query'], opts?: { teamId?: number | string }) =>
      request('GET', '/webhook/dlq', {
        query,
        teamId: opts?.teamId,
      }),

    replayDlq: (webhookCallId: string, opts?: { teamId?: number | string }) =>
      request('POST', '/webhook/dlq/{webhookCallId}/replay', {
        params: { webhookCallId },
        teamId: opts?.teamId,
      }),

    dryRunFieldValidate: (
      body: DocumensoApiPaths['/webhook/field-validate/dry-run']['POST']['body'],
      opts?: { teamId?: number | string },
    ) =>
      request('POST', '/webhook/field-validate/dry-run', {
        body,
        teamId: opts?.teamId,
      }),
  };

  const embedding = {
    createPresignToken: (
      body: DocumensoApiPaths['/embedding/create-presign-token']['POST']['body'],
      opts?: { teamId?: number | string },
    ) =>
      request('POST', '/embedding/create-presign-token', {
        body,
        teamId: opts?.teamId,
      }),
  };

  const verify = {
    bySha256: (sha256: string) =>
      request('GET', '/verify/{sha256}', {
        params: { sha256 },
      }),
  };

  return {
    baseUrl: apiBase,
    request,
    envelopes,
    organisations,
    webhooks,
    embedding,
    verify,
  };
};

export type DocumensoClient = ReturnType<typeof createDocumensoClient>;
