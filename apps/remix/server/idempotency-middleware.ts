import { getOptionalNonEmbedSession } from '@documenso/auth/server/lib/session/embed-session-restrictions';
import { getBasePath } from '@documenso/lib/constants/app';
import { getApiTokenByToken } from '@documenso/lib/server-only/public-api/get-api-token-by-token';
import {
  computeIdempotencyScopeKey,
  computeMultipartFormDataHash,
  computeRequestBodyHash,
  executeWithIdempotency,
  type IdempotencyRecord,
  type IdempotencyStore,
  isIdempotentEndpoint,
} from '@documenso/lib/server-only/public-api/idempotency';
import { prisma } from '@documenso/prisma';
import { Prisma } from '@prisma/client';
import { createMiddleware } from 'hono/factory';

import type { HonoEnv } from './router';

// Reclaim abandoned IN_PROGRESS rows if a worker crashed or lost DB connectivity mid-flight.
const STALE_IN_PROGRESS_LOCK_MS = 60_000;

const stripBasePath = (rawPath: string): string => {
  const basePath = getBasePath();

  if (basePath && rawPath.startsWith(basePath)) {
    return rawPath.slice(basePath.length) || '/';
  }

  return rawPath;
};

const resolveVerifiedAuthCredential = async (
  c: Parameters<Parameters<typeof createMiddleware<HonoEnv>>[0]>[0],
): Promise<string | null> => {
  const authorizationHeader = c.req.header('authorization')?.trim();

  if (authorizationHeader) {
    const [token] = authorizationHeader.split('Bearer ').filter((part) => part.length > 0);
    if (!token) {
      return null;
    }

    const verifiedToken = await getApiTokenByToken({
      token,
      bypassRateLimit: true,
    }).catch(() => null);

    if (!verifiedToken || verifiedToken.user.disabled) {
      return null;
    }

    return `api:${verifiedToken.id}`;
  }

  const session = await getOptionalNonEmbedSession(c).catch(() => null);

  if (!session?.isAuthenticated || session.user.disabled) {
    return null;
  }

  return `session:${session.session.id}`;
};

const createPrismaIdempotencyStore = (): IdempotencyStore => ({
  async tryAcquire(record) {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const lockAcquiredAt = new Date();

      try {
        await prisma.apiIdempotencyKey.create({
          data: {
            scopeKey: record.scopeKey,
            method: record.method,
            path: record.path,
            idempotencyKey: record.idempotencyKey,
            requestHash: record.requestHash,
            status: 'IN_PROGRESS',
            createdAt: lockAcquiredAt,
            expiresAt: record.expiresAt,
          },
        });

        return { acquired: true, lockAcquiredAt };
      } catch (error) {
        if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002') {
          const existing = await prisma.apiIdempotencyKey.findUnique({
            where: {
              scopeKey_method_path_idempotencyKey: {
                scopeKey: record.scopeKey,
                method: record.method,
                path: record.path,
                idempotencyKey: record.idempotencyKey,
              },
            },
          });

          if (!existing) {
            // Prior holder released between create() and findUnique(); retry create once.
            continue;
          }

          const now = new Date();
          const staleLockCutoff = new Date(now.getTime() - STALE_IN_PROGRESS_LOCK_MS);
          const canReclaim =
            existing.expiresAt <= now || (existing.status === 'IN_PROGRESS' && existing.createdAt <= staleLockCutoff);

          if (canReclaim) {
            const reclaimed = await prisma.apiIdempotencyKey.updateMany({
              where: {
                id: existing.id,
                OR: [
                  {
                    expiresAt: {
                      lte: now,
                    },
                  },
                  {
                    status: 'IN_PROGRESS',
                    createdAt: {
                      lte: staleLockCutoff,
                    },
                  },
                ],
              },
              data: {
                requestHash: record.requestHash,
                status: 'IN_PROGRESS',
                responseStatus: null,
                responseBody: null,
                contentType: null,
                createdAt: now,
                expiresAt: record.expiresAt,
              },
            });

            if (reclaimed.count === 1) {
              return { acquired: true, lockAcquiredAt: now };
            }

            const refreshed = await prisma.apiIdempotencyKey.findUnique({
              where: {
                scopeKey_method_path_idempotencyKey: {
                  scopeKey: record.scopeKey,
                  method: record.method,
                  path: record.path,
                  idempotencyKey: record.idempotencyKey,
                },
              },
            });

            if (refreshed) {
              return {
                acquired: false,
                existing: {
                  ...refreshed,
                  status: refreshed.status === 'COMPLETED' ? 'COMPLETED' : 'IN_PROGRESS',
                } as IdempotencyRecord,
              };
            }

            continue;
          }

          return {
            acquired: false,
            existing: {
              ...existing,
              status: existing.status === 'COMPLETED' ? 'COMPLETED' : 'IN_PROGRESS',
            } as IdempotencyRecord,
          };
        }

        throw error;
      }
    }

    throw new Error('Unable to acquire idempotency lock after concurrent release');
  },

  async get(key) {
    const existing = await prisma.apiIdempotencyKey.findUnique({
      where: {
        scopeKey_method_path_idempotencyKey: key,
      },
    });

    if (!existing) {
      return null;
    }

    return {
      ...existing,
      status: existing.status === 'COMPLETED' ? 'COMPLETED' : 'IN_PROGRESS',
    };
  },

  async complete(key, response, lockAcquiredAt) {
    await prisma.apiIdempotencyKey
      .updateMany({
        where: {
          scopeKey: key.scopeKey,
          method: key.method,
          path: key.path,
          idempotencyKey: key.idempotencyKey,
          status: 'IN_PROGRESS',
          ...(lockAcquiredAt ? { createdAt: lockAcquiredAt } : {}),
        },
        data: {
          status: 'COMPLETED',
          responseStatus: response.status,
          responseBody: response.body,
          contentType: response.contentType,
        },
      })
      .catch(() => null);
  },

  async release(key, lockAcquiredAt) {
    await prisma.apiIdempotencyKey
      .deleteMany({
        where: {
          scopeKey: key.scopeKey,
          method: key.method,
          path: key.path,
          idempotencyKey: key.idempotencyKey,
          status: 'IN_PROGRESS',
          ...(lockAcquiredAt ? { createdAt: lockAcquiredAt } : {}),
        },
      })
      .catch(() => null);
  },
});

const store = createPrismaIdempotencyStore();

export const idempotencyMiddleware = createMiddleware<HonoEnv>(async (c, next) => {
  const idempotencyKey = c.req.header('idempotency-key')?.trim();
  const normalizedPath = stripBasePath(c.req.path).replace(/\/+$/, '');

  if (!idempotencyKey || !isIdempotentEndpoint(c.req.method, normalizedPath)) {
    return await next();
  }

  // Verify caller credentials are active (not revoked, expired, disabled, or embed-only)
  // BEFORE touching ApiIdempotencyKey so revoked credentials can never replay cached responses
  // or trigger 409 existence oracles. Unauthenticated/invalid requests fall through to next()
  // so downstream auth middleware emits the standard 401/403 response.
  const authCredential = await resolveVerifiedAuthCredential(c);

  if (!authCredential) {
    return await next();
  }

  if (idempotencyKey.length > 255) {
    return c.json({ error: 'Idempotency-Key header exceeds maximum length of 255 characters' }, 400);
  }

  const mediaType = (c.req.header('content-type') ?? '').split(';')[0]?.trim().toLowerCase() ?? '';
  let requestHash: string;

  if (mediaType === 'multipart/form-data') {
    try {
      const formData = await c.req.raw.clone().formData();
      requestHash = await computeMultipartFormDataHash(formData);
    } catch {
      return c.json({ error: 'Malformed multipart/form-data request body' }, 400);
    }
  } else {
    const bodyBuffer = new Uint8Array(await c.req.raw.clone().arrayBuffer());
    requestHash = computeRequestBodyHash(bodyBuffer);
  }

  const scopeKey = computeIdempotencyScopeKey({
    authorizationHeader: authCredential,
    teamIdHeader: c.req.header('x-team-id'),
    organisationIdHeader: c.req.header('x-organisation-id'),
  });

  const outcome = await executeWithIdempotency({
    store,
    scopeKey,
    method: c.req.method.toUpperCase(),
    path: normalizedPath,
    idempotencyKey,
    requestHash,
    execute: async () => {
      await next();

      const contentType = c.res.headers.get('content-type') ?? 'application/json';
      const body = await c.res.clone().text();

      return {
        status: c.res.status,
        body,
        contentType,
      };
    },
  });

  if (outcome.kind === 'conflict') {
    const message =
      outcome.reason === 'payload_mismatch'
        ? 'Idempotency-Key was already used with a different request payload'
        : 'A request with this Idempotency-Key is currently in progress';

    return c.json(
      {
        error: message,
        code: 'IDEMPOTENCY_KEY_CONFLICT',
      },
      409,
    );
  }

  if (outcome.kind === 'replayed') {
    return new Response(outcome.body, {
      status: outcome.status,
      headers: {
        'Content-Type': outcome.contentType,
        'Idempotency-Replayed': 'true',
      },
    });
  }
});
