import {
  computeIdempotencyScopeKey,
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

const createPrismaIdempotencyStore = (): IdempotencyStore => ({
  async tryAcquire(record) {
    try {
      await prisma.apiIdempotencyKey.create({
        data: {
          scopeKey: record.scopeKey,
          method: record.method,
          path: record.path,
          idempotencyKey: record.idempotencyKey,
          requestHash: record.requestHash,
          status: 'IN_PROGRESS',
          expiresAt: record.expiresAt,
        },
      });

      return { acquired: true };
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

        if (existing && existing.expiresAt <= new Date()) {
          // Expired record: replace atomically.
          await prisma.apiIdempotencyKey.update({
            where: {
              id: existing.id,
            },
            data: {
              requestHash: record.requestHash,
              status: 'IN_PROGRESS',
              responseStatus: null,
              responseBody: null,
              contentType: null,
              expiresAt: record.expiresAt,
            },
          });

          return { acquired: true };
        }

        if (existing) {
          return {
            acquired: false,
            existing: {
              ...existing,
              status: existing.status === 'COMPLETED' ? 'COMPLETED' : 'IN_PROGRESS',
            } as IdempotencyRecord,
          };
        }
      }

      throw error;
    }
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

  async complete(key, response) {
    await prisma.apiIdempotencyKey
      .update({
        where: {
          scopeKey_method_path_idempotencyKey: key,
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

  async release(key) {
    await prisma.apiIdempotencyKey
      .delete({
        where: {
          scopeKey_method_path_idempotencyKey: key,
        },
      })
      .catch(() => null);
  },
});

const store = createPrismaIdempotencyStore();

export const idempotencyMiddleware = createMiddleware<HonoEnv>(async (c, next) => {
  const idempotencyKey = c.req.header('idempotency-key')?.trim();

  if (!idempotencyKey || !isIdempotentEndpoint(c.req.method, c.req.path)) {
    return await next();
  }

  if (idempotencyKey.length > 255) {
    return c.json({ error: 'Idempotency-Key header exceeds maximum length of 255 characters' }, 400);
  }

  // Clone before reading so downstream OpenAPI handlers can still read the body stream cleanly.
  const bodyBuffer = new Uint8Array(await c.req.raw.clone().arrayBuffer());
  const requestHash = computeRequestBodyHash(bodyBuffer);

  const scopeKey = computeIdempotencyScopeKey({
    authorizationHeader: c.req.header('authorization'),
    teamIdHeader: c.req.header('x-team-id'),
    organisationIdHeader: c.req.header('x-organisation-id'),
  });

  const outcome = await executeWithIdempotency({
    store,
    scopeKey,
    method: c.req.method.toUpperCase(),
    path: c.req.path.replace(/\/+$/, ''),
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
