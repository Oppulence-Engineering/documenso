/// <reference types="@documenso/prisma/types/types.d.ts" />
import { AsyncLocalStorage } from 'node:async_hooks';
import { PrismaClient } from '@prisma/client';
import { readReplicas } from '@prisma/extension-read-replicas';
import { Kysely, PostgresAdapter, PostgresIntrospector, PostgresQueryCompiler } from 'kysely';
import kyselyExtension from 'prisma-extension-kysely';

import type { DB } from './generated/types';
import { getDatabaseUrl } from './helper';
import { remember } from './utils/remember';

export type AuditLogWriteEvent =
  | {
      source: 'DOCUMENT_AUDIT_LOG';
      rows: Array<Record<string, unknown>>;
    }
  | {
      source: 'USER_SECURITY_AUDIT_LOG';
      rows: Array<Record<string, unknown>>;
    };

export type AuditLogWriteListener = (event: AuditLogWriteEvent) => void;

const auditLogWriteListeners = remember('auditLogWriteListeners', () => new Set<AuditLogWriteListener>());
const txAuditBufferStorage = remember('txAuditBufferStorage', () => new AsyncLocalStorage<AuditLogWriteEvent[]>());

export const registerAuditLogWriteListener = (listener: AuditLogWriteListener): (() => void) => {
  auditLogWriteListeners.add(listener);

  return () => {
    auditLogWriteListeners.delete(listener);
  };
};

const flushAuditLogListeners = (event: AuditLogWriteEvent): void => {
  if (auditLogWriteListeners.size === 0 || event.rows.length === 0) {
    return;
  }

  setImmediate(() => {
    for (const listener of auditLogWriteListeners) {
      try {
        listener(event);
      } catch (err) {
        console.error('[PRISMA]: Audit log write listener error', err);
      }
    }
  });
};

const notifyAuditLogListeners = (event: AuditLogWriteEvent): void => {
  if (auditLogWriteListeners.size === 0 || event.rows.length === 0) {
    return;
  }

  // Buffer audit writes made inside interactive $transaction callbacks and flush only on commit
  // so rolled-back writes are never streamed and committed rows are always visible to listeners.
  const txBuffer = txAuditBufferStorage.getStore();

  if (txBuffer) {
    txBuffer.push(event);
    return;
  }

  flushAuditLogListeners(event);
};

const basePrisma = remember(
  'basePrisma',
  () =>
    new PrismaClient({
      datasourceUrl: getDatabaseUrl(),
      transactionOptions: {
        maxWait: 5000,
        timeout: 10000,
      },
    }),
);

const wrapWithTxAuditBuffer = <T extends object>(client: T): T => {
  return new Proxy(client, {
    get(target, prop) {
      if (prop === '$transaction') {
        const originalTx = Reflect.get(target, prop, target);

        return async (arg: unknown, options?: unknown) => {
          if (typeof arg === 'function') {
            const txBuffer: AuditLogWriteEvent[] = [];

            const result = await txAuditBufferStorage.run(txBuffer, async () => {
              // eslint-disable-next-line @typescript-eslint/no-explicit-any
              return await (originalTx as any).call(target, arg, options);
            });

            for (const event of txBuffer) {
              flushAuditLogListeners(event);
            }

            return result;
          }

          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          return await (originalTx as any).call(target, arg, options);
        };
      }

      const value = Reflect.get(target, prop, target);

      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
};

const prisma = remember('prisma', () => {
  const extendedPrisma = basePrisma.$extends({
    query: {
      documentAuditLog: {
        async create({ args, query }) {
          const result = await query(args);

          if (result && typeof result === 'object') {
            notifyAuditLogListeners({
              source: 'DOCUMENT_AUDIT_LOG',
              rows: [result as unknown as Record<string, unknown>],
            });
          }

          return result;
        },
        async createMany({ args, query }) {
          const result = await query(args);
          const rawData = args.data;
          const rows = Array.isArray(rawData)
            ? (rawData as unknown as Array<Record<string, unknown>>)
            : [rawData as unknown as Record<string, unknown>];

          notifyAuditLogListeners({
            source: 'DOCUMENT_AUDIT_LOG',
            rows,
          });

          return result;
        },
      },
      userSecurityAuditLog: {
        async create({ args, query }) {
          const result = await query(args);

          if (result && typeof result === 'object') {
            notifyAuditLogListeners({
              source: 'USER_SECURITY_AUDIT_LOG',
              rows: [result as unknown as Record<string, unknown>],
            });
          }

          return result;
        },
        async createMany({ args, query }) {
          const result = await query(args);
          const rawData = args.data;
          const rows = Array.isArray(rawData)
            ? (rawData as unknown as Array<Record<string, unknown>>)
            : [rawData as unknown as Record<string, unknown>];

          notifyAuditLogListeners({
            source: 'USER_SECURITY_AUDIT_LOG',
            rows,
          });

          return result;
        },
      },
    },
  });

  // eslint-disable-next-line @typescript-eslint/consistent-type-assertions
  return wrapWithTxAuditBuffer(extendedPrisma) as unknown as PrismaClient;
});

export const kyselyPrisma = remember('kyselyPrisma', () =>
  prisma.$extends(
    kyselyExtension({
      kysely: (driver) =>
        new Kysely<DB>({
          dialect: {
            createAdapter: () => new PostgresAdapter(),
            createDriver: () => driver,
            createIntrospector: (db) => new PostgresIntrospector(db),
            createQueryCompiler: () => new PostgresQueryCompiler(),
          },
        }),
    }),
  ),
);

export const prismaWithLogging = remember('prismaWithLogging', () => {
  const client = new PrismaClient({
    datasourceUrl: getDatabaseUrl(),
    log: [
      {
        emit: 'event',
        level: 'query',
      },
    ],
  });

  client.$on('query', (e) => {
    console.log('query:', e.query);
    console.log('params:', e.params);
    console.log('duration:', e.duration);

    const params = JSON.parse(e.params) as unknown[];

    const query = e.query.replace(/\$\d+/g, (match) => {
      const index = Number(match.replace('$', ''));

      if (index > params.length) {
        return match;
      }

      return String(params[index - 1]);
    });

    console.log('formatted query:', query);
  });

  return client;
});

export const prismaWithReplicas = remember('prismaWithReplicas', () => {
  if (!process.env.NEXT_PRIVATE_DATABASE_REPLICA_URLS) {
    return prisma;
  }

  const replicaUrls = process.env.NEXT_PRIVATE_DATABASE_REPLICA_URLS.split(',').map((url) => url.trim());

  // !: Nasty hack, means we can't do any fancy $primary/$replica queries
  // !: but it is acceptable since not all setups will have replicas anyway.
  // Re-apply wrapWithTxAuditBuffer AFTER readReplicas so $transaction buffering stays active with replicas.
  // eslint-disable-next-line @typescript-eslint/consistent-type-assertions
  return wrapWithTxAuditBuffer(
    prisma.$extends(
      readReplicas({
        url: replicaUrls,
      }),
    ),
  ) as unknown as typeof prisma;
});

export { sql } from 'kysely';
export { basePrisma as prismaPrimary, prismaWithReplicas as prisma };
