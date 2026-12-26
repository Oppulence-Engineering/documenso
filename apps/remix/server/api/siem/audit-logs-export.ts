import { getOptionalNonEmbedSession } from '@documenso/auth/server/lib/session/embed-session-restrictions';
import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { getApiTokenByToken } from '@documenso/lib/server-only/public-api/get-api-token-by-token';
import {
  formatSiemExportCsvRow,
  formatSiemExportJsonlLine,
  normalizeDocumentAuditLogForSiemExport,
  normalizeUserSecurityAuditLogForSiemExport,
  SIEM_EXPORT_CSV_HEADER,
  type SiemExportRecord,
} from '@documenso/lib/server-only/siem/export-audit-logs';
import { assertUserNotDisabled } from '@documenso/lib/server-only/user/assert-user-not-disabled';
import { prisma } from '@documenso/prisma';
import { sValidator } from '@hono/standard-validator';
import { ApiTokenScope, Role } from '@prisma/client';
import { type Context, Hono } from 'hono';
import { stream } from 'hono/streaming';
import { z } from 'zod';

import type { HonoEnv } from '../../router';

const EXPORT_DB_BATCH_SIZE = 500;

const ZAdminAuditLogsExportQuerySchema = z.object({
  format: z.enum(['jsonl', 'csv']).optional().default('jsonl'),
  from: z.string().datetime().optional(),
  to: z.string().datetime().optional(),
  organisationId: z.string().min(1).optional(),
  cursor: z.string().min(1).max(512).optional(),
  limit: z.coerce.number().int().min(1).max(10_000).optional().default(1000),
});

const ZExportCursorSchema = z.object({
  doc: z
    .object({
      t: z.string().datetime(),
      id: z.string().min(1),
    })
    .optional(),
  usal: z
    .object({
      t: z.string().datetime(),
      id: z.number().int(),
    })
    .optional(),
});

type ExportCursor = z.infer<typeof ZExportCursorSchema>;

const encodeExportCursor = (cursor: ExportCursor): string => {
  return Buffer.from(JSON.stringify(cursor), 'utf8').toString('base64url');
};

const decodeExportCursor = (raw: string): ExportCursor => {
  try {
    const parsedJson = JSON.parse(Buffer.from(raw, 'base64url').toString('utf8'));
    const parsed = ZExportCursorSchema.safeParse(parsedJson);

    if (!parsed.success) {
      throw new Error('Invalid cursor structure');
    }

    return parsed.data;
  } catch {
    throw new AppError(AppErrorCode.INVALID_REQUEST, {
      message: 'Invalid pagination cursor',
      statusCode: 400,
    });
  }
};

type ResolvedExportScope =
  | { scope: 'INSTANCE'; organisationId: string | null }
  | { scope: 'ORGANISATION'; organisationId: string };

const resolveSiemExportAuth = async (c: Context<HonoEnv>, queryOrgId?: string): Promise<ResolvedExportScope> => {
  const headerOrgId = c.req.header('x-organisation-id')?.trim() || undefined;

  if (queryOrgId && headerOrgId && queryOrgId !== headerOrgId) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, {
      message: 'Conflicting organisationId query parameter and x-organisation-id header',
      statusCode: 400,
    });
  }

  const requestedOrgId = queryOrgId ?? headerOrgId;
  const authHeader = c.req.header('authorization');

  if (authHeader) {
    const [rawToken] = authHeader.split('Bearer ').filter((s) => s.length > 0);

    if (!rawToken) {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'Invalid Authorization header',
        statusCode: 401,
      });
    }

    const apiToken = await getApiTokenByToken({ token: rawToken });

    if (apiToken.scope === ApiTokenScope.INSTANCE) {
      return {
        scope: 'INSTANCE',
        organisationId: requestedOrgId ?? null,
      };
    }

    if (apiToken.scope === ApiTokenScope.ORGANISATION && apiToken.organisationId) {
      if (requestedOrgId && requestedOrgId !== apiToken.organisationId) {
        throw new AppError(AppErrorCode.FORBIDDEN, {
          message: 'ORGANISATION token cannot export audit logs for another organisation',
          statusCode: 403,
        });
      }

      return {
        scope: 'ORGANISATION',
        organisationId: apiToken.organisationId,
      };
    }

    throw new AppError(AppErrorCode.FORBIDDEN, {
      message: 'INSTANCE or ORGANISATION scoped API token is required for SIEM audit export',
      statusCode: 403,
    });
  }

  const session = await getOptionalNonEmbedSession(c);

  if (!session.isAuthenticated) {
    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'Authentication required',
      statusCode: 401,
    });
  }

  assertUserNotDisabled(session.user);

  if (!session.user.roles.includes(Role.ADMIN)) {
    throw new AppError(AppErrorCode.FORBIDDEN, {
      message: 'Instance administrator role is required for SIEM audit export',
      statusCode: 403,
    });
  }

  return {
    scope: 'INSTANCE',
    organisationId: requestedOrgId ?? null,
  };
};

type FetchDocBatchOptions = {
  fromDate: Date | null;
  toDate: Date | null;
  organisationId: string | null;
  after: { t: Date; id: string } | null;
  take: number;
};

const fetchDocumentAuditBatch = async ({ fromDate, toDate, organisationId, after, take }: FetchDocBatchOptions) => {
  return await prisma.documentAuditLog.findMany({
    where: {
      AND: [
        ...(fromDate
          ? [
              {
                createdAt: {
                  gte: fromDate,
                },
              },
            ]
          : []),
        ...(toDate
          ? [
              {
                createdAt: {
                  lte: toDate,
                },
              },
            ]
          : []),
        ...(organisationId
          ? [
              {
                envelope: {
                  team: {
                    organisationId,
                  },
                },
              },
            ]
          : []),
        ...(after
          ? [
              {
                OR: [
                  {
                    createdAt: {
                      gt: after.t,
                    },
                  },
                  {
                    createdAt: after.t,
                    id: {
                      gt: after.id,
                    },
                  },
                ],
              },
            ]
          : []),
      ],
    },
    orderBy: [
      {
        createdAt: 'asc',
      },
      {
        id: 'asc',
      },
    ],
    take,
    select: {
      id: true,
      createdAt: true,
      type: true,
      envelopeId: true,
      userId: true,
      email: true,
      ipAddress: true,
      userAgent: true,
      data: true,
      envelope: {
        select: {
          teamId: true,
          team: {
            select: {
              organisationId: true,
            },
          },
        },
      },
    },
  });
};

type FetchUsalBatchOptions = {
  fromDate: Date | null;
  toDate: Date | null;
  after: { t: Date; id: number } | null;
  take: number;
};

const fetchUserSecurityBatch = async ({ fromDate, toDate, after, take }: FetchUsalBatchOptions) => {
  return await prisma.userSecurityAuditLog.findMany({
    where: {
      AND: [
        ...(fromDate
          ? [
              {
                createdAt: {
                  gte: fromDate,
                },
              },
            ]
          : []),
        ...(toDate
          ? [
              {
                createdAt: {
                  lte: toDate,
                },
              },
            ]
          : []),
        ...(after
          ? [
              {
                OR: [
                  {
                    createdAt: {
                      gt: after.t,
                    },
                  },
                  {
                    createdAt: after.t,
                    id: {
                      gt: after.id,
                    },
                  },
                ],
              },
            ]
          : []),
      ],
    },
    orderBy: [
      {
        createdAt: 'asc',
      },
      {
        id: 'asc',
      },
    ],
    take,
    select: {
      id: true,
      createdAt: true,
      type: true,
      userId: true,
      ipAddress: true,
      userAgent: true,
    },
  });
};

export const siemExportRoute = new Hono<HonoEnv>().get(
  '/admin/audit-logs/export',
  sValidator('query', ZAdminAuditLogsExportQuerySchema),
  async (c) => {
    const { format, from, to, organisationId: requestedOrgId, cursor: rawCursor, limit } = c.req.valid('query');

    let resolved: ResolvedExportScope;
    let initialCursor: ExportCursor = {};

    try {
      resolved = await resolveSiemExportAuth(c, requestedOrgId);

      if (rawCursor) {
        initialCursor = decodeExportCursor(rawCursor);
      }
    } catch (error) {
      if (error instanceof AppError) {
        const { status, body } = AppError.toRestAPIError(error);
        return c.json({ error: body.message, code: error.code }, status);
      }

      return c.json({ error: 'Unauthorized' }, 401);
    }

    const fromDate = from ? new Date(from) : null;
    const toDate = to ? new Date(to) : null;

    if (fromDate && toDate && fromDate.getTime() > toDate.getTime()) {
      return c.json({ error: '`from` timestamp must be less than or equal to `to`' }, 400);
    }

    // UserSecurityAuditLog rows are global user-account events without a tenant owner;
    // only INSTANCE-scoped callers without an organisationId filter may export them.
    const includeUserSecurityLogs = resolved.scope === 'INSTANCE' && resolved.organisationId === null;

    c.header('Cache-Control', 'private, no-store');
    c.header('Content-Type', format === 'csv' ? 'text/csv; charset=utf-8' : 'application/x-ndjson; charset=utf-8');
    c.header('Content-Disposition', `attachment; filename="audit-logs-export.${format}"`);

    // For single-batch requests (<= 500), pre-evaluate the first page so pagination
    // headers (`X-Has-More`, `X-Next-Cursor`) can be emitted before body streaming begins.
    let docAfter: { t: Date; id: string } | null = initialCursor.doc
      ? { t: new Date(initialCursor.doc.t), id: initialCursor.doc.id }
      : null;
    let usalAfter: { t: Date; id: number } | null = initialCursor.usal
      ? { t: new Date(initialCursor.usal.t), id: initialCursor.usal.id }
      : null;

    type DocRow = Awaited<ReturnType<typeof fetchDocumentAuditBatch>>[number];
    type UsalRow = Awaited<ReturnType<typeof fetchUserSecurityBatch>>[number];

    let docBuffer: DocRow[] = [];
    let usalBuffer: UsalRow[] = [];
    let docExhausted = false;
    let usalExhausted = !includeUserSecurityLogs;

    const refillBuffers = async (batchSize: number) => {
      if (!docExhausted && docBuffer.length === 0) {
        const rows = await fetchDocumentAuditBatch({
          fromDate,
          toDate,
          organisationId: resolved.organisationId,
          after: docAfter,
          take: batchSize,
        });

        docBuffer = rows;

        if (rows.length < batchSize) {
          docExhausted = true;
        }
      }

      if (!usalExhausted && usalBuffer.length === 0) {
        const rows = await fetchUserSecurityBatch({
          fromDate,
          toDate,
          after: usalAfter,
          take: batchSize,
        });

        usalBuffer = rows;

        if (rows.length < batchSize) {
          usalExhausted = true;
        }
      }
    };

    const popNextRecord = async (): Promise<SiemExportRecord | null> => {
      await refillBuffers(EXPORT_DB_BATCH_SIZE);

      const nextDoc = docBuffer[0] ?? null;
      const nextUsal = usalBuffer[0] ?? null;

      if (!nextDoc && !nextUsal) {
        return null;
      }

      const takeDoc =
        nextDoc !== null &&
        (nextUsal === null ||
          nextDoc.createdAt.getTime() < nextUsal.createdAt.getTime() ||
          (nextDoc.createdAt.getTime() === nextUsal.createdAt.getTime() && nextDoc.id <= `usal_${nextUsal.id}`));

      if (takeDoc && nextDoc) {
        docBuffer.shift();
        docAfter = { t: nextDoc.createdAt, id: nextDoc.id };

        return normalizeDocumentAuditLogForSiemExport({
          id: nextDoc.id,
          createdAt: nextDoc.createdAt,
          type: nextDoc.type,
          envelopeId: nextDoc.envelopeId,
          organisationId: nextDoc.envelope?.team.organisationId ?? resolved.organisationId,
          teamId: nextDoc.envelope?.teamId ?? null,
          userId: nextDoc.userId,
          email: nextDoc.email,
          ipAddress: nextDoc.ipAddress,
          userAgent: nextDoc.userAgent,
          data: nextDoc.data,
        });
      }

      if (nextUsal) {
        usalBuffer.shift();
        usalAfter = { t: nextUsal.createdAt, id: nextUsal.id };

        return normalizeUserSecurityAuditLogForSiemExport({
          id: nextUsal.id,
          createdAt: nextUsal.createdAt,
          type: nextUsal.type,
          userId: nextUsal.userId,
          organisationId: null,
          ipAddress: nextUsal.ipAddress,
          userAgent: nextUsal.userAgent,
        });
      }

      return null;
    };

    if (limit <= EXPORT_DB_BATCH_SIZE) {
      const pageRecords: SiemExportRecord[] = [];

      while (pageRecords.length < limit) {
        const record = await popNextRecord();

        if (!record) {
          break;
        }

        pageRecords.push(record);
      }

      // Snapshot cursor state BEFORE peeking ahead so the lookahead record is not skipped on the next page.
      const nextCursorPayload: ExportCursor = {
        ...(docAfter ? { doc: { t: docAfter.t.toISOString(), id: docAfter.id } } : {}),
        ...(usalAfter ? { usal: { t: usalAfter.t.toISOString(), id: usalAfter.id } } : {}),
      };

      const lookahead = await popNextRecord();
      const hasMore = lookahead !== null;

      c.header('X-Has-More', String(hasMore));

      if (hasMore) {
        c.header('X-Next-Cursor', encodeExportCursor(nextCursorPayload));
      }

      return stream(c, async (writer) => {
        if (format === 'csv') {
          await writer.write(SIEM_EXPORT_CSV_HEADER);

          for (const record of pageRecords) {
            await writer.write(formatSiemExportCsvRow(record));
          }

          return;
        }

        for (const record of pageRecords) {
          await writer.write(formatSiemExportJsonlLine(record));
        }
      });
    }

    return stream(c, async (writer) => {
      if (format === 'csv') {
        await writer.write(SIEM_EXPORT_CSV_HEADER);
      }

      let emitted = 0;

      while (emitted < limit) {
        const record = await popNextRecord();

        if (!record) {
          break;
        }

        await writer.write(format === 'csv' ? formatSiemExportCsvRow(record) : formatSiemExportJsonlLine(record));
        emitted += 1;
      }
    });
  },
);
