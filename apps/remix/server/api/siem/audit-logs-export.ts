import { getOptionalNonEmbedSession } from '@documenso/auth/server/lib/session/embed-session-restrictions';
import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { getApiTokenByToken } from '@documenso/lib/server-only/public-api/get-api-token-by-token';
import {
  formatSiemExportCsvRow,
  formatSiemExportJsonlLine,
  normalizeDocumentAuditLogForSiemExport,
  normalizeUserSecurityAuditLogForSiemExport,
  SIEM_EXPORT_CSV_HEADER,
} from '@documenso/lib/server-only/siem/export-audit-logs';
import { prisma } from '@documenso/prisma';
import { sValidator } from '@hono/standard-validator';
import { ApiTokenScope, Role } from '@prisma/client';
import { type Context, Hono } from 'hono';
import { stream } from 'hono/streaming';
import { z } from 'zod';

import type { HonoEnv } from '../../router';

const ZAdminAuditLogsExportQuerySchema = z.object({
  format: z.enum(['jsonl', 'csv']).optional().default('jsonl'),
  from: z.string().datetime().optional(),
  to: z.string().datetime().optional(),
  organisationId: z.string().min(1).optional(),
  limit: z.coerce.number().int().min(1).max(10_000).optional().default(1000),
});

type ResolvedExportScope =
  | { scope: 'INSTANCE'; organisationId: string | null }
  | { scope: 'ORGANISATION'; organisationId: string };

const resolveSiemExportAuth = async (c: Context<HonoEnv>, requestedOrgId?: string): Promise<ResolvedExportScope> => {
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

export const siemExportRoute = new Hono<HonoEnv>().get(
  '/admin/audit-logs/export',
  sValidator('query', ZAdminAuditLogsExportQuerySchema),
  async (c) => {
    const { format, from, to, organisationId: requestedOrgId, limit } = c.req.valid('query');

    let resolved: ResolvedExportScope;

    try {
      resolved = await resolveSiemExportAuth(c, requestedOrgId);
    } catch (error) {
      if (error instanceof AppError) {
        const { status, body } = AppError.toRestAPIError(error);
        return c.json({ error: body.message, code: error.code }, status);
      }

      return c.json({ error: 'Unauthorized' }, 401);
    }

    const createdAtFilter: { gte?: Date; lte?: Date } = {};

    if (from) {
      createdAtFilter.gte = new Date(from);
    }

    if (to) {
      createdAtFilter.lte = new Date(to);
    }

    const docLogs = await prisma.documentAuditLog.findMany({
      where: {
        ...(Object.keys(createdAtFilter).length > 0 ? { createdAt: createdAtFilter } : {}),
        ...(resolved.organisationId
          ? {
              envelope: {
                team: {
                  organisationId: resolved.organisationId,
                },
              },
            }
          : {}),
      },
      orderBy: {
        createdAt: 'asc',
      },
      take: limit,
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

    const securityLogs = await prisma.userSecurityAuditLog.findMany({
      where: {
        ...(Object.keys(createdAtFilter).length > 0 ? { createdAt: createdAtFilter } : {}),
        ...(resolved.organisationId
          ? {
              user: {
                organisationMember: {
                  some: {
                    organisationId: resolved.organisationId,
                  },
                },
              },
            }
          : {}),
      },
      orderBy: {
        createdAt: 'asc',
      },
      take: limit,
      select: {
        id: true,
        createdAt: true,
        type: true,
        userId: true,
        ipAddress: true,
        userAgent: true,
      },
    });

    const normalized = [
      ...docLogs.map((row) =>
        normalizeDocumentAuditLogForSiemExport({
          id: row.id,
          createdAt: row.createdAt,
          type: row.type,
          envelopeId: row.envelopeId,
          organisationId: row.envelope?.team.organisationId ?? resolved.organisationId,
          teamId: row.envelope?.teamId ?? null,
          userId: row.userId,
          email: row.email,
          ipAddress: row.ipAddress,
          userAgent: row.userAgent,
          data: row.data,
        }),
      ),
      ...securityLogs.map((row) =>
        normalizeUserSecurityAuditLogForSiemExport({
          id: row.id,
          createdAt: row.createdAt,
          type: row.type,
          userId: row.userId,
          organisationId: resolved.organisationId,
          ipAddress: row.ipAddress,
          userAgent: row.userAgent,
        }),
      ),
    ]
      .sort((a, b) => a.occurredAt.localeCompare(b.occurredAt))
      .slice(0, limit);

    c.header('Cache-Control', 'private, no-store');
    c.header('Content-Type', format === 'csv' ? 'text/csv; charset=utf-8' : 'application/x-ndjson; charset=utf-8');
    c.header('Content-Disposition', `attachment; filename="audit-logs-export.${format}"`);

    return stream(c, async (writer) => {
      if (format === 'csv') {
        await writer.write(SIEM_EXPORT_CSV_HEADER);

        for (const record of normalized) {
          await writer.write(formatSiemExportCsvRow(record));
        }

        return;
      }

      for (const record of normalized) {
        await writer.write(formatSiemExportJsonlLine(record));
      }
    });
  },
);
