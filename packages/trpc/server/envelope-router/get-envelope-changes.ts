import { TEAM_DOCUMENT_VISIBILITY_MAP } from '@documenso/lib/constants/teams';
import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { getTeamById } from '@documenso/lib/server-only/team/get-team';
import { decodeEnvelopeChangesCursor, encodeEnvelopeChangesCursor } from '@documenso/lib/types/envelope-metadata';
import { prisma } from '@documenso/prisma';
import type { Prisma } from '@prisma/client';

import { authenticatedProcedure } from '../trpc';
import {
  getEnvelopeChangesMeta,
  ZGetEnvelopeChangesRequestSchema,
  ZGetEnvelopeChangesResponseSchema,
} from './get-envelope-changes.types';

export const getEnvelopeChangesRoute = authenticatedProcedure
  .meta(getEnvelopeChangesMeta)
  .input(ZGetEnvelopeChangesRequestSchema)
  .output(ZGetEnvelopeChangesResponseSchema)
  .query(async ({ input, ctx }) => {
    const { since, cursor, limit, type } = input;
    const { user, teamId } = ctx;
    const apiScope = 'scope' in ctx ? ctx.scope : undefined;

    ctx.logger.info({
      input: {
        since,
        hasCursor: Boolean(cursor),
        limit,
        type,
      },
    });

    let tenantFilter: Prisma.EnvelopeWhereInput;

    if (apiScope) {
      if (apiScope.teamId !== null) {
        tenantFilter = {
          teamId: apiScope.teamId,
        };
      } else if (apiScope.organisationId !== null) {
        tenantFilter = {
          team: {
            organisationId: apiScope.organisationId,
          },
        };
      } else if (apiScope.kind === 'instance') {
        tenantFilter = {};
      } else {
        throw new AppError(AppErrorCode.FORBIDDEN, {
          message: 'API token scope cannot access envelope changes',
          statusCode: 403,
        });
      }
    } else {
      if (teamId <= 0) {
        throw new AppError(AppErrorCode.INVALID_REQUEST, {
          message: 'A valid team context is required',
          statusCode: 400,
        });
      }

      const team = await getTeamById({
        teamId,
        userId: user.id,
      }).catch(() => null);

      if (!team) {
        throw new AppError(AppErrorCode.NOT_FOUND, {
          message: 'Team not found',
          statusCode: 404,
        });
      }

      tenantFilter = {
        OR: [
          {
            userId: user.id,
            teamId: team.id,
          },
          {
            teamId: team.id,
            visibility: {
              in: TEAM_DOCUMENT_VISIBILITY_MAP[team.currentTeamRole],
            },
          },
          ...(team.teamEmail
            ? [
                {
                  teamId: team.id,
                  recipients: {
                    some: {
                      email: team.teamEmail.email,
                    },
                  },
                },
              ]
            : []),
        ],
      };
    }

    const andConditions: Prisma.EnvelopeWhereInput[] = [tenantFilter];

    if (type) {
      andConditions.push({
        type,
      });
    }

    if (since) {
      andConditions.push({
        updatedAt: {
          gte: new Date(since),
        },
      });
    }

    if (cursor) {
      const decoded = decodeEnvelopeChangesCursor(cursor);
      const cursorDate = new Date(decoded.updatedAt);

      andConditions.push({
        OR: [
          {
            updatedAt: {
              gt: cursorDate,
            },
          },
          {
            AND: [
              {
                updatedAt: cursorDate,
              },
              {
                id: {
                  gt: decoded.id,
                },
              },
            ],
          },
        ],
      });
    }

    const rows = await prisma.envelope.findMany({
      where: {
        AND: andConditions,
      },
      orderBy: [
        {
          updatedAt: 'asc',
        },
        {
          id: 'asc',
        },
      ],
      take: limit + 1,
      select: {
        id: true,
        secondaryId: true,
        externalId: true,
        type: true,
        status: true,
        teamId: true,
        manifestSha256: true,
        metadata: true,
        updatedAt: true,
        completedAt: true,
        deletedAt: true,
      },
    });

    const hasMore = rows.length > limit;
    const pageRows = hasMore ? rows.slice(0, limit) : rows;
    const lastRow = pageRows.at(-1);

    return {
      items: pageRows.map((row) => ({
        id: row.id,
        secondaryId: row.secondaryId,
        externalId: row.externalId,
        type: row.type,
        status: row.status,
        teamId: row.teamId,
        manifestSha256: row.manifestSha256,
        metadata:
          row.metadata && typeof row.metadata === 'object' && !Array.isArray(row.metadata)
            ? (row.metadata as Record<string, unknown>)
            : null,
        updatedAt: row.updatedAt.toISOString(),
        completedAt: row.completedAt ? row.completedAt.toISOString() : null,
        deletedAt: row.deletedAt ? row.deletedAt.toISOString() : null,
      })),
      nextCursor:
        hasMore && lastRow ? encodeEnvelopeChangesCursor({ updatedAt: lastRow.updatedAt, id: lastRow.id }) : null,
      hasMore,
    };
  });
