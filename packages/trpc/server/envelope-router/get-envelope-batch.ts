import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { buildTeamWhereQuery } from '@documenso/lib/utils/teams';
import { prisma } from '@documenso/prisma';

import { authenticatedProcedure } from '../trpc';
import {
  getEnvelopeBatchMeta,
  ZGetEnvelopeBatchRequestSchema,
  ZGetEnvelopeBatchResponseSchema,
} from './get-envelope-batch.types';

export const getEnvelopeBatchRoute = authenticatedProcedure
  .meta(getEnvelopeBatchMeta)
  .input(ZGetEnvelopeBatchRequestSchema)
  .output(ZGetEnvelopeBatchResponseSchema)
  .query(async ({ input, ctx }) => {
    const { batchId } = input;
    const { teamId, user } = ctx;

    ctx.logger.info({
      input: {
        batchId,
      },
    });

    // Verify team membership before reading batch records so session-authenticated
    // callers cannot spoof `x-team-id` to access another tenant's batch job.
    const verifiedTeam = await prisma.team.findFirst({
      where: buildTeamWhereQuery({
        teamId,
        userId: user.id,
      }),
      select: {
        id: true,
      },
    });

    if (!verifiedTeam) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Envelope batch job not found',
        statusCode: 404,
      });
    }

    const batch = await prisma.envelopeBatchJob.findFirst({
      where: {
        id: batchId,
        teamId: verifiedTeam.id,
      },
      include: {
        items: {
          orderBy: {
            itemIndex: 'asc',
          },
        },
      },
    });

    if (!batch) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Envelope batch job not found',
        statusCode: 404,
      });
    }

    return {
      batchId: batch.id,
      templateEnvelopeId: batch.templateEnvelopeId,
      status: batch.status,
      totalItems: batch.totalItems,
      succeededItems: batch.succeededItems,
      failedItems: batch.failedItems,
      createdAt: batch.createdAt.toISOString(),
      completedAt: batch.completedAt ? batch.completedAt.toISOString() : null,
      items: batch.items.map((item) => ({
        id: item.id,
        itemIndex: item.itemIndex,
        externalId: item.externalId,
        itemIdempotencyKey: item.itemIdempotencyKey,
        envelopeId: item.envelopeId,
        status: item.status,
        error: item.errorMessage,
      })),
    };
  });
