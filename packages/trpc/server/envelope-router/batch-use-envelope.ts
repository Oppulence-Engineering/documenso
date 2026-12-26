import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { jobs } from '@documenso/lib/jobs/client';
import { partitionBatchItemsByIdempotency } from '@documenso/lib/jobs/definitions/internal/process-bulk-envelope-batch.helpers';
import { getEnvelopeById } from '@documenso/lib/server-only/envelope/get-envelope-by-id';
import { getOrganisationTemplateById } from '@documenso/lib/server-only/template/get-organisation-template-by-id';
import { prefixedId } from '@documenso/lib/universal/id';
import { buildTeamWhereQuery } from '@documenso/lib/utils/teams';
import { prisma } from '@documenso/prisma';
import { EnvelopeBatchStatus, EnvelopeType, Prisma } from '@prisma/client';

import { authenticatedProcedure } from '../trpc';
import {
  batchUseEnvelopeMeta,
  ZBatchUseEnvelopeRequestSchema,
  ZBatchUseEnvelopeResponseSchema,
} from './batch-use-envelope.types';

const MAX_ACTIVE_BATCHES_PER_ORGANISATION = 3;

export const batchUseEnvelopeRoute = authenticatedProcedure
  .meta(batchUseEnvelopeMeta)
  .input(ZBatchUseEnvelopeRequestSchema)
  .output(ZBatchUseEnvelopeResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { envelopeId, distributeDocument, items } = input;
    const { user, teamId } = ctx;

    const rawIdempotencyKey = ctx.req.headers.get('idempotency-key')?.trim() || null;

    if (rawIdempotencyKey && rawIdempotencyKey.length > 255) {
      throw new AppError(AppErrorCode.INVALID_REQUEST, {
        message: 'Idempotency-Key header must be 255 characters or fewer',
        statusCode: 400,
      });
    }

    ctx.logger.info({
      input: {
        envelopeId,
        itemCount: items.length,
        hasIdempotencyKey: Boolean(rawIdempotencyKey),
      },
    });

    // Verify team membership BEFORE any idempotency or batch lookup so session callers
    // cannot spoof `x-team-id` to probe or enqueue batches for another tenant.
    const verifiedTeam = await prisma.team.findFirst({
      where: buildTeamWhereQuery({
        teamId,
        userId: user.id,
      }),
      select: {
        id: true,
        organisationId: true,
      },
    });

    if (!verifiedTeam) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Team not found',
        statusCode: 404,
      });
    }

    if (rawIdempotencyKey) {
      const existingBatch = await prisma.envelopeBatchJob.findUnique({
        where: {
          teamId_idempotencyKey: {
            teamId: verifiedTeam.id,
            idempotencyKey: rawIdempotencyKey,
          },
        },
        select: {
          id: true,
          status: true,
          totalItems: true,
        },
      });

      if (existingBatch) {
        return {
          batchId: existingBatch.id,
          status: existingBatch.status,
          totalItems: existingBatch.totalItems,
          queuedItems: 0,
          deduplicatedItems: existingBatch.totalItems,
          deduplicatedBatch: true,
        };
      }
    }

    // Verify the template is accessible within the caller's team/organisation.
    const templateEnvelope = await getEnvelopeById({
      id: {
        type: 'envelopeId',
        id: envelopeId,
      },
      type: EnvelopeType.TEMPLATE,
      userId: user.id,
      teamId: verifiedTeam.id,
    }).catch(async (error) => {
      if (AppError.parseError(error).code === AppErrorCode.NOT_FOUND) {
        return await getOrganisationTemplateById({
          id: {
            type: 'envelopeId',
            id: envelopeId,
          },
          userId: user.id,
          teamId: verifiedTeam.id,
        });
      }

      throw error;
    });

    const indexedItems = items.map((item, itemIndex) => ({
      ...item,
      itemIndex,
    }));

    const requestedItemKeys = indexedItems
      .map((item) => item.itemIdempotencyKey?.trim())
      .filter((key): key is string => Boolean(key));

    const batchId = prefixedId('batch');

    try {
      const result = await prisma.$transaction(async (tx) => {
        // Serialize batch admission per organisation so both active-batch caps and
        // overlapping itemIdempotencyKeys are enforced atomically without races.
        const lockKey = `envelope_batch_admit:${verifiedTeam.organisationId}`;
        await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtextextended(${lockKey}, 0))`;

        if (rawIdempotencyKey) {
          const racedExisting = await tx.envelopeBatchJob.findUnique({
            where: {
              teamId_idempotencyKey: {
                teamId: verifiedTeam.id,
                idempotencyKey: rawIdempotencyKey,
              },
            },
            select: {
              id: true,
              status: true,
              totalItems: true,
            },
          });

          if (racedExisting) {
            return {
              batchId: racedExisting.id,
              status: racedExisting.status,
              totalItems: racedExisting.totalItems,
              queuedItems: 0,
              deduplicatedItems: racedExisting.totalItems,
              deduplicatedBatch: true,
            };
          }
        }

        const existingItemRows =
          requestedItemKeys.length > 0
            ? await tx.envelopeBatchItem.findMany({
                where: {
                  teamId: verifiedTeam.id,
                  itemIdempotencyKey: {
                    in: requestedItemKeys,
                  },
                },
                select: {
                  itemIdempotencyKey: true,
                },
              })
            : [];

        const existingKeySet = new Set(
          existingItemRows.map((row) => row.itemIdempotencyKey).filter((key): key is string => Boolean(key)),
        );

        const { uniqueNewItems } = partitionBatchItemsByIdempotency(indexedItems, existingKeySet);

        if (uniqueNewItems.length > 0) {
          const activeOrgBatchCount = await tx.envelopeBatchJob.count({
            where: {
              organisationId: verifiedTeam.organisationId,
              status: {
                in: [EnvelopeBatchStatus.QUEUED, EnvelopeBatchStatus.PROCESSING],
              },
            },
          });

          if (activeOrgBatchCount >= MAX_ACTIVE_BATCHES_PER_ORGANISATION) {
            throw new AppError(AppErrorCode.TOO_MANY_REQUESTS, {
              message: 'Maximum concurrent bulk envelope batches for this organisation reached. Please retry shortly.',
              statusCode: 429,
            });
          }
        }

        await tx.envelopeBatchJob.create({
          data: {
            id: batchId,
            organisationId: verifiedTeam.organisationId,
            teamId: verifiedTeam.id,
            userId: user.id,
            templateEnvelopeId: templateEnvelope.id,
            idempotencyKey: rawIdempotencyKey,
            status: uniqueNewItems.length === 0 ? EnvelopeBatchStatus.COMPLETED : EnvelopeBatchStatus.QUEUED,
            distributeDocument,
            totalItems: uniqueNewItems.length,
            completedAt: uniqueNewItems.length === 0 ? new Date() : null,
          },
        });

        let insertedCount = 0;

        if (uniqueNewItems.length > 0) {
          const inserted = await tx.envelopeBatchItem.createMany({
            data: uniqueNewItems.map((item) => ({
              batchId,
              teamId: verifiedTeam.id,
              itemIndex: item.itemIndex,
              externalId: item.externalId ?? null,
              itemIdempotencyKey: item.itemIdempotencyKey?.trim() || null,
              // eslint-disable-next-line @typescript-eslint/consistent-type-assertions
              payloadJson: {
                recipients: item.recipients,
                folderId: item.folderId,
                prefillFields: item.prefillFields,
                metadata: item.metadata,
                manifestSha256: item.manifestSha256,
              } as unknown as Prisma.InputJsonValue,
            })),
            skipDuplicates: true,
          });

          insertedCount = inserted.count;

          if (insertedCount !== uniqueNewItems.length) {
            await tx.envelopeBatchJob.update({
              where: {
                id: batchId,
              },
              data: {
                totalItems: insertedCount,
                status: insertedCount === 0 ? EnvelopeBatchStatus.COMPLETED : EnvelopeBatchStatus.QUEUED,
                completedAt: insertedCount === 0 ? new Date() : null,
              },
            });
          }
        }

        return {
          batchId,
          status: insertedCount === 0 ? EnvelopeBatchStatus.COMPLETED : EnvelopeBatchStatus.QUEUED,
          totalItems: insertedCount,
          queuedItems: insertedCount,
          deduplicatedItems: items.length - insertedCount,
          deduplicatedBatch: false,
        };
      });

      if (!result.deduplicatedBatch && result.queuedItems > 0) {
        await jobs.triggerJob({
          name: 'internal.process-bulk-envelope-batch',
          payload: {
            batchId: result.batchId,
            requestMetadata: ctx.metadata.requestMetadata,
          },
        });
      }

      return result;
    } catch (error) {
      if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002' && rawIdempotencyKey) {
        const existingBatch = await prisma.envelopeBatchJob.findUnique({
          where: {
            teamId_idempotencyKey: {
              teamId: verifiedTeam.id,
              idempotencyKey: rawIdempotencyKey,
            },
          },
          select: {
            id: true,
            status: true,
            totalItems: true,
          },
        });

        if (existingBatch) {
          return {
            batchId: existingBatch.id,
            status: existingBatch.status,
            totalItems: existingBatch.totalItems,
            queuedItems: 0,
            deduplicatedItems: existingBatch.totalItems,
            deduplicatedBatch: true,
          };
        }
      }

      throw error;
    }
  });
