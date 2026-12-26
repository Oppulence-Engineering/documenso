import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { jobs } from '@documenso/lib/jobs/client';
import { partitionBatchItemsByIdempotency } from '@documenso/lib/jobs/definitions/internal/process-bulk-envelope-batch.helpers';
import { getEnvelopeById } from '@documenso/lib/server-only/envelope/get-envelope-by-id';
import { getOrganisationTemplateById } from '@documenso/lib/server-only/template/get-organisation-template-by-id';
import { prefixedId } from '@documenso/lib/universal/id';
import { prisma } from '@documenso/prisma';
import { EnvelopeBatchStatus, EnvelopeType, type Prisma } from '@prisma/client';

import { authenticatedProcedure } from '../trpc';
import {
  batchUseEnvelopeMeta,
  ZBatchUseEnvelopeRequestSchema,
  ZBatchUseEnvelopeResponseSchema,
} from './batch-use-envelope.types';

export const batchUseEnvelopeRoute = authenticatedProcedure
  .meta(batchUseEnvelopeMeta)
  .input(ZBatchUseEnvelopeRequestSchema)
  .output(ZBatchUseEnvelopeResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { envelopeId, distributeDocument, items } = input;
    const { user, teamId } = ctx;

    const rawIdempotencyKey = ctx.req.headers.get('idempotency-key')?.trim() || null;

    if (rawIdempotencyKey && rawIdempotencyKey.length > 128) {
      throw new AppError(AppErrorCode.INVALID_REQUEST, {
        message: 'Idempotency-Key header must be 128 characters or fewer',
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

    if (rawIdempotencyKey) {
      const existingBatch = await prisma.envelopeBatchJob.findUnique({
        where: {
          teamId_idempotencyKey: {
            teamId,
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
      teamId,
    }).catch(async (error) => {
      if (AppError.parseError(error).code === AppErrorCode.NOT_FOUND) {
        return await getOrganisationTemplateById({
          id: {
            type: 'envelopeId',
            id: envelopeId,
          },
          userId: user.id,
          teamId,
        });
      }

      throw error;
    });

    const team = await prisma.team.findFirst({
      where: {
        id: teamId,
      },
      select: {
        organisationId: true,
      },
    });

    if (!team) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Team not found',
        statusCode: 404,
      });
    }

    const indexedItems = items.map((item, itemIndex) => ({
      ...item,
      itemIndex,
    }));

    const requestedItemKeys = indexedItems
      .map((item) => item.itemIdempotencyKey?.trim())
      .filter((key): key is string => Boolean(key));

    const existingItemRows =
      requestedItemKeys.length > 0
        ? await prisma.envelopeBatchItem.findMany({
            where: {
              teamId,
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

    const { uniqueNewItems, skippedDuplicateKeys } = partitionBatchItemsByIdempotency(indexedItems, existingKeySet);

    const batchId = prefixedId('batch');
    const initialStatus = uniqueNewItems.length === 0 ? EnvelopeBatchStatus.COMPLETED : EnvelopeBatchStatus.QUEUED;

    await prisma.$transaction(async (tx) => {
      await tx.envelopeBatchJob.create({
        data: {
          id: batchId,
          organisationId: team.organisationId,
          teamId,
          userId: user.id,
          templateEnvelopeId: templateEnvelope.id,
          idempotencyKey: rawIdempotencyKey,
          status: initialStatus,
          distributeDocument,
          totalItems: uniqueNewItems.length,
          completedAt: uniqueNewItems.length === 0 ? new Date() : null,
          items: {
            createMany: {
              data: uniqueNewItems.map((item) => ({
                teamId,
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
            },
          },
        },
      });
    });

    if (uniqueNewItems.length > 0) {
      await jobs.triggerJob({
        name: 'internal.process-bulk-envelope-batch',
        payload: {
          batchId,
          requestMetadata: ctx.metadata.requestMetadata,
        },
      });
    }

    return {
      batchId,
      status: initialStatus,
      totalItems: items.length,
      queuedItems: uniqueNewItems.length,
      deduplicatedItems: skippedDuplicateKeys.length,
      deduplicatedBatch: false,
    };
  });
