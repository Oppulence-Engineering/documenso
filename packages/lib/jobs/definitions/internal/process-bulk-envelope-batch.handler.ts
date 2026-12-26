import { prisma } from '@documenso/prisma';
import { DocumentStatus, EnvelopeBatchItemStatus, EnvelopeBatchStatus, WebhookScope } from '@prisma/client';
import { z } from 'zod';

import { sendDocument } from '../../../server-only/document/send-document';
import { createDocumentFromTemplate } from '../../../server-only/template/create-document-from-template';
import { Webhook } from '../../../server-only/webhooks/v2/webhook';
import { ZEnvelopeManifestSha256Schema, ZEnvelopeMetadataSchema } from '../../../types/envelope-metadata';
import { ZFieldMetaPrefillFieldsSchema } from '../../../types/field-meta';
import { ZRecipientEmailSchema, ZRecipientSigningOrderSchema } from '../../../types/recipient';
import { WEBHOOK_V2_EVENT_TYPE, WEBHOOK_VERSION } from '../../../types/webhook-v2';
import type { ApiRequestMetadata } from '../../../universal/extract-request-metadata';
import { env } from '../../../utils/env';
import type { JobRunIO } from '../../client/_internal/job';
import type { TProcessBulkEnvelopeBatchJobDefinition } from './process-bulk-envelope-batch';
import {
  computeEnvelopeBatchSummary,
  resolveOrgBatchConcurrency,
  runWithBoundedConcurrency,
} from './process-bulk-envelope-batch.helpers';

const ZStoredBatchItemPayloadSchema = z.object({
  recipients: z.array(
    z.object({
      id: z.number(),
      email: ZRecipientEmailSchema,
      name: z.string().max(255).optional(),
      signingOrder: ZRecipientSigningOrderSchema.optional(),
    }),
  ),
  folderId: z.string().optional(),
  prefillFields: z.array(ZFieldMetaPrefillFieldsSchema).optional(),
  metadata: ZEnvelopeMetadataSchema.optional(),
  manifestSha256: ZEnvelopeManifestSha256Schema.nullish(),
});

// A worker that crashed mid-item leaves status=PROCESSING; reclaim after 5 minutes on BullMQ retry.
const STALE_PROCESSING_LEASE_MS = 5 * 60 * 1000;

export const run = async ({ payload, io }: { payload: TProcessBulkEnvelopeBatchJobDefinition; io: JobRunIO }) => {
  const { batchId, requestMetadata } = payload;

  const batch = await prisma.envelopeBatchJob.findUnique({
    where: {
      id: batchId,
    },
    include: {
      items: {
        orderBy: {
          itemIndex: 'asc',
        },
      },
    },
  });

  if (!batch || batch.completedAt !== null) {
    return;
  }

  await prisma.envelopeBatchJob.updateMany({
    where: {
      id: batch.id,
      completedAt: null,
    },
    data: {
      status: EnvelopeBatchStatus.PROCESSING,
    },
  });

  const apiRequestMetadata: ApiRequestMetadata = {
    source: 'apiV2',
    auth: 'api',
    requestMetadata: requestMetadata ?? {},
  };

  const staleLeaseCutoff = new Date(Date.now() - STALE_PROCESSING_LEASE_MS);
  const claimableItems = batch.items.filter(
    (item) =>
      item.status === EnvelopeBatchItemStatus.PENDING ||
      (item.status === EnvelopeBatchItemStatus.PROCESSING && item.updatedAt < staleLeaseCutoff),
  );
  const concurrency = resolveOrgBatchConcurrency(env('NEXT_PRIVATE_ENVELOPE_BATCH_ORG_CONCURRENCY'));

  await io.runTask(`process-batch-${batch.id}`, async () => {
    await runWithBoundedConcurrency(claimableItems, concurrency, async (item) => {
      // Atomically claim PENDING -> PROCESSING, or reclaim a stale PROCESSING lease after a worker crash.
      const claimed =
        item.status === EnvelopeBatchItemStatus.PENDING
          ? await prisma.envelopeBatchItem.updateMany({
              where: {
                id: item.id,
                status: EnvelopeBatchItemStatus.PENDING,
              },
              data: {
                status: EnvelopeBatchItemStatus.PROCESSING,
              },
            })
          : await prisma.envelopeBatchItem.updateMany({
              where: {
                id: item.id,
                status: EnvelopeBatchItemStatus.PROCESSING,
                updatedAt: item.updatedAt,
              },
              data: {
                status: EnvelopeBatchItemStatus.PROCESSING,
                updatedAt: new Date(),
              },
            });

      if (claimed.count !== 1) {
        return;
      }

      try {
        let envelopeId = item.envelopeId;

        if (!envelopeId) {
          const parsedPayload = ZStoredBatchItemPayloadSchema.safeParse(item.payloadJson);

          if (!parsedPayload.success) {
            const message = parsedPayload.error.issues.map((issue) => issue.message).join('; ');
            await prisma.envelopeBatchItem.update({
              where: {
                id: item.id,
              },
              data: {
                status: EnvelopeBatchItemStatus.FAILED,
                errorMessage: message.slice(0, 500),
              },
            });
            return;
          }

          const createdEnvelope = await createDocumentFromTemplate({
            id: {
              type: 'envelopeId',
              id: batch.templateEnvelopeId,
            },
            externalId: item.externalId ?? undefined,
            userId: batch.userId,
            teamId: batch.teamId,
            recipients: parsedPayload.data.recipients,
            folderId: parsedPayload.data.folderId,
            prefillFields: parsedPayload.data.prefillFields,
            metadata: parsedPayload.data.metadata,
            manifestSha256: parsedPayload.data.manifestSha256,
            requestMetadata: apiRequestMetadata,
          });

          envelopeId = createdEnvelope.id;

          // Persist envelopeId before distribution so even if email dispatch fails, the created
          // envelope is recorded and never duplicated on retry.
          await prisma.envelopeBatchItem.update({
            where: {
              id: item.id,
            },
            data: {
              envelopeId,
            },
          });
        }

        if (batch.distributeDocument) {
          const currentEnvelope = await prisma.envelope.findUnique({
            where: {
              id: envelopeId,
            },
            select: {
              status: true,
            },
          });

          if (currentEnvelope?.status === DocumentStatus.DRAFT) {
            await sendDocument({
              id: {
                type: 'envelopeId',
                id: envelopeId,
              },
              userId: batch.userId,
              teamId: batch.teamId,
              requestMetadata: apiRequestMetadata,
            });
          }
        }

        await prisma.envelopeBatchItem.update({
          where: {
            id: item.id,
          },
          data: {
            status: EnvelopeBatchItemStatus.SUCCEEDED,
            envelopeId,
            errorMessage: null,
          },
        });
      } catch (err) {
        const errorMessage = err instanceof Error ? err.message : 'Batch item processing failed';

        await prisma.envelopeBatchItem.update({
          where: {
            id: item.id,
          },
          data: {
            status: EnvelopeBatchItemStatus.FAILED,
            errorMessage: errorMessage.slice(0, 500),
          },
        });
      }
    });
  });

  const finalizedItems = await prisma.envelopeBatchItem.findMany({
    where: {
      batchId: batch.id,
    },
    orderBy: {
      itemIndex: 'asc',
    },
  });

  const summary = computeEnvelopeBatchSummary(finalizedItems);

  // Never mark the batch terminal or fire the completion webhook while sibling items are still in flight.
  if (summary.status === EnvelopeBatchStatus.PROCESSING) {
    await prisma.envelopeBatchJob.updateMany({
      where: {
        id: batch.id,
        completedAt: null,
      },
      data: {
        status: EnvelopeBatchStatus.PROCESSING,
        succeededItems: summary.succeededItems,
        failedItems: summary.failedItems,
      },
    });
    return;
  }

  // Atomically claim terminal finalization so concurrent deliveries never emit duplicate webhooks.
  const finalized = await prisma.envelopeBatchJob.updateMany({
    where: {
      id: batch.id,
      completedAt: null,
    },
    data: {
      status: summary.status,
      succeededItems: summary.succeededItems,
      failedItems: summary.failedItems,
      completedAt: new Date(),
    },
  });

  if (finalized.count !== 1) {
    return;
  }

  const receivers = await prisma.webhook.findMany({
    where: {
      enabled: true,
      version: WEBHOOK_VERSION.V2,
      events: {
        has: WEBHOOK_V2_EVENT_TYPE.ENVELOPE_BATCH_COMPLETED,
      },
      OR: [
        {
          scope: WebhookScope.TEAM,
          teamId: batch.teamId,
        },
        {
          scope: WebhookScope.ORGANISATION,
          organisationId: batch.organisationId,
        },
        {
          scope: WebhookScope.INSTANCE,
        },
      ],
    },
    select: {
      id: true,
      webhookUrl: true,
      secret: true,
    },
  });

  if (receivers.length > 0) {
    const summaryPayload = {
      batchId: batch.id,
      templateEnvelopeId: batch.templateEnvelopeId,
      status: summary.status,
      totalItems: finalizedItems.length,
      succeededItems: summary.succeededItems,
      failedItems: summary.failedItems,
      items: finalizedItems.map((item) => ({
        externalId: item.externalId,
        itemIdempotencyKey: item.itemIdempotencyKey,
        envelopeId: item.envelopeId,
        status: item.status,
        ...(item.errorMessage ? { error: item.errorMessage } : {}),
      })),
    };

    await Promise.allSettled(
      receivers.map((webhook) =>
        Webhook.sendSync({
          webhook,
          type: WEBHOOK_V2_EVENT_TYPE.ENVELOPE_BATCH_COMPLETED,
          data: summaryPayload,
          timeoutMs: 5000,
        }),
      ),
    );
  }
};
