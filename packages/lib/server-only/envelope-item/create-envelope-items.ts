import {
  convertPlaceholdersToFieldInputs,
  extractPdfPlaceholders,
} from '@documenso/lib/server-only/pdf/auto-place-fields';
import { findRecipientByPlaceholder } from '@documenso/lib/server-only/pdf/helpers';
import { insertFormValuesInPdf } from '@documenso/lib/server-only/pdf/insert-form-values-in-pdf';
import { normalizePdf } from '@documenso/lib/server-only/pdf/normalize-pdf';
import { DOCUMENT_AUDIT_LOG_TYPE } from '@documenso/lib/types/document-audit-logs';
import type { ApiRequestMetadata } from '@documenso/lib/universal/extract-request-metadata';
import { prefixedId } from '@documenso/lib/universal/id';
import { getStorageProvider } from '@documenso/lib/universal/upload/providers';
import { stagePdfFile } from '@documenso/lib/universal/upload/put-file.server';
import { createDocumentAuditLogData } from '@documenso/lib/utils/document-audit-logs';
import { prisma } from '@documenso/prisma';
import { DocumentDataType, type Envelope, type EnvelopeItem, type Recipient } from '@prisma/client';
import { AppError, AppErrorCode } from '../../errors/app-error';

import { lockEnvelope } from '../envelope/lock-envelope';
import { getEditBudget } from './upload-budget';

type UnsafeCreateEnvelopeItemsOptions = {
  files: {
    clientId?: string;
    file: File;
    orderOverride?: number;
  }[];
  envelope: Envelope & {
    envelopeItems: EnvelopeItem[];
    recipients: Recipient[];
  };
  user: {
    id: number;
    name: string | null;
    email: string;
  };
  apiRequestMetadata: ApiRequestMetadata;
};

/**
 * Create envelope items.
 *
 * It is assumed all prior validation has been completed.
 */
export const UNSAFE_createEnvelopeItems = async ({
  files,
  envelope,
  user,
  apiRequestMetadata,
}: UnsafeCreateEnvelopeItemsOptions) => {
  const currentHighestOrderValue = envelope.envelopeItems[envelope.envelopeItems.length - 1]?.order ?? 1;

  const budget = await getEditBudget(
    envelope,
    files.map(({ file }) => file),
    { items: envelope.envelopeItems },
  );
  const prepared = [];
  for (const { file, orderOverride, clientId } of files) {
    let buffer = Buffer.from(await file.arrayBuffer());

    if (envelope.formValues) {
      buffer = await insertFormValuesInPdf({ pdf: buffer, formValues: envelope.formValues });
    }

    const { pdf: normalized, pageCount } = await normalizePdf(buffer, {
      flattenForm: envelope.type !== 'TEMPLATE',
    });

    const { cleanedPdf, placeholders } = await extractPdfPlaceholders(normalized);

    budget.output(cleanedPdf.byteLength, pageCount);
    prepared.push({ file, orderOverride, clientId, cleanedPdf, placeholders });
  }

  const uploads = await Promise.allSettled(
    prepared.map(async ({ file, orderOverride, clientId, cleanedPdf, placeholders }, index) => {
      const id = prefixedId('envelope_item');
      const { documentData } = await stagePdfFile(
        {
          name: file.name,
          type: 'application/pdf',
          arrayBuffer: async () => Promise.resolve(cleanedPdf),
        },
        {
          tenant: {
            teamId: envelope.teamId,
          },
          cmekContext: {
            teamId: envelope.teamId,
            envelopeId: envelope.id,
          },
        },
      );

      return {
        id,
        title: file.name,
        clientId,
        documentData,
        placeholders,
        order: orderOverride ?? currentHighestOrderValue + index + 1,
      };
    }),
  );

  const envelopeItemsToCreate = uploads.flatMap((upload) => (upload.status === 'fulfilled' ? [upload.value] : []));
  const discard = async (error: unknown): Promise<never> => {
    const keys = envelopeItemsToCreate.flatMap(({ documentData }) =>
      documentData.type === DocumentDataType.S3_PATH ? [documentData.data] : [],
    );

    if (keys.length > 0) {
      await discardUnreferencedUploads(envelope.id, keys);
    }

    throw error;
  };

  const failure = uploads.find((upload) => upload.status === 'rejected');
  if (failure) {
    return discard(failure.reason);
  }

  return prisma
    .$transaction(async (tx) => {
      const locked = await lockEnvelope(tx, envelope.id);
      if (locked.deletedAt || locked.shreddedAt || locked.legalHold || locked.status !== envelope.status) {
        throw new AppError(AppErrorCode.INVALID_REQUEST, {
          message: 'Envelope state changed during upload. Reload and try again.',
          statusCode: 409,
        });
      }

      await budget.assertCurrent(tx);
      const createdItems = await Promise.all(
        envelopeItemsToCreate.map((item) =>
          tx.envelopeItem.create({
            data: {
              id: item.id,
              envelope: {
                connect: {
                  id: envelope.id,
                },
              },
              title: item.title,
              documentData: {
                create: item.documentData,
              },
              order: item.order,
            },
            include: {
              documentData: true,
            },
          }),
        ),
      );

      await tx.documentAuditLog.createMany({
        data: createdItems.map((item) =>
          createDocumentAuditLogData({
            type: DOCUMENT_AUDIT_LOG_TYPE.ENVELOPE_ITEM_CREATED,
            envelopeId: envelope.id,
            data: {
              envelopeItemId: item.id,
              envelopeItemTitle: item.title,
            },
            user: {
              name: user.name,
              email: user.email,
            },
            requestMetadata: apiRequestMetadata.requestMetadata,
          }),
        ),
      });

      // Create fields from placeholders if the envelope already has recipients.
      if (envelope.recipients.length > 0) {
        const orderedRecipients = [...envelope.recipients].sort((a, b) => {
          const aOrder = a.signingOrder ?? Number.MAX_SAFE_INTEGER;
          const bOrder = b.signingOrder ?? Number.MAX_SAFE_INTEGER;

          if (aOrder !== bOrder) {
            return aOrder - bOrder;
          }

          return a.id - b.id;
        });

        for (const uploadedItem of envelopeItemsToCreate) {
          if (!uploadedItem.placeholders || uploadedItem.placeholders.length === 0) {
            continue;
          }

          const fieldsToCreate = convertPlaceholdersToFieldInputs(
            uploadedItem.placeholders,
            (recipientPlaceholder, placeholder) =>
              findRecipientByPlaceholder(recipientPlaceholder, placeholder, orderedRecipients, orderedRecipients),
            uploadedItem.id,
          );

          if (fieldsToCreate.length > 0) {
            await tx.field.createMany({
              data: fieldsToCreate.map((field) => ({
                envelopeId: envelope.id,
                envelopeItemId: uploadedItem.id,
                recipientId: field.recipientId,
                type: field.type,
                page: field.page,
                positionX: field.positionX,
                positionY: field.positionY,
                width: field.width,
                height: field.height,
                customText: '',
                inserted: false,
                fieldMeta: field.fieldMeta || undefined,
              })),
            });
          }
        }
      }

      return createdItems.map((item) => {
        const clientId = envelopeItemsToCreate.find((file) => file.id === item.id)?.clientId;

        return {
          ...item,
          clientId,
        };
      });
    })
    .catch(discard);
};

const discardUnreferencedUploads = async (envelopeId: string, keys: string[]) => {
  // A lost commit response does not imply rollback. Wait for that transaction's lock
  // before testing both current and original references, including historical versions.
  const referenced = await prisma.$transaction(async (tx) => {
    await lockEnvelope(tx, envelopeId);
    return tx.documentData.findMany({
      where: {
        type: DocumentDataType.S3_PATH,
        OR: [
          {
            data: {
              in: keys,
            },
          },
          {
            initialData: {
              in: keys,
            },
          },
        ],
      },
      select: {
        data: true,
        initialData: true,
      },
    });
  });

  const retained = new Set(referenced.flatMap((row) => [row.data, row.initialData]));
  const results = await Promise.allSettled(
    keys.filter((key) => !retained.has(key)).map((key) => getStorageProvider().deleteFile(key)),
  );
  if (results.some((result) => result.status === 'rejected')) {
    throw new AppError('UPLOAD_CLEANUP_FAILED', {
      message: 'Envelope upload cleanup failed. Storage reconciliation is required.',
      statusCode: 500,
    });
  }
};
