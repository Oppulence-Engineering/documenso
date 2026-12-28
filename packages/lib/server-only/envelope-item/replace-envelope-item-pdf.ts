import { normalizePdf } from '@documenso/lib/server-only/pdf/normalize-pdf';
import { DOCUMENT_AUDIT_LOG_TYPE } from '@documenso/lib/types/document-audit-logs';
import type { ApiRequestMetadata } from '@documenso/lib/universal/extract-request-metadata';
import { getFileServerSide } from '@documenso/lib/universal/upload/get-file.server';
import { getStorageProvider } from '@documenso/lib/universal/upload/providers';
import { putPdfFileServerSide } from '@documenso/lib/universal/upload/put-file.server';
import { createDocumentAuditLogData } from '@documenso/lib/utils/document-audit-logs';
import { prisma } from '@documenso/prisma';
import { PDF } from '@libpdf/core';
import {
  DocumentDataType,
  type Envelope,
  type EnvelopeContent,
  EnvelopeType,
  type Field,
  type Recipient,
} from '@prisma/client';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { assertEnvelopeMutable } from '../envelope/assert-envelope-mutable';
import { computeSha256Hex, recordEnvelopeItemVersionSnapshot } from '../envelope/item-versions';
import { assertEnvelopeNotUnderLegalHold } from '../envelope/legal-hold';
import { lockEnvelope } from '../envelope/lock-envelope';
import { assertContentCanBeChanged } from '../envelope-content/assert-content-can-be-changed';
import { reconcileEnvelopeFieldGroups } from '../field/reconcile-envelope-field-groups';
import { convertPlaceholdersToFieldInputs, extractPdfPlaceholders } from '../pdf/auto-place-fields';
import { findRecipientByPlaceholder } from '../pdf/helpers';
import { insertFormValuesInPdf } from '../pdf/insert-form-values-in-pdf';

import { getEditBudget } from './upload-budget';

type UnsafeReplaceEnvelopeItemPdfOptions = {
  envelope: Pick<Envelope, 'id' | 'type' | 'status' | 'formValues' | 'teamId'>;

  /**
   * Recipients used to resolve placeholder field assignments.
   * When provided and placeholders are found in the replacement PDF,
   * fields will be auto-created for matching recipients.
   */
  recipients: Recipient[];

  /**
   * The ID of the envelope item which we will be replacing the PDF for.
   */
  envelopeItemId: string;

  /**
   * The ID of the old document data we will be deleting.
   */
  oldDocumentDataId: string;

  /**
   * The data we will be replacing.
   */
  data: {
    title?: string;
    order?: number;
    file: File;
    changeSummary?: string;
  };

  user: {
    id: number;
    name: string | null;
    email: string;
  };
  apiRequestMetadata: ApiRequestMetadata;
};

type UnsafeReplaceEnvelopeItemPdfResult = {
  updatedItem: {
    id: string;
    title: string;
    envelopeId: string;
    order: number;
    documentDataId: string;
  };

  /**
   * The full list of fields for the envelope after the replacement.
   *
   * Only returned when fields were created or deleted during the replacement,
   * otherwise `undefined`.
   */
  fields: Field[] | undefined;

  contents: EnvelopeContent[] | undefined;
  versionNumber?: number;
  sha256: string;
};

export const UNSAFE_replaceEnvelopeItemPdf = async ({
  envelope,
  recipients,
  envelopeItemId,
  oldDocumentDataId,
  data,
  user,
  apiRequestMetadata,
}: UnsafeReplaceEnvelopeItemPdfOptions): Promise<UnsafeReplaceEnvelopeItemPdfResult> => {
  const budget = await getEditBudget(envelope, [data.file], { replacingId: envelopeItemId });
  let buffer = Buffer.from(await data.file.arrayBuffer());

  if (envelope.formValues) {
    buffer = await insertFormValuesInPdf({ pdf: buffer, formValues: envelope.formValues });
  }

  const { pdf: normalized, pageCount } = await normalizePdf(buffer, {
    flattenForm: envelope.type !== 'TEMPLATE',
  });

  const { cleanedPdf, placeholders } = await extractPdfPlaceholders(normalized);

  budget.output(cleanedPdf.byteLength, pageCount);

  // Upload the new PDF and get a new DocumentData record.
  const { documentData: newDocumentData, filePageCount } = await putPdfFileServerSide(
    {
      name: data.file.name,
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

  const newPdfSha256 = computeSha256Hex(cleanedPdf);

  const cleanupNewDocumentData = async () => {
    await prisma.documentData
      .deleteMany({
        where: {
          id: newDocumentData.id,
        },
      })
      .catch(() => undefined);

    if (newDocumentData.type === DocumentDataType.S3_PATH && newDocumentData.data) {
      await getStorageProvider()
        .deleteFile(newDocumentData.data)
        .catch(() => undefined);
    }
  };

  let oldSha256 = '';
  let oldPageCount = 1;

  try {
    const existingVersionCount = await prisma.envelopeItemVersion.count({
      where: {
        envelopeItemId,
      },
    });

    if (existingVersionCount === 0) {
      const oldDocData = await prisma.documentData.findUnique({
        where: {
          id: oldDocumentDataId,
        },
        select: {
          type: true,
          data: true,
        },
      });

      if (!oldDocData) {
        throw new AppError(AppErrorCode.NOT_FOUND, {
          message: 'Previous envelope item document data not found',
          statusCode: 404,
        });
      }

      const oldBytes = await getFileServerSide({
        type: oldDocData.type,
        data: oldDocData.data,
        cmekContext: {
          teamId: envelope.teamId,
          envelopeId: envelope.id,
        },
      });
      oldSha256 = computeSha256Hex(oldBytes);

      try {
        const oldPdf = await PDF.load(oldBytes);
        oldPageCount = Math.max(1, oldPdf.getPageCount());
      } catch {
        oldPageCount = 1;
      }
    }
  } catch (err) {
    await cleanupNewDocumentData();
    throw err;
  }

  let didFieldsChange = false;
  let didContentsChange = false;

  let replaceOutcome:
    | {
        legalHoldBlocked: true;
        legalHoldReason: string | null;
      }
    | {
        legalHoldBlocked: false;
        updatedItem: {
          id: string;
          title: string;
          envelopeId: string;
          order: number;
          documentDataId: string;
        };
        versionNumber: number;
      };

  try {
    replaceOutcome = await prisma.$transaction(async (tx) => {
      const lockedEnvelope = await lockEnvelope(tx, envelope.id);
      await budget.assertCurrent(tx);

      if (lockedEnvelope.legalHold) {
        return {
          legalHoldBlocked: true as const,
          legalHoldReason: lockedEnvelope.legalHoldReason,
        };
      }

      if (lockedEnvelope.shreddedAt !== null) {
        throw new AppError(AppErrorCode.FORBIDDEN, {
          message: 'Envelope has been shredded and cannot be modified',
          statusCode: 403,
        });
      }

      await assertContentCanBeChanged(envelope, tx);

      await assertEnvelopeMutable(envelope, tx);

      const currentItem = await tx.envelopeItem.findFirst({
        where: {
          id: envelopeItemId,
          envelopeId: envelope.id,
        },
        select: {
          documentDataId: true,
        },
      });

      if (!currentItem) {
        throw new AppError(AppErrorCode.NOT_FOUND, {
          message: 'Envelope item not found',
          statusCode: 404,
        });
      }

      if (currentItem.documentDataId !== oldDocumentDataId) {
        throw new AppError(AppErrorCode.INVALID_REQUEST, {
          message: 'Envelope item was modified by a concurrent request; please retry',
          statusCode: 409,
        });
      }

      const updatedItem = await tx.envelopeItem.update({
        where: {
          id: envelopeItemId,
          envelopeId: envelope.id,
        },
        data: {
          documentDataId: newDocumentData.id,
          title: data.title,
          order: data.order,
        },
      });

      // Todo: Audit log if we're updating the title or order.

      // Delete fields that reference pages beyond the new PDF's page count.
      const { count: deletedFieldCount } = await tx.field.deleteMany({
        where: {
          envelopeId: envelope.id,
          envelopeItemId,
          page: {
            gt: filePageCount,
          },
        },
      });

      if (deletedFieldCount > 0) {
        didFieldsChange = true;

        // Losing those fields can leave the rest of a group with a rule it can no longer satisfy.
        await reconcileEnvelopeFieldGroups({ envelopeId: envelope.id, tx });
      }

      const itemContents = await tx.envelopeContent.findMany({
        where: {
          envelopeId: envelope.id,
          envelopeItemId,
        },
        select: {
          id: true,
          contentMeta: true,
        },
      });

      const outOfBoundsContents = itemContents.filter((content) => content.contentMeta.page > filePageCount);

      if (outOfBoundsContents.length > 0) {
        await tx.envelopeContent.deleteMany({
          where: {
            id: {
              in: outOfBoundsContents.map((content) => content.id),
            },
          },
        });

        if (envelope.type === EnvelopeType.DOCUMENT) {
          await tx.documentAuditLog.createMany({
            data: outOfBoundsContents.map((content) =>
              createDocumentAuditLogData({
                type: DOCUMENT_AUDIT_LOG_TYPE.CONTENT_DELETED,
                envelopeId: envelope.id,
                metadata: apiRequestMetadata,
                data: {
                  contentId: content.id,
                  contentType: content.contentMeta.type,
                  envelopeItemId,
                },
              }),
            ),
          });
        }

        didContentsChange = true;
      }

      if (recipients.length > 0 && placeholders.length > 0) {
        const orderedRecipients = [...recipients].sort((a, b) => {
          const aOrder = a.signingOrder ?? Number.MAX_SAFE_INTEGER;
          const bOrder = b.signingOrder ?? Number.MAX_SAFE_INTEGER;

          if (aOrder !== bOrder) {
            return aOrder - bOrder;
          }

          return a.id - b.id;
        });

        const fieldsToCreate = convertPlaceholdersToFieldInputs(
          placeholders,
          (recipientPlaceholder, placeholder) =>
            findRecipientByPlaceholder(recipientPlaceholder, placeholder, orderedRecipients, orderedRecipients),
          updatedItem.id,
        );

        if (fieldsToCreate.length > 0) {
          await tx.field.createMany({
            data: fieldsToCreate.map((field) => ({
              envelopeId: envelope.id,
              envelopeItemId: updatedItem.id,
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

          didFieldsChange = true;
        }
      }

      const { versionNumber } = await recordEnvelopeItemVersionSnapshot({
        tx,
        envelopeId: envelope.id,
        envelopeItemId: updatedItem.id,
        oldDocumentDataId,
        oldSha256,
        oldPageCount,
        newDocumentDataId: newDocumentData.id,
        newSha256: newPdfSha256,
        newPageCount: filePageCount,
        changeSummary: data.changeSummary ?? null,
        createdByUserId: user.id,
      });

      await tx.documentAuditLog.create({
        data: createDocumentAuditLogData({
          type: DOCUMENT_AUDIT_LOG_TYPE.ENVELOPE_ITEM_PDF_REPLACED,
          envelopeId: envelope.id,
          data: {
            envelopeItemId: updatedItem.id,
            envelopeItemTitle: updatedItem.title,
          },
          user: {
            name: user.name,
            email: user.email,
          },
          requestMetadata: apiRequestMetadata.requestMetadata,
        }),
      });

      return {
        legalHoldBlocked: false as const,
        updatedItem,
        versionNumber,
      };
    });
  } catch (err) {
    await cleanupNewDocumentData();
    throw err;
  }

  if (replaceOutcome.legalHoldBlocked) {
    await cleanupNewDocumentData();

    await assertEnvelopeNotUnderLegalHold({
      envelope: {
        id: envelope.id,
        legalHold: true,
        legalHoldReason: replaceOutcome.legalHoldReason,
      },
      attemptedAction: 'ITEM_REPLACE',
      actorUser: user,
      metadata: apiRequestMetadata,
    });

    throw new Error('Envelope is under legal hold');
  }

  const updatedEnvelopeItem = replaceOutcome.updatedItem;

  // Preserve old DocumentData whenever it is referenced by an immutable redline version snapshot.
  const versionReferenceCount = await prisma.envelopeItemVersion.count({
    where: {
      documentDataId: oldDocumentDataId,
    },
  });

  if (versionReferenceCount === 0) {
    const oldDocDataRow = await prisma.documentData.findUnique({
      where: {
        id: oldDocumentDataId,
      },
      select: {
        type: true,
        data: true,
        initialData: true,
      },
    });

    const deleted = await prisma.documentData.deleteMany({
      where: {
        id: oldDocumentDataId,
        envelopeItem: {
          is: null,
        },
      },
    });

    if (deleted.count === 1 && oldDocDataRow?.type === DocumentDataType.S3_PATH) {
      const storage = getStorageProvider();
      const s3Keys = Array.from(new Set([oldDocDataRow.data, oldDocDataRow.initialData].filter(Boolean)));

      await Promise.allSettled(s3Keys.map((key) => storage.deleteFile(key).catch(() => undefined)));
    }
  }

  let fields: Field[] | undefined;

  if (didFieldsChange) {
    try {
      fields = await prisma.field.findMany({
        where: {
          envelopeId: envelope.id,
        },
      });
    } catch (err) {
      // Do nothing.
      console.error(err);
    }
  }

  let contents: EnvelopeContent[] | undefined;

  if (didContentsChange) {
    try {
      contents = await prisma.envelopeContent.findMany({
        where: {
          envelopeId: envelope.id,
        },
      });
    } catch (err) {
      console.error(err);
    }
  }

  return {
    updatedItem: updatedEnvelopeItem,
    fields,
    contents,
    versionNumber: replaceOutcome.versionNumber,
    sha256: newPdfSha256,
  };
};
