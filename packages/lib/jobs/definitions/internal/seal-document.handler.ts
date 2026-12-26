import path from 'node:path';
import { PDFDocument } from '@cantoo/pdf-lib';
import { addRejectionStampToPdf } from '@documenso/lib/server-only/pdf/add-rejection-stamp-to-pdf';
import { generateAuditLogPdf } from '@documenso/lib/server-only/pdf/generate-audit-log-pdf';
import { generateCertificatePdf } from '@documenso/lib/server-only/pdf/generate-certificate-pdf';
import { getLastPageDimensions } from '@documenso/lib/server-only/pdf/get-page-size';
import { prisma } from '@documenso/prisma';
import { signPdfWithMetadata } from '@documenso/signing';
import { PDF } from '@libpdf/core';
import type { DocumentData, Envelope, EnvelopeContent, EnvelopeItem, Field, Prisma } from '@prisma/client';
import {
  DocumentDataType,
  DocumentStatus,
  EnvelopeType,
  RecipientRole,
  SigningStatus,
  WebhookTriggerEvents,
} from '@prisma/client';
import { nanoid } from 'nanoid';

import { NEXT_PRIVATE_USE_PLAYWRIGHT_PDF } from '../../../constants/app';
import { AppError, AppErrorCode } from '../../../errors/app-error';
import {
  appendSignerExhibitsToPdf,
  type SignerExhibitInput,
} from '../../../server-only/attachment/merge-signer-exhibits';
import type { SignerAttachmentMimeType } from '../../../server-only/attachment/validate-signer-attachment';
import { loadContentImages } from '../../../server-only/data-content/load-content-images';
import { lockEnvelope } from '../../../server-only/envelope/lock-envelope';
import { getAuditLogsPdf } from '../../../server-only/htmltopdf/get-audit-logs-pdf';
import { getCertificatePdf } from '../../../server-only/htmltopdf/get-certificate-pdf';
import { insertFieldInPDFV1 } from '../../../server-only/pdf/insert-field-in-pdf-v1';
import { insertPageOverlays } from '../../../server-only/pdf/insert-page-overlay';
import { legacy_insertFieldInPDF } from '../../../server-only/pdf/legacy-insert-field-in-pdf';
import { getTeamSettings } from '../../../server-only/team/get-team-settings';
import { triggerWebhook } from '../../../server-only/webhooks/trigger/trigger-webhook';
import { DOCUMENT_AUDIT_LOG_TYPE, type TDocumentAuditLog } from '../../../types/document-audit-logs';
import { isPiiFlaggedInMeta } from '../../../types/envelope-metadata';
import { ZFieldMetaSchema } from '../../../types/field-meta';
import { buildDetachedSealProof, sha256Hex } from '../../../types/seal-proof';
import { isTspEnvelope } from '../../../types/signature-level';
import { mapEnvelopeToWebhookDocumentPayload, ZWebhookDocumentSchema } from '../../../types/webhook-payload';
import { evaluateEnvelopeSmartFields } from '../../../universal/conditional-fields';
import { prefixedId } from '../../../universal/id';
import { parseAndRecomputeLineItemTableValue } from '../../../universal/line-item-table';
import { getFileServerSide } from '../../../universal/upload/get-file.server';
import { getStorageProvider } from '../../../universal/upload/providers';
import { isArchiveStorageConfigured } from '../../../universal/upload/providers/s3-archive';
import { putPdfFileServerSide } from '../../../universal/upload/put-file.server';
import { isDocumentCompleted } from '../../../utils/document';
import { createDocumentAuditLogData } from '../../../utils/document-audit-logs';
import { mapDocumentIdToSecondaryId } from '../../../utils/envelope';
import { hasIncompleteFields } from '../../../utils/signing-items';
import { jobs } from '../../client';
import type { JobRunIO } from '../../client/_internal/job';
import type { TSealDocumentJobDefinition } from './seal-document';

export const run = async ({ payload, io }: { payload: TSealDocumentJobDefinition; io: JobRunIO }) => {
  const { documentId, sendEmail = true, isResealing = false, requestMetadata } = payload;

  const { envelopeId, envelopeStatus, isRejected, skippedBecauseShredded, signerAttachmentsPayload } = await io.runTask(
    'seal-document',
    async () => {
      const envelope = await prisma.envelope.findFirstOrThrow({
        where: {
          type: EnvelopeType.DOCUMENT,
          secondaryId: mapDocumentIdToSecondaryId(documentId),
        },
        include: {
          user: {
            select: {
              name: true,
              email: true,
            },
          },
          team: {
            select: {
              organisationId: true,
            },
          },
          documentMeta: true,
          recipients: true,
          signerAttachments: {
            orderBy: [
              {
                createdAt: 'asc',
              },
              {
                id: 'asc',
              },
            ],
          },
          fields: {
            include: {
              signature: true,
            },
          },
          envelopeItems: {
            orderBy: [
              {
                order: 'asc',
              },
              {
                id: 'asc',
              },
            ],
            include: {
              documentData: true,
              field: {
                include: {
                  signature: true,
                },
              },
              contents: true,
            },
          },
        },
      });

      if (envelope.shreddedAt !== null || envelope.deletedAt !== null) {
        return {
          envelopeId: envelope.id,
          envelopeStatus: envelope.status,
          isRejected: false,
          skippedBecauseShredded: true,
          signerAttachmentsPayload: [],
        };
      }

      if (envelope.envelopeItems.length === 0) {
        throw new Error('At least one envelope item required');
      }

      const settings = await getTeamSettings({
        userId: envelope.userId,
        teamId: envelope.teamId,
      });

      // Ensure all CC recipients are marked as signed
      await prisma.recipient.updateMany({
        where: {
          envelopeId: envelope.id,
          role: RecipientRole.CC,
        },
        data: {
          signingStatus: SigningStatus.SIGNED,
        },
      });

      const isComplete =
        envelope.recipients.some((recipient) => recipient.signingStatus === SigningStatus.REJECTED) ||
        envelope.recipients.every(
          (recipient) =>
            recipient.signingStatus === SigningStatus.SIGNED ||
            recipient.signingStatus === SigningStatus.SKIPPED_BY_CONDITION ||
            recipient.role === RecipientRole.CC,
        );

      if (!isComplete) {
        throw new AppError(AppErrorCode.UNKNOWN_ERROR, {
          message: 'Document is not complete',
        });
      }

      let { envelopeItems } = envelope;

      const fields = envelope.fields;

      if (envelopeItems.length < 1) {
        throw new Error(`Document ${envelope.id} has no envelope items`);
      }

      const recipientsWithoutCCers = envelope.recipients.filter((recipient) => recipient.role !== RecipientRole.CC);

      // Determine if the document has been rejected by checking if any recipient has rejected it
      const rejectedRecipient = recipientsWithoutCCers.find(
        (recipient) => recipient.signingStatus === SigningStatus.REJECTED,
      );

      const isRejected = Boolean(rejectedRecipient);

      // Get the rejection reason from the rejected recipient
      const rejectionReason = rejectedRecipient?.rejectionReason ?? '';

      const skippedRecipientIds = new Set(
        envelope.recipients
          .filter((recipient) => recipient.signingStatus === SigningStatus.SKIPPED_BY_CONDITION)
          .map((recipient) => recipient.id),
      );
      const activeRecipientFields = fields.filter((field) => !skippedRecipientIds.has(field.recipientId));
      const sealSmartEval = evaluateEnvelopeSmartFields(activeRecipientFields, {
        tolerateFormulaErrors: true,
      });
      const visibleActiveFields = activeRecipientFields.filter(
        (field) => sealSmartEval.ruleStates.get(field.id)?.visible !== false,
      );

      // Skip the field check if the document is rejected
      if (!isRejected && hasIncompleteFields(envelope.internalVersion, visibleActiveFields)) {
        throw new Error(`Document ${envelope.id} has unsigned or invalid required fields`);
      }

      if (isResealing) {
        // If we're resealing we want to use the initial data for the document
        // so we aren't placing fields on top of eachother.
        envelopeItems = envelopeItems.map((envelopeItem) => ({
          ...envelopeItem,
          documentData: {
            ...envelopeItem.documentData,
            data: envelopeItem.documentData.initialData,
          },
        }));
      }

      let qrToken = envelope.qrToken;

      if (!qrToken) {
        qrToken = prefixedId('qr');

        await prisma.envelope.update({
          where: {
            id: envelope.id,
          },
          data: {
            qrToken,
          },
        });
      }

      // eslint-disable-next-line @typescript-eslint/consistent-type-assertions
      const envelopeCompletedAuditLog = createDocumentAuditLogData({
        type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_COMPLETED,
        envelopeId: envelope.id,
        requestMetadata,
        user: null,
        data: {
          transactionId: nanoid(),
          ...(isRejected ? { isRejected: true, rejectionReason: rejectionReason } : {}),
        },
      });

      const finalEnvelopeStatus = isRejected ? DocumentStatus.REJECTED : DocumentStatus.COMPLETED;

      if (isTspEnvelope(envelope)) {
        throw new AppError(AppErrorCode.NOT_SETUP, {
          message: `Signature level ${envelope.signatureLevel} is not available on this instance.`,
        });
      }

      const cmekContext = {
        organisationId: envelope.team.organisationId,
        envelopeId: envelope.id,
      };

      // Pre-fetch all PDF data (plus immutable initialData bytes for deterministic pre-seal hashing across reseals).
      const prefetchedItems = await Promise.all(
        envelopeItems.map(async (envelopeItem) => {
          const pdfData = await getFileServerSide({
            ...envelopeItem.documentData,
            cmekContext,
          });
          const initialPdfData =
            envelopeItem.documentData.data === envelopeItem.documentData.initialData
              ? pdfData
              : await getFileServerSide({
                  ...envelopeItem.documentData,
                  data: envelopeItem.documentData.initialData,
                  cmekContext,
                });
          const preSealDocumentSha256 = sha256Hex(initialPdfData);

          return { envelopeItem, pdfData, preSealDocumentSha256 };
        }),
      );

      const envelopeAggregatePreSealSha256 =
        prefetchedItems.length === 1
          ? prefetchedItems[0].preSealDocumentSha256
          : sha256Hex(
              [...prefetchedItems]
                .sort((a, b) => a.envelopeItem.id.localeCompare(b.envelopeItem.id))
                .map((item) => item.preSealDocumentSha256)
                .join(':'),
            );

      const usePlaywrightPdf = NEXT_PRIVATE_USE_PLAYWRIGHT_PDF();

      const needsCertificate = settings.includeSigningCertificate;
      const needsAuditLog = settings.includeAuditLog;

      const newDocumentData: Array<{
        oldDocumentDataId: string;
        newDocumentDataId: string;
        newStorageType: DocumentDataType;
        newStorageData: string;
        envelopeItemId: string;
        title: string;
        preSealSha256: string;
        postSealSha256: string;
        byteLength: number;
        certThumbprintSha256: string | null;
        certSubject: string | null;
        tsaUrl: string | null;
        sealedAt: string;
      }> = [];

      const mergeableExhibits: SignerExhibitInput[] = [];
      const activeSignerAttachments = envelope.signerAttachments.filter(
        (attachment) => !skippedRecipientIds.has(attachment.recipientId),
      );

      if (!isRejected && activeSignerAttachments.length > 0) {
        for (const attachment of activeSignerAttachments) {
          if (!attachment.mergeIntoSealedPdf) {
            continue;
          }

          if (
            attachment.mimeType !== 'application/pdf' &&
            attachment.mimeType !== 'image/png' &&
            attachment.mimeType !== 'image/jpeg'
          ) {
            continue;
          }

          const exhibitBytes = await getFileServerSide({
            type: attachment.storageType,
            data: attachment.storageKey,
            cmekContext,
          });

          mergeableExhibits.push({
            mimeType: attachment.mimeType as SignerAttachmentMimeType,
            bytes: Buffer.from(exhibitBytes),
            label: attachment.label,
          });
        }
      }

      const sealTimestamp = new Date();

      for (let itemIndex = 0; itemIndex < prefetchedItems.length; itemIndex += 1) {
        const { envelopeItem, pdfData, preSealDocumentSha256 } = prefetchedItems[itemIndex];
        const isLastItem = itemIndex === prefetchedItems.length - 1;
        const originalEnvelopeItem = envelope.envelopeItems.find((item) => item.id === envelopeItem.id);

        if (!originalEnvelopeItem) {
          throw new Error(`Envelope item fields not found for envelope item ${envelopeItem.id}`);
        }

        const envelopeItemFields = originalEnvelopeItem.field.filter(
          (field) =>
            !skippedRecipientIds.has(field.recipientId) && sealSmartEval.ruleStates.get(field.id)?.visible !== false,
        );

        // Contents are inserted into the PDF when the envelope is sent, so the
        // current bytes already carry them and must not be drawn again. Only a
        // reseal starts over from the `initialData` and has to reinsert them.
        const envelopeItemContents = isResealing ? originalEnvelopeItem.contents : [];

        let certificateDoc: PDF | null = null;
        let auditLogDoc: PDF | null = null;

        if (needsCertificate || needsAuditLog) {
          const pdfDoc = await PDF.load(pdfData);

          const { width: pageWidth, height: pageHeight } = getLastPageDimensions(pdfDoc);

          const additionalAuditLogs = [
            // eslint-disable-next-line @typescript-eslint/consistent-type-assertions
            {
              ...envelopeCompletedAuditLog,
              id: '',
              createdAt: sealTimestamp,
            } as TDocumentAuditLog,
          ];

          const certificatePayload = {
            envelope: {
              ...envelope,
              qrToken,
              status: finalEnvelopeStatus,
            },
            recipients: envelope.recipients,
            fields,
            language: envelope.documentMeta.language,
            envelopeOwner: {
              email: envelope.user.email,
              name: envelope.user.name || '',
            },
            envelopeItems: envelopeItems.map((item) => item.title),
            pageWidth,
            pageHeight,
            preSealDocumentSha256: envelopeAggregatePreSealSha256,
            completedAt: sealTimestamp,
            additionalAuditLogs,
          };

          const makeCertificatePdf = async () =>
            usePlaywrightPdf
              ? getCertificatePdf({
                  documentId,
                  language: envelope.documentMeta.language,
                }).then(async (buffer) => PDF.load(buffer))
              : generateCertificatePdf(certificatePayload);

          const makeAuditLogPdf = async () =>
            usePlaywrightPdf
              ? getAuditLogsPdf({
                  documentId,
                  language: envelope.documentMeta.language,
                }).then(async (buffer) => PDF.load(buffer))
              : generateAuditLogPdf(certificatePayload);

          [certificateDoc, auditLogDoc] = await Promise.all([
            needsCertificate ? makeCertificatePdf() : null,
            needsAuditLog ? makeAuditLogPdf() : null,
          ]);
        }

        const result = await decorateAndSignPdf({
          envelope,
          organisationId: envelope.team.organisationId,
          envelopeItem,
          envelopeItemFields,
          envelopeItemContents,
          isRejected,
          rejectionReason,
          pdfData,
          preSealDocumentSha256,
          certificateDoc,
          auditLogDoc,
          signerExhibits: isLastItem ? mergeableExhibits : [],
        });

        newDocumentData.push(result);
      }

      const stepUpAuditLogs = await prisma.documentAuditLog.findMany({
        where: {
          envelopeId: envelope.id,
          type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_STEP_UP_VERIFIED,
        },
        orderBy: {
          createdAt: 'asc',
        },
        select: {
          data: true,
        },
      });

      const stepUpAssertions = stepUpAuditLogs
        .map((row) => {
          const data = row.data as Record<string, unknown> | null;

          if (
            !data ||
            typeof data.recipientId !== 'number' ||
            typeof data.stepUpMethod !== 'string' ||
            typeof data.assertionHash !== 'string' ||
            !/^[a-f0-9]{64}$/.test(data.assertionHash) ||
            typeof data.authTime !== 'number'
          ) {
            return null;
          }

          return {
            recipientId: data.recipientId,
            stepUpMethod: data.stepUpMethod,
            assertionHash: data.assertionHash,
            authTime: data.authTime,
          };
        })
        .filter((entry): entry is NonNullable<typeof entry> => entry !== null);

      const sealProof = buildDetachedSealProof({
        envelopeId: envelope.id,
        externalId: envelope.externalId,
        status: finalEnvelopeStatus,
        sealedAt: newDocumentData[0]?.sealedAt ?? new Date().toISOString(),
        aatlCertThumbprint: newDocumentData[0]?.certThumbprintSha256 ?? null,
        certSubject: newDocumentData[0]?.certSubject ?? null,
        tsaUrl: newDocumentData[0]?.tsaUrl ?? null,
        stepUpAssertions,
        items: newDocumentData.map((item) => ({
          envelopeItemId: item.envelopeItemId,
          title: item.title,
          preSealSha256: item.preSealSha256,
          postSealSha256: item.postSealSha256,
          byteLength: item.byteLength,
        })),
      });

      const sealCommitted = await prisma.$transaction(async (tx) => {
        const lockedEnvelope = await lockEnvelope(tx, envelope.id);

        if (lockedEnvelope.shreddedAt !== null || lockedEnvelope.deletedAt !== null) {
          return false;
        }

        for (const { oldDocumentDataId, newDocumentDataId } of newDocumentData) {
          await tx.envelopeItem.update({
            where: {
              envelopeId: envelope.id,
              documentDataId: oldDocumentDataId,
            },
            data: {
              documentDataId: newDocumentDataId,
            },
          });
        }

        await tx.envelope.update({
          where: {
            id: envelope.id,
          },
          data: {
            status: finalEnvelopeStatus,
            completedAt: sealTimestamp,
          },
        });

        const createdAuditLog = await tx.documentAuditLog.create({
          data: envelopeCompletedAuditLog,
          select: {
            eventSha256: true,
          },
        });

        const finalSealProof = {
          ...sealProof,
          auditChainHeadSha256: createdAuditLog.eventSha256 ?? null,
        };

        const itemHashes = finalSealProof.items.map((item) => item.postSealSha256);

        await tx.envelopeSealProof.upsert({
          where: {
            envelopeId: envelope.id,
          },
          create: {
            envelopeId: envelope.id,
            postSealSha256: finalSealProof.postSealSha256,
            itemHashes,
            // eslint-disable-next-line @typescript-eslint/consistent-type-assertions
            proof: finalSealProof as unknown as Prisma.InputJsonValue,
          },
          update: {
            postSealSha256: finalSealProof.postSealSha256,
            itemHashes,
            // eslint-disable-next-line @typescript-eslint/consistent-type-assertions
            proof: finalSealProof as unknown as Prisma.InputJsonValue,
          },
        });

        return true;
      });

      if (!sealCommitted) {
        const storageProvider = getStorageProvider();

        await Promise.allSettled(
          newDocumentData.map(async (item) => {
            if (item.newStorageType === DocumentDataType.S3_PATH && item.newStorageData) {
              await storageProvider.deleteFile(item.newStorageData);
            }

            await prisma.documentData.deleteMany({
              where: {
                id: item.newDocumentDataId,
              },
            });
          }),
        );

        return {
          envelopeId: envelope.id,
          envelopeStatus: envelope.status,
          isRejected,
          skippedBecauseShredded: true,
          signerAttachmentsPayload: [],
        };
      }

      const signerAttachmentsPayload = activeSignerAttachments.map((item) => ({
        id: item.id,
        recipientId: item.recipientId,
        label: item.label,
        fileName: item.fileName,
        mimeType: item.mimeType,
        byteLength: item.byteLength,
        sha256: item.sha256,
        storageType: item.storageType,
        storageKey: item.storageType === DocumentDataType.S3_PATH ? item.storageKey : null,
        mergeIntoSealedPdf: item.mergeIntoSealedPdf,
        createdAt: item.createdAt.toISOString(),
      }));

      return {
        envelopeId: envelope.id,
        envelopeStatus: envelope.status,
        isRejected,
        skippedBecauseShredded: false,
        signerAttachmentsPayload,
      };
    },
  );

  if (skippedBecauseShredded) {
    return;
  }

  const updatedEnvelope = await prisma.envelope.findFirstOrThrow({
    where: {
      id: envelopeId,
    },
    include: {
      documentMeta: true,
      recipients: true,
      sealProof: true,
      fields: {
        orderBy: {
          id: 'asc',
        },
        select: {
          id: true,
          recipientId: true,
          secondaryId: true,
          externalId: true,
          type: true,
          inserted: true,
          customText: true,
          fieldMeta: true,
        },
      },
    },
  });

  const postSealSkippedRecipientIds = new Set(
    updatedEnvelope.recipients
      .filter((recipient) => recipient.signingStatus === SigningStatus.SKIPPED_BY_CONDITION)
      .map((recipient) => recipient.id),
  );

  const postSealActiveFields = updatedEnvelope.fields.filter(
    (field) => !postSealSkippedRecipientIds.has(field.recipientId),
  );

  const postSealRuleStates = evaluateEnvelopeSmartFields(postSealActiveFields, {
    tolerateFormulaErrors: true,
  }).ruleStates;

  const lineItemTablesPayload = isRejected
    ? []
    : postSealActiveFields.flatMap((field) => {
        if (
          !field.inserted ||
          !field.fieldMeta ||
          postSealRuleStates.get(field.id)?.visible === false ||
          isPiiFlaggedInMeta(field.fieldMeta)
        ) {
          return [];
        }

        const parsedMeta = ZFieldMetaSchema.safeParse(field.fieldMeta);

        if (!parsedMeta.success || parsedMeta.data?.type !== 'text' || !parsedMeta.data.lineItemTable) {
          return [];
        }

        try {
          const computed = parseAndRecomputeLineItemTableValue(parsedMeta.data.lineItemTable, field.customText, {
            allowExistingComputed: true,
          });

          return [
            {
              fieldId: field.secondaryId,
              externalId: field.externalId,
              ...computed,
            },
          ];
        } catch {
          return [];
        }
      });

  const webhookPayload = ZWebhookDocumentSchema.parse({
    ...mapEnvelopeToWebhookDocumentPayload(updatedEnvelope),
    ...(updatedEnvelope.sealProof ? { sealProof: updatedEnvelope.sealProof.proof } : {}),
    ...(signerAttachmentsPayload.length > 0 ? { signerAttachments: signerAttachmentsPayload } : {}),
    ...(lineItemTablesPayload.length > 0 ? { lineItemTables: lineItemTablesPayload } : {}),
  });

  await triggerWebhook({
    event: isRejected ? WebhookTriggerEvents.DOCUMENT_REJECTED : WebhookTriggerEvents.DOCUMENT_COMPLETED,
    data: webhookPayload,
    teamId: updatedEnvelope.teamId ?? undefined,
  });

  if (!isRejected && isArchiveStorageConfigured()) {
    await jobs.triggerJob({
      name: 'internal.archive-sealed-envelope',
      payload: {
        envelopeId,
      },
    });
  }

  let shouldSendCompletedEmail = sendEmail && !isResealing && !isRejected;

  if (isResealing && !isDocumentCompleted(envelopeStatus)) {
    shouldSendCompletedEmail = sendEmail;
  }

  if (shouldSendCompletedEmail) {
    await jobs.triggerJob({
      name: 'send.document.completed.emails',
      payload: {
        envelopeId,
        requestMetadata,
      },
    });
  }
};

type DecorateAndSignPdfOptions = {
  envelope: Pick<Envelope, 'id' | 'title' | 'teamId' | 'useLegacyFieldInsertion' | 'internalVersion'>;
  organisationId: string;
  envelopeItem: EnvelopeItem & { documentData: DocumentData };
  envelopeItemFields: Field[];
  envelopeItemContents: EnvelopeContent[];
  isRejected: boolean;
  rejectionReason: string;
  pdfData: Uint8Array;
  preSealDocumentSha256: string;
  certificateDoc: PDF | null;
  auditLogDoc: PDF | null;
  signerExhibits?: readonly SignerExhibitInput[];
};

/**
 * Normalize, flatten and insert fields into a PDF document.
 */
const decorateAndSignPdf = async ({
  envelope,
  organisationId,
  envelopeItem,
  envelopeItemFields,
  envelopeItemContents,
  isRejected,
  rejectionReason,
  pdfData,
  preSealDocumentSha256,
  certificateDoc,
  auditLogDoc,
  signerExhibits = [],
}: DecorateAndSignPdfOptions) => {
  let pdfDoc = await PDF.load(pdfData);

  // Normalize and flatten layers that could cause issues with the signature
  pdfDoc.flattenAll();
  // Upgrade to PDF 1.7 for better compatibility with signing
  pdfDoc.upgradeVersion('1.7');

  // Taken before exhibit, certificate, and audit log pages are appended.
  const documentPageCount = pdfDoc.getPageCount();

  if (signerExhibits.length > 0) {
    await appendSignerExhibitsToPdf(pdfDoc, signerExhibits);
  }

  if (certificateDoc) {
    await pdfDoc.copyPagesFrom(
      certificateDoc,
      Array.from({ length: certificateDoc.getPageCount() }, (_, index) => index),
    );
  }

  if (auditLogDoc) {
    await pdfDoc.copyPagesFrom(
      auditLogDoc,
      Array.from({ length: auditLogDoc.getPageCount() }, (_, index) => index),
    );
  }

  // Handle V1 and legacy insertions.
  if (envelope.internalVersion === 1) {
    const legacy_pdfLibDoc = await PDFDocument.load(await pdfDoc.save({ useXRefStream: true }));

    for (const field of envelopeItemFields) {
      if (field.inserted) {
        if (envelope.useLegacyFieldInsertion) {
          await legacy_insertFieldInPDF(legacy_pdfLibDoc, field);
        } else {
          await insertFieldInPDFV1(legacy_pdfLibDoc, field);
        }
      }
    }

    // Should never run into issues with this flatten since all
    // arcoFields are created by pdf-lib itself.
    legacy_pdfLibDoc.getForm().flatten();

    await pdfDoc.reload(await legacy_pdfLibDoc.save());
  }

  // Handle V2 envelope insertions.
  if (envelope.internalVersion === 2) {
    const images = await loadContentImages(envelopeItemContents);

    await insertPageOverlays({
      pdfDoc,
      fields: envelopeItemFields,
      contents: envelopeItemContents,
      images,
    });
  }

  // Stamped after the fields and contents so opaque contents cannot hide it.
  if (isRejected) {
    await addRejectionStampToPdf(pdfDoc, rejectionReason, { pageCount: documentPageCount });
  }

  // Re-flatten the form to handle our checkbox and radio fields that
  // create native arcoFields
  pdfDoc.flattenAll();

  pdfDoc = await PDF.load(await pdfDoc.save({ useXRefStream: true }));

  const preSealSha256 = preSealDocumentSha256;

  const signed = await signPdfWithMetadata({ pdf: pdfDoc });
  const pdfBytes = signed.bytes;
  const postSealSha256 = sha256Hex(pdfBytes);

  const { name } = path.parse(envelopeItem.title);

  // Add suffix based on document status
  const suffix = isRejected ? '_rejected.pdf' : '_signed.pdf';

  const { documentData: newDocumentData } = await putPdfFileServerSide(
    {
      name: `${name}${suffix}`,
      type: 'application/pdf',
      arrayBuffer: async () => Promise.resolve(pdfBytes),
    },
    {
      initialData: envelopeItem.documentData.initialData,
      tenant: {
        teamId: envelope.teamId,
      },
      cmekContext: {
        organisationId,
        envelopeId: envelope.id,
      },
    },
  );

  return {
    oldDocumentDataId: envelopeItem.documentData.id,
    newDocumentDataId: newDocumentData.id,
    newStorageType: newDocumentData.type,
    newStorageData: newDocumentData.data,
    envelopeItemId: envelopeItem.id,
    title: envelopeItem.title,
    preSealSha256,
    postSealSha256,
    byteLength: pdfBytes.byteLength,
    certThumbprintSha256: signed.certThumbprintSha256,
    certSubject: signed.certSubject,
    tsaUrl: signed.tsaUrl,
    sealedAt: signed.sealedAt,
  };
};
