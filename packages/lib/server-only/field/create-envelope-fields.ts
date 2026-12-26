import { DOCUMENT_AUDIT_LOG_TYPE } from '@documenso/lib/types/document-audit-logs';
import type { TFieldAndMeta } from '@documenso/lib/types/field-meta';
import type { ApiRequestMetadata } from '@documenso/lib/universal/extract-request-metadata';
import { getFileServerSide } from '@documenso/lib/universal/upload/get-file.server';
import { putPdfFileServerSide } from '@documenso/lib/universal/upload/put-file.server';
import { createDocumentAuditLogData } from '@documenso/lib/utils/document-audit-logs';
import { prisma } from '@documenso/prisma';
import { PDF } from '@libpdf/core';
import { EnvelopeType } from '@prisma/client';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { validateConditionalRuleGraph } from '../../universal/conditional-fields';
import { validateFormulaFieldGraph } from '../../universal/formula-ast';
import type { EnvelopeIdOptions } from '../../utils/envelope';
import { normalizeFieldCoordinates, type TFieldCoordinateSpace } from '../../utils/field-coordinates';
import { assertFieldGroupAllowedForType, assertFieldGroupsValid } from '../../utils/field-groups';
import { mapFieldToLegacyField } from '../../utils/fields';
import { canRecipientFieldsBeModified } from '../../utils/recipients';
import { assertEnvelopeMutable } from '../envelope/assert-envelope-mutable';
import { getEnvelopeWhereInput } from '../envelope/get-envelope-by-id';
import { lockEnvelope } from '../envelope/lock-envelope';
import { type BoundingBox, whiteoutRegions } from '../pdf/auto-place-fields';
import { assertFieldMetaValid } from './validate-field-meta';

type CoordinatePosition = {
  page: number;
  positionX: number;
  positionY: number;
  width: number;
  height: number;
  coordinateSpace?: TFieldCoordinateSpace;
};

type PlaceholderPosition = {
  placeholder: string;
  width?: number;
  height?: number;
  /**
   * When true, creates a field at every occurrence of the placeholder in the PDF.
   * When false or omitted, only the first occurrence is used.
   */
  matchAll?: boolean;
};

type FieldPosition = CoordinatePosition | PlaceholderPosition;

export type CreateEnvelopeFieldInput = TFieldAndMeta & {
  /**
   * The ID of the item to insert the fields into.
   *
   * If blank, the first item will be used.
   */
  envelopeItemId?: string;

  recipientId: number;
  groupId?: string | null;
  externalId?: string | null;
} & FieldPosition;

export interface CreateEnvelopeFieldsOptions {
  userId: number;
  teamId: number;
  id: EnvelopeIdOptions;
  coordinateSpace?: TFieldCoordinateSpace;

  fields: CreateEnvelopeFieldInput[];
  requestMetadata: ApiRequestMetadata;
}

const isPlaceholderPosition = (position: FieldPosition): position is PlaceholderPosition => {
  return 'placeholder' in position;
};

export const createEnvelopeFields = async ({
  userId,
  teamId,
  id,
  coordinateSpace = 'percent',
  fields,
  requestMetadata,
}: CreateEnvelopeFieldsOptions) => {
  const { envelopeWhereInput } = await getEnvelopeWhereInput({
    id,
    type: null, // Null to allow any type of envelope.
    userId,
    teamId,
  });

  const envelope = await prisma.envelope.findFirst({
    where: envelopeWhereInput,
    include: {
      recipients: true,
      fields: true,
      envelopeItems: {
        include: {
          documentData: true,
        },
      },
    },
  });

  if (!envelope) {
    throw new AppError(AppErrorCode.NOT_FOUND, {
      message: 'Envelope not found',
    });
  }

  assertEnvelopeMutable(envelope);

  if (envelope.type === EnvelopeType.DOCUMENT && envelope.completedAt) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, {
      message: 'Envelope already complete',
    });
  }

  const firstEnvelopeItem = envelope.envelopeItems[0];

  if (!firstEnvelopeItem) {
    throw new AppError(AppErrorCode.NOT_FOUND, {
      message: 'Envelope item not found',
    });
  }

  const hasPlaceholderFields = fields.some((field) => isPlaceholderPosition(field));
  const targetedNormalizedItemIds = new Set(
    fields
      .filter(
        (field) => !isPlaceholderPosition(field) && (field.coordinateSpace ?? coordinateSpace) === 'normalized_0_1',
      )
      .map((field) => field.envelopeItemId || firstEnvelopeItem.id),
  );

  /*
    Cache of loaded PDF documents keyed by envelope item ID.
    Used for placeholder resolution/whiteout and page-count bounds checking on normalized coordinate fields.
  */
  const pdfCache = new Map<string, PDF>();
  const pageCountCache = new Map<string, number>();

  for (const item of envelope.envelopeItems) {
    const needsPdfForPlaceholder = hasPlaceholderFields;
    const needsPageCount = targetedNormalizedItemIds.has(item.id);

    if (!needsPdfForPlaceholder && !needsPageCount) {
      continue;
    }

    const bytes = await getFileServerSide({
      ...item.documentData,
      cmekContext: {
        teamId: envelope.teamId,
        envelopeId: envelope.id,
      },
    });

    if (needsPdfForPlaceholder) {
      const pdfDoc = await PDF.load(new Uint8Array(bytes));
      pdfCache.set(item.id, pdfDoc);
      pageCountCache.set(item.id, pdfDoc.getPageCount());
      continue;
    }

    // Only parse real PDF headers for coordinate page bounds so synthetic fixtures without PDF bytes do not break.
    if (bytes.length >= 4 && Buffer.from(bytes.subarray(0, 4)).toString('ascii') === '%PDF') {
      const pdfDoc = await PDF.load(new Uint8Array(bytes));
      pageCountCache.set(item.id, pdfDoc.getPageCount());
    }
  }

  /*
    Collect placeholder bounding boxes that need to be whited out, grouped by
    envelope item ID. Populated during field resolution below.
  */
  const placeholderWhiteouts = new Map<string, Array<{ pageIndex: number; bbox: BoundingBox }>>();

  // Field validation and placeholder resolution.
  const validatedFields = fields.flatMap((field) => {
    const recipient = envelope.recipients.find((recipient) => recipient.id === field.recipientId);

    // The item to attach the fields to MUST belong to the document.
    if (
      field.envelopeItemId &&
      !envelope.envelopeItems.find((envelopeItem) => envelopeItem.id === field.envelopeItemId)
    ) {
      throw new AppError(AppErrorCode.INVALID_REQUEST, {
        message: 'Item to attach fields to must belong to the document',
      });
    }

    // Each field MUST have a recipient associated with it.
    if (!recipient) {
      throw new AppError(AppErrorCode.INVALID_REQUEST, {
        message: `Recipient ${field.recipientId} not found`,
      });
    }

    // Check whether the recipient associated with the field can have new fields created.
    if (!canRecipientFieldsBeModified(recipient, envelope.fields)) {
      throw new AppError(AppErrorCode.INVALID_REQUEST, {
        message: 'Recipient type cannot have fields, or they have already interacted with the document.',
      });
    }

    const envelopeItemId = field.envelopeItemId || firstEnvelopeItem.id;

    const groupId = field.groupId ?? null;
    const externalId = field.externalId ?? null;

    assertFieldGroupAllowedForType(field.type, groupId);

    if (groupId && envelope.internalVersion !== 2) {
      throw new AppError(AppErrorCode.INVALID_REQUEST, {
        message: 'Field groups are only supported for V2 envelopes',
      });
    }

    if (field.fieldMeta) {
      assertFieldMetaValid({ type: field.type, fieldMeta: field.fieldMeta, groupId });
    }

    /*
      Resolve field position(s). Placeholder fields are resolved by searching the
      PDF text for the placeholder string and using its bounding box.
      When matchAll is true, all occurrences produce fields.
    */
    if (isPlaceholderPosition(field)) {
      const pdfDoc = pdfCache.get(envelopeItemId);

      if (!pdfDoc) {
        throw new AppError(AppErrorCode.NOT_FOUND, {
          message: `Could not load PDF for envelope item ${envelopeItemId}`,
        });
      }

      const matches = pdfDoc.findText(field.placeholder);

      if (matches.length === 0) {
        throw new AppError(AppErrorCode.INVALID_BODY, {
          message: `Placeholder "${field.placeholder}" not found in PDF`,
        });
      }

      const matchesToProcess = field.matchAll ? matches : [matches[0]];
      const pages = pdfDoc.getPages();

      return matchesToProcess.map((match) => {
        const page = pages[match.pageIndex];

        /*
          Record this placeholder's bounding box for whiteout. The bbox is in
          the original PDF coordinate system (points, bottom-left origin).
        */
        if (!placeholderWhiteouts.has(envelopeItemId)) {
          placeholderWhiteouts.set(envelopeItemId, []);
        }

        placeholderWhiteouts.get(envelopeItemId)!.push({
          pageIndex: match.pageIndex,
          bbox: match.bbox,
        });

        /*
          Convert point-based coordinates (bottom-left origin) to percentage-based
          coordinates (top-left origin) matching the system's field coordinate format.
        */
        const topLeftY = page.height - match.bbox.y - match.bbox.height;

        const widthPercent = field.width ?? (match.bbox.width / page.width) * 100;
        const heightPercent = field.height ?? (match.bbox.height / page.height) * 100;

        return {
          type: field.type,
          fieldMeta: field.fieldMeta,
          recipientId: field.recipientId,
          envelopeItemId,
          recipientEmail: recipient.email,
          page: match.pageIndex + 1,
          positionX: (match.bbox.x / page.width) * 100,
          positionY: (topLeftY / page.height) * 100,
          width: widthPercent,
          height: heightPercent,
          groupId,
          externalId,
        };
      });
    }

    const effectiveCoordinateSpace = field.coordinateSpace ?? coordinateSpace;

    if (effectiveCoordinateSpace === 'normalized_0_1') {
      const normalized = normalizeFieldCoordinates({
        page: field.page,
        positionX: field.positionX,
        positionY: field.positionY,
        width: field.width,
        height: field.height,
        coordinateSpace: effectiveCoordinateSpace,
        pageCount: pageCountCache.get(envelopeItemId),
      });

      return {
        type: field.type,
        fieldMeta: field.fieldMeta,
        recipientId: field.recipientId,
        envelopeItemId,
        recipientEmail: recipient.email,
        page: normalized.page,
        positionX: normalized.positionX,
        positionY: normalized.positionY,
        width: normalized.width,
        height: normalized.height,
        groupId,
        externalId,
      };
    }

    return {
      type: field.type,
      fieldMeta: field.fieldMeta,
      recipientId: field.recipientId,
      envelopeItemId,
      recipientEmail: recipient.email,
      page: field.page,
      positionX: field.positionX,
      positionY: field.positionY,
      width: field.width,
      height: field.height,
      groupId,
      externalId,
    };
  });

  const createdFields = await prisma.$transaction(async (tx) => {
    await lockEnvelope(tx, envelope.id);

    const lockedEnvelope = await tx.envelope.findFirstOrThrow({
      where: {
        id: envelope.id,
      },
      include: {
        recipients: true,
        fields: true,
      },
    });

    await assertEnvelopeMutable(lockedEnvelope);

    if (lockedEnvelope.type === EnvelopeType.DOCUMENT && lockedEnvelope.completedAt) {
      throw new AppError(AppErrorCode.INVALID_REQUEST, {
        message: 'Envelope already complete',
      });
    }

    for (const field of validatedFields) {
      const recipient = lockedEnvelope.recipients.find((recipient) => recipient.id === field.recipientId);

      if (!recipient) {
        throw new AppError(AppErrorCode.INVALID_REQUEST, {
          message: `Recipient ${field.recipientId} not found`,
        });
      }

      if (!canRecipientFieldsBeModified(recipient, lockedEnvelope.fields)) {
        throw new AppError(AppErrorCode.INVALID_REQUEST, {
          message: 'Recipient type cannot have fields, or they have already interacted with the document.',
        });
      }
    }

    const newGroupIds = new Set(validatedFields.flatMap((field) => (field.groupId ? [field.groupId] : [])));

    if (newGroupIds.size > 0) {
      const existingGroupedFields = lockedEnvelope.fields.filter(
        (field) => field.groupId && newGroupIds.has(field.groupId),
      );

      assertFieldGroupsValid([...existingGroupedFields, ...validatedFields]);
    }

    validateFormulaFieldGraph([...lockedEnvelope.fields, ...validatedFields]);
    validateConditionalRuleGraph([...lockedEnvelope.fields, ...validatedFields]);

    const newlyCreatedFields = await tx.field.createManyAndReturn({
      data: validatedFields.map((field) => ({
        type: field.type,
        page: field.page,
        positionX: field.positionX,
        positionY: field.positionY,
        width: field.width,
        height: field.height,
        customText: '',
        inserted: false,
        fieldMeta: field.fieldMeta,
        envelopeId: envelope.id,
        envelopeItemId: field.envelopeItemId,
        recipientId: field.recipientId,
        groupId: field.groupId,
        externalId: field.externalId,
      })),
    });

    // Handle field created audit log.
    if (envelope.type === EnvelopeType.DOCUMENT) {
      await tx.documentAuditLog.createMany({
        data: newlyCreatedFields.map((createdField) => {
          const recipient = validatedFields.find((field) => field.recipientId === createdField.recipientId);

          return createDocumentAuditLogData({
            type: DOCUMENT_AUDIT_LOG_TYPE.FIELD_CREATED,
            envelopeId: envelope.id,
            metadata: requestMetadata,
            data: {
              fieldId: createdField.secondaryId,
              fieldRecipientEmail: recipient?.recipientEmail || '',
              fieldRecipientId: createdField.recipientId,
              fieldType: createdField.type,
            },
          });
        }),
      });
    }

    return newlyCreatedFields;
  });

  /*
    Draw white rectangles over each resolved placeholder in the PDF to hide the
    placeholder text, then persist the modified PDFs back to document storage.
  */
  for (const [envelopeItemId, whiteouts] of placeholderWhiteouts) {
    const pdfDoc = pdfCache.get(envelopeItemId);

    if (!pdfDoc) {
      continue;
    }

    whiteoutRegions(pdfDoc, whiteouts);

    const modifiedPdfBytes = await pdfDoc.save();

    const envelopeItem = envelope.envelopeItems.find((item) => item.id === envelopeItemId);

    if (!envelopeItem) {
      continue;
    }

    const { documentData: newDocumentData } = await putPdfFileServerSide(
      {
        name: 'document.pdf',
        type: 'application/pdf',
        arrayBuffer: async () => Promise.resolve(Buffer.from(modifiedPdfBytes)),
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

    await prisma.envelopeItem.update({
      where: { id: envelopeItemId },
      data: { documentDataId: newDocumentData.id },
    });
  }

  return {
    fields: createdFields.map((field) => mapFieldToLegacyField(field, envelope)),
  };
};
