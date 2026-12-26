import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { getEnvelopeWhereInput } from '@documenso/lib/server-only/envelope/get-envelope-by-id';
import { prisma } from '@documenso/prisma';
import type { DocumentDataType } from '@prisma/client';

import { authenticatedProcedure } from '../trpc';
import {
  getEnvelopeSignerAttachmentsMeta,
  ZGetEnvelopeSignerAttachmentsRequestSchema,
  ZGetEnvelopeSignerAttachmentsResponseSchema,
} from './get-envelope-signer-attachments.types';

type SignerAttachmentMetadataRow = {
  id: string;
  envelopeId: string;
  recipientId: number;
  label: string;
  fileName: string;
  mimeType: string;
  byteLength: number;
  sha256: string;
  storageType: DocumentDataType;
  storageKey: string | null;
  mergeIntoSealedPdf: boolean;
  createdAt: Date;
};

export const getEnvelopeSignerAttachmentsRoute = authenticatedProcedure
  .meta(getEnvelopeSignerAttachmentsMeta)
  .input(ZGetEnvelopeSignerAttachmentsRequestSchema)
  .output(ZGetEnvelopeSignerAttachmentsResponseSchema)
  .query(async ({ input, ctx }) => {
    const { envelopeId } = input;
    const { teamId, user } = ctx;

    ctx.logger.info({
      input: {
        envelopeId,
      },
    });

    const { envelopeWhereInput } = await getEnvelopeWhereInput({
      id: {
        type: 'envelopeId',
        id: envelopeId,
      },
      type: null,
      userId: user.id,
      teamId,
    });

    const envelope = await prisma.envelope.findFirst({
      where: envelopeWhereInput,
      select: {
        id: true,
      },
    });

    if (!envelope) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Envelope not found',
        statusCode: 404,
      });
    }

    // Project storageKey in SQL only for S3_PATH rows so multi-megabyte BYTES_64 blobs
    // are never pulled across the DB wire into Node.js heap on metadata queries.
    const attachments = await prisma.$queryRaw<SignerAttachmentMetadataRow[]>`
      SELECT
        "id",
        "envelopeId",
        "recipientId",
        "label",
        "fileName",
        "mimeType",
        "byteLength",
        "sha256",
        "storageType",
        CASE WHEN "storageType" = 'S3_PATH' THEN "storageKey" ELSE NULL END AS "storageKey",
        "mergeIntoSealedPdf",
        "createdAt"
      FROM "EnvelopeSignerAttachment"
      WHERE "envelopeId" = ${envelope.id}
      ORDER BY "createdAt" ASC, "id" ASC
    `;

    return {
      data: attachments.map((item) => ({
        id: item.id,
        envelopeId: item.envelopeId,
        recipientId: item.recipientId,
        label: item.label,
        fileName: item.fileName,
        mimeType: item.mimeType,
        byteLength: item.byteLength,
        sha256: item.sha256,
        storageType: item.storageType,
        storageKey: item.storageKey,
        mergeIntoSealedPdf: item.mergeIntoSealedPdf,
        createdAt: item.createdAt.toISOString(),
      })),
    };
  });
