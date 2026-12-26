import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { getEnvelopeWhereInput } from '@documenso/lib/server-only/envelope/get-envelope-by-id';
import { prisma } from '@documenso/prisma';
import { DocumentDataType } from '@prisma/client';

import { authenticatedProcedure } from '../trpc';
import {
  getEnvelopeSignerAttachmentsMeta,
  ZGetEnvelopeSignerAttachmentsRequestSchema,
  ZGetEnvelopeSignerAttachmentsResponseSchema,
} from './get-envelope-signer-attachments.types';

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
        signerAttachments: {
          orderBy: [
            {
              createdAt: 'asc',
            },
            {
              id: 'asc',
            },
          ],
          select: {
            id: true,
            envelopeId: true,
            recipientId: true,
            label: true,
            fileName: true,
            mimeType: true,
            byteLength: true,
            sha256: true,
            storageType: true,
            storageKey: true,
            mergeIntoSealedPdf: true,
            createdAt: true,
          },
        },
      },
    });

    if (!envelope) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Envelope not found',
        statusCode: 404,
      });
    }

    return {
      data: envelope.signerAttachments.map((item) => ({
        id: item.id,
        envelopeId: item.envelopeId,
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
      })),
    };
  });
