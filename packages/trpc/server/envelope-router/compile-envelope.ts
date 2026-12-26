import { createHash } from 'node:crypto';
import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { compileDocumentSourceToPdf } from '@documenso/lib/server-only/document-conversion/compile-source';
import { assertEnvelopeMutable } from '@documenso/lib/server-only/envelope/assert-envelope-mutable';
import { getEnvelopeWhereInput } from '@documenso/lib/server-only/envelope/get-envelope-by-id';
import { UNSAFE_replaceEnvelopeItemPdf } from '@documenso/lib/server-only/envelope-item/replace-envelope-item-pdf';
import { getEnvelopeItemPermissions } from '@documenso/lib/utils/envelope';
import { prisma } from '@documenso/prisma';

import { authenticatedProcedure } from '../trpc';
import {
  compileEnvelopeMeta,
  compileReplaceEnvelopeItemMeta,
  ZCompileEnvelopeRequestSchema,
  ZCompileEnvelopeResponseSchema,
  ZCompileReplaceEnvelopeItemRequestSchema,
  ZCompileReplaceEnvelopeItemResponseSchema,
} from './compile-envelope.types';
import { createEnvelopeRouteCaller } from './create-envelope';

export const compileEnvelopeRoute = authenticatedProcedure
  .meta(compileEnvelopeMeta)
  .input(ZCompileEnvelopeRequestSchema)
  .output(ZCompileEnvelopeResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { sources, ...envelopePayload } = input;

    const compiledFiles: File[] = [];

    for (const source of sources) {
      const compiled = await compileDocumentSourceToPdf(source, {
        logger: ctx.logger,
      });

      compiledFiles.push(
        new File([new Uint8Array(compiled.buffer)], compiled.filename, {
          type: 'application/pdf',
        }),
      );
    }

    return await createEnvelopeRouteCaller({
      userId: ctx.user.id,
      teamId: ctx.teamId,
      input: {
        payload: envelopePayload,
        files: compiledFiles,
      },
      apiRequestMetadata: ctx.metadata,
      logger: ctx.logger,
    });
  });

export const compileReplaceEnvelopeItemRoute = authenticatedProcedure
  .meta(compileReplaceEnvelopeItemMeta)
  .input(ZCompileReplaceEnvelopeItemRequestSchema)
  .output(ZCompileReplaceEnvelopeItemResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { envelopeId, envelopeItemId, source, title, changeSummary } = input;
    const { user, teamId, metadata } = ctx;

    const { envelopeWhereInput } = await getEnvelopeWhereInput({
      id: {
        type: 'envelopeId',
        id: envelopeId,
      },
      type: null,
      userId: user.id,
      teamId,
    });

    const envelope = await prisma.envelope.findUnique({
      where: envelopeWhereInput,
      include: {
        recipients: true,
        envelopeItems: {
          orderBy: {
            order: 'asc',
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

    if (envelope.internalVersion !== 2) {
      throw new AppError(AppErrorCode.INVALID_REQUEST, {
        message: 'PDF replacement is only supported for version 2 envelopes',
      });
    }

    const { canFileBeChanged } = getEnvelopeItemPermissions(envelope, envelope.recipients);

    if (!canFileBeChanged) {
      throw new AppError(AppErrorCode.INVALID_REQUEST, {
        message: 'Envelope item is not editable',
      });
    }

    const envelopeItem = envelope.envelopeItems.find((item) => item.id === envelopeItemId);

    if (!envelopeItem) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Envelope item not found',
      });
    }

    const compiled = await compileDocumentSourceToPdf(source, {
      logger: ctx.logger,
    });
    const sha256 = createHash('sha256').update(compiled.buffer).digest('hex');

    const replacementFile = new File([new Uint8Array(compiled.buffer)], compiled.filename, {
      type: 'application/pdf',
    });

    const { updatedItem, versionNumber } = await UNSAFE_replaceEnvelopeItemPdf({
      envelope,
      recipients: envelope.recipients,
      envelopeItemId,
      oldDocumentDataId: envelopeItem.documentDataId,
      data: {
        file: replacementFile,
        title,
        changeSummary,
      },
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
      },
      apiRequestMetadata: metadata,
    });

    return {
      envelopeId: updatedItem.envelopeId,
      envelopeItemId: updatedItem.id,
      documentDataId: updatedItem.documentDataId,
      title: updatedItem.title,
      sha256,
      versionNumber,
    };
  });
