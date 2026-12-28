import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { sendDocument } from '@documenso/lib/server-only/document/send-document';
import { createEnvelopeBudget, envelopeLimits } from '@documenso/lib/server-only/document-conversion/envelope-budget';
import { assertValidConvertedPdf } from '@documenso/lib/server-only/document-conversion/guards';
import { getEnvelopeById } from '@documenso/lib/server-only/envelope/get-envelope-by-id';
import { getServerLimits } from '@documenso/lib/server-only/limits/get-server-limits';
import { createDocumentFromTemplate } from '@documenso/lib/server-only/template/create-document-from-template';
import { getOrganisationTemplateById } from '@documenso/lib/server-only/template/get-organisation-template-by-id';
import { getFileServerSide } from '@documenso/lib/universal/upload/get-file.server';
import { putNormalizedPdfFileServerSide } from '@documenso/lib/universal/upload/put-file.server';
import { removePdfExtension } from '@documenso/lib/utils/envelope';
import { formatSigningLink } from '@documenso/lib/utils/recipients';
import { EnvelopeType } from '@prisma/client';
import { match, P } from 'ts-pattern';

import { ZDocumentTitleSchema } from '../document-router/schema';
import { authenticatedProcedure } from '../trpc';
import { useEnvelopeMeta, ZUseEnvelopeRequestSchema, ZUseEnvelopeResponseSchema } from './use-envelope.types';

export const useEnvelopeRoute = authenticatedProcedure
  .meta(useEnvelopeMeta)
  .input(ZUseEnvelopeRequestSchema)
  .output(ZUseEnvelopeResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { user, teamId } = ctx;

    const { payload, files = [] } = input;

    const {
      envelopeId,
      externalId,
      recipients = [],
      distributeDocument,
      includeContents,
      customDocumentData = [],
      folderId,
      prefillFields,
      override,
      attachments,
      formValues,
      metadata,
      manifestSha256,
    } = payload;

    ctx.logger.info({
      input: {
        envelopeId,
        folderId,
      },
    });

    const limits = await getServerLimits({ userId: user.id, teamId });

    if (limits.remaining.documents === 0) {
      throw new AppError(AppErrorCode.LIMIT_EXCEEDED, {
        message: 'You have reached your document limit.',
      });
    }

    // Verify the template exists (including sibling ORGANISATION templates) and get envelope items.
    const envelope = await getEnvelopeById({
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

    if (files.length > envelope.envelopeItems.length) {
      throw new AppError(AppErrorCode.INVALID_BODY, {
        message: `You cannot upload more than ${envelope.envelopeItems.length} envelope items per envelope`,
      });
    }

    const filesToUpload = files
      .map((file, index) => ({ file, index }))
      .filter(({ file, index }) =>
        customDocumentData.some((mapping) => mapping.identifier === file.name || mapping.identifier === index),
      );

    const uploadLimits = envelopeLimits();
    if (filesToUpload.length && (uploadLimits.files || uploadLimits.bytes || uploadLimits.pages)) {
      const uploads = createEnvelopeBudget(uploadLimits);
      for (const { file } of filesToUpload) {
        uploads.input(file.size);
      }

      // Count each template slot, even if one uploaded PDF replaces several items.
      const budget = createEnvelopeBudget(uploadLimits);
      for (const item of envelope.envelopeItems) {
        const identifier = customDocumentData.find((mapping) => mapping.envelopeItemId === item.id)?.identifier;
        const replacement = filesToUpload.find(({ index, file }) => index === identifier || file.name === identifier);
        const bytes = replacement
          ? Buffer.from(await replacement.file.arrayBuffer())
          : Buffer.from(
              await getFileServerSide({
                ...item.documentData,
                cmekContext: {
                  teamId: envelope.teamId,
                  envelopeId: envelope.id,
                },
              }),
            );
        budget.input(bytes.length);
        const { pageCount } = await assertValidConvertedPdf(bytes, uploadLimits.pages ?? Number.MAX_SAFE_INTEGER);
        budget.output(bytes.length, pageCount);
      }
    }

    // Process uploaded files and create document data for them
    const uploadedFiles = await Promise.all(
      filesToUpload.map(async ({ file, index }) => {
        // We disable flattening here since `createDocumentFromTemplate` will handle it.
        const { documentData } = await putNormalizedPdfFileServerSide(file, {
          flattenForm: false,
          enforceUploadLimits: true,
          tenant: {
            teamId: ctx.teamId,
          },
        });

        return {
          index,
          name: file.name,
          documentDataId: documentData.id,
        };
      }),
    );

    // Map custom document data using identifiers
    const customDocumentDataMapped = customDocumentData.map((mapping) => {
      const uploadedFile =
        mapping.identifier === undefined
          ? undefined
          : match(mapping.identifier)
              .with(P.string, (name) => uploadedFiles.find((file) => file.name === name))
              .with(P.number, (index) => uploadedFiles.find((file) => file.index === index))
              .exhaustive();

      if (mapping.identifier !== undefined && !uploadedFile) {
        throw new AppError(AppErrorCode.NOT_FOUND, {
          message: `File with identifier "${mapping.identifier}" not found in uploaded files`,
        });
      }

      // Verify that the envelopeItemId exists in the template
      const envelopeItem = envelope.envelopeItems.find((item) => item.id === mapping.envelopeItemId);

      if (!envelopeItem) {
        throw new AppError(AppErrorCode.NOT_FOUND, {
          message: `Envelope item with ID "${mapping.envelopeItemId}" not found in template`,
        });
      }

      return {
        documentDataId: uploadedFile?.documentDataId,
        envelopeItemId: mapping.envelopeItemId,
        title: mapping.title ?? (uploadedFile ? getUploadedFileTitle(uploadedFile.name) : undefined),
      };
    });

    // Create document from template
    const createdEnvelope = await createDocumentFromTemplate({
      id: {
        type: 'envelopeId',
        id: envelopeId,
      },
      externalId,
      teamId,
      userId: user.id,
      recipients,
      customDocumentData: customDocumentDataMapped,
      requestMetadata: ctx.metadata,
      folderId,
      prefillFields,
      override,
      attachments,
      includeContents,
      formValues,
      metadata,
      manifestSha256,
    });

    // Distribute document if requested
    if (distributeDocument) {
      await sendDocument({
        id: {
          type: 'envelopeId',
          id: createdEnvelope.id,
        },
        userId: user.id,
        teamId,
        requestMetadata: ctx.metadata,
      }).catch((err) => {
        console.error(err);

        // Keep specific errors (e.g. a missing signature field) so callers
        // can act on them, only generic failures become a send failure.
        if (err instanceof AppError) {
          throw err;
        }

        throw new AppError('DOCUMENT_SEND_FAILED');
      });
    }

    return {
      id: createdEnvelope.id,
      recipients: createdEnvelope.recipients.map((recipient) => ({
        id: recipient.id,
        name: recipient.name,
        email: recipient.email,
        token: recipient.token,
        role: recipient.role,
        signingOrder: recipient.signingOrder,
        signingUrl: formatSigningLink(recipient.token),
      })),
    };
  });

/**
 * Only `.pdf` file names are used, since nameless uploads are given the name `blob`.
 *
 * Returns undefined to keep the template envelope item title.
 */
const getUploadedFileTitle = (fileName: string) => {
  const title = removePdfExtension(fileName);

  if (title === fileName) {
    return undefined;
  }

  const parsedTitle = ZDocumentTitleSchema.safeParse(title);

  return parsedTitle.success ? parsedTitle.data : undefined;
};
