import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { assertRecipientTokenAccess } from '@documenso/lib/server-only/document/assert-recipient-token-access';
import { getDocumentAndSenderByToken } from '@documenso/lib/server-only/document/get-document-by-token';
import { viewedDocument } from '@documenso/lib/server-only/document/viewed-document';
import { isEnvelopeExpired } from '@documenso/lib/server-only/envelope/scheduling-policy';
import { getCompletedFieldsForToken } from '@documenso/lib/server-only/field/get-completed-fields-for-token';
import { getFieldsForToken } from '@documenso/lib/server-only/field/get-fields-for-token';
import { getRecipientByToken } from '@documenso/lib/server-only/recipient/get-recipient-by-token';
import { isRecipientExpired } from '@documenso/lib/utils/recipients';
import { DocumentStatus, SigningStatus } from '@prisma/client';

import { maybeAuthenticatedProcedure } from '../trpc';
import {
  ZGetMultiSignDocumentRequestSchema,
  ZGetMultiSignDocumentResponseSchema,
} from './get-multi-sign-document.types';

export const getMultiSignDocumentRoute = maybeAuthenticatedProcedure
  .meta({ allowEmbedSession: true })
  .input(ZGetMultiSignDocumentRequestSchema)
  .output(ZGetMultiSignDocumentResponseSchema)
  .query(async ({ input, ctx }) => {
    try {
      const { token } = input;

      const { hasVerifiedAccess2FASession } = await assertRecipientTokenAccess({
        token,
        cookieHeader: ctx.req.headers.get('cookie'),
        userId: ctx.user?.id,
        getHeader: (headerName) => ctx.req.headers.get(headerName),
        socketRemoteAddress: ctx.metadata.requestMetadata.socketRemoteAddress,
      });

      const [document, fields, recipient] = await Promise.all([
        getDocumentAndSenderByToken({
          token,
          userId: ctx.user?.id,
          hasVerifiedAccess2FASession,
          requireAccessAuth: true,
        }).catch(() => null),
        getFieldsForToken({ token }),
        getRecipientByToken({ token }).catch(() => null),
        getCompletedFieldsForToken({ token }).catch(() => []),
      ]);

      if (!document || !recipient || document.status === DocumentStatus.DRAFT || document.deletedAt !== null) {
        throw new AppError(AppErrorCode.NOT_FOUND, {
          message: 'Document or recipient not found',
        });
      }

      const isActioned =
        document.status === DocumentStatus.COMPLETED ||
        recipient.signingStatus === SigningStatus.SIGNED ||
        recipient.signingStatus === SigningStatus.REJECTED;

      if (!isActioned && (isEnvelopeExpired(document) || isRecipientExpired(recipient))) {
        throw new AppError(AppErrorCode.RECIPIENT_EXPIRED, {
          message: 'Document has expired',
          statusCode: 410,
        });
      }

      await viewedDocument({
        token,
        requestMetadata: ctx.metadata.requestMetadata,
      });

      // Transform fields to match our schema
      const transformedFields = fields.map((field) => ({
        ...field,
        recipient: {
          ...recipient,
          documentId: document.id,
          templateId: null,
        },
        documentId: document.id,
        templateId: null,
      }));

      return {
        ...document,
        folder: null,
        fields: transformedFields,
      };
    } catch (error) {
      if (error instanceof AppError) {
        throw error;
      }

      throw new AppError(AppErrorCode.UNKNOWN_ERROR, {
        message: 'Failed to get document details',
      });
    }
  });
