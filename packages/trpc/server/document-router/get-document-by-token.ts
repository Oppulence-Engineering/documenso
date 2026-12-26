import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { assertRecipientTokenAccess } from '@documenso/lib/server-only/document/assert-recipient-token-access';
import { isEnvelopeExpired } from '@documenso/lib/server-only/envelope/scheduling-policy';
import { assertSenderNotDisabled } from '@documenso/lib/server-only/user/assert-user-not-disabled';
import { isRecipientExpired } from '@documenso/lib/utils/recipients';
import { prisma } from '@documenso/prisma';
import { DocumentStatus, EnvelopeType, SigningStatus } from '@prisma/client';

import { authenticatedProcedure } from '../trpc';
import { ZGetDocumentByTokenRequestSchema, ZGetDocumentByTokenResponseSchema } from './get-document-by-token.types';

export const getDocumentByTokenRoute = authenticatedProcedure
  .input(ZGetDocumentByTokenRequestSchema)
  .output(ZGetDocumentByTokenResponseSchema)
  .query(async ({ input, ctx }) => {
    const { token } = input;

    await assertRecipientTokenAccess({
      token,
      cookieHeader: ctx.req.headers.get('cookie'),
      userId: ctx.user.id,
      getHeader: (headerName) => ctx.req.headers.get(headerName),
      socketRemoteAddress: ctx.metadata.requestMetadata.socketRemoteAddress,
    });

    const envelope = await prisma.envelope.findFirst({
      where: {
        type: EnvelopeType.DOCUMENT,
        status: {
          not: DocumentStatus.DRAFT,
        },
        deletedAt: null,
        shreddedAt: null,
        recipients: {
          some: {
            token,
            email: ctx.user.email,
          },
        },
      },
      include: {
        envelopeItems: {
          include: {
            documentData: true,
          },
        },
        recipients: {
          where: {
            token,
          },
          select: {
            signingStatus: true,
            expiresAt: true,
          },
          take: 1,
        },
      },
    });

    const firstDocumentData = envelope?.envelopeItems[0]?.documentData;

    if (!envelope || !firstDocumentData) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Document not found',
      });
    }

    await assertSenderNotDisabled({ userId: envelope.userId });

    const recipient = envelope.recipients[0];
    const isActioned =
      envelope.status === DocumentStatus.COMPLETED ||
      recipient?.signingStatus === SigningStatus.SIGNED ||
      recipient?.signingStatus === SigningStatus.REJECTED;

    if (!isActioned && (isEnvelopeExpired(envelope) || (recipient && isRecipientExpired(recipient)))) {
      throw new AppError(AppErrorCode.RECIPIENT_EXPIRED, {
        message: 'Document has expired',
        statusCode: 410,
      });
    }

    if (envelope.envelopeItems.length !== 1) {
      throw new AppError(AppErrorCode.INVALID_REQUEST, {
        message: 'This endpoint does not support multiple items',
      });
    }

    ctx.logger.info({
      documentId: envelope.id,
    });

    return {
      documentData: firstDocumentData,
    };
  });
