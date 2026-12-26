import { assertNotEmbedSession } from '@documenso/auth/server/lib/session/embed-session-restrictions';
import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { assertRecipientTokenAccess } from '@documenso/lib/server-only/document/assert-recipient-token-access';
import { findAttachmentsByEnvelopeId } from '@documenso/lib/server-only/envelope-attachment/find-attachments-by-envelope-id';
import { findAttachmentsByToken } from '@documenso/lib/server-only/envelope-attachment/find-attachments-by-token';

import { maybeAuthenticatedProcedure } from '../../trpc';
import {
  findAttachmentsMeta,
  ZFindAttachmentsRequestSchema,
  ZFindAttachmentsResponseSchema,
} from './find-attachments.types';

export const findAttachmentsRoute = maybeAuthenticatedProcedure
  .meta({
    ...findAttachmentsMeta,
    allowEmbedSession: true,
  })
  .input(ZFindAttachmentsRequestSchema)
  .output(ZFindAttachmentsResponseSchema)
  .query(async ({ input, ctx }) => {
    const { envelopeId, token } = input;

    ctx.logger.info({
      input: { envelopeId },
    });

    if (token) {
      await assertRecipientTokenAccess({
        token,
        cookieHeader: ctx.req.headers.get('cookie'),
        userId: ctx.user?.id,
        getHeader: (headerName) => ctx.req.headers.get(headerName),
        socketRemoteAddress: ctx.metadata.requestMetadata.socketRemoteAddress,
      });

      const data = await findAttachmentsByToken({ envelopeId, token });

      return {
        data,
      };
    }

    assertNotEmbedSession(ctx.session);

    const { teamId } = ctx;
    const userId = ctx.user?.id;

    if (!userId || !teamId) {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'You must be authenticated to access this resource',
      });
    }

    const data = await findAttachmentsByEnvelopeId({ envelopeId, teamId, userId });

    return {
      data,
    };
  });
