import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { assertRecipientTokenAccess } from '@documenso/lib/server-only/document/assert-recipient-token-access';
import { reassignRecipient } from '@documenso/lib/server-only/recipient/reassign-recipient';

import { maybeAuthenticatedProcedure } from '../trpc';
import {
  reassignEnvelopeRecipientMeta,
  ZReassignEnvelopeRecipientRequestSchema,
  ZReassignEnvelopeRecipientResponseSchema,
} from './reassign-envelope-recipient.types';

export const reassignEnvelopeRecipientRoute = maybeAuthenticatedProcedure
  .meta(reassignEnvelopeRecipientMeta)
  .input(ZReassignEnvelopeRecipientRequestSchema)
  .output(ZReassignEnvelopeRecipientResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { envelopeId, recipientId, recipientToken, newEmail, newName, reason, sendEmail } = input;

    if (recipientToken) {
      await assertRecipientTokenAccess({
        token: recipientToken,
        cookieHeader: ctx.req.headers.get('cookie'),
        userId: ctx.user?.id,
        getHeader: (headerName) => ctx.req.headers.get(headerName),
        socketRemoteAddress: ctx.metadata.requestMetadata.socketRemoteAddress,
      });

      return await reassignRecipient({
        recipientToken,
        newEmail,
        newName,
        reason,
        sendEmail,
        apiRequestMetadata: ctx.metadata,
      });
    }

    if (ctx.session?.isEmbed) {
      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'Embed sessions must provide a recipientToken to reassign a recipient',
        statusCode: 403,
      });
    }

    if (!ctx.user || !ctx.teamId) {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'Authentication required when reassigning without a recipientToken',
        statusCode: 401,
      });
    }

    if (!envelopeId || !recipientId) {
      throw new AppError(AppErrorCode.INVALID_BODY, {
        message: 'envelopeId and recipientId are required when recipientToken is omitted',
        statusCode: 400,
      });
    }

    return await reassignRecipient({
      envelopeId,
      recipientId,
      newEmail,
      newName,
      reason,
      sendEmail,
      actorUser: {
        id: ctx.user.id,
        email: ctx.user.email,
        name: ctx.user.name,
      },
      teamId: ctx.teamId,
      apiRequestMetadata: ctx.metadata,
    });
  });
