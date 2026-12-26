import { assertRecipientTokenAccess } from '@documenso/lib/server-only/document/assert-recipient-token-access';
import { submitEnvelopeRevisionComments } from '@documenso/lib/server-only/envelope/revision-comments';

import { maybeAuthenticatedProcedure } from '../trpc';
import {
  submitEnvelopeRevisionCommentsMeta,
  ZSubmitEnvelopeRevisionCommentsRequestSchema,
  ZSubmitEnvelopeRevisionCommentsResponseSchema,
} from './submit-envelope-revision-comments.types';

export const submitEnvelopeRevisionCommentsRoute = maybeAuthenticatedProcedure
  .meta(submitEnvelopeRevisionCommentsMeta)
  .input(ZSubmitEnvelopeRevisionCommentsRequestSchema)
  .output(ZSubmitEnvelopeRevisionCommentsResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { token, comments } = input;

    ctx.logger.info({
      input: {
        commentCount: comments.length,
      },
    });

    await assertRecipientTokenAccess({
      token,
      cookieHeader: ctx.req.headers.get('cookie'),
      userId: ctx.user?.id,
      getHeader: (headerName) => ctx.req.headers.get(headerName),
      socketRemoteAddress: ctx.metadata.requestMetadata.socketRemoteAddress,
    });

    return await submitEnvelopeRevisionComments({
      token,
      comments,
      requestMetadata: ctx.metadata.requestMetadata,
    });
  });
