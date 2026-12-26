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

    return await submitEnvelopeRevisionComments({
      token,
      comments,
      requestMetadata: ctx.metadata.requestMetadata,
    });
  });
