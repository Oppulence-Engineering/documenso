import { assertNotEmbedSession } from '@documenso/auth/server/lib/session/embed-session-restrictions';
import { assertRecipientTokenAccess } from '@documenso/lib/server-only/document/assert-recipient-token-access';
import { createOrGetShareLink } from '@documenso/lib/server-only/share/create-or-get-share-link';

import { maybeAuthenticatedProcedure } from '../trpc';
import { ZShareDocumentRequestSchema, ZShareDocumentResponseSchema } from './share-document.types';

// Accepts either a recipient token (including embed sessions) or a non-embed authenticated session.
export const shareDocumentRoute = maybeAuthenticatedProcedure
  .meta({ allowEmbedSession: true })
  .input(ZShareDocumentRequestSchema)
  .output(ZShareDocumentResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { documentId, token } = input;

    ctx.logger.info({
      input: {
        documentId,
      },
    });

    if (token) {
      await assertRecipientTokenAccess({
        token,
        cookieHeader: ctx.req.headers.get('cookie'),
        userId: ctx.user?.id,
        getHeader: (headerName) => ctx.req.headers.get(headerName),
        socketRemoteAddress: ctx.metadata.requestMetadata.socketRemoteAddress,
      });

      return await createOrGetShareLink({ documentId, token });
    }

    assertNotEmbedSession(ctx.session);

    if (!ctx.user?.id) {
      throw new Error('You must either provide a token or be logged in to create a sharing link.');
    }

    return await createOrGetShareLink({ documentId, userId: ctx.user.id });
  });
