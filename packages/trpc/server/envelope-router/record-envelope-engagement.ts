import { assertRecipientTokenAccess } from '@documenso/lib/server-only/document/assert-recipient-token-access';
import { recordEnvelopeEngagementEvent } from '@documenso/lib/server-only/envelope/engagement';
import { assertRateLimit } from '@documenso/lib/server-only/rate-limit/rate-limit-middleware';
import { recordEnvelopeEngagementRateLimit } from '@documenso/lib/server-only/rate-limit/rate-limits';

import { maybeAuthenticatedProcedure } from '../trpc';
import {
  recordEnvelopeEngagementMeta,
  ZRecordEnvelopeEngagementRequestSchema,
  ZRecordEnvelopeEngagementResponseSchema,
} from './record-envelope-engagement.types';

export const recordEnvelopeEngagementRoute = maybeAuthenticatedProcedure
  .meta(recordEnvelopeEngagementMeta)
  .input(ZRecordEnvelopeEngagementRequestSchema)
  .output(ZRecordEnvelopeEngagementResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { token, eventType, page, dwellMs, deviceCategory, sessionId } = input;

    // IP only: recipient bearer tokens must never be persisted as rate-limit keys.
    assertRateLimit(
      await recordEnvelopeEngagementRateLimit.check({
        ip: ctx.metadata.requestMetadata.ipAddress ?? 'unknown',
      }),
    );

    await assertRecipientTokenAccess({
      token,
      cookieHeader: ctx.req.headers.get('cookie'),
      userId: ctx.user?.id,
      getHeader: (headerName) => ctx.req.headers.get(headerName),
      socketRemoteAddress: ctx.metadata.requestMetadata.socketRemoteAddress,
    });

    return await recordEnvelopeEngagementEvent({
      token,
      eventType,
      page,
      dwellMs,
      deviceCategory,
      sessionId,
    });
  });
