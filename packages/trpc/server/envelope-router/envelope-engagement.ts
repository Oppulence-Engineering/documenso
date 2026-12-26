import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { assertRecipientTokenAccess } from '@documenso/lib/server-only/document/assert-recipient-token-access';
import {
  aggregateEnvelopeEngagement,
  MAX_ENGAGEMENT_EVENTS_PER_ENVELOPE,
  recordEnvelopeEngagementEvent,
} from '@documenso/lib/server-only/envelope/engagement';
import { getEnvelopeWhereInput } from '@documenso/lib/server-only/envelope/get-envelope-by-id';
import { prisma } from '@documenso/prisma';

import { authenticatedProcedure, maybeAuthenticatedProcedure } from '../trpc';
import {
  getEnvelopeEngagementMeta,
  recordEnvelopeEngagementMeta,
  ZGetEnvelopeEngagementRequestSchema,
  ZGetEnvelopeEngagementResponseSchema,
  ZRecordEnvelopeEngagementRequestSchema,
  ZRecordEnvelopeEngagementResponseSchema,
} from './envelope-engagement.types';

export const recordEnvelopeEngagementRoute = maybeAuthenticatedProcedure
  .meta(recordEnvelopeEngagementMeta)
  .input(ZRecordEnvelopeEngagementRequestSchema)
  .output(ZRecordEnvelopeEngagementResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { token, eventType, page, dwellMs, deviceCategory, sessionId } = input;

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

export const getEnvelopeEngagementRoute = authenticatedProcedure
  .meta(getEnvelopeEngagementMeta)
  .input(ZGetEnvelopeEngagementRequestSchema)
  .output(ZGetEnvelopeEngagementResponseSchema)
  .query(async ({ input, ctx }) => {
    const { envelopeId } = input;
    const { teamId, user } = ctx;

    const { envelopeWhereInput } = await getEnvelopeWhereInput({
      id: {
        type: 'envelopeId',
        id: envelopeId,
      },
      type: null,
      userId: user.id,
      teamId,
    });

    const envelope = await prisma.envelope.findFirst({
      where: envelopeWhereInput,
      select: {
        id: true,
      },
    });

    if (!envelope) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Envelope not found',
        statusCode: 404,
      });
    }

    const events = await prisma.envelopeEngagementEvent.findMany({
      where: {
        envelopeId: envelope.id,
      },
      orderBy: {
        createdAt: 'asc',
      },
      take: MAX_ENGAGEMENT_EVENTS_PER_ENVELOPE,
      select: {
        recipientId: true,
        eventType: true,
        page: true,
        dwellMs: true,
        deviceCategory: true,
        sessionHash: true,
        createdAt: true,
      },
    });

    const summary = aggregateEnvelopeEngagement(events);

    return {
      envelopeId: envelope.id,
      ...summary,
    };
  });
