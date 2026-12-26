import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import {
  aggregateEnvelopeEngagement,
  MAX_ENGAGEMENT_EVENTS_PER_ENVELOPE,
} from '@documenso/lib/server-only/envelope/engagement';
import { getEnvelopeWhereInput } from '@documenso/lib/server-only/envelope/get-envelope-by-id';
import { prisma } from '@documenso/prisma';

import { authenticatedProcedure } from '../trpc';
import {
  getEnvelopeEngagementMeta,
  ZGetEnvelopeEngagementRequestSchema,
  ZGetEnvelopeEngagementResponseSchema,
} from './get-envelope-engagement.types';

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
