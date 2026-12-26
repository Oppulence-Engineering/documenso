import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { getEnvelopeWhereInput } from '@documenso/lib/server-only/envelope/get-envelope-by-id';
import { prisma } from '@documenso/prisma';

import { authenticatedProcedure } from '../trpc';
import {
  getEnvelopeRevisionCommentsMeta,
  ZGetEnvelopeRevisionCommentsRequestSchema,
  ZGetEnvelopeRevisionCommentsResponseSchema,
} from './get-envelope-revision-comments.types';

export const getEnvelopeRevisionCommentsRoute = authenticatedProcedure
  .meta(getEnvelopeRevisionCommentsMeta)
  .input(ZGetEnvelopeRevisionCommentsRequestSchema)
  .output(ZGetEnvelopeRevisionCommentsResponseSchema)
  .query(async ({ input, ctx }) => {
    const { envelopeId, page, perPage } = input;
    const { teamId, user } = ctx;

    ctx.logger.info({
      input: {
        envelopeId,
        page,
        perPage,
      },
    });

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
        allowNegotiation: true,
        supersededByEnvelopeId: true,
      },
    });

    if (!envelope) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Envelope not found',
        statusCode: 404,
      });
    }

    const [comments, count] = await Promise.all([
      prisma.envelopeRevisionComment.findMany({
        where: {
          envelopeId: envelope.id,
        },
        orderBy: [
          {
            createdAt: 'asc',
          },
          {
            id: 'asc',
          },
        ],
        skip: (page - 1) * perPage,
        take: perPage,
        select: {
          id: true,
          recipientId: true,
          envelopeItemId: true,
          parentCommentId: true,
          status: true,
          resolvedInVersion: true,
          resolvedByUserId: true,
          resolvedAt: true,
          page: true,
          x: true,
          y: true,
          w: true,
          h: true,
          text: true,
          createdAt: true,
        },
      }),
      prisma.envelopeRevisionComment.count({
        where: {
          envelopeId: envelope.id,
        },
      }),
    ]);

    return {
      envelopeId: envelope.id,
      allowNegotiation: envelope.allowNegotiation,
      supersededByEnvelopeId: envelope.supersededByEnvelopeId,
      count,
      currentPage: page,
      perPage,
      totalPages: Math.ceil(count / perPage),
      comments: comments.map((comment) => ({
        id: comment.id,
        recipientId: comment.recipientId,
        envelopeItemId: comment.envelopeItemId,
        parentCommentId: comment.parentCommentId,
        status: comment.status,
        resolvedInVersion: comment.resolvedInVersion,
        resolvedByUserId: comment.resolvedByUserId,
        resolvedAt: comment.resolvedAt ? comment.resolvedAt.toISOString() : null,
        page: comment.page,
        bbox: {
          x: comment.x,
          y: comment.y,
          w: comment.w,
          h: comment.h,
        },
        text: comment.text,
        createdAt: comment.createdAt.toISOString(),
      })),
    };
  });
