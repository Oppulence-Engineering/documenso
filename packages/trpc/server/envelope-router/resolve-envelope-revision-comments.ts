import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { getEnvelopeWhereInput } from '@documenso/lib/server-only/envelope/get-envelope-by-id';
import { lockEnvelope } from '@documenso/lib/server-only/envelope/lock-envelope';
import { prisma } from '@documenso/prisma';
import { DocumentStatus, RevisionCommentStatus } from '@prisma/client';

import { authenticatedProcedure } from '../trpc';
import {
  resolveEnvelopeRevisionCommentsMeta,
  ZResolveEnvelopeRevisionCommentsRequestSchema,
  ZResolveEnvelopeRevisionCommentsResponseSchema,
} from './resolve-envelope-revision-comments.types';

export const resolveEnvelopeRevisionCommentsRoute = authenticatedProcedure
  .meta(resolveEnvelopeRevisionCommentsMeta)
  .input(ZResolveEnvelopeRevisionCommentsRequestSchema)
  .output(ZResolveEnvelopeRevisionCommentsResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { envelopeId, commentIds, status, resolvedInVersion } = input;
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

    const isReopening = status === RevisionCommentStatus.OPEN;
    const now = new Date();

    const { updatedCount, updatedComments } = await prisma.$transaction(async (tx) => {
      const locked = await lockEnvelope(tx, envelope.id);

      if (locked.deletedAt !== null) {
        throw new AppError(AppErrorCode.NOT_FOUND, {
          message: 'Envelope not found',
          statusCode: 404,
        });
      }

      if (locked.shreddedAt !== null || locked.status === DocumentStatus.COMPLETED) {
        throw new AppError(AppErrorCode.FORBIDDEN, {
          message: 'Completed or shredded envelopes cannot modify revision comment resolution state',
          statusCode: 403,
        });
      }

      if (!isReopening && typeof resolvedInVersion === 'number') {
        const matchingVersion = await tx.envelopeItemVersion.findFirst({
          where: {
            envelopeId: envelope.id,
            versionNumber: resolvedInVersion,
          },
          select: {
            id: true,
          },
        });

        if (!matchingVersion) {
          throw new AppError(AppErrorCode.INVALID_BODY, {
            message: `Envelope version ${resolvedInVersion} does not exist on this envelope`,
            statusCode: 400,
          });
        }
      }

      const updateResult = await tx.envelopeRevisionComment.updateMany({
        where: {
          envelopeId: envelope.id,
          id: {
            in: commentIds,
          },
        },
        data: {
          status,
          resolvedInVersion: isReopening ? null : (resolvedInVersion ?? null),
          resolvedByUserId: isReopening ? null : user.id,
          resolvedAt: isReopening ? null : now,
        },
      });

      const comments = await tx.envelopeRevisionComment.findMany({
        where: {
          envelopeId: envelope.id,
          id: {
            in: commentIds,
          },
        },
        orderBy: {
          createdAt: 'asc',
        },
        select: {
          id: true,
          parentCommentId: true,
          status: true,
          resolvedInVersion: true,
          resolvedByUserId: true,
          resolvedAt: true,
        },
      });

      return {
        updatedCount: updateResult.count,
        updatedComments: comments,
      };
    });

    return {
      envelopeId: envelope.id,
      updatedCount,
      comments: updatedComments.map((comment) => ({
        id: comment.id,
        parentCommentId: comment.parentCommentId,
        status: comment.status,
        resolvedInVersion: comment.resolvedInVersion,
        resolvedByUserId: comment.resolvedByUserId,
        resolvedAt: comment.resolvedAt ? comment.resolvedAt.toISOString() : null,
      })),
    };
  });
