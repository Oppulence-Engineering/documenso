import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { getEnvelopeWhereInput } from '@documenso/lib/server-only/envelope/get-envelope-by-id';
import { computeVersionDiffSummary } from '@documenso/lib/server-only/envelope/item-versions';
import { prisma } from '@documenso/prisma';
import { RevisionCommentStatus } from '@prisma/client';

import { authenticatedProcedure } from '../trpc';
import {
  diffEnvelopeVersionsMeta,
  getEnvelopeVersionsMeta,
  resolveEnvelopeRevisionCommentsMeta,
  ZDiffEnvelopeVersionsRequestSchema,
  ZDiffEnvelopeVersionsResponseSchema,
  ZGetEnvelopeVersionsRequestSchema,
  ZGetEnvelopeVersionsResponseSchema,
  ZResolveEnvelopeRevisionCommentsRequestSchema,
  ZResolveEnvelopeRevisionCommentsResponseSchema,
} from './envelope-versions.types';

export const getEnvelopeVersionsRoute = authenticatedProcedure
  .meta(getEnvelopeVersionsMeta)
  .input(ZGetEnvelopeVersionsRequestSchema)
  .output(ZGetEnvelopeVersionsResponseSchema)
  .query(async ({ input, ctx }) => {
    const { envelopeId, envelopeItemId } = input;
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

    const versions = await prisma.envelopeItemVersion.findMany({
      where: {
        envelopeId: envelope.id,
        ...(envelopeItemId
          ? {
              envelopeItemId,
            }
          : {}),
      },
      orderBy: [
        {
          envelopeItemId: 'asc',
        },
        {
          versionNumber: 'asc',
        },
      ],
    });

    return {
      envelopeId: envelope.id,
      versions: versions.map((version) => ({
        id: version.id,
        envelopeId: version.envelopeId,
        envelopeItemId: version.envelopeItemId,
        versionNumber: version.versionNumber,
        documentDataId: version.documentDataId,
        sha256: version.sha256,
        pageCount: version.pageCount,
        changeSummary: version.changeSummary,
        createdByUserId: version.createdByUserId,
        createdAt: version.createdAt.toISOString(),
      })),
    };
  });

export const diffEnvelopeVersionsRoute = authenticatedProcedure
  .meta(diffEnvelopeVersionsMeta)
  .input(ZDiffEnvelopeVersionsRequestSchema)
  .output(ZDiffEnvelopeVersionsResponseSchema)
  .query(async ({ input, ctx }) => {
    const { envelopeId, envelopeItemId, fromVersion, toVersion } = input;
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

    const [fromSnapshot, toSnapshot, comments] = await Promise.all([
      prisma.envelopeItemVersion.findFirst({
        where: {
          envelopeId: envelope.id,
          envelopeItemId,
          versionNumber: fromVersion,
        },
      }),
      prisma.envelopeItemVersion.findFirst({
        where: {
          envelopeId: envelope.id,
          envelopeItemId,
          versionNumber: toVersion,
        },
      }),
      prisma.envelopeRevisionComment.findMany({
        where: {
          envelopeId: envelope.id,
        },
        select: {
          id: true,
          envelopeItemId: true,
          status: true,
          resolvedInVersion: true,
        },
      }),
    ]);

    if (!fromSnapshot || !toSnapshot) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Requested envelope item version snapshot not found',
        statusCode: 404,
      });
    }

    return {
      envelopeId: envelope.id,
      ...computeVersionDiffSummary({
        fromVersion: fromSnapshot,
        toVersion: toSnapshot,
        comments,
      }),
    };
  });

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

    const updateResult = await prisma.envelopeRevisionComment.updateMany({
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

    const updatedComments = await prisma.envelopeRevisionComment.findMany({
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
      envelopeId: envelope.id,
      updatedCount: updateResult.count,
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
