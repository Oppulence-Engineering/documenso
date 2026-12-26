import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { getEnvelopeWhereInput } from '@documenso/lib/server-only/envelope/get-envelope-by-id';
import { computeVersionDiffSummary } from '@documenso/lib/server-only/envelope/item-versions';
import { prisma } from '@documenso/prisma';

import { authenticatedProcedure } from '../trpc';
import {
  diffEnvelopeVersionsMeta,
  ZDiffEnvelopeVersionsRequestSchema,
  ZDiffEnvelopeVersionsResponseSchema,
} from './diff-envelope-versions.types';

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
