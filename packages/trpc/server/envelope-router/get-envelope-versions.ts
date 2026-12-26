import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { getEnvelopeWhereInput } from '@documenso/lib/server-only/envelope/get-envelope-by-id';
import { prisma } from '@documenso/prisma';

import { authenticatedProcedure } from '../trpc';
import {
  getEnvelopeVersionsMeta,
  ZGetEnvelopeVersionsRequestSchema,
  ZGetEnvelopeVersionsResponseSchema,
} from './get-envelope-versions.types';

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
