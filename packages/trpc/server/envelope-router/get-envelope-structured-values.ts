import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { getEnvelopeWhereInput } from '@documenso/lib/server-only/envelope/get-envelope-by-id';
import { extractStructuredFieldValues } from '@documenso/lib/types/envelope-metadata';
import { prisma } from '@documenso/prisma';

import { authenticatedProcedure } from '../trpc';
import {
  getEnvelopeStructuredValuesMeta,
  ZGetEnvelopeStructuredValuesRequestSchema,
  ZGetEnvelopeStructuredValuesResponseSchema,
} from './get-envelope-structured-values.types';

export const getEnvelopeStructuredValuesRoute = authenticatedProcedure
  .meta(getEnvelopeStructuredValuesMeta)
  .input(ZGetEnvelopeStructuredValuesRequestSchema)
  .output(ZGetEnvelopeStructuredValuesResponseSchema)
  .query(async ({ input, ctx }) => {
    const { envelopeId, redactPii } = input;
    const { teamId, user } = ctx;

    ctx.logger.info({
      input: {
        envelopeId,
        redactPii,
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
        externalId: true,
        status: true,
        manifestSha256: true,
        metadata: true,
        fields: {
          orderBy: {
            id: 'asc',
          },
          select: {
            secondaryId: true,
            externalId: true,
            groupId: true,
            type: true,
            customText: true,
            inserted: true,
            fieldMeta: true,
            recipientId: true,
            recipient: {
              select: {
                signedAt: true,
              },
            },
            signature: {
              select: {
                created: true,
                typedSignature: true,
                signatureImageAsBase64: true,
              },
            },
          },
        },
      },
    });

    if (!envelope) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Envelope not found',
        statusCode: 404,
      });
    }

    const metadata =
      envelope.metadata && typeof envelope.metadata === 'object' && !Array.isArray(envelope.metadata)
        ? (envelope.metadata as Record<string, unknown>)
        : null;

    return {
      envelopeId: envelope.id,
      externalId: envelope.externalId,
      status: envelope.status,
      manifestSha256: envelope.manifestSha256,
      metadata,
      values: extractStructuredFieldValues(envelope.fields, {
        redactPii,
      }),
    };
  });
