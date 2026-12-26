import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { getEnvelopeWhereInput } from '@documenso/lib/server-only/envelope/get-envelope-by-id';
import { prisma } from '@documenso/prisma';
import type { Prisma } from '@prisma/client';

import { authenticatedProcedure } from '../trpc';
import {
  getEnvelopeRelationsMeta,
  ZGetEnvelopeRelationsRequestSchema,
  ZGetEnvelopeRelationsResponseSchema,
} from './get-envelope-relations.types';

const LINKED_ENVELOPE_SELECT = {
  id: true,
  secondaryId: true,
  externalId: true,
  title: true,
  status: true,
  manifestSha256: true,
  completedAt: true,
  updatedAt: true,
  sealProof: {
    select: {
      postSealSha256: true,
    },
  },
} as const;

export const getEnvelopeRelationsRoute = authenticatedProcedure
  .meta(getEnvelopeRelationsMeta)
  .input(ZGetEnvelopeRelationsRequestSchema)
  .output(ZGetEnvelopeRelationsResponseSchema)
  .query(async ({ input, ctx }) => {
    const { envelopeId, direction, relationType, page, perPage } = input;
    const { teamId, user } = ctx;

    ctx.logger.info({
      input: {
        envelopeId,
        direction,
        relationType,
        page,
        perPage,
      },
    });

    const { envelopeWhereInput, team } = await getEnvelopeWhereInput({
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

    const directionFilter: Prisma.EnvelopeRelationWhereInput =
      direction === 'outgoing'
        ? {
            sourceEnvelopeId: envelope.id,
          }
        : direction === 'incoming'
          ? {
              targetEnvelopeId: envelope.id,
            }
          : {
              OR: [
                {
                  sourceEnvelopeId: envelope.id,
                },
                {
                  targetEnvelopeId: envelope.id,
                },
              ],
            };

    const whereClause: Prisma.EnvelopeRelationWhereInput = {
      organisationId: team.organisationId,
      teamId: team.id,
      ...(relationType ? { relationType } : {}),
      ...directionFilter,
    };

    const [relations, count] = await Promise.all([
      prisma.envelopeRelation.findMany({
        where: whereClause,
        orderBy: [
          {
            createdAt: 'desc',
          },
          {
            id: 'asc',
          },
        ],
        skip: (page - 1) * perPage,
        take: perPage,
        include: {
          sourceEnvelope: {
            select: LINKED_ENVELOPE_SELECT,
          },
          targetEnvelope: {
            select: LINKED_ENVELOPE_SELECT,
          },
        },
      }),
      prisma.envelopeRelation.count({
        where: whereClause,
      }),
    ]);

    return {
      data: relations.map((rel) => {
        const isOutgoing = rel.sourceEnvelopeId === envelope.id;
        const linked = isOutgoing ? rel.targetEnvelope : rel.sourceEnvelope;

        return {
          id: rel.id,
          direction: isOutgoing ? ('outgoing' as const) : ('incoming' as const),
          relationType: rel.relationType,
          sourceEnvelopeId: rel.sourceEnvelopeId,
          targetEnvelopeId: rel.targetEnvelopeId,
          effectiveAt: rel.effectiveAt ? rel.effectiveAt.toISOString() : null,
          createdAt: rel.createdAt.toISOString(),
          linkedEnvelope: {
            id: linked.id,
            secondaryId: linked.secondaryId,
            externalId: linked.externalId,
            title: linked.title,
            status: linked.status,
            manifestSha256: linked.manifestSha256,
            postSealSha256: linked.sealProof?.postSealSha256 ?? null,
            completedAt: linked.completedAt ? linked.completedAt.toISOString() : null,
            updatedAt: linked.updatedAt.toISOString(),
          },
        };
      }),
      count,
      currentPage: page,
      perPage,
      totalPages: Math.ceil(count / perPage),
    };
  });
