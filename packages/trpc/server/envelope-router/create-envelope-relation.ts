import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { getEnvelopeWhereInput } from '@documenso/lib/server-only/envelope/get-envelope-by-id';
import { ACYCLIC_ENVELOPE_RELATION_TYPES, isSameTenantEnvelopeLink } from '@documenso/lib/utils/envelope-relations';
import { prisma } from '@documenso/prisma';
import { Prisma } from '@prisma/client';

import { authenticatedProcedure } from '../trpc';
import {
  createEnvelopeRelationMeta,
  ZCreateEnvelopeRelationRequestSchema,
  ZCreateEnvelopeRelationResponseSchema,
} from './create-envelope-relation.types';

export const createEnvelopeRelationRoute = authenticatedProcedure
  .meta(createEnvelopeRelationMeta)
  .input(ZCreateEnvelopeRelationRequestSchema)
  .output(ZCreateEnvelopeRelationResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { envelopeId, targetEnvelopeId, relationType, effectiveAt } = input;
    const { teamId, user } = ctx;

    ctx.logger.info({
      input: {
        envelopeId,
        targetEnvelopeId,
        relationType,
      },
    });

    if (envelopeId === targetEnvelopeId) {
      throw new AppError(AppErrorCode.INVALID_BODY, {
        message: 'An envelope cannot be linked to itself',
        statusCode: 422,
      });
    }

    const [{ envelopeWhereInput: sourceWhere, team }, { envelopeWhereInput: targetWhere }] = await Promise.all([
      getEnvelopeWhereInput({
        id: {
          type: 'envelopeId',
          id: envelopeId,
        },
        type: null,
        userId: user.id,
        teamId,
      }),
      getEnvelopeWhereInput({
        id: {
          type: 'envelopeId',
          id: targetEnvelopeId,
        },
        type: null,
        userId: user.id,
        teamId,
      }),
    ]);

    const [sourceEnvelope, targetEnvelope] = await Promise.all([
      prisma.envelope.findFirst({
        where: sourceWhere,
        select: {
          id: true,
          teamId: true,
          team: {
            select: {
              organisationId: true,
            },
          },
        },
      }),
      prisma.envelope.findFirst({
        where: targetWhere,
        select: {
          id: true,
          teamId: true,
          team: {
            select: {
              organisationId: true,
            },
          },
        },
      }),
    ]);

    const isSameTenant = isSameTenantEnvelopeLink({
      callerTeamId: team.id,
      callerOrganisationId: team.organisationId,
      source: sourceEnvelope
        ? {
            id: sourceEnvelope.id,
            teamId: sourceEnvelope.teamId,
            organisationId: sourceEnvelope.team.organisationId,
          }
        : null,
      target: targetEnvelope
        ? {
            id: targetEnvelope.id,
            teamId: targetEnvelope.teamId,
            organisationId: targetEnvelope.team.organisationId,
          }
        : null,
    });

    if (!isSameTenant || !sourceEnvelope || !targetEnvelope) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Envelope not found',
        statusCode: 404,
      });
    }

    const createRelation = async () =>
      await prisma.$transaction(async (tx) => {
        if (ACYCLIC_ENVELOPE_RELATION_TYPES.has(relationType)) {
          // Serialize graph writes per (team, relationType) so concurrent requests cannot form cycles.
          const lockKey = `envelope_relation:${team.id}:${relationType}`;
          await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtextextended(${lockKey}, 0))`;

          // Indexed recursive reachability check from targetEnvelopeId -> sourceEnvelopeId
          // without loading the team's full relation table into Node.js memory.
          const cycleRows = await tx.$queryRaw<Array<{ found: number }>>`
            WITH RECURSIVE reachable(node_id, path) AS (
              SELECT ${targetEnvelope.id}::text, ARRAY[${targetEnvelope.id}::text]
              UNION ALL
              SELECT er."targetEnvelopeId", r.path || er."targetEnvelopeId"
              FROM reachable r
              JOIN "EnvelopeRelation" er
                ON er."sourceEnvelopeId" = r.node_id
               AND er."teamId" = ${team.id}
               AND er."organisationId" = ${team.organisationId}
               AND er."relationType" = ${relationType}::"EnvelopeRelationType"
              WHERE NOT (er."targetEnvelopeId" = ANY(r.path))
                AND array_length(r.path, 1) < 100
            )
            SELECT 1 AS found
            FROM reachable
            WHERE node_id = ${sourceEnvelope.id}
            LIMIT 1
          `;

          if (cycleRows.length > 0) {
            throw new AppError(AppErrorCode.INVALID_BODY, {
              message: `Cannot create ${relationType} link because it would introduce a cycle`,
              statusCode: 422,
            });
          }
        }

        const existing = await tx.envelopeRelation.findUnique({
          where: {
            sourceEnvelopeId_targetEnvelopeId_relationType: {
              sourceEnvelopeId: sourceEnvelope.id,
              targetEnvelopeId: targetEnvelope.id,
              relationType,
            },
          },
        });

        if (existing) {
          return existing;
        }

        return await tx.envelopeRelation.create({
          data: {
            organisationId: team.organisationId,
            teamId: team.id,
            sourceEnvelopeId: sourceEnvelope.id,
            targetEnvelopeId: targetEnvelope.id,
            relationType,
            effectiveAt: effectiveAt ? new Date(effectiveAt) : null,
          },
        });
      });

    let created: Awaited<ReturnType<typeof createRelation>>;

    try {
      created = await createRelation();
    } catch (error) {
      if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002') {
        created = await prisma.envelopeRelation.findUniqueOrThrow({
          where: {
            sourceEnvelopeId_targetEnvelopeId_relationType: {
              sourceEnvelopeId: sourceEnvelope.id,
              targetEnvelopeId: targetEnvelope.id,
              relationType,
            },
          },
        });
      } else {
        throw error;
      }
    }

    return {
      id: created.id,
      sourceEnvelopeId: created.sourceEnvelopeId,
      targetEnvelopeId: created.targetEnvelopeId,
      relationType: created.relationType,
      effectiveAt: created.effectiveAt ? created.effectiveAt.toISOString() : null,
      createdAt: created.createdAt.toISOString(),
    };
  });
