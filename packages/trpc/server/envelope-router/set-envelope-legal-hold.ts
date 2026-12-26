import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { getEnvelopeWhereInput } from '@documenso/lib/server-only/envelope/get-envelope-by-id';
import { setEnvelopeLegalHold } from '@documenso/lib/server-only/envelope/legal-hold';
import { buildTeamWhereQuery } from '@documenso/lib/utils/teams';
import { prisma } from '@documenso/prisma';
import { TeamMemberRole } from '@prisma/client';

import { authenticatedProcedure } from '../trpc';
import {
  setEnvelopeLegalHoldMeta,
  ZSetEnvelopeLegalHoldRequestSchema,
  ZSetEnvelopeLegalHoldResponseSchema,
} from './set-envelope-legal-hold.types';

export const setEnvelopeLegalHoldRoute = authenticatedProcedure
  .meta(setEnvelopeLegalHoldMeta)
  .input(ZSetEnvelopeLegalHoldRequestSchema)
  .output(ZSetEnvelopeLegalHoldResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { envelopeId, enabled, reason } = input;
    const { teamId, user } = ctx;

    const authorizedTeam = await prisma.team.findFirst({
      where: buildTeamWhereQuery({
        teamId,
        userId: user.id,
        roles: [TeamMemberRole.ADMIN, TeamMemberRole.MANAGER],
      }),
      select: {
        id: true,
      },
    });

    if (!authorizedTeam) {
      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'Only team administrators or managers can change legal hold status',
        statusCode: 403,
      });
    }

    const { envelopeWhereInput } = await getEnvelopeWhereInput({
      id: {
        type: 'envelopeId',
        id: envelopeId,
      },
      type: null,
      userId: user.id,
      teamId: authorizedTeam.id,
    });

    const visibleEnvelope = await prisma.envelope.findFirst({
      where: envelopeWhereInput,
      select: {
        id: true,
      },
    });

    if (!visibleEnvelope) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Envelope not found',
        statusCode: 404,
      });
    }

    const updated = await setEnvelopeLegalHold({
      envelopeId: visibleEnvelope.id,
      teamId: authorizedTeam.id,
      userId: user.id,
      enabled,
      reason,
      metadata: ctx.metadata,
    });

    return {
      id: updated.id,
      legalHold: updated.legalHold,
      legalHoldReason: updated.legalHoldReason,
      legalHoldSetByUserId: updated.legalHoldSetByUserId,
      legalHoldSetAt: updated.legalHoldSetAt ? updated.legalHoldSetAt.toISOString() : null,
    };
  });
