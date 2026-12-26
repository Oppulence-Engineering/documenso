import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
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
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'Only team administrators or managers can change legal hold status',
        statusCode: 403,
      });
    }

    const updated = await setEnvelopeLegalHold({
      envelopeId,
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
