import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { compileDocumentSourceToPdf } from '@documenso/lib/server-only/document-conversion/compile-source';
import { buildTeamWhereQuery } from '@documenso/lib/utils/teams';
import { prisma } from '@documenso/prisma';

import { authenticatedProcedure } from '../trpc';
import {
  compileEnvelopeMeta,
  ZCompileEnvelopeRequestSchema,
  ZCompileEnvelopeResponseSchema,
} from './compile-envelope.types';
import { createEnvelopeRouteCaller } from './create-envelope';

export const compileEnvelopeRoute = authenticatedProcedure
  .meta(compileEnvelopeMeta)
  .input(ZCompileEnvelopeRequestSchema)
  .output(ZCompileEnvelopeResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { sources, ...envelopePayload } = input;

    const authorizedTeam = await prisma.team.findFirst({
      where: buildTeamWhereQuery({
        teamId: ctx.teamId,
        userId: ctx.user.id,
      }),
      select: {
        id: true,
      },
    });

    if (!authorizedTeam) {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'You do not have access to this team',
        statusCode: 403,
      });
    }

    const compiledFiles: File[] = [];

    for (const source of sources) {
      const compiled = await compileDocumentSourceToPdf(source, {
        logger: ctx.logger,
      });

      compiledFiles.push(
        new File([new Uint8Array(compiled.buffer)], compiled.filename, {
          type: 'application/pdf',
        }),
      );
    }

    return await createEnvelopeRouteCaller({
      userId: ctx.user.id,
      teamId: ctx.teamId,
      input: {
        payload: envelopePayload,
        files: compiledFiles,
      },
      apiRequestMetadata: ctx.metadata,
      logger: ctx.logger,
    });
  });
