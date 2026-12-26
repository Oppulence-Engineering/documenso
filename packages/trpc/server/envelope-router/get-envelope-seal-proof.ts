import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { ZEnvelopeSealProofSchema } from '@documenso/lib/types/seal-proof';
import { buildTeamWhereQuery } from '@documenso/lib/utils/teams';
import { prisma } from '@documenso/prisma';

import { authenticatedProcedure } from '../trpc';
import {
  getEnvelopeSealProofMeta,
  ZGetEnvelopeSealProofRequestSchema,
  ZGetEnvelopeSealProofResponseSchema,
} from './get-envelope-seal-proof.types';

export const getEnvelopeSealProofRoute = authenticatedProcedure
  .meta(getEnvelopeSealProofMeta)
  .input(ZGetEnvelopeSealProofRequestSchema)
  .output(ZGetEnvelopeSealProofResponseSchema)
  .query(async ({ input, ctx }) => {
    const { envelopeId } = input;
    const { teamId, user } = ctx;

    ctx.logger.info({
      input: {
        envelopeId,
      },
    });

    const envelope = await prisma.envelope.findFirst({
      where: {
        id: envelopeId,
        team: buildTeamWhereQuery({
          teamId,
          userId: user.id,
        }),
      },
      select: {
        sealProof: {
          select: {
            proof: true,
          },
        },
      },
    });

    if (!envelope?.sealProof) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Envelope seal proof not found',
      });
    }

    return ZEnvelopeSealProofSchema.parse(envelope.sealProof.proof);
  });
