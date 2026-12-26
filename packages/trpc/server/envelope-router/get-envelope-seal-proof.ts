import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { getEnvelopeWhereInput } from '@documenso/lib/server-only/envelope/get-envelope-by-id';
import { ZEnvelopeSealProofSchema } from '@documenso/lib/types/seal-proof';
import { prisma } from '@documenso/prisma';
import { EnvelopeType } from '@prisma/client';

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

    const { envelopeWhereInput } = await getEnvelopeWhereInput({
      id: {
        type: 'envelopeId',
        id: envelopeId,
      },
      type: EnvelopeType.DOCUMENT,
      userId: user.id,
      teamId,
    });

    const envelope = await prisma.envelope.findFirst({
      where: envelopeWhereInput,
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
