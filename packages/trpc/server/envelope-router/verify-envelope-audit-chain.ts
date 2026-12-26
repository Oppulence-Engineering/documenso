import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { getEnvelopeWhereInput } from '@documenso/lib/server-only/envelope/get-envelope-by-id';
import { verifyAuditLogChain } from '@documenso/lib/utils/audit-log-chain';
import { prisma } from '@documenso/prisma';

import { authenticatedProcedure } from '../trpc';
import {
  verifyEnvelopeAuditChainMeta,
  ZVerifyEnvelopeAuditChainRequestSchema,
  ZVerifyEnvelopeAuditChainResponseSchema,
} from './verify-envelope-audit-chain.types';

export const verifyEnvelopeAuditChainRoute = authenticatedProcedure
  .meta(verifyEnvelopeAuditChainMeta)
  .input(ZVerifyEnvelopeAuditChainRequestSchema)
  .output(ZVerifyEnvelopeAuditChainResponseSchema)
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

    const auditLogs = await prisma.documentAuditLog.findMany({
      where: {
        envelopeId: envelope.id,
      },
      orderBy: [
        {
          sequenceNumber: 'asc',
        },
        {
          createdAt: 'asc',
        },
        {
          id: 'asc',
        },
      ],
      select: {
        id: true,
        envelopeId: true,
        sequenceNumber: true,
        type: true,
        createdAt: true,
        data: true,
        prevEventSha256: true,
        eventSha256: true,
      },
    });

    return verifyAuditLogChain(auditLogs);
  });
