import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { getEnvelopeWhereInput } from '@documenso/lib/server-only/envelope/get-envelope-by-id';
import { shredEnvelope } from '@documenso/lib/server-only/envelope/shred-envelope';
import { buildTeamWhereQuery } from '@documenso/lib/utils/teams';
import { prisma } from '@documenso/prisma';
import { TeamMemberRole } from '@prisma/client';

import { authenticatedProcedure } from '../trpc';
import {
  getEnvelopeShredCertificateMeta,
  shredEnvelopeMeta,
  ZGetEnvelopeShredCertificateRequestSchema,
  ZShredCertificateResponseSchema,
  ZShredEnvelopeRequestSchema,
} from './shred-envelope.types';

export const shredEnvelopeRoute = authenticatedProcedure
  .meta(shredEnvelopeMeta)
  .input(ZShredEnvelopeRequestSchema)
  .output(ZShredCertificateResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { envelopeId } = input;
    const { teamId, user } = ctx;

    const authorizedTeam = await prisma.team.findFirst({
      where: buildTeamWhereQuery({
        teamId,
        userId: user.id,
        roles: [TeamMemberRole.ADMIN, TeamMemberRole.MANAGER],
      }),
      select: {
        id: true,
        organisationId: true,
      },
    });

    if (!authorizedTeam) {
      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'Only team administrators or managers can shred envelopes',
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

    const cert = await shredEnvelope({
      envelopeId: envelope.id,
      organisationId: authorizedTeam.organisationId,
      executedBy: `USER:${user.id}`,
      requestMetadata: ctx.metadata.requestMetadata,
    });

    return {
      id: cert.id,
      organisationId: cert.organisationId,
      teamId: cert.teamId,
      envelopeId: cert.envelopeId ?? envelope.id,
      envelopeSecondaryId: cert.envelopeSecondaryId,
      shreddedAt: cert.shreddedAt.toISOString(),
      deletedObjectKeysCount: cert.deletedObjectKeysCount,
      dekDestroyed: cert.dekDestroyed,
      recipientCount: cert.recipientCount,
      certificateSha256: cert.certificateSha256,
      executedBy: cert.executedBy,
    };
  });

export const getEnvelopeShredCertificateRoute = authenticatedProcedure
  .meta(getEnvelopeShredCertificateMeta)
  .input(ZGetEnvelopeShredCertificateRequestSchema)
  .output(ZShredCertificateResponseSchema)
  .query(async ({ input, ctx }) => {
    const { envelopeId } = input;
    const { teamId, user } = ctx;

    const authorizedTeam = await prisma.team.findFirst({
      where: buildTeamWhereQuery({
        teamId,
        userId: user.id,
      }),
      select: {
        id: true,
      },
    });

    if (!authorizedTeam) {
      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'Team access denied',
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
        message: 'Shred certificate not found',
        statusCode: 404,
      });
    }

    const cert = await prisma.shredCertificate.findFirst({
      where: {
        envelopeId: visibleEnvelope.id,
        teamId: authorizedTeam.id,
      },
    });

    if (!cert) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Shred certificate not found',
        statusCode: 404,
      });
    }

    return {
      id: cert.id,
      organisationId: cert.organisationId,
      teamId: cert.teamId,
      envelopeId: cert.envelopeId ?? visibleEnvelope.id,
      envelopeSecondaryId: cert.envelopeSecondaryId,
      shreddedAt: cert.shreddedAt.toISOString(),
      deletedObjectKeysCount: cert.deletedObjectKeysCount,
      dekDestroyed: cert.dekDestroyed,
      recipientCount: cert.recipientCount,
      certificateSha256: cert.certificateSha256,
      executedBy: cert.executedBy,
    };
  });
