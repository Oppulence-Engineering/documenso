import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { listOrganisationRecipientAttestations } from '@documenso/lib/server-only/organisation/recipient-attestations';
import { buildOrganisationWhereQuery } from '@documenso/lib/utils/organisations';
import { prisma } from '@documenso/prisma';
import { OrganisationMemberRole } from '@prisma/client';

import { authenticatedProcedure } from '../trpc';
import {
  listOrganisationRecipientAttestationsMeta,
  ZListOrganisationRecipientAttestationsRequestSchema,
  ZListOrganisationRecipientAttestationsResponseSchema,
} from './list-recipient-attestations.types';

export const listOrganisationRecipientAttestationsRoute = authenticatedProcedure
  .meta(listOrganisationRecipientAttestationsMeta)
  .input(ZListOrganisationRecipientAttestationsRequestSchema)
  .output(ZListOrganisationRecipientAttestationsResponseSchema)
  .query(async ({ input, ctx }) => {
    const { organisationId, recipientEmail, envelopeId, attestationType, includeExpired, limit } = input;

    const organisation = await prisma.organisation.findFirst({
      where: buildOrganisationWhereQuery({
        organisationId,
        userId: ctx.user.id,
        roles: [OrganisationMemberRole.ADMIN, OrganisationMemberRole.MANAGER],
      }),
      select: {
        id: true,
      },
    });

    if (!organisation) {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'You are not authorized to view verification attestations for this organisation',
        statusCode: 403,
      });
    }

    const verifications = await listOrganisationRecipientAttestations({
      organisationId: organisation.id,
      recipientEmail,
      envelopeId,
      attestationType,
      includeExpired,
      limit,
    });

    return {
      organisationId: organisation.id,
      verifications,
    };
  });
