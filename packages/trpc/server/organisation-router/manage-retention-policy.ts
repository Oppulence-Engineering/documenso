import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { buildOrganisationWhereQuery } from '@documenso/lib/utils/organisations';
import { prisma } from '@documenso/prisma';
import { OrganisationMemberRole } from '@prisma/client';

import { authenticatedProcedure } from '../trpc';
import {
  upsertOrganisationRetentionPolicyMeta,
  ZUpsertOrganisationRetentionPolicyRequestSchema,
  ZUpsertOrganisationRetentionPolicyResponseSchema,
} from './manage-retention-policy.types';

export const upsertOrganisationRetentionPolicyRoute = authenticatedProcedure
  .meta(upsertOrganisationRetentionPolicyMeta)
  .input(ZUpsertOrganisationRetentionPolicyRequestSchema)
  .output(ZUpsertOrganisationRetentionPolicyResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { organisationId, retentionDays, enabled } = input;
    const { user } = ctx;

    const organisation = await prisma.organisation.findFirst({
      where: buildOrganisationWhereQuery({
        organisationId,
        userId: user.id,
        roles: [OrganisationMemberRole.ADMIN],
      }),
      select: {
        id: true,
      },
    });

    if (!organisation) {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'Only organisation administrators can configure retention policies',
        statusCode: 403,
      });
    }

    const policy = await prisma.retentionPolicy.upsert({
      where: {
        organisationId: organisation.id,
      },
      create: {
        organisationId: organisation.id,
        retentionDays,
        enabled,
      },
      update: {
        retentionDays,
        enabled,
      },
    });

    return {
      id: policy.id,
      organisationId: policy.organisationId,
      retentionDays: policy.retentionDays,
      enabled: policy.enabled,
    };
  });
