import { getHighestOrganisationRoleInGroup } from '@documenso/lib/utils/organisations';
import { prisma } from '@documenso/prisma';

import { authenticatedProcedure } from '../trpc';
import {
  getOrganisationsMeta,
  ZGetOrganisationsRequestSchema,
  ZGetOrganisationsResponseSchema,
} from './get-organisations.types';

export const getOrganisationsRoute = authenticatedProcedure
  .meta(getOrganisationsMeta)
  .input(ZGetOrganisationsRequestSchema)
  .output(ZGetOrganisationsResponseSchema)
  .query(async ({ ctx }) => {
    const { user, scope } = ctx;

    const scopedOrganisationId = scope?.kind === 'organisation' ? (scope.organisationId ?? undefined) : undefined;

    return getOrganisations({
      userId: user.id,
      organisationId: scopedOrganisationId,
    });
  });

export const getOrganisations = async ({ userId, organisationId }: { userId: number; organisationId?: string }) => {
  const organisations = await prisma.organisation.findMany({
    where: {
      ...(organisationId ? { id: organisationId } : {}),
      members: {
        some: {
          userId,
        },
      },
    },
    include: {
      members: {
        where: {
          userId,
        },
      },
      groups: {
        where: {
          organisationGroupMembers: {
            some: {
              organisationMember: {
                userId,
              },
            },
          },
        },
      },
    },
  });

  return organisations.map(({ groups, ...organisation }) => {
    const currentOrganisationRole = getHighestOrganisationRoleInGroup(groups);

    return {
      ...organisation,
      currentOrganisationRole: currentOrganisationRole,
      currentMemberId: organisation.members[0].id,
    };
  });
};
