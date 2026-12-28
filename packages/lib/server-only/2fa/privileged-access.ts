import { prisma } from '@documenso/prisma';
import type { Prisma } from '@prisma/client';

import { AppError, AppErrorCode } from '../../errors/app-error';

export const requireAdminMfa = () => process.env.NEXT_PRIVATE_REQUIRE_ADMIN_MFA === 'true';

// A personal workspace is created for every ordinary user, including users who need to enroll.
export const privilegedAccount = {
  OR: [
    {
      roles: {
        has: 'ADMIN',
      },
    },
    {
      ownedOrganisations: {
        some: {
          type: 'ORGANISATION',
        },
      },
    },
    {
      organisationMember: {
        some: {
          organisation: {
            type: 'ORGANISATION',
          },
          organisationGroupMembers: {
            some: {
              group: {
                OR: [
                  {
                    organisationRole: {
                      in: ['ADMIN', 'MANAGER'],
                    },
                  },
                  {
                    teamGroups: {
                      some: {
                        teamRole: {
                          in: ['ADMIN', 'MANAGER'],
                        },
                      },
                    },
                  },
                ],
              },
            },
          },
        },
      },
    },
  ],
} satisfies Prisma.UserWhereInput;

export const assertUnprivilegedWithoutMfa = async (userId: number) => {
  if (!requireAdminMfa()) {
    return;
  }

  const privileged = await prisma.user.findUnique({
    where: {
      id: userId,
      ...privilegedAccount,
    },
    select: {
      id: true,
    },
  });

  if (privileged) {
    throw new AppError(AppErrorCode.TWO_FACTOR_SETUP_REQUIRED, {
      statusCode: 403,
      message: 'Privileged accounts require a password and a verified second factor.',
    });
  }
};
