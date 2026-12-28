import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { privilegedAccount, requireAdminMfa } from '@documenso/lib/server-only/2fa/privileged-access';
import { prisma } from '@documenso/prisma';

import { adminProcedure } from '../trpc';
import { ZResetTwoFactorRequestSchema, ZResetTwoFactorResponseSchema } from './reset-two-factor-authentication.types';

export const resetTwoFactorRoute = adminProcedure
  .input(ZResetTwoFactorRequestSchema)
  .output(ZResetTwoFactorResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { userId } = input;

    ctx.logger.info({
      input: {
        userId,
      },
    });

    return await resetTwoFactor({ userId });
  });

export type ResetTwoFactorOptions = {
  userId: number;
};

export const resetTwoFactor = async ({ userId }: ResetTwoFactorOptions) => {
  const strict = requireAdminMfa();

  await prisma.$transaction(async (tx) => {
    const { count } = await tx.user.updateMany({
      where: {
        id: userId,
        ...(strict ? { NOT: privilegedAccount } : {}),
      },
      data: {
        twoFactorEnabled: false,
        twoFactorBackupCodes: null,
        twoFactorSecret: null,
      },
    });

    if (!count) {
      const user = await tx.user.findUnique({
        where: {
          id: userId,
        },
        select: {
          id: true,
        },
      });

      if (!user) {
        throw new AppError(AppErrorCode.NOT_FOUND, { message: 'User not found' });
      }

      throw new AppError(AppErrorCode.TWO_FACTOR_SETUP_REQUIRED, {
        statusCode: 403,
        message: 'Transfer ownership and remove privileged roles before resetting the second factor.',
      });
    }

    if (strict) {
      await tx.session.deleteMany({
        where: {
          userId,
        },
      });
    }
  });
};
