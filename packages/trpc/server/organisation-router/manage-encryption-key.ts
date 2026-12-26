import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { validateKmsKeyArnAndRegion } from '@documenso/lib/server-only/crypto/cmek-envelope';
import { buildOrganisationWhereQuery } from '@documenso/lib/utils/organisations';
import { prisma } from '@documenso/prisma';
import { EncryptionKeyStatus, OrganisationMemberRole } from '@prisma/client';

import { authenticatedProcedure } from '../trpc';
import {
  revokeOrganisationEncryptionKeyMeta,
  setOrganisationEncryptionKeyMeta,
  ZRevokeOrganisationEncryptionKeyRequestSchema,
  ZRevokeOrganisationEncryptionKeyResponseSchema,
  ZSetOrganisationEncryptionKeyRequestSchema,
  ZSetOrganisationEncryptionKeyResponseSchema,
} from './manage-encryption-key.types';

export const setOrganisationEncryptionKeyRoute = authenticatedProcedure
  .meta(setOrganisationEncryptionKeyMeta)
  .input(ZSetOrganisationEncryptionKeyRequestSchema)
  .output(ZSetOrganisationEncryptionKeyResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { organisationId, kmsKeyArn, kmsRegion } = input;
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
      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'You must be an organisation administrator to configure encryption keys',
        statusCode: 403,
      });
    }

    validateKmsKeyArnAndRegion({
      kmsKeyArn,
      kmsRegion,
    });

    const saved = await prisma.organisationEncryptionKey.upsert({
      where: {
        organisationId: organisation.id,
      },
      create: {
        organisationId: organisation.id,
        kmsKeyArn,
        kmsRegion,
        status: EncryptionKeyStatus.ACTIVE,
      },
      update: {
        kmsKeyArn,
        kmsRegion,
        status: EncryptionKeyStatus.ACTIVE,
        revokedAt: null,
      },
    });

    return {
      id: saved.id,
      organisationId: saved.organisationId,
      kmsKeyArn: saved.kmsKeyArn,
      kmsRegion: saved.kmsRegion,
      status: saved.status,
    };
  });

export const revokeOrganisationEncryptionKeyRoute = authenticatedProcedure
  .meta(revokeOrganisationEncryptionKeyMeta)
  .input(ZRevokeOrganisationEncryptionKeyRequestSchema)
  .output(ZRevokeOrganisationEncryptionKeyResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { organisationId } = input;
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
      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'You must be an organisation administrator to revoke encryption keys',
        statusCode: 403,
      });
    }

    const existing = await prisma.organisationEncryptionKey.findUnique({
      where: {
        organisationId: organisation.id,
      },
    });

    if (!existing) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'No organisation encryption key is configured',
        statusCode: 404,
      });
    }

    const revokedAt = new Date();
    const updated = await prisma.organisationEncryptionKey.update({
      where: {
        organisationId: organisation.id,
      },
      data: {
        status: EncryptionKeyStatus.REVOKED,
        revokedAt,
      },
    });

    return {
      organisationId: updated.organisationId,
      status: updated.status,
      revokedAt: (updated.revokedAt ?? revokedAt).toISOString(),
    };
  });
