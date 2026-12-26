import { prisma } from '@documenso/prisma';

import { getStorageProvider } from './providers';
import type { PresignPostOptions } from './providers/storage-provider';
import { buildTenantKeyPrefix, type TenantKeyScope } from './tenant-key';

export type ServerPresignPostOptions = PresignPostOptions & TenantKeyScope;

export const resolveTenantKeyPrefix = async (scope?: TenantKeyScope): Promise<string | undefined> => {
  if (!scope) {
    return undefined;
  }

  let organisationId = scope.organisationId ?? undefined;

  if (!organisationId && typeof scope.teamId === 'number' && scope.teamId > 0) {
    const team = await prisma.team.findFirst({
      where: {
        id: scope.teamId,
      },
      select: {
        organisationId: true,
      },
    });

    organisationId = team?.organisationId;
  }

  const prefix = buildTenantKeyPrefix({
    organisationId,
    teamId: scope.teamId,
  });

  return prefix || undefined;
};

export const getPresignPostUrl = async (
  fileName: string,
  contentType: string,
  userIdOrOptions?: number | ServerPresignPostOptions,
) => {
  if (typeof userIdOrOptions === 'number' || userIdOrOptions === undefined) {
    return getStorageProvider().getPresignPostUrl(fileName, contentType, userIdOrOptions);
  }

  const tenantPrefix =
    userIdOrOptions.tenantPrefix ??
    (await resolveTenantKeyPrefix({
      organisationId: userIdOrOptions.organisationId,
      teamId: userIdOrOptions.teamId,
    }));

  return getStorageProvider().getPresignPostUrl(fileName, contentType, {
    userId: userIdOrOptions.userId,
    tenantPrefix,
  });
};

export const getAbsolutePresignPostUrl = async (key: string) => {
  return getStorageProvider().getAbsolutePresignPostUrl(key);
};

export const getPresignGetUrl = async (key: string) => {
  return getStorageProvider().getPresignGetUrl(key);
};

/**
 * Uploads a file server-side. Name preserved for backward compatibility with
 * existing callers; underneath it delegates to the active storage provider.
 */
export const uploadS3File = async (file: File, options?: { tenantPrefix?: string }) => {
  const buffer = await file.arrayBuffer();
  const { key } = await getStorageProvider().uploadFile({
    name: file.name,
    type: file.type,
    body: buffer,
    tenantPrefix: options?.tenantPrefix,
  });
  return { key };
};
