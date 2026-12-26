import path from 'node:path';
import slugify from '@sindresorhus/slugify';

import { alphaid } from '../id';

export type TenantKeyScope = {
  organisationId?: string | null;
  teamId?: number | null;
};

const SAFE_ID_SEGMENT = /^[a-zA-Z0-9_-]+$/;

/**
 * Builds a deterministic tenant prefix (`org_<orgId>/team_<teamId>`) for object storage keys.
 * Returns an empty string when no valid tenant scope is supplied.
 */
export const buildTenantKeyPrefix = (scope?: TenantKeyScope): string => {
  if (!scope) {
    return '';
  }

  const segments: string[] = [];

  if (scope.organisationId && SAFE_ID_SEGMENT.test(scope.organisationId)) {
    segments.push(`org_${scope.organisationId}`);
  }

  if (typeof scope.teamId === 'number' && Number.isInteger(scope.teamId) && scope.teamId > 0) {
    segments.push(`team_${scope.teamId}`);
  }

  return segments.join('/');
};

export type BuildObjectStorageKeyOptions = {
  fileName: string;
  tenantPrefix?: string;
  userId?: number;
  randomId?: string;
};

/**
 * Builds an object storage key with optional tenant prefix isolation.
 * Legacy flat keys remain readable via getPresignGetUrl(key) without modification.
 */
export const buildObjectStorageKey = ({
  fileName,
  tenantPrefix,
  userId,
  randomId = alphaid(12),
}: BuildObjectStorageKeyOptions): string => {
  const { name, ext } = path.parse(fileName);

  let slugified = slugify(name);

  if (slugified.length === 0 || slugified.length > 100) {
    slugified = alphaid(8);
  }

  const baseKey = `${randomId}/${slugified}${ext}`;

  const sanitizedPrefixSegments = (tenantPrefix ?? '')
    .split('/')
    .map((segment) => segment.trim())
    .filter((segment) => segment.length > 0 && segment !== '.' && segment !== '..' && SAFE_ID_SEGMENT.test(segment));

  if (sanitizedPrefixSegments.length > 0) {
    return `${sanitizedPrefixSegments.join('/')}/${baseKey}`;
  }

  if (userId) {
    return `${userId}/${baseKey}`;
  }

  return baseKey;
};
