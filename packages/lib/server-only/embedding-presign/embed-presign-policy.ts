import { ApiTokenScope } from '@prisma/client';

import { normalizeEmbedOrigin, normalizeEmbedOrigins } from '../../utils/embed-origins';
import { env } from '../../utils/env';

export const EMBED_AUTHORING_COUNSEL_GATE_ENV = 'NEXT_PRIVATE_EMBED_AUTHORING_COUNSEL_CLEARED';

const DEFAULT_ORIGIN_BOUND_TTL_MINUTES = 15;
const MAX_ORIGIN_BOUND_TTL_MINUTES = 60;
const DEFAULT_PRESIGN_TTL_MINUTES = 60;
const MAX_PRESIGN_TTL_MINUTES = 10080;

/**
 * Hard legal gate for embedded authoring (`F011` / #16).
 *
 * Embedded authoring appeared in upstream `packages/ee/FEATURES` and remains
 * disabled by default until written OSS IP counsel sign-off clears provenance
 * or approves a clean-room replacement.
 */
export const isEmbedAuthoringCounselCleared = (rawValue?: string | null): boolean => {
  const value = rawValue !== undefined ? rawValue : env(EMBED_AUTHORING_COUNSEL_GATE_ENV);

  return value?.trim().toLowerCase() === 'true';
};

export const canUseEmbedAuthoring = ({
  organisationFlag,
  counselCleared,
}: {
  organisationFlag?: boolean | null;
  counselCleared?: boolean;
}): boolean => {
  const isCleared = counselCleared ?? isEmbedAuthoringCounselCleared();

  return Boolean(organisationFlag) && isCleared;
};

export type ResolveEmbedSessionOriginResult =
  | { ok: true; boundOrigin: string | null }
  | { ok: false; status: 400 | 403; message: string };

/**
 * Validates an optional `allowedOrigin` claim requested when minting an embed
 * session token against the organisation's `embedAllowedOrigins` allowlist.
 */
export const resolveEmbedSessionOrigin = ({
  requestedOrigin,
  orgAllowedOrigins,
  allowLocalhost,
}: {
  requestedOrigin?: string | null;
  orgAllowedOrigins: readonly string[];
  allowLocalhost?: boolean;
}): ResolveEmbedSessionOriginResult => {
  const validOrgOrigins = normalizeEmbedOrigins(orgAllowedOrigins, { allowLocalhost });
  const hasOrgAllowlist = orgAllowedOrigins.length > 0;

  if (hasOrgAllowlist && validOrgOrigins.length === 0) {
    return {
      ok: false,
      status: 403,
      message: 'Organisation embed origin allowlist contains no valid origins for this environment',
    };
  }

  if (!requestedOrigin) {
    return {
      ok: true,
      boundOrigin: null,
    };
  }

  const normalizedRequested = normalizeEmbedOrigin(requestedOrigin, { allowLocalhost });

  if (!normalizedRequested) {
    return {
      ok: false,
      status: 400,
      message: 'Invalid allowedOrigin: must be a valid https:// origin without path, query, or wildcard',
    };
  }

  if (hasOrgAllowlist && !validOrgOrigins.includes(normalizedRequested)) {
    return {
      ok: false,
      status: 403,
      message: 'Requested allowedOrigin is not in the organisation embedAllowedOrigins allowlist',
    };
  }

  return {
    ok: true,
    boundOrigin: normalizedRequested,
  };
};

/**
 * Resolves effective JWT TTL in minutes. Origin-bound embed sessions default to
 * 15 minutes and are capped at 60 minutes to limit replay exposure.
 */
export const resolveEmbedPresignTtlMinutes = ({
  expiresIn,
  hasBoundOrigin,
  isDevelopment,
}: {
  expiresIn?: number;
  hasBoundOrigin: boolean;
  isDevelopment: boolean;
}): number => {
  const minMinutes = isDevelopment ? 0 : 5;

  if (hasBoundOrigin) {
    if (expiresIn === undefined || expiresIn < minMinutes) {
      return DEFAULT_ORIGIN_BOUND_TTL_MINUTES;
    }

    return Math.min(expiresIn, MAX_ORIGIN_BOUND_TTL_MINUTES);
  }

  if (expiresIn === undefined || expiresIn < minMinutes) {
    return DEFAULT_PRESIGN_TTL_MINUTES;
  }

  return Math.min(expiresIn, MAX_PRESIGN_TTL_MINUTES);
};

export type ResolveEmbedMintTeamTargetResult =
  | { ok: true; teamId: number; organisationId: string }
  | { ok: false; status: 400 | 403 | 404; message: string };

/**
 * Pure tenant-isolation check when minting embed presign/session tokens with
 * `TEAM`, `ORGANISATION`, or `INSTANCE` scoped API keys.
 */
export const resolveEmbedMintTeamTarget = ({
  tokenScope,
  tokenTeamId,
  tokenOrganisationId,
  requestedTeamId,
  resolvedTeam,
}: {
  tokenScope: ApiTokenScope;
  tokenTeamId: number | null;
  tokenOrganisationId: string | null;
  requestedTeamId: number | null;
  resolvedTeam: { id: number; organisationId: string } | null;
}): ResolveEmbedMintTeamTargetResult => {
  if (tokenScope === ApiTokenScope.TEAM) {
    if (tokenTeamId === null || !tokenOrganisationId) {
      return {
        ok: false,
        status: 403,
        message: 'Team-scoped API token is missing a team assignment',
      };
    }

    if (requestedTeamId !== null && requestedTeamId !== tokenTeamId) {
      return {
        ok: false,
        status: 403,
        message: 'Team-scoped API token cannot mint embed sessions for another team',
      };
    }

    return {
      ok: true,
      teamId: tokenTeamId,
      organisationId: tokenOrganisationId,
    };
  }

  if (requestedTeamId === null) {
    return {
      ok: false,
      status: 400,
      message: 'A target teamId (or x-team-id header) is required for organisation and instance tokens',
    };
  }

  if (!resolvedTeam || resolvedTeam.id !== requestedTeamId) {
    return {
      ok: false,
      status: 404,
      message: 'Target team not found',
    };
  }

  if (tokenScope === ApiTokenScope.ORGANISATION && resolvedTeam.organisationId !== tokenOrganisationId) {
    return {
      ok: false,
      status: 403,
      message: 'Target team does not belong to the organisation this API token is scoped to',
    };
  }

  return {
    ok: true,
    teamId: resolvedTeam.id,
    organisationId: resolvedTeam.organisationId,
  };
};

/**
 * Intersects a JWT-bound origin with the organisation's live `embedAllowedOrigins`
 * allowlist so revoking an origin at the organisation level invalidates in-flight
 * embed sessions immediately.
 */
export const intersectBoundOriginWithAllowlist = ({
  boundOrigin,
  orgAllowedOrigins,
  allowLocalhost,
}: {
  boundOrigin: string | null;
  orgAllowedOrigins: readonly string[];
  allowLocalhost?: boolean;
}): { blocked: boolean; origins: string[] } => {
  const validOrgOrigins = normalizeEmbedOrigins(orgAllowedOrigins, { allowLocalhost });
  const hasOrgAllowlist = orgAllowedOrigins.length > 0;

  if (hasOrgAllowlist && validOrgOrigins.length === 0) {
    return { blocked: true, origins: [] };
  }

  if (!boundOrigin) {
    return { blocked: false, origins: validOrgOrigins };
  }

  const normalizedBound = normalizeEmbedOrigin(boundOrigin, { allowLocalhost });

  if (!normalizedBound) {
    return { blocked: true, origins: [] };
  }

  if (hasOrgAllowlist && !validOrgOrigins.includes(normalizedBound)) {
    return { blocked: true, origins: [] };
  }

  return { blocked: false, origins: [normalizedBound] };
};
