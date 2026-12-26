import type { ApiScope } from './resolve-api-token-scope';

export type ScopeViolation = { status: 403; message: string };

const ORGANISATION_KEYS = ['organisationId', 'organisationReference'] as const;

/**
 * Input keys that name a team. Exported so the tRPC guard can validate them
 * against the organisation for ORGANISATION tokens.
 */
export const TEAM_REFERENCE_KEYS = ['teamId', 'teamReference', 'transferTeamId', 'excludeTeamId'] as const;

/**
 * TEAM tokens are for document work inside one team. Tenant management lives on
 * these prefixes and is reserved for ORGANISATION and INSTANCE tokens.
 */
const TEAM_TOKEN_FORBIDDEN_PREFIXES = ['/organisation', '/team'];

const ORGANISATION_TOKEN_FORBIDDEN_PATHS = new Set(['/organisation/create']);

export type SecondaryReferences = {
  organisationGroupIds: string[];
  teamGroupIds: string[];
  organisationMemberIds: string[];
  teamMemberIds: string[];
  invitationIds: string[];
  envelopeIds: string[];
  numericEnvelopeIds: number[];
  webhookIds: string[];
};

const readString = (input: Record<string, unknown>, key: string): string | null => {
  const value = input[key];

  return typeof value === 'string' || typeof value === 'number' ? String(value) : null;
};

/**
 * Pure: given the resolved scope and a procedure's raw input, decide whether the
 * input references a tenant the token is not allowed to touch.
 *
 * Returns null when allowed. Organisation routes accept an id OR a url, so the
 * caller passes the scoped organisation's url alongside the scope to compare both.
 *
 * For ORGANISATION tokens, team and secondary resource references are checked
 * against the database by the tRPC guard, not here.
 */
export const checkInputAgainstScope = (
  scope: ApiScope,
  rawInput: unknown,
  openapiPath: string,
  organisationUrl?: string,
): ScopeViolation | null => {
  if (scope.kind === 'instance') {
    return null;
  }

  if (openapiPath.startsWith('/admin')) {
    return { status: 403, message: 'This endpoint requires an INSTANCE-scoped API token' };
  }

  if (scope.kind === 'team' && TEAM_TOKEN_FORBIDDEN_PREFIXES.some((prefix) => openapiPath.startsWith(prefix))) {
    return { status: 403, message: 'This endpoint requires an ORGANISATION or INSTANCE-scoped API token' };
  }

  if (scope.kind === 'organisation' && ORGANISATION_TOKEN_FORBIDDEN_PATHS.has(openapiPath)) {
    return { status: 403, message: 'This endpoint requires an INSTANCE-scoped API token' };
  }

  if (typeof rawInput !== 'object' || rawInput === null || Array.isArray(rawInput)) {
    return null;
  }

  const input = rawInput as Record<string, unknown>;

  for (const key of ORGANISATION_KEYS) {
    const value = readString(input, key);

    if (value !== null && value !== scope.organisationId && value !== organisationUrl) {
      return { status: 403, message: 'Token is scoped to a different organisation' };
    }
  }

  if (scope.kind === 'team') {
    for (const key of TEAM_REFERENCE_KEYS) {
      const value = readString(input, key);

      if (value !== null && value !== String(scope.teamId)) {
        return { status: 403, message: 'Token is scoped to a different team' };
      }
    }
  }

  return null;
};

/**
 * Every team reference present in the input, for the tRPC guard to validate.
 */
export const readTeamReferences = (rawInput: unknown): string[] => {
  if (typeof rawInput !== 'object' || rawInput === null || Array.isArray(rawInput)) {
    return [];
  }

  const input = rawInput as Record<string, unknown>;

  return TEAM_REFERENCE_KEYS.map((key) => readString(input, key)).filter((value): value is string => value !== null);
};

const addStringOrArray = (target: Set<string>, value: unknown) => {
  if (typeof value === 'string' && value.length > 0) {
    target.add(value);
    return;
  }

  if (Array.isArray(value)) {
    for (const item of value) {
      if (typeof item === 'string' && item.length > 0) {
        target.add(item);
      }
    }
  }
};

const addEnvelopeIdOrArray = (stringTarget: Set<string>, numericTarget: Set<number>, value: unknown) => {
  const push = (item: unknown) => {
    if (typeof item === 'string' && item.length > 0) {
      if (/^\d+$/.test(item)) {
        const parsed = Number(item);
        if (Number.isInteger(parsed) && parsed > 0) {
          numericTarget.add(parsed);
        }
      } else {
        stringTarget.add(item);
      }
    } else if (typeof item === 'number' && Number.isInteger(item) && item > 0) {
      numericTarget.add(item);
    }
  };

  if (Array.isArray(value)) {
    for (const item of value) {
      push(item);
    }
  } else {
    push(value);
  }
};

/**
 * Recursively extracts secondary resource IDs from an API procedure's input so
 * `scope-guard.ts` can verify strict organisation/team ownership even when a
 * single owner User belongs to multiple organisations.
 */
export const extractSecondaryReferences = (rawInput: unknown, openapiPath = ''): SecondaryReferences => {
  const organisationGroupIds = new Set<string>();
  const teamGroupIds = new Set<string>();
  const organisationMemberIds = new Set<string>();
  const teamMemberIds = new Set<string>();
  const invitationIds = new Set<string>();
  const envelopeIds = new Set<string>();
  const numericEnvelopeIds = new Set<number>();
  const webhookIds = new Set<string>();

  const isTeamMemberRoute = openapiPath.startsWith('/team/') && openapiPath.includes('/member');
  const isWebhookRoute = openapiPath.includes('/webhook');

  const visit = (node: unknown, depth: number) => {
    if (depth > 6 || node === null || node === undefined) {
      return;
    }

    if (Array.isArray(node)) {
      for (const item of node) {
        visit(item, depth + 1);
      }
      return;
    }

    if (typeof node !== 'object') {
      return;
    }

    const record = node as Record<string, unknown>;

    for (const [key, value] of Object.entries(record)) {
      if (key === 'organisationGroupId' || key === 'groupId') {
        addStringOrArray(organisationGroupIds, value);
      } else if (key === 'teamGroupId') {
        addStringOrArray(teamGroupIds, value);
      } else if (key === 'organisationMemberId' || key === 'organisationMemberIds' || key === 'memberIds') {
        addStringOrArray(organisationMemberIds, value);
      } else if (key === 'memberId') {
        if (isTeamMemberRoute) {
          addStringOrArray(teamMemberIds, value);
        } else {
          addStringOrArray(organisationMemberIds, value);
        }
      } else if (key === 'invitationId' || key === 'invitationIds') {
        addStringOrArray(invitationIds, value);
      } else if (
        key === 'envelopeId' ||
        key === 'documentId' ||
        key === 'documentIds' ||
        key === 'templateId' ||
        key === 'templateIds'
      ) {
        addEnvelopeIdOrArray(envelopeIds, numericEnvelopeIds, value);
      } else if (key === 'webhookId' || (isWebhookRoute && depth === 0 && key === 'id')) {
        addStringOrArray(webhookIds, value);
      }

      if (typeof value === 'object' && value !== null) {
        visit(value, depth + 1);
      }
    }
  };

  visit(rawInput, 0);

  return {
    organisationGroupIds: Array.from(organisationGroupIds),
    teamGroupIds: Array.from(teamGroupIds),
    organisationMemberIds: Array.from(organisationMemberIds),
    teamMemberIds: Array.from(teamMemberIds),
    invitationIds: Array.from(invitationIds),
    envelopeIds: Array.from(envelopeIds),
    numericEnvelopeIds: Array.from(numericEnvelopeIds),
    webhookIds: Array.from(webhookIds),
  };
};
