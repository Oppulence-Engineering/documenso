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

const TEMPLATE_FILTER_LIST_PATHS = new Set(['/document', '/envelope']);

export type SecondaryReferences = {
  organisationGroupIds: string[];
  teamGroupIds: string[];
  organisationMemberIds: string[];
  invitationIds: string[];
  envelopeIds: string[];
  numericDocumentIds: number[];
  numericTemplateIds: number[];
  fieldIds: number[];
  attachmentIds: string[];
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

const addPositiveIntOrArray = (target: Set<number>, value: unknown) => {
  const push = (item: unknown) => {
    if (typeof item === 'string' && /^\d+$/.test(item)) {
      const parsed = Number(item);
      if (Number.isInteger(parsed) && parsed > 0) {
        target.add(parsed);
      }
    } else if (typeof item === 'number' && Number.isInteger(item) && item > 0) {
      target.add(item);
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

const addTypedEnvelopeIdOrArray = (stringTarget: Set<string>, numericTarget: Set<number>, value: unknown) => {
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
  const invitationIds = new Set<string>();
  const envelopeIds = new Set<string>();
  const numericDocumentIds = new Set<number>();
  const numericTemplateIds = new Set<number>();
  const fieldIds = new Set<number>();
  const attachmentIds = new Set<string>();
  const webhookIds = new Set<string>();

  const isOrganisationRoute = openapiPath.startsWith('/organisation');
  const isTeamGroupRoute = openapiPath.startsWith('/team') && openapiPath.includes('/group');
  const isWebhookRoute = openapiPath.includes('/webhook');
  const isAttachmentRoute = openapiPath.includes('/attachment');
  const isTemplateFilterListRoute = TEMPLATE_FILTER_LIST_PATHS.has(openapiPath);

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

    // Multipart endpoints (e.g. POST /envelope/use, /envelope/item/create-many) arrive as
    // `{ payload: "<json string>", files: ... }` before Zod's zfd.json() runs.
    if (depth === 0 && typeof record.payload === 'string') {
      const trimmed = record.payload.trim();
      if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
        try {
          visit(JSON.parse(trimmed), depth + 1);
        } catch {
          // Malformed JSON will be rejected by downstream Zod validation.
        }
      }
    }

    // Handle POST /envelope/get-many `{ ids: { type: 'envelopeId' | 'documentId' | 'templateId', ids: [...] } }`.
    if (
      record.ids &&
      typeof record.ids === 'object' &&
      !Array.isArray(record.ids) &&
      typeof (record.ids as Record<string, unknown>).type === 'string' &&
      Array.isArray((record.ids as Record<string, unknown>).ids)
    ) {
      const typedIds = record.ids as { type: string; ids: unknown[] };
      if (typedIds.type === 'envelopeId') {
        addStringOrArray(envelopeIds, typedIds.ids);
      } else if (typedIds.type === 'documentId') {
        addTypedEnvelopeIdOrArray(envelopeIds, numericDocumentIds, typedIds.ids);
      } else if (typedIds.type === 'templateId') {
        addTypedEnvelopeIdOrArray(envelopeIds, numericTemplateIds, typedIds.ids);
      }
    }

    for (const [key, value] of Object.entries(record)) {
      // Never inspect arbitrary user-defined PDF AcroForm field maps as database IDs.
      if (key === 'formValues') {
        continue;
      }

      if (key === 'organisationGroupId' || (key === 'groupId' && isOrganisationRoute)) {
        addStringOrArray(organisationGroupIds, value);
      } else if (key === 'teamGroupId' || (key === 'groupId' && isTeamGroupRoute)) {
        addStringOrArray(teamGroupIds, value);
      } else if (
        key === 'organisationMemberId' ||
        key === 'organisationMemberIds' ||
        key === 'memberIds' ||
        key === 'memberId'
      ) {
        addStringOrArray(organisationMemberIds, value);
      } else if (key === 'invitationId' || key === 'invitationIds') {
        addStringOrArray(invitationIds, value);
      } else if (key === 'envelopeId' || key === 'envelopeIds') {
        addStringOrArray(envelopeIds, value);
      } else if (key === 'documentId' || key === 'documentIds') {
        addTypedEnvelopeIdOrArray(envelopeIds, numericDocumentIds, value);
      } else if ((key === 'templateId' || key === 'templateIds') && !isTemplateFilterListRoute) {
        addTypedEnvelopeIdOrArray(envelopeIds, numericTemplateIds, value);
      } else if (key === 'fieldId' || key === 'fieldIds') {
        addPositiveIntOrArray(fieldIds, value);
      } else if (key === 'attachmentId' || (isAttachmentRoute && depth === 0 && key === 'id')) {
        addStringOrArray(attachmentIds, value);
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
    invitationIds: Array.from(invitationIds),
    envelopeIds: Array.from(envelopeIds),
    numericDocumentIds: Array.from(numericDocumentIds),
    numericTemplateIds: Array.from(numericTemplateIds),
    fieldIds: Array.from(fieldIds),
    attachmentIds: Array.from(attachmentIds),
    webhookIds: Array.from(webhookIds),
  };
};
