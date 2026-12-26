import type { ApiScope } from './resolve-api-token-scope';

export type ScopeViolation = { status: 403; message: string };

const ORGANISATION_ID_KEY = 'organisationId';
const ORGANISATION_REFERENCE_KEY = 'organisationReference';

/**
 * Input keys that strictly name a numeric team ID.
 */
export const TEAM_ID_KEYS = ['teamId', 'transferTeamId', 'excludeTeamId'] as const;

/**
 * Input key that accepts either a numeric team ID or a team URL slug.
 */
export const TEAM_REFERENCE_KEY = 'teamReference';

/**
 * Input keys that name a team. Exported so the tRPC guard can validate them
 * against the organisation for ORGANISATION tokens.
 */
export const TEAM_REFERENCE_KEYS = ['teamId', 'teamReference', 'transferTeamId', 'excludeTeamId'] as const;

const BATCH_GET_MANY_PATHS = new Set(['/document/get-many', '/template/get-many', '/envelope/get-many']);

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

const normalizeFormDataInput = (rawInput: unknown): unknown => {
  if (typeof FormData === 'undefined' || !(rawInput instanceof FormData)) {
    return rawInput;
  }

  const record: Record<string, unknown> = {};

  for (const [key, value] of rawInput.entries()) {
    const existing = record[key];
    if (existing === undefined) {
      record[key] = value;
    } else if (Array.isArray(existing)) {
      existing.push(value);
    } else {
      record[key] = [existing, value];
    }
  }

  return record;
};

const parseCoercedPositiveInt = (item: unknown): number | null => {
  if (typeof item === 'number') {
    return Number.isInteger(item) && item > 0 ? item : null;
  }

  if (typeof item === 'string') {
    const trimmed = item.trim();
    if (!trimmed) {
      return null;
    }

    const parsed = Number(trimmed);
    if (Number.isInteger(parsed) && parsed > 0) {
      return parsed;
    }
  }

  return null;
};

const readString = (input: Record<string, unknown>, key: string): string | null => {
  const value = input[key];

  if (typeof value === 'number') {
    return String(value);
  }

  if (typeof value === 'string') {
    const coercedInt = parseCoercedPositiveInt(value);
    return coercedInt !== null ? String(coercedInt) : value;
  }

  if (Array.isArray(value) && value.length === 1) {
    return readString({ [key]: value[0] }, key);
  }

  return null;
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

  const normalizedInput = normalizeFormDataInput(rawInput);

  if (typeof normalizedInput !== 'object' || normalizedInput === null || Array.isArray(normalizedInput)) {
    return null;
  }

  const input = normalizedInput as Record<string, unknown>;

  // `organisationId` is strictly a primary key and must NEVER match `organisationUrl`
  // (otherwise an org could rename its URL to another org's ID and bypass scope-guard).
  const organisationIdValue = readString(input, ORGANISATION_ID_KEY);
  if (organisationIdValue !== null && organisationIdValue !== scope.organisationId) {
    return { status: 403, message: 'Token is scoped to a different organisation' };
  }

  const organisationReferenceValue = readString(input, ORGANISATION_REFERENCE_KEY);
  if (
    organisationReferenceValue !== null &&
    organisationReferenceValue !== scope.organisationId &&
    organisationReferenceValue !== organisationUrl
  ) {
    return { status: 403, message: 'Token is scoped to a different organisation' };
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
 * Separates strict numeric team ID keys (`teamId`, `transferTeamId`, `excludeTeamId`)
 * from `teamReference` (which accepts ID or URL) so a decoy team whose URL equals another
 * org's numeric team ID can never satisfy a numeric `teamId` check.
 */
export const readTypedTeamReferences = (rawInput: unknown): { teamIds: string[]; teamReferences: string[] } => {
  const normalizedInput = normalizeFormDataInput(rawInput);

  if (typeof normalizedInput !== 'object' || normalizedInput === null || Array.isArray(normalizedInput)) {
    return { teamIds: [], teamReferences: [] };
  }

  const input = normalizedInput as Record<string, unknown>;

  const teamIds = TEAM_ID_KEYS.map((key) => readString(input, key)).filter((value): value is string => value !== null);
  const reference = readString(input, TEAM_REFERENCE_KEY);

  return {
    teamIds,
    teamReferences: reference !== null ? [reference] : [],
  };
};

/**
 * Every team reference present in the input, for the tRPC guard to validate.
 */
export const readTeamReferences = (rawInput: unknown): string[] => {
  const normalizedInput = normalizeFormDataInput(rawInput);

  if (typeof normalizedInput !== 'object' || normalizedInput === null || Array.isArray(normalizedInput)) {
    return [];
  }

  const input = normalizedInput as Record<string, unknown>;

  return TEAM_REFERENCE_KEYS.map((key) => readString(input, key)).filter((value): value is string => value !== null);
};

const addStringOrArray = (target: Set<string>, value: unknown) => {
  if (typeof value === 'string' && value.length > 0) {
    target.add(value);
    return;
  }

  if (Array.isArray(value)) {
    for (const item of value) {
      addStringOrArray(target, item);
    }
  }
};

const addPositiveIntOrArray = (target: Set<number>, value: unknown) => {
  if (Array.isArray(value)) {
    for (const item of value) {
      addPositiveIntOrArray(target, item);
    }
    return;
  }

  const parsed = parseCoercedPositiveInt(value);
  if (parsed !== null) {
    target.add(parsed);
  }
};

const addTypedEnvelopeIdOrArray = (stringTarget: Set<string>, numericTarget: Set<number>, value: unknown) => {
  if (Array.isArray(value)) {
    for (const item of value) {
      addTypedEnvelopeIdOrArray(stringTarget, numericTarget, item);
    }
    return;
  }

  const parsed = parseCoercedPositiveInt(value);
  if (parsed !== null) {
    numericTarget.add(parsed);
    return;
  }

  if (typeof value === 'string' && value.length > 0) {
    stringTarget.add(value);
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
  const isWebhookRoute = openapiPath.includes('/webhook') || openapiPath.includes('/siem-subscription');
  const isAttachmentRoute = openapiPath.includes('/attachment');
  const isTemplateFilterListRoute = TEMPLATE_FILTER_LIST_PATHS.has(openapiPath);
  const isBatchGetManyRoute = BATCH_GET_MANY_PATHS.has(openapiPath);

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

    const normalizedNode = normalizeFormDataInput(node);

    if (typeof normalizedNode !== 'object' || normalizedNode === null) {
      return;
    }

    const record = normalizedNode as Record<string, unknown>;

    // Multipart endpoints (e.g. POST /envelope/use, /envelope/item/create-many) arrive as
    // `{ payload: "<json string>", files: ... }` or native `FormData` before Zod's zfd.json() runs.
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

    for (const [key, value] of Object.entries(record)) {
      // Never inspect arbitrary user-defined PDF AcroForm field maps or opaque envelope metadata as database IDs.
      if (key === 'formValues' || key === 'metadata') {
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
      } else if (
        key === 'envelopeId' ||
        key === 'envelopeIds' ||
        key === 'supersededByEnvelopeId' ||
        key === 'targetEnvelopeId'
      ) {
        addStringOrArray(envelopeIds, value);
      } else if (key === 'documentId' || (key === 'documentIds' && !isBatchGetManyRoute)) {
        addTypedEnvelopeIdOrArray(envelopeIds, numericDocumentIds, value);
      } else if (
        (key === 'templateId' || (key === 'templateIds' && !isBatchGetManyRoute)) &&
        !isTemplateFilterListRoute
      ) {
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
