import { z } from 'zod';

const DRAFT_STORAGE_PREFIX = 'documenso_signing_draft_v1';
export const SIGNING_DRAFT_TTL_MS = 24 * 60 * 60 * 1000;

export const ZSigningDraftFieldSchema = z.object({
  fieldId: z.number().int(),
  inserted: z.boolean(),
  customText: z.string(),
  signatureImageAsBase64: z.string().nullable().optional(),
  typedSignature: z.string().nullable().optional(),
});

export const ZPendingOfflineFieldOpSchema = z.object({
  fieldId: z.number().int(),
  value: z.unknown(),
  queuedAtIso: z.string(),
});

export const ZSigningSessionDraftSchema = z.object({
  version: z.literal(1),
  envelopeId: z.string(),
  recipientId: z.number().int(),
  fullName: z.string().optional(),
  email: z.string().optional(),
  directTemplateFields: z.array(ZSigningDraftFieldSchema).default([]),
  pendingOfflineOps: z.array(ZPendingOfflineFieldOpSchema).default([]),
  updatedAtIso: z.string(),
});

export type SigningSessionDraft = z.infer<typeof ZSigningSessionDraftSchema>;
export type PendingOfflineFieldOp = z.infer<typeof ZPendingOfflineFieldOpSchema>;

export type StorageLike = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>;

/**
 * Safely returns `window.sessionStorage`, catching `SecurityError` in sandboxed
 * or third-party-storage-blocked cross-origin iframes.
 */
export const getSafeSessionStorage = (): StorageLike | null => {
  if (typeof window === 'undefined') {
    return null;
  }

  try {
    return window.sessionStorage;
  } catch {
    return null;
  }
};

/**
 * Builds a deterministic storage key scoped to `(envelopeId, recipientId)`.
 * Never includes signing tokens, OTPs, or credentials in storage keys or values.
 */
export const buildSigningDraftStorageKey = (envelopeId: string, recipientId: number): string => {
  return `${DRAFT_STORAGE_PREFIX}:${envelopeId}:${recipientId}`;
};

export const loadSigningSessionDraft = (
  storage: StorageLike | null | undefined,
  envelopeId: string,
  recipientId: number,
  nowMs: number = Date.now(),
): SigningSessionDraft | null => {
  if (!storage) {
    return null;
  }

  const key = buildSigningDraftStorageKey(envelopeId, recipientId);
  let raw: string | null = null;

  try {
    raw = storage.getItem(key);
  } catch {
    return null;
  }

  if (!raw) {
    return null;
  }

  let parsedJson: unknown;

  try {
    parsedJson = JSON.parse(raw);
  } catch {
    return null;
  }

  const parsed = ZSigningSessionDraftSchema.safeParse(parsedJson);

  if (!parsed.success) {
    return null;
  }

  const updatedAtMs = Date.parse(parsed.data.updatedAtIso);

  if (!Number.isFinite(updatedAtMs) || nowMs - updatedAtMs > SIGNING_DRAFT_TTL_MS) {
    try {
      storage.removeItem(key);
    } catch {
      // Ignore storage cleanup errors in restricted browsing modes.
    }
    return null;
  }

  return parsed.data;
};

export const saveSigningSessionDraft = (
  storage: StorageLike | null | undefined,
  draft: Omit<SigningSessionDraft, 'version' | 'updatedAtIso'>,
  nowMs: number = Date.now(),
): void => {
  if (!storage) {
    return;
  }

  const key = buildSigningDraftStorageKey(draft.envelopeId, draft.recipientId);
  const payload: SigningSessionDraft = {
    version: 1,
    envelopeId: draft.envelopeId,
    recipientId: draft.recipientId,
    fullName: draft.fullName,
    email: draft.email,
    directTemplateFields: draft.directTemplateFields,
    pendingOfflineOps: draft.pendingOfflineOps,
    updatedAtIso: new Date(nowMs).toISOString(),
  };

  try {
    storage.setItem(key, JSON.stringify(payload));
  } catch {
    // Ignore QuotaExceededError / private-mode storage restrictions without blocking signing.
  }
};

export const clearSigningSessionDraft = (
  storage: StorageLike | null | undefined,
  envelopeId: string,
  recipientId: number,
): void => {
  if (!storage) {
    return;
  }

  try {
    storage.removeItem(buildSigningDraftStorageKey(envelopeId, recipientId));
  } catch {
    // Ignore storage cleanup errors.
  }
};

/**
 * Upserts a queued offline field mutation so repeated edits to the same field
 * coalesce into the latest value before replaying upon reconnect.
 */
export const enqueueOfflineFieldOp = (
  existing: PendingOfflineFieldOp[],
  next: PendingOfflineFieldOp,
): PendingOfflineFieldOp[] => {
  const filtered = existing.filter((op) => op.fieldId !== next.fieldId);

  return [...filtered, next];
};
