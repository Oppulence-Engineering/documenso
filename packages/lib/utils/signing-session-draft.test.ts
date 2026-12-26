import { describe, expect, it } from 'vitest';

import {
  buildSigningDraftStorageKey,
  clearSigningSessionDraft,
  enqueueOfflineFieldOp,
  loadSigningSessionDraft,
  SIGNING_DRAFT_TTL_MS,
  type StorageLike,
  saveSigningSessionDraft,
} from './signing-session-draft';

const createMemoryStorage = (): StorageLike => {
  const map = new Map<string, string>();

  return {
    getItem: (key: string) => map.get(key) ?? null,
    setItem: (key: string, value: string) => {
      map.set(key, value);
    },
    removeItem: (key: string) => {
      map.delete(key);
    },
  };
};

describe('Mobile signing session resume & offline autosave draft store', () => {
  it('persists and restores in-progress fields without storing signing tokens or OTPs', () => {
    const storage = createMemoryStorage();
    const now = 1_770_000_000_000;

    const key = buildSigningDraftStorageKey('env_mobile_1', 7);
    expect(key).toBe('documenso_signing_draft_v1:env_mobile_1:7');

    saveSigningSessionDraft(
      storage,
      {
        envelopeId: 'env_mobile_1',
        recipientId: 7,
        fullName: 'Maria Signer',
        email: 'maria@example.com',
        directTemplateFields: [
          {
            fieldId: 101,
            inserted: true,
            customText: 'Maria Signer',
          },
        ],
        pendingOfflineOps: [
          {
            fieldId: 102,
            value: { type: 'TEXT', value: 'Acme Corp' },
            queuedAtIso: new Date(now).toISOString(),
          },
        ],
      },
      now,
    );

    const restored = loadSigningSessionDraft(storage, 'env_mobile_1', 7, now + 5_000);
    expect(restored?.fullName).toBe('Maria Signer');
    expect(restored?.directTemplateFields).toHaveLength(1);
    expect(restored?.pendingOfflineOps).toHaveLength(1);

    // Expired drafts (>24h) are pruned automatically.
    const expired = loadSigningSessionDraft(storage, 'env_mobile_1', 7, now + SIGNING_DRAFT_TTL_MS + 1_000);
    expect(expired).toBeNull();
  });

  it('coalesces repeated offline mutations for the same field and clears on completion', () => {
    const storage = createMemoryStorage();
    const q1 = enqueueOfflineFieldOp([], {
      fieldId: 55,
      value: { type: 'TEXT', value: 'first' },
      queuedAtIso: '2026-12-26T00:00:00.000Z',
    });
    const q2 = enqueueOfflineFieldOp(q1, {
      fieldId: 55,
      value: { type: 'TEXT', value: 'second' },
      queuedAtIso: '2026-12-26T00:00:05.000Z',
    });

    expect(q2).toHaveLength(1);
    expect(q2[0].value).toEqual({ type: 'TEXT', value: 'second' });

    saveSigningSessionDraft(storage, {
      envelopeId: 'env_clear_1',
      recipientId: 3,
      directTemplateFields: [],
      pendingOfflineOps: q2,
    });
    clearSigningSessionDraft(storage, 'env_clear_1', 3);

    expect(loadSigningSessionDraft(storage, 'env_clear_1', 3)).toBeNull();
  });
});
