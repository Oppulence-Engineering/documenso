import {
  clearSigningSessionDraft,
  enqueueOfflineFieldOp,
  getSafeSessionStorage,
  loadSigningSessionDraft,
  type PendingOfflineFieldOp,
  saveSigningSessionDraft,
} from '@documenso/lib/utils/signing-session-draft';
import { useToast } from '@documenso/ui/primitives/use-toast';
import { useLingui } from '@lingui/react/macro';
import { useCallback, useEffect, useRef, useState } from 'react';

type UseSigningDraftAutosaveOptions = {
  envelopeId: string;
  recipientId: number;
  fullName: string;
  email: string;
  onRestoreIdentity?: (restored: { fullName?: string; email?: string }) => void;
  onReplayOfflineOp?: (op: PendingOfflineFieldOp) => Promise<void>;
};

/**
 * Persists non-sensitive signing progress in `sessionStorage` and provides
 * offline/reconnect toast recovery + queued mutation replay for flaky mobile networks.
 */
export const useSigningDraftAutosave = ({
  envelopeId,
  recipientId,
  fullName,
  email,
  onRestoreIdentity,
  onReplayOfflineOp,
}: UseSigningDraftAutosaveOptions) => {
  const { t } = useLingui();
  const { toast } = useToast();
  // Always initialize false so SSR (where Node 22 globalThis.navigator.onLine is undefined)
  // matches the initial client hydration render.
  const [isOffline, setIsOffline] = useState(false);
  const [pendingOps, setPendingOps] = useState<PendingOfflineFieldOp[]>([]);
  const [restoredKey, setRestoredKey] = useState<string | null>(null);
  const onRestoreIdentityRef = useRef(onRestoreIdentity);
  onRestoreIdentityRef.current = onRestoreIdentity;
  const onReplayOfflineOpRef = useRef(onReplayOfflineOp);
  onReplayOfflineOpRef.current = onReplayOfflineOp;
  const pendingOpsRef = useRef(pendingOps);
  pendingOpsRef.current = pendingOps;
  const flushEpochRef = useRef(0);
  const activeFlushEpochRef = useRef<number | null>(null);
  const isClearedRef = useRef(false);

  const currentKey = `${envelopeId}:${recipientId}`;
  const currentKeyRef = useRef(currentKey);
  currentKeyRef.current = currentKey;

  useEffect(() => {
    return () => {
      flushEpochRef.current += 1;
    };
  }, []);

  useEffect(() => {
    flushEpochRef.current += 1;
    isClearedRef.current = false;
    const storage = getSafeSessionStorage();

    if (!storage) {
      setPendingOps([]);
      setRestoredKey(currentKey);
      return;
    }

    const saved = loadSigningSessionDraft(storage, envelopeId, recipientId);

    if (saved) {
      if (saved.fullName || saved.email) {
        onRestoreIdentityRef.current?.({
          fullName: saved.fullName,
          email: saved.email,
        });
      }
    }

    setPendingOps(saved?.pendingOfflineOps ?? []);
    setRestoredKey(currentKey);
  }, [currentKey, envelopeId, recipientId]);

  useEffect(() => {
    if (restoredKey !== currentKey || isClearedRef.current) {
      return;
    }

    const storage = getSafeSessionStorage();
    if (!storage) {
      return;
    }

    saveSigningSessionDraft(storage, {
      envelopeId,
      recipientId,
      fullName: fullName || undefined,
      email: email || undefined,
      directTemplateFields: [],
      pendingOfflineOps: pendingOps,
    });
  }, [currentKey, envelopeId, recipientId, fullName, email, pendingOps, restoredKey]);

  const flushPendingOps = useCallback(async () => {
    const replay = onReplayOfflineOpRef.current;
    const myEpoch = flushEpochRef.current;

    if (!replay || activeFlushEpochRef.current === myEpoch || pendingOpsRef.current.length === 0) {
      return;
    }

    const flushKey = currentKeyRef.current;
    activeFlushEpochRef.current = myEpoch;

    try {
      const snapshot = [...pendingOpsRef.current];
      const succeededKeys = new Set<string>();

      for (const op of snapshot) {
        if (flushEpochRef.current !== myEpoch || currentKeyRef.current !== flushKey || isClearedRef.current) {
          return;
        }

        try {
          await replay(op);
          succeededKeys.add(`${op.fieldId}:${op.queuedAtIso}`);
        } catch {
          // Keep failed op queued for the next reconnect attempt.
        }
      }

      if (flushEpochRef.current !== myEpoch || currentKeyRef.current !== flushKey || isClearedRef.current) {
        return;
      }

      if (succeededKeys.size > 0) {
        setPendingOps((prev) => prev.filter((op) => !succeededKeys.has(`${op.fieldId}:${op.queuedAtIso}`)));
      }

      if (succeededKeys.size === snapshot.length) {
        toast({
          title: t`Connection restored`,
          description: t`Your saved signing progress has been synced.`,
        });
      }
    } finally {
      if (activeFlushEpochRef.current === myEpoch) {
        activeFlushEpochRef.current = null;
      }
    }
  }, [t, toast]);

  useEffect(() => {
    if (restoredKey === currentKey && pendingOps.length > 0 && typeof navigator !== 'undefined' && navigator.onLine) {
      void flushPendingOps();
    }
  }, [currentKey, flushPendingOps, pendingOps.length, restoredKey]);

  useEffect(() => {
    if (typeof window === 'undefined') {
      return;
    }

    if (typeof navigator !== 'undefined' && navigator.onLine === false) {
      setIsOffline(true);
    }

    const handleOffline = () => {
      setIsOffline(true);
      toast({
        title: t`You are offline`,
        description: t`Draft identity details are preserved locally. Reconnect to save fields and complete signing.`,
      });
    };

    const handleOnline = () => {
      setIsOffline(false);
      void flushPendingOps();
    };

    window.addEventListener('offline', handleOffline);
    window.addEventListener('online', handleOnline);

    return () => {
      window.removeEventListener('offline', handleOffline);
      window.removeEventListener('online', handleOnline);
    };
  }, [flushPendingOps, t, toast]);

  const queueOfflineOp = useCallback((fieldId: number, value: unknown) => {
    isClearedRef.current = false;
    setPendingOps((prev) =>
      enqueueOfflineFieldOp(prev, {
        fieldId,
        value,
        queuedAtIso: new Date().toISOString(),
      }),
    );
  }, []);

  const clearDraft = useCallback(() => {
    flushEpochRef.current += 1;
    isClearedRef.current = true;
    clearSigningSessionDraft(getSafeSessionStorage(), envelopeId, recipientId);
    setPendingOps([]);
  }, [envelopeId, recipientId]);

  return {
    isOffline,
    pendingOfflineOpsCount: pendingOps.length,
    queueOfflineOp,
    clearDraft,
  };
};
