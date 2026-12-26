import {
  clearSigningSessionDraft,
  enqueueOfflineFieldOp,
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

  const currentKey = `${envelopeId}:${recipientId}`;

  useEffect(() => {
    if (typeof window === 'undefined') {
      return;
    }

    const saved = loadSigningSessionDraft(window.sessionStorage, envelopeId, recipientId);

    if (saved) {
      if (saved.fullName || saved.email) {
        onRestoreIdentityRef.current?.({
          fullName: saved.fullName,
          email: saved.email,
        });
      }

      if (saved.pendingOfflineOps.length > 0) {
        setPendingOps(saved.pendingOfflineOps);
      }
    }

    setRestoredKey(currentKey);
  }, [currentKey, envelopeId, recipientId]);

  useEffect(() => {
    if (typeof window === 'undefined' || restoredKey !== currentKey) {
      return;
    }

    saveSigningSessionDraft(window.sessionStorage, {
      envelopeId,
      recipientId,
      fullName: fullName || undefined,
      email: email || undefined,
      directTemplateFields: [],
      pendingOfflineOps: pendingOps,
    });
  }, [currentKey, envelopeId, recipientId, fullName, email, pendingOps, restoredKey]);

  const flushPendingOps = useCallback(async () => {
    if (!onReplayOfflineOp || pendingOps.length === 0) {
      return;
    }

    const remaining: PendingOfflineFieldOp[] = [];

    for (const op of pendingOps) {
      try {
        await onReplayOfflineOp(op);
      } catch {
        remaining.push(op);
      }
    }

    setPendingOps(remaining);

    if (remaining.length === 0) {
      toast({
        title: t`Connection restored`,
        description: t`Your saved signing progress has been synced.`,
      });
    }
  }, [onReplayOfflineOp, pendingOps, t, toast]);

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
        description: t`Your signing progress is preserved locally and will sync when you reconnect.`,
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
    setPendingOps((prev) =>
      enqueueOfflineFieldOp(prev, {
        fieldId,
        value,
        queuedAtIso: new Date().toISOString(),
      }),
    );
  }, []);

  const clearDraft = useCallback(() => {
    if (typeof window === 'undefined') {
      return;
    }

    clearSigningSessionDraft(window.sessionStorage, envelopeId, recipientId);
    setPendingOps([]);
  }, [envelopeId, recipientId]);

  return {
    isOffline,
    pendingOfflineOpsCount: pendingOps.length,
    queueOfflineOp,
    clearDraft,
  };
};
