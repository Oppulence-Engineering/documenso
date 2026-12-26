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
  const [isOffline, setIsOffline] = useState(typeof navigator !== 'undefined' ? !navigator.onLine : false);
  const [pendingOps, setPendingOps] = useState<PendingOfflineFieldOp[]>([]);
  const hasRestoredRef = useRef(false);

  useEffect(() => {
    if (typeof window === 'undefined' || hasRestoredRef.current) {
      return;
    }

    hasRestoredRef.current = true;
    const saved = loadSigningSessionDraft(window.sessionStorage, envelopeId, recipientId);

    if (!saved) {
      return;
    }

    if (saved.fullName || saved.email) {
      onRestoreIdentity?.({
        fullName: saved.fullName,
        email: saved.email,
      });
    }

    if (saved.pendingOfflineOps.length > 0) {
      setPendingOps(saved.pendingOfflineOps);
    }
  }, [envelopeId, recipientId, onRestoreIdentity]);

  useEffect(() => {
    if (typeof window === 'undefined') {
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
  }, [envelopeId, recipientId, fullName, email, pendingOps]);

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
