import { resolvePostMessageTargetOrigin } from '@documenso/lib/utils/embed-origins';

/**
 * Posts an embedded signing lifecycle event to the parent window using a
 * verified concrete `targetOrigin` (never the wildcard `'*'`).
 */
export const postEmbedParentMessage = (payload: unknown, allowedOrigins?: readonly string[] | null): boolean => {
  if (typeof window === 'undefined' || !window.parent || window.parent === window) {
    return false;
  }

  const ancestorOrigins =
    window.location.ancestorOrigins && window.location.ancestorOrigins.length > 0
      ? Array.from(window.location.ancestorOrigins)
      : undefined;

  const targetOrigin = resolvePostMessageTargetOrigin({
    allowedOrigins,
    currentOrigin: window.location.origin,
    referrer: document.referrer,
    ancestorOrigins,
  });

  if (!targetOrigin) {
    return false;
  }

  window.parent.postMessage(payload, targetOrigin);
  return true;
};
