import { z } from 'zod';

const MAX_EMBED_ALLOWED_ORIGINS = 50;

const isLocalhostHost = (hostname: string): boolean => {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]';
};

/**
 * Validates and normalizes an allowed parent embed origin.
 *
 * Requires strict `https://` origin format with no path, query, fragment,
 * credentials, wildcards, or CSP control characters. `http://localhost:*`
 * and `http://127.0.0.1:*` are allowed only outside production.
 */
export const normalizeEmbedOrigin = (rawOrigin: string, options: { allowLocalhost?: boolean } = {}): string | null => {
  const allowLocalhost = options.allowLocalhost ?? process.env.NODE_ENV !== 'production';
  const trimmed = rawOrigin.trim();

  if (!trimmed || /[\s;,'"*]/.test(trimmed)) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }

  if (parsed.username || parsed.password) {
    return null;
  }

  if (parsed.pathname !== '/' || parsed.search !== '' || parsed.hash !== '') {
    return null;
  }

  if (parsed.protocol === 'https:') {
    return parsed.origin;
  }

  if (parsed.protocol === 'http:' && allowLocalhost && isLocalhostHost(parsed.hostname)) {
    return parsed.origin;
  }

  return null;
};

export const normalizeEmbedOrigins = (
  origins: readonly string[],
  options: { allowLocalhost?: boolean } = {},
): string[] => {
  const normalized = new Set<string>();

  for (const origin of origins) {
    const valid = normalizeEmbedOrigin(origin, options);
    if (valid) {
      normalized.add(valid);
    }
  }

  return Array.from(normalized);
};

export const ZEmbedAllowedOriginsSchema = z
  .array(z.string().min(1).max(255))
  .max(MAX_EMBED_ALLOWED_ORIGINS)
  .superRefine((origins, ctx) => {
    for (let index = 0; index < origins.length; index += 1) {
      if (!normalizeEmbedOrigin(origins[index])) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: [index],
          message:
            'Each embed origin must be a valid https:// origin (http://localhost:* is allowed only in non-production)',
        });
      }
    }
  })
  .transform((origins) => normalizeEmbedOrigins(origins));

export type BuildFrameAncestorsOptions = {
  allowedOrigins?: readonly string[] | null;
  /**
   * Optional parent origin extracted from the request's `Referer` or `Origin` header.
   * When an organisation configures an allowlist and a request comes from a non-matching
   * external origin, fail closed to `frame-ancestors 'none'`.
   */
  requestParentOrigin?: string | null;
  selfOrigin?: string | null;
  allowLocalhost?: boolean;
};

export const buildEmbedFrameAncestorsDirective = ({
  allowedOrigins,
  requestParentOrigin,
  selfOrigin,
  allowLocalhost,
}: BuildFrameAncestorsOptions): string => {
  if (!allowedOrigins || allowedOrigins.length === 0) {
    return 'frame-ancestors *';
  }

  const validOrigins = normalizeEmbedOrigins(allowedOrigins, { allowLocalhost });

  if (validOrigins.length === 0) {
    return `frame-ancestors 'none'`;
  }

  if (requestParentOrigin) {
    const isSelf = Boolean(selfOrigin && requestParentOrigin === selfOrigin);
    if (!isSelf && !validOrigins.includes(requestParentOrigin)) {
      return `frame-ancestors 'none'`;
    }
  }

  return `frame-ancestors 'self' ${validOrigins.join(' ')}`;
};

export type ResolvePostMessageTargetOriginOptions = {
  allowedOrigins?: readonly string[] | null;
  currentOrigin: string;
  referrer?: string;
  ancestorOrigins?: readonly string[];
  allowLocalhost?: boolean;
};

const extractOrigin = (rawUrl?: string): string | null => {
  if (!rawUrl) {
    return null;
  }

  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.origin;
    }
    return null;
  } catch {
    return null;
  }
};

/**
 * Resolves a concrete `targetOrigin` for `window.parent.postMessage`.
 * Never returns the wildcard `'*'`. Returns `null` (fail-closed) when no
 * verified origin matches the organisation allowlist.
 */
export const resolvePostMessageTargetOrigin = ({
  allowedOrigins,
  currentOrigin,
  referrer,
  ancestorOrigins,
  allowLocalhost,
}: ResolvePostMessageTargetOriginOptions): string | null => {
  const hasConfiguredAllowlist = Boolean(allowedOrigins && allowedOrigins.length > 0);
  const validAllowlist = hasConfiguredAllowlist ? normalizeEmbedOrigins(allowedOrigins ?? [], { allowLocalhost }) : [];

  const candidateParentOrigin = extractOrigin(ancestorOrigins?.[0]) ?? extractOrigin(referrer);

  if (hasConfiguredAllowlist) {
    if (validAllowlist.length === 0) {
      // Organisation configured an allowlist, but no entry is valid in this environment: fail closed.
      return null;
    }

    if (candidateParentOrigin) {
      if (candidateParentOrigin === currentOrigin || validAllowlist.includes(candidateParentOrigin)) {
        return candidateParentOrigin;
      }
      return null;
    }

    // If Referrer-Policy hid document.referrer and exactly one origin is configured, target it safely.
    if (validAllowlist.length === 1) {
      return validAllowlist[0];
    }

    return null;
  }

  // No organisation allowlist configured: target the verified parent origin or same-origin, never '*'.
  return candidateParentOrigin ?? currentOrigin;
};
