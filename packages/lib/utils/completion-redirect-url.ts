/**
 * Validates that a post-completion redirect URL uses an explicit `http:` or `https:` scheme
 * (blocking `javascript:`, `data:`, and malformed URLs) and optionally appends a signed
 * `?handoff=` query parameter without clobbering existing query parameters.
 */
export const buildSafeCompletionRedirectUrl = (
  redirectUrl: string | null | undefined,
  handoffToken?: string | null,
): string | null => {
  if (!redirectUrl) {
    return null;
  }

  let parsed: URL;

  try {
    parsed = new URL(redirectUrl);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return null;
  }

  if (handoffToken) {
    parsed.searchParams.set('handoff', handoffToken);
  }

  return parsed.toString();
};
