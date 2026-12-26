export const SUPPORTED_LOCALE_CODES = ['de', 'en', 'fr', 'es', 'it', 'nl', 'pl', 'pt-BR', 'ja', 'ko', 'zh'] as const;

export type ResolvedLanguageCode = (typeof SUPPORTED_LOCALE_CODES)[number];

const DEFAULT_LOCALE_CODE: ResolvedLanguageCode = 'en';

const LANGUAGE_ALIASES: Record<string, ResolvedLanguageCode> = Object.assign(Object.create(null), {
  pt: 'pt-BR',
  'pt-pt': 'pt-BR',
  'pt-br': 'pt-BR',
});

/**
 * Resolves a BCP-47 locale or short language tag (e.g. `"es"`, `"es-MX"`, `"pt"`, `"pt-BR"`,
 * `"pt;q=0.9"`) to a supported Documenso catalog code, or `null` if unsupported.
 */
export const resolveSupportedLanguageOrNull = (rawLocale?: string | null): ResolvedLanguageCode | null => {
  if (!rawLocale) {
    return null;
  }

  const cleaned = rawLocale.split(';')[0]?.trim().replace(/_/g, '-');

  if (!cleaned) {
    return null;
  }

  const lower = cleaned.toLowerCase();

  if (Object.hasOwn(LANGUAGE_ALIASES, lower)) {
    return LANGUAGE_ALIASES[lower];
  }

  const exactMatch = SUPPORTED_LOCALE_CODES.find((lang): lang is ResolvedLanguageCode => lang.toLowerCase() === lower);

  if (exactMatch) {
    return exactMatch;
  }

  const [baseLang] = lower.split('-');

  if (Object.hasOwn(LANGUAGE_ALIASES, baseLang)) {
    return LANGUAGE_ALIASES[baseLang];
  }

  const baseMatch = SUPPORTED_LOCALE_CODES.find(
    (lang): lang is ResolvedLanguageCode => lang.toLowerCase() === baseLang,
  );

  return baseMatch ?? null;
};

/**
 * Resolves a locale string to a supported catalog code, falling back to `"en"`.
 */
export const resolveSupportedLanguage = (rawLocale?: string | null): ResolvedLanguageCode => {
  return resolveSupportedLanguageOrNull(rawLocale) ?? DEFAULT_LOCALE_CODE;
};

const parseAcceptLanguageQuality = (entry: string): number => {
  const parts = entry.split(';').slice(1);

  for (const part of parts) {
    const match = /^\s*q\s*=\s*([0-9]+(?:\.[0-9]+)?)\s*$/i.exec(part);
    if (match) {
      const q = Number(match[1]);
      return Number.isFinite(q) ? q : 0;
    }
  }

  return 1;
};

/**
 * Extracts the highest-priority supported language from an HTTP `Accept-Language` header,
 * honoring RFC 9110 `q`-weights and ignoring `q=0` entries.
 */
export const resolveLanguageFromAcceptHeader = (
  acceptLanguageHeader: string | null | undefined,
): ResolvedLanguageCode => {
  const weighted = (acceptLanguageHeader ?? '')
    .split(',')
    .map((entry, index) => ({
      entry: entry.trim(),
      q: parseAcceptLanguageQuality(entry),
      index,
    }))
    .filter((item) => item.entry.length > 0 && item.q > 0)
    .sort((a, b) => (b.q !== a.q ? b.q - a.q : a.index - b.index));

  for (const item of weighted) {
    const resolved = resolveSupportedLanguageOrNull(item.entry);
    if (resolved) {
      return resolved;
    }
  }

  return DEFAULT_LOCALE_CODE;
};
