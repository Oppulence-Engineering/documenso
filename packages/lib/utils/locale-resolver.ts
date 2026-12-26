export const SUPPORTED_LOCALE_CODES = ['de', 'en', 'fr', 'es', 'it', 'nl', 'pl', 'pt-BR', 'ja', 'ko', 'zh'] as const;

export type ResolvedLanguageCode = (typeof SUPPORTED_LOCALE_CODES)[number];

const DEFAULT_LOCALE_CODE: ResolvedLanguageCode = 'en';

const LANGUAGE_ALIASES: Record<string, ResolvedLanguageCode> = {
  pt: 'pt-BR',
  'pt-pt': 'pt-BR',
  'pt-br': 'pt-BR',
};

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

  if (lower in LANGUAGE_ALIASES) {
    return LANGUAGE_ALIASES[lower];
  }

  const exactMatch = SUPPORTED_LOCALE_CODES.find((lang): lang is ResolvedLanguageCode => lang.toLowerCase() === lower);

  if (exactMatch) {
    return exactMatch;
  }

  const [baseLang] = lower.split('-');

  if (baseLang in LANGUAGE_ALIASES) {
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

/**
 * Extracts the highest-priority supported language from an HTTP `Accept-Language` header.
 */
export const resolveLanguageFromAcceptHeader = (
  acceptLanguageHeader: string | null | undefined,
): ResolvedLanguageCode => {
  const headerLocales = (acceptLanguageHeader ?? '').split(',');

  for (const locale of headerLocales) {
    const resolved = resolveSupportedLanguageOrNull(locale);
    if (resolved) {
      return resolved;
    }
  }

  return DEFAULT_LOCALE_CODE;
};
