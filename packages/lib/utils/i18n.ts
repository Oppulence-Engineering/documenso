import type { I18n, MessageDescriptor } from '@lingui/core';
import { i18n } from '@lingui/core';
import type { MacroMessageDescriptor } from '@lingui/core/macro';

import type { I18nLocaleData } from '../constants/i18n';
import { APP_I18N_OPTIONS } from '../constants/i18n';
import { env } from './env';
import {
  resolveLanguageFromAcceptHeader,
  resolveSupportedLanguage,
  resolveSupportedLanguageOrNull,
} from './locale-resolver';

export { resolveSupportedLanguage, resolveSupportedLanguageOrNull };

export async function getTranslations(locale: string) {
  const resolvedLocale = resolveSupportedLanguage(locale);
  const extension = env('NODE_ENV') === 'development' ? 'po' : 'mjs';

  const { messages } = await import(`../translations/${resolvedLocale}/web.${extension}`);

  return messages;
}

export async function dynamicActivate(locale: string) {
  const resolvedLocale = resolveSupportedLanguage(locale);
  const messages = await getTranslations(resolvedLocale);

  i18n.loadAndActivate({
    locale: resolvedLocale,
    messages,
  });
}

type ExtractLocaleDataOptions = {
  headers: Headers;
};

/**
 * Extract the supported language from the Accept-Language header.
 *
 * Will return the default fallback language if not found.
 */
export const extractLocaleData = ({ headers }: ExtractLocaleDataOptions): I18nLocaleData => {
  const acceptLanguage = headers.get('accept-language');
  const headerLocales = (acceptLanguage ?? '').split(',');
  const resolved = resolveLanguageFromAcceptHeader(acceptLanguage);

  return {
    lang: resolved || APP_I18N_OPTIONS.sourceLang,
    locales: headerLocales,
  };
};

export const parseMessageDescriptor = (_: I18n['_'], value: string | MessageDescriptor) => {
  return typeof value === 'string' ? value : _(value);
};

export const parseMessageDescriptorMacro = (
  t: (descriptor: MacroMessageDescriptor) => string,
  value: string | MessageDescriptor,
) => {
  return typeof value === 'string' ? value : t(value);
};
