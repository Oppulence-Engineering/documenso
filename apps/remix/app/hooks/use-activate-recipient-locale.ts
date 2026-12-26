import { dynamicActivate, getTranslations, resolveSupportedLanguage } from '@documenso/lib/utils/i18n';
import { i18n } from '@lingui/core';
import { useEffect } from 'react';

/**
 * Activates the envelope/recipient locale on standalone signing routes (`/sign/:token`, `/d/:token`)
 * and updates `document.documentElement.lang` without altering PDF content bytes, restoring the
 * prior app locale when leaving the signing view.
 */
export const useActivateRecipientLocale = (language?: string | null) => {
  useEffect(() => {
    if (!language) {
      return;
    }

    let cancelled = false;
    const previousLocale = i18n.locale || 'en';
    const previousHtmlLang = typeof document !== 'undefined' ? document.documentElement.lang : '';
    const resolved = resolveSupportedLanguage(language);

    if (typeof document !== 'undefined') {
      document.documentElement.lang = resolved;
    }

    void getTranslations(resolved)
      .then((messages) => {
        if (!cancelled) {
          i18n.loadAndActivate({
            locale: resolved,
            messages,
          });
        }
      })
      .catch((err) => {
        console.error('Failed to activate recipient locale:', err);
      });

    return () => {
      cancelled = true;

      if (typeof document !== 'undefined' && previousHtmlLang) {
        document.documentElement.lang = previousHtmlLang;
      }

      if (previousLocale && previousLocale !== resolved) {
        void dynamicActivate(previousLocale).catch(() => null);
      }
    };
  }, [language]);
};
