import { dynamicActivate, getTranslations, resolveSupportedLanguage } from '@documenso/lib/utils/i18n';
import { i18n } from '@lingui/core';
import { useEffect } from 'react';

let localeActivationSeq = 0;
let baselineLocale: string | null = null;
let baselineHtmlLang: string | null = null;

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

    const mountSeq = ++localeActivationSeq;
    let didActivate = false;

    if (baselineLocale === null) {
      baselineLocale = i18n.locale || 'en';
    }

    if (baselineHtmlLang === null && typeof document !== 'undefined') {
      baselineHtmlLang = document.documentElement.lang || '';
    }

    const resolved = resolveSupportedLanguage(language);

    if (typeof document !== 'undefined') {
      document.documentElement.lang = resolved;
    }

    void getTranslations(resolved)
      .then((messages) => {
        if (mountSeq !== localeActivationSeq) {
          return;
        }

        didActivate = true;
        i18n.loadAndActivate({
          locale: resolved,
          messages,
        });
      })
      .catch((err) => {
        console.error('Failed to activate recipient locale:', err);
      });

    return () => {
      const cleanupSeq = ++localeActivationSeq;
      const restoreLocale = baselineLocale;
      const restoreHtmlLang = baselineHtmlLang;

      if (typeof document !== 'undefined' && restoreHtmlLang) {
        document.documentElement.lang = restoreHtmlLang;
      }

      if (!didActivate && i18n.locale === restoreLocale) {
        if (cleanupSeq === localeActivationSeq) {
          baselineLocale = null;
          baselineHtmlLang = null;
        }
        return;
      }

      if (restoreLocale && restoreLocale !== resolved) {
        void getTranslations(restoreLocale)
          .then((messages) => {
            if (cleanupSeq !== localeActivationSeq) {
              return;
            }

            i18n.loadAndActivate({
              locale: restoreLocale,
              messages,
            });
            baselineLocale = null;
            baselineHtmlLang = null;
          })
          .catch(() => {
            if (cleanupSeq === localeActivationSeq) {
              void dynamicActivate(restoreLocale).catch(() => null);
              baselineLocale = null;
              baselineHtmlLang = null;
            }
          });
      } else if (cleanupSeq === localeActivationSeq) {
        baselineLocale = null;
        baselineHtmlLang = null;
      }
    };
  }, [language]);
};
