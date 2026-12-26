import { dynamicActivate, resolveSupportedLanguage } from '@documenso/lib/utils/i18n';
import { useEffect } from 'react';

/**
 * Activates the envelope/recipient locale on standalone signing routes (`/sign/:token`, `/d/:token`)
 * and updates `document.documentElement.lang` without altering PDF content bytes.
 */
export const useActivateRecipientLocale = (language?: string | null) => {
  useEffect(() => {
    if (!language) {
      return;
    }

    const resolved = resolveSupportedLanguage(language);

    if (typeof document !== 'undefined') {
      document.documentElement.lang = resolved;
    }

    void dynamicActivate(resolved).catch((err) => {
      console.error('Failed to activate recipient locale:', err);
    });
  }, [language]);
};
