import type { I18n, Messages } from '@lingui/core';
import { setupI18n } from '@lingui/core';

import { APP_I18N_OPTIONS, SUPPORTED_LANGUAGE_CODES } from '../../constants/i18n';
import { env } from '../../utils/env';
import { resolveSupportedLanguage } from '../../utils/i18n';
import { remember } from '../../utils/remember';

type SupportedLanguages = (typeof SUPPORTED_LANGUAGE_CODES)[number];

export async function loadCatalog(lang: SupportedLanguages): Promise<{
  [k: string]: Messages;
}> {
  const extension = env('NODE_ENV') === 'development' ? 'po' : 'mjs';

  const { messages } = await import(`../../translations/${lang}/web.${extension}`);

  return {
    [lang]: messages,
  };
}

// Load catalogs lazily on first i18n lookup so non-UI scripts (e.g. OpenAPI verification)
// can import server modules before Lingui `.mjs` catalogs are compiled.
const allMessages = async () => {
  const loadedCatalogs = await Promise.all(SUPPORTED_LANGUAGE_CODES.map(loadCatalog));

  return loadedCatalogs.reduce((acc, oneCatalog) => {
    return {
      ...acc,
      ...oneCatalog,
    };
  }, {});
};

type AllI18nInstances = { [K in SupportedLanguages]: I18n };

const getAllI18nInstances = () => {
  return remember('i18n.allI18nInstances', async () => {
    const loadedMessages = await allMessages();

    // eslint-disable-next-line @typescript-eslint/consistent-type-assertions
    return SUPPORTED_LANGUAGE_CODES.reduce((acc, lang) => {
      const messages = loadedMessages[lang] ?? {};

      const i18n = setupI18n({
        locale: lang,
        messages: { [lang]: messages },
      });

      return { ...acc, [lang]: i18n };
    }, {}) as AllI18nInstances;
  });
};

// eslint-disable-next-line @typescript-eslint/ban-types
export const getI18nInstance = async (lang?: SupportedLanguages | (string & {})) => {
  const instances = await getAllI18nInstances();
  const resolved = resolveSupportedLanguage(lang);

  return instances[resolved] ?? instances[APP_I18N_OPTIONS.sourceLang];
};
