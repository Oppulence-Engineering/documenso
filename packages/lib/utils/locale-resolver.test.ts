import { describe, expect, it } from 'vitest';

import {
  resolveLanguageFromAcceptHeader,
  resolveSupportedLanguage,
  resolveSupportedLanguageOrNull,
} from './locale-resolver';

describe('Recipient locale resolution and pt -> pt-BR aliasing', () => {
  it('maps pt, pt-PT, pt-BR, and pt_BR cleanly to pt-BR', () => {
    expect(resolveSupportedLanguage('pt')).toBe('pt-BR');
    expect(resolveSupportedLanguage('pt-BR')).toBe('pt-BR');
    expect(resolveSupportedLanguage('pt-br')).toBe('pt-BR');
    expect(resolveSupportedLanguage('pt_BR')).toBe('pt-BR');
    expect(resolveSupportedLanguage('pt-PT')).toBe('pt-BR');
  });

  it('resolves regional subtags and Accept-Language quality values accurately', () => {
    expect(resolveSupportedLanguage('es-MX')).toBe('es');
    expect(resolveSupportedLanguage('fr-CA;q=0.9')).toBe('fr');
    expect(resolveLanguageFromAcceptHeader('pt-BR,pt;q=0.9,en-US;q=0.8')).toBe('pt-BR');
    expect(resolveLanguageFromAcceptHeader('pt;q=0.9,en;q=0.8')).toBe('pt-BR');
    expect(resolveLanguageFromAcceptHeader('es-ES,es;q=0.9')).toBe('es');
  });

  it('falls back to en for unsupported or empty locales', () => {
    expect(resolveSupportedLanguageOrNull('xx-YY')).toBeNull();
    expect(resolveSupportedLanguage('xx-YY')).toBe('en');
    expect(resolveSupportedLanguage(null)).toBe('en');
    expect(resolveSupportedLanguage('')).toBe('en');
  });
});
