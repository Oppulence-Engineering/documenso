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

  it('falls back to en for unsupported, prototype-key, or empty locales', () => {
    expect(resolveSupportedLanguageOrNull('xx-YY')).toBeNull();
    expect(resolveSupportedLanguageOrNull('constructor')).toBeNull();
    expect(resolveSupportedLanguageOrNull('__proto__')).toBeNull();
    expect(resolveSupportedLanguageOrNull('toString')).toBeNull();
    expect(resolveSupportedLanguage('xx-YY')).toBe('en');
    expect(resolveSupportedLanguage(null)).toBe('en');
    expect(resolveSupportedLanguage('')).toBe('en');
  });

  it('ranks Accept-Language candidates by RFC 9110 q-weight and ignores q=0', () => {
    expect(resolveLanguageFromAcceptHeader('en;q=0.5,fr;q=0.9')).toBe('fr');
    expect(resolveLanguageFromAcceptHeader('fr;q=0,es;q=0.7')).toBe('es');
    expect(resolveLanguageFromAcceptHeader('en;q=0')).toBe('en');
  });
});
