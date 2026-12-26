import { describe, expect, it } from 'vitest';

import {
  formatCurrencyMinorDisplay,
  isSafeRegexPattern,
  isSensitiveTypedFieldFormat,
  isValidAbaRoutingNumber,
  isValidIban,
  isValidIsoDateString,
  validateTypedFieldFormatDefinition,
  validateTypedFieldValue,
} from './index';

describe('live-validated typed field primitives (F012 / #44)', () => {
  it('validates currency_minor integer minor units and rejects decimals or out-of-range values', () => {
    const format = {
      kind: 'currency_minor' as const,
      currency: 'USD',
      minMinor: 100,
      maxMinor: 100_000,
    };

    const valid = validateTypedFieldValue('1250', format);
    expect(valid).toEqual({
      valid: true,
      normalizedValue: '1250',
      typedValue: {
        kind: 'currency_minor',
        currency: 'USD',
        amountMinor: 1250,
        formatted: 'USD 12.50',
      },
    });

    expect(formatCurrencyMinorDisplay(500, 'JPY')).toBe('JPY 500');
    expect(formatCurrencyMinorDisplay(1250, 'KWD')).toBe('KWD 1.250');

    expect(validateTypedFieldValue('12.50', format).valid).toBe(false);
    expect(validateTypedFieldValue('50', format).valid).toBe(false);
    expect(validateTypedFieldValue('200000', format).valid).toBe(false);
  });

  it('validates percentage_bps integer basis points within bounds', () => {
    const format = {
      kind: 'percentage_bps' as const,
      minBps: 0,
      maxBps: 10_000,
    };

    expect(validateTypedFieldValue('825', format)).toEqual({
      valid: true,
      normalizedValue: '825',
      typedValue: {
        kind: 'percentage_bps',
        bps: 825,
        percent: '8.25%',
      },
    });

    expect(validateTypedFieldValue('8.25', format).valid).toBe(false);
    expect(validateTypedFieldValue('10001', format).valid).toBe(false);
  });

  it('validates strict ISO-8601 calendar dates including leap years and bounds', () => {
    expect(isValidIsoDateString('2024-02-29')).toBe(true);
    expect(isValidIsoDateString('2025-02-29')).toBe(false);
    expect(isValidIsoDateString('2026-04-31')).toBe(false);

    const format = {
      kind: 'iso_date' as const,
      minDate: '2026-01-01',
      maxDate: '2026-12-31',
    };

    expect(validateTypedFieldValue('2026-06-15', format).valid).toBe(true);
    expect(validateTypedFieldValue('2025-12-31', format).valid).toBe(false);
    expect(validateTypedFieldValue('2027-01-01', format).valid).toBe(false);
  });

  it('enforces ISO-7064 MOD-97 IBAN checksums and country lengths', () => {
    // Well-known valid IBAN examples (DE, GB)
    expect(isValidIban('DE89 3704 0044 0532 0130 00')).toBe(true);
    expect(isValidIban('GB29 NWBK 6016 1331 9268 19')).toBe(true);
    // 1-digit mutation invalidates MOD-97 checksum
    expect(isValidIban('DE89 3704 0044 0532 0130 01')).toBe(false);
    // Wrong length for DE (must be 22)
    expect(isValidIban('DE893704004405320130')).toBe(false);
    // ISO-13616 disallows check digits 00, 01, 99
    expect(isValidIban('DE00370400440532013000')).toBe(false);
    expect(isValidIban('DE01370400440532013000')).toBe(false);
    expect(isValidIban('DE99370400440532013000')).toBe(false);

    const res = validateTypedFieldValue('de89 3704 0044 0532 0130 00', { kind: 'iban' });
    expect(res.valid).toBe(true);

    if (res.valid) {
      expect(res.normalizedValue).toBe('DE89370400440532013000');
    }
  });

  it('enforces 9-digit US ABA bank routing checksum and valid Federal Reserve prefixes', () => {
    // Valid Federal Reserve ABA routing number (021000021 - JPMorgan Chase NY)
    expect(isValidAbaRoutingNumber('021000021')).toBe(true);
    // Bad checksum digit
    expect(isValidAbaRoutingNumber('021000022')).toBe(false);
    // All zeros rejected
    expect(isValidAbaRoutingNumber('000000000')).toBe(false);
    // Invalid Fed prefix (99)
    expect(isValidAbaRoutingNumber('990000003')).toBe(false);
  });

  it('validates tax_id subtypes and marks sensitive formats for PII redaction', () => {
    expect(validateTypedFieldValue('12-3456789', { kind: 'tax_id', subtype: 'ein' }).valid).toBe(true);
    expect(validateTypedFieldValue('00-3456789', { kind: 'tax_id', subtype: 'ein' }).valid).toBe(false);
    expect(validateTypedFieldValue('123-45-6789', { kind: 'tax_id', subtype: 'ssn' }).valid).toBe(true);
    expect(validateTypedFieldValue('666-45-6789', { kind: 'tax_id', subtype: 'ssn' }).valid).toBe(false);

    expect(isSensitiveTypedFieldFormat({ kind: 'iban' })).toBe(true);
    expect(isSensitiveTypedFieldFormat({ kind: 'routing_number' })).toBe(true);
    expect(isSensitiveTypedFieldFormat({ kind: 'tax_id', subtype: 'ein' })).toBe(true);
    expect(isSensitiveTypedFieldFormat({ kind: 'regex_masked', pattern: '[A-Z]{3}-\\d{4}', sensitive: true })).toBe(
      true,
    );
    expect(isSensitiveTypedFieldFormat({ kind: 'currency_minor', currency: 'USD' })).toBe(false);
    expect(isSensitiveTypedFieldFormat({ kind: 'iso_date' })).toBe(false);
  });

  it('rejects ReDoS-prone regex_masked patterns and invalid format bounds', () => {
    expect(isSafeRegexPattern('[A-Z]{2}-\\d{4}')).toBe(true);
    expect(isSafeRegexPattern('(a+)+$')).toBe(false);
    expect(isSafeRegexPattern('([a-z]+)*')).toBe(false);
    expect(isSafeRegexPattern('(a)\\1')).toBe(false);
    expect(isSafeRegexPattern('(?=abc)def')).toBe(false);
    expect(isSafeRegexPattern('(a?a?)+')).toBe(false);
    expect(isSafeRegexPattern('(a|a)+')).toBe(false);
    expect(isSafeRegexPattern('a+b+c+d+e+')).toBe(false);

    const oversizedRegex = validateTypedFieldValue('A'.repeat(600), {
      kind: 'regex_masked',
      pattern: 'A+',
      sensitive: false,
    });
    expect(oversizedRegex.valid).toBe(false);

    // Bounds errors must never reflect raw signer input values
    const outOfRange = validateTypedFieldValue('999999', {
      kind: 'currency_minor',
      currency: 'USD',
      maxMinor: 1000,
    });
    expect(outOfRange.valid).toBe(false);
    if (!outOfRange.valid) {
      expect(outOfRange.errors.join(' ')).not.toContain('999999');
    }

    expect(
      validateTypedFieldFormatDefinition({
        kind: 'regex_masked',
        pattern: '(a+)+',
        sensitive: false,
      }).length,
    ).toBeGreaterThan(0);

    expect(
      validateTypedFieldFormatDefinition({
        kind: 'currency_minor',
        currency: 'USD',
        minMinor: 500,
        maxMinor: 100,
      }).length,
    ).toBeGreaterThan(0);

    const validMasked = validateTypedFieldValue('PO-1234', {
      kind: 'regex_masked',
      pattern: 'PO-\\d{4}',
      mask: 'PO-####',
      sensitive: false,
    });
    expect(validMasked.valid).toBe(true);

    // Linear-time Thompson NFA guarantees zero ReDoS backtracking on previously exponential inputs
    const redosPatterns: Array<{ pattern: string; input: string }> = [
      { pattern: `${'a?'.repeat(22)}a+b`, input: `${'a'.repeat(23)}!` },
      { pattern: 'a+a+a+a+b', input: `${'a'.repeat(200)}!` },
      { pattern: `${'(a|aa)'.repeat(22)}b`, input: `${'a'.repeat(30)}!` },
      { pattern: `${'a{1,50}'.repeat(5)}b`, input: `${'a'.repeat(100)}!` },
    ];

    const start = Date.now();

    for (const entry of redosPatterns) {
      const res = validateTypedFieldValue(entry.input, {
        kind: 'regex_masked',
        pattern: entry.pattern,
        sensitive: false,
      });
      expect(res.valid).toBe(false);
    }

    expect(Date.now() - start).toBeLessThan(200);
  });
});
