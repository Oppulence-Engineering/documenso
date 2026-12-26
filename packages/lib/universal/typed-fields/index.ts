import { z } from 'zod';

const ISO_CURRENCY_RE = /^[A-Z]{3}$/;
const ISO_DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const INTEGER_RE = /^-?\d+$/;
const IBAN_FORMAT_RE = /^([A-Z]{2})(\d{2})([A-Z0-9]{11,30})$/;
const ABA_ROUTING_RE = /^\d{9}$/;
const EU_VAT_RE = /^[A-Z]{2}[A-Z0-9]{2,12}$/;
const GENERIC_TAX_ID_RE = /^[A-Z0-9][A-Z0-9-]{4,31}$/;

const INVALID_EIN_PREFIXES = new Set([
  '00',
  '07',
  '08',
  '09',
  '17',
  '18',
  '19',
  '28',
  '29',
  '49',
  '69',
  '70',
  '78',
  '79',
  '89',
  '96',
  '97',
]);

const IBAN_LENGTH_BY_COUNTRY: Record<string, number> = {
  AL: 28,
  AD: 24,
  AT: 20,
  AZ: 28,
  BH: 22,
  BY: 28,
  BE: 16,
  BA: 20,
  BR: 29,
  BG: 22,
  CR: 22,
  HR: 21,
  CY: 28,
  CZ: 24,
  DK: 18,
  DO: 28,
  EG: 29,
  EE: 20,
  FO: 18,
  FI: 18,
  FR: 27,
  GE: 22,
  DE: 22,
  GI: 23,
  GR: 27,
  GL: 18,
  GT: 28,
  HU: 28,
  IS: 26,
  IQ: 23,
  IE: 22,
  IL: 23,
  IT: 27,
  JO: 30,
  KZ: 20,
  XK: 20,
  KW: 30,
  LV: 21,
  LB: 28,
  LI: 21,
  LT: 20,
  LU: 20,
  MK: 19,
  MT: 31,
  MR: 27,
  MU: 30,
  MD: 24,
  MC: 27,
  ME: 22,
  NL: 18,
  NO: 15,
  PK: 24,
  PS: 29,
  PL: 28,
  PT: 25,
  QA: 29,
  RO: 24,
  LC: 32,
  SM: 27,
  ST: 25,
  SA: 24,
  RS: 22,
  SC: 31,
  SK: 24,
  SI: 19,
  ES: 24,
  SE: 24,
  CH: 21,
  TL: 23,
  TN: 24,
  TR: 26,
  UA: 29,
  AE: 23,
  GB: 22,
  VA: 22,
  VG: 24,
};

const ZERO_DECIMAL_CURRENCIES = new Set([
  'BIF',
  'CLP',
  'DJF',
  'GNF',
  'JPY',
  'KMF',
  'KRW',
  'MGA',
  'PYG',
  'RWF',
  'UGX',
  'VND',
  'VUV',
  'XAF',
  'XOF',
  'XPF',
]);

const THREE_DECIMAL_CURRENCIES = new Set(['BHD', 'IQD', 'JOD', 'KWD', 'LYD', 'OMR', 'TND']);

export const getCurrencyMinorUnitDigits = (currency: string): number => {
  const upper = currency.toUpperCase();

  if (ZERO_DECIMAL_CURRENCIES.has(upper)) {
    return 0;
  }

  if (THREE_DECIMAL_CURRENCIES.has(upper)) {
    return 3;
  }

  return 2;
};

export const formatCurrencyMinorDisplay = (amountMinor: number, currency: string): string => {
  const upper = currency.toUpperCase();
  const digits = getCurrencyMinorUnitDigits(upper);
  const isNegative = amountMinor < 0;
  const absVal = Math.abs(Math.trunc(amountMinor));

  if (digits === 0) {
    return `${upper} ${isNegative ? '-' : ''}${absVal}`;
  }

  const divisor = 10 ** digits;
  const whole = Math.floor(absVal / divisor);
  const frac = String(absVal % divisor).padStart(digits, '0');

  return `${upper} ${isNegative ? '-' : ''}${whole}.${frac}`;
};

const MAX_REGEX_INPUT_LENGTH = 512;
const MAX_UNBOUNDED_QUANTIFIERS = 4;

/**
 * Rejects regex patterns that can exhibit catastrophic or polynomial backtracking (ReDoS):
 * nested quantifiers, alternation inside quantified groups, excessive unbounded quantifiers,
 * backreferences, and lookarounds.
 */
export const isSafeRegexPattern = (pattern: string): boolean => {
  if (!pattern || pattern.length > 200) {
    return false;
  }

  if (/\\[1-9]/.test(pattern) || /\(\?[=!<]/.test(pattern)) {
    return false;
  }

  // Reject consecutive quantifiers (e.g., a++, a*+, a{1,5}+) and quantified groups containing quantifiers or alternation.
  if (/[+*?]\s*[+*?{]/.test(pattern) || /\}\s*[+*?{]/.test(pattern)) {
    return false;
  }

  let groupDepth = 0;
  let unboundedQuantifierCount = 0;
  const groupHasRiskStack: boolean[] = [];

  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];

    if (ch === '\\') {
      i += 1;
      continue;
    }

    if (ch === '[') {
      i += 1;
      while (i < pattern.length && pattern[i] !== ']') {
        if (pattern[i] === '\\') {
          i += 1;
        }
        i += 1;
      }
      continue;
    }

    if (ch === '(') {
      groupDepth += 1;
      groupHasRiskStack.push(false);
      continue;
    }

    if (ch === ')') {
      if (groupDepth === 0) {
        return false;
      }

      const innerHasRisk = groupHasRiskStack.pop() ?? false;
      groupDepth -= 1;

      const next = pattern[i + 1];

      if (innerHasRisk && (next === '+' || next === '*' || next === '?' || next === '{')) {
        return false;
      }

      if (innerHasRisk && groupHasRiskStack.length > 0) {
        groupHasRiskStack[groupHasRiskStack.length - 1] = true;
      }

      continue;
    }

    if (ch === '+' || ch === '*') {
      unboundedQuantifierCount += 1;

      if (unboundedQuantifierCount > MAX_UNBOUNDED_QUANTIFIERS) {
        return false;
      }
    } else if (ch === '{') {
      const closingBrace = pattern.indexOf('}', i + 1);

      if (closingBrace !== -1) {
        const rangeBody = pattern.slice(i + 1, closingBrace);

        if (rangeBody.endsWith(',')) {
          unboundedQuantifierCount += 1;

          if (unboundedQuantifierCount > MAX_UNBOUNDED_QUANTIFIERS) {
            return false;
          }
        }
      }
    }

    if ((ch === '+' || ch === '*' || ch === '?' || ch === '{' || ch === '|') && groupHasRiskStack.length > 0) {
      groupHasRiskStack[groupHasRiskStack.length - 1] = true;
    }
  }

  if (groupDepth !== 0) {
    return false;
  }

  try {
    // eslint-disable-next-line no-new
    new RegExp(pattern);
    return true;
  } catch {
    return false;
  }
};

export const isValidIsoDateString = (value: string): boolean => {
  const match = ISO_DATE_RE.exec(value);

  if (!match) {
    return false;
  }

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);

  if (month < 1 || month > 12 || day < 1 || day > 31) {
    return false;
  }

  const date = new Date(Date.UTC(year, month - 1, day));

  return date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day;
};

export const isValidIban = (raw: string): boolean => {
  const normalized = raw.replace(/\s+/g, '').toUpperCase();
  const match = IBAN_FORMAT_RE.exec(normalized);

  if (!match) {
    return false;
  }

  const countryCode = match[1];
  const checkDigits = Number(match[2]);

  // ISO-13616 / ISO-7064 MOD-97-10 check digits are defined as 98 - (N mod 97), strictly in 02..98.
  if (checkDigits < 2 || checkDigits > 98) {
    return false;
  }

  const expectedLength = IBAN_LENGTH_BY_COUNTRY[countryCode];

  if (expectedLength !== undefined && normalized.length !== expectedLength) {
    return false;
  }

  // ISO-7064 MOD-97-10: move first 4 chars to end, replace A=10..Z=35, verify remainder === 1.
  const rearranged = `${normalized.slice(4)}${normalized.slice(0, 4)}`;
  let remainder = BigInt(0);

  for (let i = 0; i < rearranged.length; i += 1) {
    const code = rearranged.charCodeAt(i);

    if (code >= 48 && code <= 57) {
      remainder = (remainder * BigInt(10) + BigInt(code - 48)) % BigInt(97);
    } else if (code >= 65 && code <= 90) {
      const val = code - 55;
      remainder = (remainder * BigInt(100) + BigInt(val)) % BigInt(97);
    } else {
      return false;
    }
  }

  return remainder === BigInt(1);
};

export const isValidAbaRoutingNumber = (raw: string): boolean => {
  const normalized = raw.replace(/[\s-]+/g, '');

  if (!ABA_ROUTING_RE.test(normalized) || normalized === '000000000') {
    return false;
  }

  const prefix = Number(normalized.slice(0, 2));
  const isValidPrefix =
    (prefix >= 0 && prefix <= 12) || (prefix >= 21 && prefix <= 32) || (prefix >= 61 && prefix <= 72) || prefix === 80;

  if (!isValidPrefix) {
    return false;
  }

  const digits = Array.from(normalized, (ch) => Number(ch));
  const checksum =
    3 * (digits[0] + digits[3] + digits[6]) +
    7 * (digits[1] + digits[4] + digits[7]) +
    (digits[2] + digits[5] + digits[8]);

  return checksum % 10 === 0;
};

export const ZTypedFieldFormatSchema = z.discriminatedUnion('kind', [
  z.object({
    kind: z.literal('currency_minor'),
    currency: z.string().regex(ISO_CURRENCY_RE, 'Currency must be a 3-letter uppercase ISO-4217 code'),
    minMinor: z.number().int().optional(),
    maxMinor: z.number().int().optional(),
  }),
  z.object({
    kind: z.literal('percentage_bps'),
    minBps: z.number().int().optional(),
    maxBps: z.number().int().optional(),
  }),
  z.object({
    kind: z.literal('iso_date'),
    minDate: z.string().regex(ISO_DATE_RE, 'minDate must be YYYY-MM-DD').optional(),
    maxDate: z.string().regex(ISO_DATE_RE, 'maxDate must be YYYY-MM-DD').optional(),
  }),
  z.object({
    kind: z.literal('iban'),
  }),
  z.object({
    kind: z.literal('routing_number'),
  }),
  z.object({
    kind: z.literal('tax_id'),
    subtype: z.enum(['ein', 'ssn', 'vat_eu', 'generic']).optional().default('generic'),
  }),
  z.object({
    kind: z.literal('regex_masked'),
    pattern: z.string().min(1).max(200),
    mask: z.string().max(64).optional(),
    sensitive: z.boolean().optional().default(false),
  }),
]);

export type TypedFieldFormat = z.infer<typeof ZTypedFieldFormatSchema>;

export type TypedFieldStructuredValue =
  | {
      kind: 'currency_minor';
      currency: string;
      amountMinor: number;
      formatted: string;
    }
  | {
      kind: 'percentage_bps';
      bps: number;
      percent: string;
    }
  | {
      kind: 'iso_date';
      date: string;
    }
  | {
      kind: 'iban';
      countryCode: string;
      iban: string;
    }
  | {
      kind: 'routing_number';
      routingNumber: string;
    }
  | {
      kind: 'tax_id';
      subtype: 'ein' | 'ssn' | 'vat_eu' | 'generic';
      taxId: string;
    }
  | {
      kind: 'regex_masked';
      value: string;
    };

export const isSensitiveTypedFieldFormat = (format: TypedFieldFormat | null | undefined): boolean => {
  if (!format) {
    return false;
  }

  if (format.kind === 'tax_id' || format.kind === 'iban' || format.kind === 'routing_number') {
    return true;
  }

  if (format.kind === 'regex_masked') {
    return Boolean(format.sensitive);
  }

  return false;
};

export const validateTypedFieldFormatDefinition = (format: TypedFieldFormat): string[] => {
  const errors: string[] = [];

  if (format.kind === 'currency_minor') {
    if (format.minMinor !== undefined && format.maxMinor !== undefined && format.minMinor > format.maxMinor) {
      errors.push('minMinor cannot be greater than maxMinor');
    }
  } else if (format.kind === 'percentage_bps') {
    const minBps = format.minBps ?? 0;
    const maxBps = format.maxBps ?? 10_000;

    if (minBps > maxBps) {
      errors.push('minBps cannot be greater than maxBps');
    }
  } else if (format.kind === 'iso_date') {
    if (format.minDate !== undefined && !isValidIsoDateString(format.minDate)) {
      errors.push(`Invalid minDate: ${format.minDate}`);
    }

    if (format.maxDate !== undefined && !isValidIsoDateString(format.maxDate)) {
      errors.push(`Invalid maxDate: ${format.maxDate}`);
    }

    if (
      format.minDate !== undefined &&
      format.maxDate !== undefined &&
      isValidIsoDateString(format.minDate) &&
      isValidIsoDateString(format.maxDate) &&
      format.minDate > format.maxDate
    ) {
      errors.push('minDate cannot be later than maxDate');
    }
  } else if (format.kind === 'regex_masked') {
    if (!isSafeRegexPattern(format.pattern)) {
      errors.push(
        'Regex pattern is invalid or unsafe (nested quantifiers, backreferences, and lookarounds are disallowed)',
      );
    }
  }

  return errors;
};

export type TypedFieldValidationResult =
  | {
      valid: true;
      normalizedValue: string;
      typedValue: TypedFieldStructuredValue;
    }
  | {
      valid: false;
      errors: string[];
    };

export const validateTypedFieldValue = (rawValue: string, format: TypedFieldFormat): TypedFieldValidationResult => {
  const trimmed = rawValue.trim();

  if (format.kind === 'currency_minor') {
    if (!INTEGER_RE.test(trimmed)) {
      return {
        valid: false,
        errors: [`Value must be an integer minor-unit amount for ${format.currency}`],
      };
    }

    const amountMinor = Number(trimmed);

    if (!Number.isSafeInteger(amountMinor)) {
      return {
        valid: false,
        errors: ['Currency minor-unit amount exceeds safe integer bounds'],
      };
    }

    if (format.minMinor !== undefined && amountMinor < format.minMinor) {
      return {
        valid: false,
        errors: [`Amount is less than minimum ${format.minMinor}`],
      };
    }

    if (format.maxMinor !== undefined && amountMinor > format.maxMinor) {
      return {
        valid: false,
        errors: [`Amount exceeds maximum ${format.maxMinor}`],
      };
    }

    return {
      valid: true,
      normalizedValue: String(amountMinor),
      typedValue: {
        kind: 'currency_minor',
        currency: format.currency,
        amountMinor,
        formatted: formatCurrencyMinorDisplay(amountMinor, format.currency),
      },
    };
  }

  if (format.kind === 'percentage_bps') {
    if (!INTEGER_RE.test(trimmed)) {
      return {
        valid: false,
        errors: ['Value must be an integer number of basis points (e.g. 825 for 8.25%)'],
      };
    }

    const bps = Number(trimmed);

    if (!Number.isSafeInteger(bps)) {
      return {
        valid: false,
        errors: ['Percentage basis points value exceeds safe integer bounds'],
      };
    }

    const minBps = format.minBps ?? 0;
    const maxBps = format.maxBps ?? 10_000;

    if (bps < minBps || bps > maxBps) {
      return {
        valid: false,
        errors: [`Percentage basis points must be between ${minBps} and ${maxBps}`],
      };
    }

    const isNegative = bps < 0;
    const absBps = Math.abs(bps);
    const whole = Math.floor(absBps / 100);
    const frac = String(absBps % 100).padStart(2, '0');

    return {
      valid: true,
      normalizedValue: String(bps),
      typedValue: {
        kind: 'percentage_bps',
        bps,
        percent: `${isNegative ? '-' : ''}${whole}.${frac}%`,
      },
    };
  }

  if (format.kind === 'iso_date') {
    if (!isValidIsoDateString(trimmed)) {
      return {
        valid: false,
        errors: ['Value must be a valid ISO-8601 calendar date (YYYY-MM-DD)'],
      };
    }

    if (format.minDate !== undefined && trimmed < format.minDate) {
      return {
        valid: false,
        errors: [`Date is earlier than minimum date ${format.minDate}`],
      };
    }

    if (format.maxDate !== undefined && trimmed > format.maxDate) {
      return {
        valid: false,
        errors: [`Date is later than maximum date ${format.maxDate}`],
      };
    }

    return {
      valid: true,
      normalizedValue: trimmed,
      typedValue: {
        kind: 'iso_date',
        date: trimmed,
      },
    };
  }

  if (format.kind === 'iban') {
    const normalized = trimmed.replace(/\s+/g, '').toUpperCase();

    if (!isValidIban(normalized)) {
      return {
        valid: false,
        errors: ['Invalid IBAN format or MOD-97 checksum'],
      };
    }

    return {
      valid: true,
      normalizedValue: normalized,
      typedValue: {
        kind: 'iban',
        countryCode: normalized.slice(0, 2),
        iban: normalized,
      },
    };
  }

  if (format.kind === 'routing_number') {
    const normalized = trimmed.replace(/[\s-]+/g, '');

    if (!isValidAbaRoutingNumber(normalized)) {
      return {
        valid: false,
        errors: ['Invalid 9-digit ABA bank routing number or checksum'],
      };
    }

    return {
      valid: true,
      normalizedValue: normalized,
      typedValue: {
        kind: 'routing_number',
        routingNumber: normalized,
      },
    };
  }

  if (format.kind === 'tax_id') {
    const subtype = format.subtype ?? 'generic';
    const upper = trimmed.toUpperCase();

    if (subtype === 'ein') {
      const digits = upper.replace(/[\s-]+/g, '');

      if (!/^\d{9}$/.test(digits) || INVALID_EIN_PREFIXES.has(digits.slice(0, 2))) {
        return {
          valid: false,
          errors: ['Invalid EIN format (expected XX-XXXXXXX)'],
        };
      }

      const normalized = `${digits.slice(0, 2)}-${digits.slice(2)}`;

      return {
        valid: true,
        normalizedValue: normalized,
        typedValue: {
          kind: 'tax_id',
          subtype: 'ein',
          taxId: normalized,
        },
      };
    }

    if (subtype === 'ssn') {
      const digits = upper.replace(/[\s-]+/g, '');

      if (!/^\d{9}$/.test(digits)) {
        return {
          valid: false,
          errors: ['Invalid SSN format (expected XXX-XX-XXXX)'],
        };
      }

      const area = Number(digits.slice(0, 3));
      const group = Number(digits.slice(3, 5));
      const serial = Number(digits.slice(5, 9));

      if (area === 0 || area === 666 || area >= 900 || group === 0 || serial === 0) {
        return {
          valid: false,
          errors: ['Invalid SSN value'],
        };
      }

      const normalized = `${digits.slice(0, 3)}-${digits.slice(3, 5)}-${digits.slice(5)}`;

      return {
        valid: true,
        normalizedValue: normalized,
        typedValue: {
          kind: 'tax_id',
          subtype: 'ssn',
          taxId: normalized,
        },
      };
    }

    if (subtype === 'vat_eu') {
      const compact = upper.replace(/[\s.-]+/g, '');

      if (!EU_VAT_RE.test(compact)) {
        return {
          valid: false,
          errors: ['Invalid EU VAT identifier'],
        };
      }

      return {
        valid: true,
        normalizedValue: compact,
        typedValue: {
          kind: 'tax_id',
          subtype: 'vat_eu',
          taxId: compact,
        },
      };
    }

    if (!GENERIC_TAX_ID_RE.test(upper)) {
      return {
        valid: false,
        errors: ['Invalid tax identifier format'],
      };
    }

    return {
      valid: true,
      normalizedValue: upper,
      typedValue: {
        kind: 'tax_id',
        subtype: 'generic',
        taxId: upper,
      },
    };
  }

  if (trimmed.length > MAX_REGEX_INPUT_LENGTH) {
    return {
      valid: false,
      errors: [`Value exceeds maximum length of ${MAX_REGEX_INPUT_LENGTH} characters`],
    };
  }

  if (!isSafeRegexPattern(format.pattern)) {
    return {
      valid: false,
      errors: ['Field regex pattern is invalid or unsafe'],
    };
  }

  const regex = new RegExp(`^(?:${format.pattern})$`);

  if (!regex.test(trimmed)) {
    return {
      valid: false,
      errors: [format.mask ? `Value must match format ${format.mask}` : 'Value does not match required pattern'],
    };
  }

  return {
    valid: true,
    normalizedValue: trimmed,
    typedValue: {
      kind: 'regex_masked',
      value: trimmed,
    },
  };
};
