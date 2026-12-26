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

const MAX_REGEX_INPUT_LENGTH = 256;
const MAX_REGEX_QUANTIFIER_BOUND = 64;
const MAX_NFA_STATES = 512;
const MAX_UNBOUNDED_QUANTIFIERS = 4;

type CharPredicate = (ch: string) => boolean;

type RegexAst =
  | { kind: 'empty' }
  | { kind: 'char'; predicate: CharPredicate }
  | { kind: 'concat'; parts: RegexAst[] }
  | { kind: 'alt'; branches: RegexAst[] }
  | { kind: 'repeat'; inner: RegexAst; min: number; max: number | null };

type NfaState =
  | { kind: 'match' }
  | { kind: 'split'; out1: number; out2: number }
  | { kind: 'char'; predicate: CharPredicate; out: number };

const isWordChar = (ch: string): boolean => {
  const code = ch.charCodeAt(0);

  return (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95;
};

const isWhitespaceChar = (ch: string): boolean => {
  return ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r' || ch === '\f' || ch === '\v';
};

const isDigitChar = (ch: string): boolean => {
  const code = ch.charCodeAt(0);

  return code >= 48 && code <= 57;
};

const escapeClassPredicate = (esc: string): CharPredicate | null => {
  switch (esc) {
    case 'd':
      return isDigitChar;
    case 'D':
      return (ch) => !isDigitChar(ch);
    case 'w':
      return isWordChar;
    case 'W':
      return (ch) => !isWordChar(ch);
    case 's':
      return isWhitespaceChar;
    case 'S':
      return (ch) => !isWhitespaceChar(ch);
    case 't':
      return (ch) => ch === '\t';
    case 'n':
      return (ch) => ch === '\n';
    case 'r':
      return (ch) => ch === '\r';
    default:
      if (esc >= '1' && esc <= '9') {
        return null;
      }

      return (ch) => ch === esc;
  }
};

const compileLinearRegex = (pattern: string): { states: NfaState[]; start: number } | null => {
  if (!pattern || pattern.length > 200) {
    return null;
  }

  let body = pattern;

  if (body.startsWith('^')) {
    body = body.slice(1);
  }

  // Strip a single unescaped trailing '$' since regex_masked always matches the full input string.
  if (body.endsWith('$')) {
    let slashCount = 0;

    for (let k = body.length - 2; k >= 0 && body[k] === '\\'; k -= 1) {
      slashCount += 1;
    }

    if (slashCount % 2 === 0) {
      body = body.slice(0, -1);
    }
  }

  let pos = 0;

  const parseCharClass = (): CharPredicate | null => {
    pos += 1;
    let negated = false;

    if (pos < body.length && body[pos] === '^') {
      negated = true;
      pos += 1;
    }

    const matchers: CharPredicate[] = [];
    let isFirst = true;

    while (pos < body.length) {
      const ch = body[pos];

      if (ch === ']' && !isFirst) {
        pos += 1;
        return (inputCh: string) => {
          const matched = matchers.some((fn) => fn(inputCh));
          return negated ? !matched : matched;
        };
      }

      isFirst = false;

      const readAtom = (): { literal: string | null; pred: CharPredicate } | null => {
        if (pos >= body.length) {
          return null;
        }

        if (body[pos] === '\\') {
          pos += 1;

          if (pos >= body.length) {
            return null;
          }

          const esc = body[pos];
          pos += 1;
          const pred = escapeClassPredicate(esc);

          if (!pred) {
            return null;
          }

          const isShorthand = esc === 'd' || esc === 'D' || esc === 'w' || esc === 'W' || esc === 's' || esc === 'S';
          const literalChar = esc === 't' ? '\t' : esc === 'n' ? '\n' : esc === 'r' ? '\r' : esc;

          return {
            literal: isShorthand ? null : literalChar,
            pred,
          };
        }

        const c = body[pos];
        pos += 1;

        return {
          literal: c,
          pred: (inputCh) => inputCh === c,
        };
      };

      const startAtom = readAtom();

      if (!startAtom) {
        return null;
      }

      if (startAtom.literal !== null && pos + 1 < body.length && body[pos] === '-' && body[pos + 1] !== ']') {
        pos += 1;
        const endAtom = readAtom();

        if (!endAtom || endAtom.literal === null) {
          return null;
        }

        const startCode = startAtom.literal.charCodeAt(0);
        const endCode = endAtom.literal.charCodeAt(0);

        if (startCode > endCode) {
          return null;
        }

        matchers.push((inputCh) => {
          const code = inputCh.charCodeAt(0);
          return code >= startCode && code <= endCode;
        });
      } else {
        matchers.push(startAtom.pred);
      }
    }

    return null;
  };

  const parseAtom = (depth: number): RegexAst | null => {
    if (depth > 16 || pos >= body.length) {
      return null;
    }

    const ch = body[pos];

    if (ch === ')' || ch === '|' || ch === '*' || ch === '+' || ch === '?' || ch === '^' || ch === '$') {
      return null;
    }

    if (ch === '(') {
      pos += 1;

      if (body[pos] === '?') {
        if (body[pos + 1] !== ':') {
          return null;
        }

        pos += 2;
      }

      const inner = parseAlternation(depth + 1);

      if (!inner || pos >= body.length || body[pos] !== ')') {
        return null;
      }

      pos += 1;
      return inner;
    }

    if (ch === '[') {
      const pred = parseCharClass();

      if (!pred) {
        return null;
      }

      return { kind: 'char', predicate: pred };
    }

    if (ch === '.') {
      pos += 1;
      return { kind: 'char', predicate: (c) => c !== '\n' && c !== '\r' };
    }

    if (ch === '\\') {
      pos += 1;

      if (pos >= body.length) {
        return null;
      }

      const esc = body[pos];
      pos += 1;
      const pred = escapeClassPredicate(esc);

      if (!pred) {
        return null;
      }

      return { kind: 'char', predicate: pred };
    }

    pos += 1;
    return { kind: 'char', predicate: (c) => c === ch };
  };

  const parseQuantified = (depth: number): RegexAst | null => {
    const atom = parseAtom(depth);

    if (!atom) {
      return null;
    }

    if (pos >= body.length) {
      return atom;
    }

    const next = body[pos];

    if (next === '?') {
      pos += 1;
      return { kind: 'repeat', inner: atom, min: 0, max: 1 };
    }

    if (next === '*') {
      pos += 1;
      return { kind: 'repeat', inner: atom, min: 0, max: null };
    }

    if (next === '+') {
      pos += 1;
      return { kind: 'repeat', inner: atom, min: 1, max: null };
    }

    if (next === '{') {
      const closeIdx = body.indexOf('}', pos + 1);

      if (closeIdx === -1) {
        return null;
      }

      const rangeText = body.slice(pos + 1, closeIdx);
      const rangeMatch = /^(\d+)(?:,(\d*))?$/.exec(rangeText);

      if (!rangeMatch) {
        return null;
      }

      const min = Number(rangeMatch[1]);
      const hasComma = rangeMatch[2] !== undefined;
      const max = !hasComma ? min : rangeMatch[2] === '' ? null : Number(rangeMatch[2]);

      if (min > MAX_REGEX_QUANTIFIER_BOUND || (max !== null && (max > MAX_REGEX_QUANTIFIER_BOUND || max < min))) {
        return null;
      }

      pos = closeIdx + 1;
      return { kind: 'repeat', inner: atom, min, max };
    }

    return atom;
  };

  const parseConcat = (depth: number): RegexAst | null => {
    const parts: RegexAst[] = [];

    while (pos < body.length && body[pos] !== ')' && body[pos] !== '|') {
      const item = parseQuantified(depth);

      if (!item) {
        return null;
      }

      parts.push(item);
    }

    if (parts.length === 0) {
      return { kind: 'empty' };
    }

    return parts.length === 1 ? parts[0] : { kind: 'concat', parts };
  };

  const parseAlternation = (depth: number): RegexAst | null => {
    const first = parseConcat(depth);

    if (!first) {
      return null;
    }

    const branches: RegexAst[] = [first];

    while (pos < body.length && body[pos] === '|') {
      pos += 1;
      const next = parseConcat(depth);

      if (!next) {
        return null;
      }

      branches.push(next);
    }

    return branches.length === 1 ? branches[0] : { kind: 'alt', branches };
  };

  const ast = parseAlternation(0);

  if (!ast || pos !== body.length) {
    return null;
  }

  const states: NfaState[] = [];
  let overflow = false;

  const pushState = (state: NfaState): number => {
    if (states.length >= MAX_NFA_STATES) {
      overflow = true;
      return 0;
    }

    states.push(state);
    return states.length - 1;
  };

  type Frag = { start: number; outs: Array<{ stateId: number; slot: 'out' | 'out1' | 'out2' }> };

  const patch = (outs: Frag['outs'], target: number): void => {
    for (const ref of outs) {
      const state = states[ref.stateId];

      if (state.kind === 'char' && ref.slot === 'out') {
        state.out = target;
      } else if (state.kind === 'split' && ref.slot === 'out1') {
        state.out1 = target;
      } else if (state.kind === 'split' && ref.slot === 'out2') {
        state.out2 = target;
      }
    }
  };

  const build = (node: RegexAst): Frag => {
    if (overflow) {
      return { start: 0, outs: [] };
    }

    switch (node.kind) {
      case 'empty': {
        const s = pushState({ kind: 'split', out1: -1, out2: -1 });
        return { start: s, outs: [{ stateId: s, slot: 'out1' }] };
      }

      case 'char': {
        const s = pushState({ kind: 'char', predicate: node.predicate, out: -1 });
        return { start: s, outs: [{ stateId: s, slot: 'out' }] };
      }

      case 'concat': {
        let current = build(node.parts[0]);

        for (let i = 1; i < node.parts.length; i += 1) {
          const next = build(node.parts[i]);
          patch(current.outs, next.start);
          current = { start: current.start, outs: next.outs };
        }

        return current;
      }

      case 'alt': {
        let current = build(node.branches[0]);

        for (let i = 1; i < node.branches.length; i += 1) {
          const right = build(node.branches[i]);
          const splitId = pushState({ kind: 'split', out1: current.start, out2: right.start });
          current = { start: splitId, outs: [...current.outs, ...right.outs] };
        }

        return current;
      }

      case 'repeat': {
        const parts: Frag[] = [];

        for (let i = 0; i < node.min; i += 1) {
          parts.push(build(node.inner));
        }

        if (node.max === null) {
          const bodyFrag = build(node.inner);
          const loopSplit = pushState({ kind: 'split', out1: bodyFrag.start, out2: -1 });
          patch(bodyFrag.outs, loopSplit);
          parts.push({ start: loopSplit, outs: [{ stateId: loopSplit, slot: 'out2' }] });
        } else {
          for (let i = node.min; i < node.max; i += 1) {
            const optFrag = build(node.inner);
            const optSplit = pushState({ kind: 'split', out1: optFrag.start, out2: -1 });
            parts.push({
              start: optSplit,
              outs: [...optFrag.outs, { stateId: optSplit, slot: 'out2' }],
            });
          }
        }

        if (parts.length === 0) {
          return build({ kind: 'empty' });
        }

        let current = parts[0];

        for (let i = 1; i < parts.length; i += 1) {
          patch(current.outs, parts[i].start);
          current = { start: current.start, outs: parts[i].outs };
        }

        return current;
      }
    }
  };

  const frag = build(ast);
  const matchId = pushState({ kind: 'match' });

  if (overflow) {
    return null;
  }

  patch(frag.outs, matchId);

  return { states, start: frag.start };
};

const matchLinearRegex = (pattern: string, input: string): boolean => {
  const compiled = compileLinearRegex(pattern);

  if (!compiled) {
    return false;
  }

  const { states, start } = compiled;

  const epsilonClosure = (seeds: number[]): number[] => {
    const visited = new Uint8Array(states.length);
    const stack = [...seeds];
    const result: number[] = [];

    while (stack.length > 0) {
      const id = stack.pop() as number;

      if (id < 0 || id >= states.length || visited[id]) {
        continue;
      }

      visited[id] = 1;
      const state = states[id];

      if (state.kind === 'split') {
        if (state.out1 >= 0 && !visited[state.out1]) {
          stack.push(state.out1);
        }

        if (state.out2 >= 0 && !visited[state.out2]) {
          stack.push(state.out2);
        }
      } else {
        result.push(id);
      }
    }

    return result;
  };

  let active = epsilonClosure([start]);

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    const nextSeeds: number[] = [];

    for (const id of active) {
      const state = states[id];

      if (state.kind === 'char' && state.predicate(ch)) {
        nextSeeds.push(state.out);
      }
    }

    if (nextSeeds.length === 0) {
      return false;
    }

    active = epsilonClosure(nextSeeds);
  }

  return active.some((id) => states[id].kind === 'match');
};

/**
 * Validates that a `regex_masked` pattern compiles to a bounded linear-time Thompson NFA
 * and rejects nested quantifiers, backreferences, lookarounds, and excessive state graphs.
 */
export const isSafeRegexPattern = (pattern: string): boolean => {
  if (!pattern || pattern.length > 200) {
    return false;
  }

  if (/\\[1-9]/.test(pattern) || /\(\?[=!<]/.test(pattern)) {
    return false;
  }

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

  return compileLinearRegex(pattern) !== null;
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

  if (!matchLinearRegex(format.pattern, trimmed)) {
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
