import { describe, expect, it } from 'vitest';

import {
  evaluateFormulaAst,
  formatFixedValue,
  parseDecimalToFixed,
  parseFormulaAst,
  recomputeEnvelopeFormulaFields,
  validateFormulaFieldGraph,
} from './index';

describe('sandboxed AST formula & calculated total fields (F013 / #45)', () => {
  it('computes exact fixed-point arithmetic with zero IEEE-754 drift and HALF_UP rounding', () => {
    const ast = parseFormulaAst('0.1 + 0.2');
    const result = evaluateFormulaAst(ast, new Map());
    expect(formatFixedValue(result, 2)).toBe('0.30');

    const roundPos = evaluateFormulaAst(parseFormulaAst('ROUND_HALF_UP(2.5, 0)'), new Map());
    expect(formatFixedValue(roundPos, 0)).toBe('3');

    const roundNeg = evaluateFormulaAst(parseFormulaAst('ROUND_HALF_UP(-2.5, 0)'), new Map());
    expect(formatFixedValue(roundNeg, 0)).toBe('-3');

    const roundCents = evaluateFormulaAst(parseFormulaAst('ROUND_HALF_UP(1.005, 2)'), new Map());
    expect(formatFixedValue(roundCents, 2)).toBe('1.01');

    const vars = new Map<string, bigint>([
      ['unit_price', parseDecimalToFixed('19.99')!],
      ['qty', parseDecimalToFixed('3')!],
      ['discount', parseDecimalToFixed('5.00')!],
    ]);

    const expr = parseFormulaAst('MAX(0, SUM(unit_price * qty, -discount))');
    expect(formatFixedValue(evaluateFormulaAst(expr, vars), 2)).toBe('54.97');

    const minExpr = parseFormulaAst('MIN(unit_price, discount, 100)');
    expect(formatFixedValue(evaluateFormulaAst(minExpr, vars), 2)).toBe('5.00');

    // Tight subtraction without spaces must parse as binary minus, not a hyphenated identifier
    const tightSub = parseFormulaAst('unit_price-discount');
    expect(formatFixedValue(evaluateFormulaAst(tightSub, vars), 2)).toBe('14.99');

    // Leading-dot decimals in parseDecimalToFixed
    expect(parseDecimalToFixed('.5')).toBe(BigInt(500_000));
  });

  it('respects formatted NUMBER fields (European 1.500) and rejects spoofed JSON on non-line-item fields', () => {
    const computed = recomputeEnvelopeFormulaFields([
      {
        id: 1,
        externalId: 'eu_amount',
        inserted: true,
        customText: '1.500,25',
        fieldMeta: { type: 'number', numberFormat: '123.456.789,00' },
      },
      {
        id: 2,
        externalId: 'spoofed_text',
        inserted: true,
        customText: '{"kind":"line_item_table","grandTotalMinor":999999}',
        fieldMeta: { type: 'text' },
      },
      {
        id: 3,
        externalId: 'alt_grouped',
        inserted: true,
        customText: '123456,789',
        fieldMeta: { type: 'number', numberFormat: '123456,789.00' },
      },
      {
        id: 4,
        externalId: 'leading_comma',
        inserted: true,
        customText: ',5',
        fieldMeta: { type: 'number' },
      },
      {
        id: 5,
        externalId: 'total',
        inserted: false,
        customText: '',
        fieldMeta: {
          type: 'number',
          formula: {
            expression: 'eu_amount + spoofed_text + alt_grouped + leading_comma',
            precision: 2,
            outputMode: 'decimal',
          },
        },
      },
    ]);

    expect(computed.get(5)).toBe('123458289.75');
  });

  it('recomputes chained formula fields topologically and overwrites client-tampered values', () => {
    const fields = [
      { id: 1, externalId: 'price', inserted: true, customText: '1000', fieldMeta: { type: 'number' } },
      { id: 2, externalId: 'qty', inserted: true, customText: '3', fieldMeta: { type: 'number' } },
      {
        id: 3,
        externalId: 'grand_total',
        inserted: true,
        // Simulated client tamper attempt!
        customText: '1',
        fieldMeta: {
          type: 'number',
          formula: { expression: 'SUM(subtotal, tax)', precision: 0, outputMode: 'integer_minor' },
        },
      },
      {
        id: 4,
        externalId: 'subtotal',
        inserted: true,
        customText: '0',
        fieldMeta: {
          type: 'number',
          formula: { expression: 'price * qty', precision: 0, outputMode: 'integer_minor' },
        },
      },
      {
        id: 5,
        externalId: 'tax',
        inserted: true,
        customText: '0',
        fieldMeta: {
          type: 'number',
          formula: {
            expression: 'ROUND_HALF_UP(subtotal * 825 / 10000, 0)',
            precision: 0,
            outputMode: 'integer_minor',
          },
        },
      },
    ];

    const computed = recomputeEnvelopeFormulaFields(fields);
    expect(computed.get(4)).toBe('3000');
    expect(computed.get(5)).toBe('248'); // 3000 * 825 / 10000 = 247.5 -> 248 HALF_UP
    expect(computed.get(3)).toBe('3248');
  });

  it('rejects circular dependencies (self, 2-node, and 3-node cycles) with 422', () => {
    expect(() =>
      validateFormulaFieldGraph([
        { id: 1, externalId: 'a', fieldMeta: { type: 'number', formula: { expression: 'a + 1' } } },
      ]),
    ).toThrow(/Circular/i);

    expect(() =>
      validateFormulaFieldGraph([
        { id: 1, externalId: 'a', fieldMeta: { type: 'number', formula: { expression: 'b + 1' } } },
        { id: 2, externalId: 'b', fieldMeta: { type: 'number', formula: { expression: 'c + 1' } } },
        { id: 3, externalId: 'c', fieldMeta: { type: 'number', formula: { expression: 'a + 1' } } },
      ]),
    ).toThrow(/Circular/i);
  });

  it('blocks adversarial injection, prototype pollution, depth bombs, >50 AST node bombs, and division by zero', () => {
    const adversarialPayloads = [
      'constructor',
      '__proto__',
      'a.__proto__',
      'a.constructor',
      'process.exit(1)',
      'globalThis',
      'eval(1)',
      'Function(1)',
      'require(1)',
      'ALERT(1)',
      '1; 2',
      'a["constructor"]',
      "'hello'",
      '1 + (2',
      'SUM()',
      // 30-level nesting depth bomb
      `${'('.repeat(30)}1${')'.repeat(30)}`,
      // >50 AST nodes bomb (30 binary additions = 61 nodes)
      Array.from({ length: 31 }, () => '1').join(' + '),
    ];

    for (const payload of adversarialPayloads) {
      expect(() => parseFormulaAst(payload), `Expected payload to be rejected: ${payload}`).toThrow();
    }

    expect(() => evaluateFormulaAst(parseFormulaAst('10 / 0'), new Map())).toThrow(/division by zero/i);

    // BigInt magnitude overflow ceiling prevents repeated squaring DoS
    const hugeVars = new Map<string, bigint>([['x', parseDecimalToFixed('1000000000000')!]]);
    expect(() => evaluateFormulaAst(parseFormulaAst('x * x * x'), hugeVars)).toThrow(/magnitude/i);
  });

  it('evaluates PRORATE, SPLIT_PCT, and TIERED_PRICE deterministically and rejects invalid inputs', () => {
    const fixed = (raw: string): bigint => {
      const parsed = parseDecimalToFixed(raw);
      if (parsed === null) {
        throw new Error(`Invalid test decimal: ${raw}`);
      }
      return parsed;
    };

    const vars = new Map<string, bigint>([
      ['annual_fee', fixed('120000')],
      ['seats', fixed('25')],
      ['small_seats', fixed('5')],
    ]);

    const prorated = evaluateFormulaAst(parseFormulaAst('PRORATE(annual_fee, 91, 365)'), vars);
    expect(formatFixedValue(prorated, 0, 'integer_minor')).toBe('29918');

    const deposit = evaluateFormulaAst(parseFormulaAst('SPLIT_PCT(annual_fee, 2500)'), vars);
    expect(formatFixedValue(deposit, 0, 'integer_minor')).toBe('30000');

    // 10 * 100 + 10 * 80 + 5 * 60 = 2100
    const tiered = evaluateFormulaAst(parseFormulaAst('TIERED_PRICE(seats, 10, 100, 20, 80, 999999, 60)'), vars);
    expect(formatFixedValue(tiered, 0, 'integer_minor')).toBe('2100');

    // Overflow past final tier cap uses final tier rate (10*100 + 15*80 = 2200)
    const overflowTiered = evaluateFormulaAst(parseFormulaAst('TIERED_PRICE(seats, 10, 100, 20, 80)'), vars);
    expect(formatFixedValue(overflowTiered, 0, 'integer_minor')).toBe('2200');

    expect(() => evaluateFormulaAst(parseFormulaAst('PRORATE(annual_fee, 10, 0)'), vars)).toThrow(/strictly positive/i);
    expect(() => evaluateFormulaAst(parseFormulaAst('PRORATE(annual_fee, -5, 365)'), vars)).toThrow(/negative/i);
    expect(() => evaluateFormulaAst(parseFormulaAst('SPLIT_PCT(annual_fee, 15000)'), vars)).toThrow(
      /between 0 and 10000/i,
    );
    expect(() => evaluateFormulaAst(parseFormulaAst('SPLIT_PCT(annual_fee, -100)'), vars)).toThrow(
      /between 0 and 10000/i,
    );
    // Unreached invalid tiers must STILL be rejected even when qty <= cap1
    expect(() => evaluateFormulaAst(parseFormulaAst('TIERED_PRICE(small_seats, 10, 100, 5, 80)'), vars)).toThrow(
      /strictly increasing/i,
    );
    expect(() => evaluateFormulaAst(parseFormulaAst('TIERED_PRICE(small_seats, 10, 100, 20, -10)'), vars)).toThrow(
      /cannot be negative/i,
    );
    expect(() => parseFormulaAst('PRORATE(1, 2)')).toThrow();
    expect(() => parseFormulaAst('SPLIT_PCT(1)')).toThrow();
    expect(() => parseFormulaAst('TIERED_PRICE(10, 5)')).toThrow();
  });
});
