import { z } from 'zod';

import { AppError, AppErrorCode } from '../../errors/app-error';

export const MAX_FORMULA_LENGTH = 1000;
export const MAX_FORMULA_AST_NODES = 50;
export const MAX_FORMULA_DEPTH = 16;
export const MAX_FORMULA_CALL_ARGS = 32;

const FIXED_SCALE_DIGITS = 6;
const FIXED_SCALE = BigInt(1_000_000);
const MAX_FORMULA_ABS_FIXED = BigInt('1000000000000000000000000') * FIXED_SCALE;
const DECIMAL_LITERAL_RE = /^\d+(?:\.\d+)?$/;
const IDENTIFIER_START_RE = /^[A-Za-z_]$/;
const IDENTIFIER_PART_RE = /^[A-Za-z0-9_.]$/;

const NUMBER_FORMAT_SEPARATORS: Record<string, { group: string; decimal: string }> = {
  '123,456,789.00': { group: ',', decimal: '.' },
  '123.456.789,00': { group: '.', decimal: ',' },
  '123456,789.00': { group: ',', decimal: '.' },
  '123 456 789,00': { group: ' ', decimal: ',' },
  "123'456'789.00": { group: "'", decimal: '.' },
};

const ALLOWED_FUNCTIONS = new Set(['SUM', 'MIN', 'MAX', 'ROUND_HALF_UP', 'PRORATE', 'SPLIT_PCT', 'TIERED_PRICE']);

const BLOCKED_IDENTIFIERS = new Set([
  '__proto__',
  'constructor',
  'prototype',
  'process',
  'globalthis',
  'window',
  'global',
  'eval',
  'function',
  'require',
  'import',
  'module',
  'exports',
  'this',
  'arguments',
  'reflect',
  'proxy',
  'symbol',
  'object',
  'array',
  'date',
  'math',
  'json',
  'promise',
]);

export const ZFormulaFieldConfigSchema = z.object({
  expression: z.string().min(1).max(MAX_FORMULA_LENGTH),
  precision: z.number().int().min(0).max(FIXED_SCALE_DIGITS).optional().default(2),
  outputMode: z.enum(['decimal', 'integer_minor']).optional().default('decimal'),
});

export type FormulaFieldConfig = z.infer<typeof ZFormulaFieldConfigSchema>;

type Token =
  | { kind: 'NUMBER'; raw: string; pos: number }
  | { kind: 'IDENT'; name: string; pos: number }
  | { kind: 'OP'; op: '+' | '-' | '*' | '/'; pos: number }
  | { kind: 'LPAREN'; pos: number }
  | { kind: 'RPAREN'; pos: number }
  | { kind: 'COMMA'; pos: number }
  | { kind: 'EOF'; pos: number };

export type FormulaFunctionName = 'SUM' | 'MIN' | 'MAX' | 'ROUND_HALF_UP' | 'PRORATE' | 'SPLIT_PCT' | 'TIERED_PRICE';

export type FormulaAstNode =
  | { kind: 'literal'; value: bigint }
  | { kind: 'field_ref'; fieldExternalId: string }
  | { kind: 'unary_neg'; operand: FormulaAstNode }
  | { kind: 'binary'; op: '+' | '-' | '*' | '/'; left: FormulaAstNode; right: FormulaAstNode }
  | { kind: 'call'; fn: FormulaFunctionName; args: FormulaAstNode[] };

const formulaError = (message: string): AppError => {
  return new AppError(AppErrorCode.UNPROCESSABLE_ENTITY, {
    message,
    statusCode: 422,
  });
};

const assertFixedWithinBounds = (value: bigint): bigint => {
  if (value > MAX_FORMULA_ABS_FIXED || value < -MAX_FORMULA_ABS_FIXED) {
    throw formulaError('Formula result exceeds numeric magnitude limits');
  }

  return value;
};

export const parseDecimalToFixed = (raw: string): bigint | null => {
  const trimmed = raw.trim();

  if (!trimmed) {
    return null;
  }

  let sign = BigInt(1);
  let unsigned = trimmed;

  if (unsigned.startsWith('-')) {
    sign = BigInt(-1);
    unsigned = unsigned.slice(1);
  } else if (unsigned.startsWith('+')) {
    unsigned = unsigned.slice(1);
  }

  if (unsigned.startsWith('.')) {
    unsigned = `0${unsigned}`;
  }

  if (!DECIMAL_LITERAL_RE.test(unsigned) || unsigned.length > 30) {
    return null;
  }

  const [intPart, fracPart = ''] = unsigned.split('.');

  if (fracPart.length > FIXED_SCALE_DIGITS) {
    // Round extra fractional digits using exact half-away-from-zero.
    const keptFrac = fracPart.slice(0, FIXED_SCALE_DIGITS);
    const nextDigit = Number(fracPart[FIXED_SCALE_DIGITS]);
    const base = BigInt(intPart) * FIXED_SCALE + BigInt(keptFrac.padEnd(FIXED_SCALE_DIGITS, '0'));
    const rounded = nextDigit >= 5 ? base + BigInt(1) : base;
    const result = sign * rounded;

    if (result > MAX_FORMULA_ABS_FIXED || result < -MAX_FORMULA_ABS_FIXED) {
      return null;
    }

    return result;
  }

  const scaledFrac = fracPart.padEnd(FIXED_SCALE_DIGITS, '0');
  const result = sign * (BigInt(intPart) * FIXED_SCALE + BigInt(scaledFrac));

  if (result > MAX_FORMULA_ABS_FIXED || result < -MAX_FORMULA_ABS_FIXED) {
    return null;
  }

  return result;
};

export const roundHalfUpFixed = (value: bigint, decimals: number): bigint => {
  if (decimals < 0 || decimals > FIXED_SCALE_DIGITS || !Number.isInteger(decimals)) {
    throw formulaError(`ROUND_HALF_UP precision must be an integer between 0 and ${FIXED_SCALE_DIGITS}`);
  }

  if (decimals === FIXED_SCALE_DIGITS) {
    return value;
  }

  const step = BigInt(10) ** BigInt(FIXED_SCALE_DIGITS - decimals);
  const half = step / BigInt(2);
  const isNegative = value < BigInt(0);
  const absVal = isNegative ? -value : value;
  const roundedAbs = ((absVal + half) / step) * step;

  return isNegative ? -roundedAbs : roundedAbs;
};

export const formatFixedValue = (
  value: bigint,
  precision = 2,
  outputMode: 'decimal' | 'integer_minor' = 'decimal',
): string => {
  const effectivePrecision = outputMode === 'integer_minor' ? 0 : precision;
  const rounded = roundHalfUpFixed(value, effectivePrecision);
  const isNegative = rounded < BigInt(0);
  const absVal = isNegative ? -rounded : rounded;
  const intPart = absVal / FIXED_SCALE;

  if (effectivePrecision === 0) {
    return `${isNegative && intPart !== BigInt(0) ? '-' : ''}${intPart.toString()}`;
  }

  const fracScale = BigInt(10) ** BigInt(FIXED_SCALE_DIGITS - effectivePrecision);
  const fracPart = (absVal % FIXED_SCALE) / fracScale;
  const fracStr = fracPart.toString().padStart(effectivePrecision, '0');
  const signPrefix = isNegative && (intPart !== BigInt(0) || fracPart !== BigInt(0)) ? '-' : '';

  return `${signPrefix}${intPart.toString()}.${fracStr}`;
};

const tokenizeFormula = (expression: string): Token[] => {
  if (expression.length === 0 || expression.length > MAX_FORMULA_LENGTH) {
    throw formulaError(`Formula expression length must be between 1 and ${MAX_FORMULA_LENGTH} characters`);
  }

  const tokens: Token[] = [];
  let i = 0;

  while (i < expression.length) {
    const ch = expression[i];

    if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') {
      i += 1;
      continue;
    }

    if (ch === '+' || ch === '-' || ch === '*' || ch === '/') {
      tokens.push({ kind: 'OP', op: ch, pos: i });
      i += 1;
      continue;
    }

    if (ch === '(') {
      tokens.push({ kind: 'LPAREN', pos: i });
      i += 1;
      continue;
    }

    if (ch === ')') {
      tokens.push({ kind: 'RPAREN', pos: i });
      i += 1;
      continue;
    }

    if (ch === ',') {
      tokens.push({ kind: 'COMMA', pos: i });
      i += 1;
      continue;
    }

    if (ch >= '0' && ch <= '9') {
      const start = i;
      let hasDot = false;

      while (i < expression.length) {
        const curr = expression[i];

        if (curr >= '0' && curr <= '9') {
          i += 1;
        } else if (curr === '.' && !hasDot) {
          hasDot = true;
          i += 1;
        } else {
          break;
        }
      }

      const raw = expression.slice(start, i);

      if (!DECIMAL_LITERAL_RE.test(raw)) {
        throw formulaError(`Invalid numeric literal "${raw}" at position ${start}`);
      }

      tokens.push({ kind: 'NUMBER', raw, pos: start });
      continue;
    }

    if (IDENTIFIER_START_RE.test(ch)) {
      const start = i;

      while (i < expression.length && IDENTIFIER_PART_RE.test(expression[i])) {
        i += 1;
      }

      const name = expression.slice(start, i);

      // Reject dot-segments containing blocked JS reflection/prototype identifiers.
      const segments = name.split('.');

      if (
        segments.some((seg) => seg.length === 0 || BLOCKED_IDENTIFIERS.has(seg.toLowerCase())) ||
        BLOCKED_IDENTIFIERS.has(name.toLowerCase())
      ) {
        throw formulaError(`Disallowed identifier "${name}" in formula`);
      }

      tokens.push({ kind: 'IDENT', name, pos: start });
      continue;
    }

    throw formulaError(`Unexpected character "${ch}" at position ${i}`);
  }

  tokens.push({ kind: 'EOF', pos: expression.length });

  return tokens;
};

/**
 * Pure recursive-descent parser with strict whitelist functions, bounded AST node count (<= 50),
 * bounded recursion depth (<= 16), and zero `eval()` / `new Function()`.
 */
export const parseFormulaAst = (expression: string): FormulaAstNode => {
  const tokens = tokenizeFormula(expression);
  let cursor = 0;
  let nodeCount = 0;

  const peek = (): Token => tokens[cursor];
  const consume = (): Token => {
    const token = tokens[cursor];
    cursor += 1;
    return token;
  };

  const countNode = <T extends FormulaAstNode>(node: T): T => {
    nodeCount += 1;

    if (nodeCount > MAX_FORMULA_AST_NODES) {
      throw formulaError(`Formula exceeds maximum complexity of ${MAX_FORMULA_AST_NODES} AST nodes`);
    }

    return node;
  };

  const parseExpression = (depth: number): FormulaAstNode => {
    if (depth > MAX_FORMULA_DEPTH) {
      throw formulaError(`Formula exceeds maximum nesting depth of ${MAX_FORMULA_DEPTH}`);
    }

    let left = parseTerm(depth + 1);

    while (peek().kind === 'OP' && (peek() as { op: string }).op !== '*' && (peek() as { op: string }).op !== '/') {
      const opToken = consume() as { kind: 'OP'; op: '+' | '-' };
      const right = parseTerm(depth + 1);
      left = countNode({ kind: 'binary', op: opToken.op, left, right });
    }

    return left;
  };

  const parseTerm = (depth: number): FormulaAstNode => {
    if (depth > MAX_FORMULA_DEPTH) {
      throw formulaError(`Formula exceeds maximum nesting depth of ${MAX_FORMULA_DEPTH}`);
    }

    let left = parseUnary(depth + 1);

    while (peek().kind === 'OP' && ((peek() as { op: string }).op === '*' || (peek() as { op: string }).op === '/')) {
      const opToken = consume() as { kind: 'OP'; op: '*' | '/' };
      const right = parseUnary(depth + 1);
      left = countNode({ kind: 'binary', op: opToken.op, left, right });
    }

    return left;
  };

  const parseUnary = (depth: number): FormulaAstNode => {
    if (depth > MAX_FORMULA_DEPTH) {
      throw formulaError(`Formula exceeds maximum nesting depth of ${MAX_FORMULA_DEPTH}`);
    }

    const token = peek();

    if (token.kind === 'OP' && token.op === '-') {
      consume();
      return countNode({ kind: 'unary_neg', operand: parseUnary(depth + 1) });
    }

    if (token.kind === 'OP' && token.op === '+') {
      consume();
      return parseUnary(depth + 1);
    }

    return parsePrimary(depth + 1);
  };

  const parsePrimary = (depth: number): FormulaAstNode => {
    if (depth > MAX_FORMULA_DEPTH) {
      throw formulaError(`Formula exceeds maximum nesting depth of ${MAX_FORMULA_DEPTH}`);
    }

    const token = peek();

    if (token.kind === 'NUMBER') {
      consume();
      const fixed = parseDecimalToFixed(token.raw);

      if (fixed === null) {
        throw formulaError(`Invalid numeric literal "${token.raw}"`);
      }

      return countNode({ kind: 'literal', value: fixed });
    }

    if (token.kind === 'IDENT') {
      consume();

      if (peek().kind === 'LPAREN') {
        const fnName = token.name.toUpperCase();

        if (!ALLOWED_FUNCTIONS.has(fnName)) {
          throw formulaError(`Unsupported formula function "${token.name}"`);
        }

        consume();
        const args: FormulaAstNode[] = [];

        if (peek().kind === 'RPAREN') {
          throw formulaError(`Function "${fnName}" requires at least 1 argument`);
        }

        while (true) {
          args.push(parseExpression(depth + 1));

          if (args.length > MAX_FORMULA_CALL_ARGS) {
            throw formulaError(`Function "${fnName}" exceeds maximum of ${MAX_FORMULA_CALL_ARGS} arguments`);
          }

          if (peek().kind === 'COMMA') {
            consume();
            continue;
          }

          break;
        }

        if (peek().kind !== 'RPAREN') {
          throw formulaError(`Expected closing ")" after arguments to "${fnName}"`);
        }

        consume();

        if (fnName === 'ROUND_HALF_UP' && (args.length < 1 || args.length > 2)) {
          throw formulaError('ROUND_HALF_UP accepts 1 or 2 arguments: ROUND_HALF_UP(expr, decimals?)');
        }

        if (fnName === 'PRORATE' && args.length !== 3) {
          throw formulaError('PRORATE requires exactly 3 arguments: PRORATE(amount, days, periodDays)');
        }

        if (fnName === 'SPLIT_PCT' && args.length !== 2) {
          throw formulaError('SPLIT_PCT requires exactly 2 arguments: SPLIT_PCT(total, bps)');
        }

        if (fnName === 'TIERED_PRICE' && (args.length < 3 || args.length % 2 === 0)) {
          throw formulaError(
            'TIERED_PRICE requires an odd number of >= 3 arguments: TIERED_PRICE(qty, cap1, rate1, ...)',
          );
        }

        return countNode({
          kind: 'call',
          fn: fnName as FormulaFunctionName,
          args,
        });
      }

      return countNode({ kind: 'field_ref', fieldExternalId: token.name });
    }

    if (token.kind === 'LPAREN') {
      consume();
      const inner = parseExpression(depth + 1);

      if (peek().kind !== 'RPAREN') {
        throw formulaError('Expected closing ")"');
      }

      consume();
      return inner;
    }

    throw formulaError(`Unexpected token at position ${token.pos}`);
  };

  const ast = parseExpression(0);

  if (peek().kind !== 'EOF') {
    throw formulaError(`Unexpected trailing token at position ${peek().pos}`);
  }

  return ast;
};

export const extractFormulaDependencies = (ast: FormulaAstNode): string[] => {
  const deps = new Set<string>();

  const walk = (node: FormulaAstNode): void => {
    if (node.kind === 'field_ref') {
      deps.add(node.fieldExternalId);
      return;
    }

    if (node.kind === 'unary_neg') {
      walk(node.operand);
      return;
    }

    if (node.kind === 'binary') {
      walk(node.left);
      walk(node.right);
      return;
    }

    if (node.kind === 'call') {
      for (const arg of node.args) {
        walk(arg);
      }
    }
  };

  walk(ast);

  return Array.from(deps);
};

export const evaluateFormulaAst = (ast: FormulaAstNode, valuesByExternalId: ReadonlyMap<string, bigint>): bigint => {
  switch (ast.kind) {
    case 'literal':
      return ast.value;

    case 'field_ref':
      return valuesByExternalId.get(ast.fieldExternalId) ?? BigInt(0);

    case 'unary_neg':
      return assertFixedWithinBounds(-evaluateFormulaAst(ast.operand, valuesByExternalId));

    case 'binary': {
      const left = evaluateFormulaAst(ast.left, valuesByExternalId);
      const right = evaluateFormulaAst(ast.right, valuesByExternalId);

      if (ast.op === '+') {
        return assertFixedWithinBounds(left + right);
      }

      if (ast.op === '-') {
        return assertFixedWithinBounds(left - right);
      }

      if (ast.op === '*') {
        // Exact scaled multiplication with half-away-from-zero rounding to FIXED_SCALE.
        const product = left * right;
        const isNegative = product < BigInt(0);
        const absProd = isNegative ? -product : product;
        const scaled = (absProd + FIXED_SCALE / BigInt(2)) / FIXED_SCALE;

        return assertFixedWithinBounds(isNegative ? -scaled : scaled);
      }

      if (right === BigInt(0)) {
        throw formulaError('Formula division by zero');
      }

      const numerator = left * FIXED_SCALE;
      const isNegative = numerator < BigInt(0) !== right < BigInt(0);
      const absNum = numerator < BigInt(0) ? -numerator : numerator;
      const absDen = right < BigInt(0) ? -right : right;
      const quotient = (absNum + absDen / BigInt(2)) / absDen;

      return assertFixedWithinBounds(isNegative ? -quotient : quotient);
    }

    case 'call': {
      const evaluated = ast.args.map((arg) => evaluateFormulaAst(arg, valuesByExternalId));

      if (ast.fn === 'SUM') {
        let sum = BigInt(0);

        for (const item of evaluated) {
          sum = assertFixedWithinBounds(sum + item);
        }

        return sum;
      }

      if (ast.fn === 'MIN') {
        return evaluated.reduce((min, item) => (item < min ? item : min), evaluated[0]);
      }

      if (ast.fn === 'MAX') {
        return evaluated.reduce((max, item) => (item > max ? item : max), evaluated[0]);
      }

      if (ast.fn === 'PRORATE') {
        const [amount, days, periodDays] = evaluated;

        if (periodDays <= BigInt(0)) {
          throw formulaError('PRORATE periodDays must be strictly positive');
        }

        if (days < BigInt(0)) {
          throw formulaError('PRORATE days cannot be negative');
        }

        const numerator = amount * days;
        const isNegative = numerator < BigInt(0);
        const absNum = isNegative ? -numerator : numerator;
        const quotient = (absNum + periodDays / BigInt(2)) / periodDays;

        return assertFixedWithinBounds(isNegative ? -quotient : quotient);
      }

      if (ast.fn === 'SPLIT_PCT') {
        const [total, bps] = evaluated;
        const maxBpsFixed = BigInt(10_000) * FIXED_SCALE;

        if (bps < BigInt(0) || bps > maxBpsFixed) {
          throw formulaError('SPLIT_PCT bps must be between 0 and 10000');
        }

        const numerator = total * bps;
        const isNegative = numerator < BigInt(0);
        const absNum = isNegative ? -numerator : numerator;
        const quotient = (absNum + maxBpsFixed / BigInt(2)) / maxBpsFixed;

        return assertFixedWithinBounds(isNegative ? -quotient : quotient);
      }

      if (ast.fn === 'TIERED_PRICE') {
        const qty = evaluated[0];

        if (qty < BigInt(0)) {
          throw formulaError('TIERED_PRICE quantity cannot be negative');
        }

        // Validate every tier cap and rate upfront so unreached tiers cannot hide invalid configs.
        let prevValidationCap = BigInt(0);

        for (let idx = 1; idx < evaluated.length; idx += 2) {
          const cap = evaluated[idx];
          const rate = evaluated[idx + 1];

          if (cap <= prevValidationCap) {
            throw formulaError('TIERED_PRICE tier caps must be strictly increasing');
          }

          if (rate < BigInt(0)) {
            throw formulaError('TIERED_PRICE tier rates cannot be negative');
          }

          prevValidationCap = cap;
        }

        let remaining = qty;
        let prevCap = BigInt(0);
        let total = BigInt(0);

        for (let idx = 1; idx < evaluated.length; idx += 2) {
          const cap = evaluated[idx];
          const rate = evaluated[idx + 1];
          const tierCapacity = cap - prevCap;
          const isLastTier = idx + 2 >= evaluated.length;
          const unitsInTier = isLastTier ? remaining : remaining < tierCapacity ? remaining : tierCapacity;

          if (unitsInTier > BigInt(0)) {
            const tierProd = unitsInTier * rate;
            const tierCost = (tierProd + FIXED_SCALE / BigInt(2)) / FIXED_SCALE;
            total = assertFixedWithinBounds(total + tierCost);
            remaining -= unitsInTier;
          }

          prevCap = cap;

          if (remaining <= BigInt(0)) {
            break;
          }
        }

        return total;
      }

      // ROUND_HALF_UP(value, decimals = 0)
      const decimalsFixed = evaluated.length === 2 ? evaluated[1] : BigInt(0);

      if (decimalsFixed % FIXED_SCALE !== BigInt(0)) {
        throw formulaError('ROUND_HALF_UP second argument must be an integer');
      }

      const decimals = Number(decimalsFixed / FIXED_SCALE);

      return roundHalfUpFixed(evaluated[0], decimals);
    }
  }
};

export type FormulaFieldNodeInput = {
  id?: number;
  externalId?: string | null;
  fieldMeta?: unknown;
  customText?: string;
  inserted?: boolean;
};

export const extractFormulaConfigFromMeta = (fieldMeta: unknown): FormulaFieldConfig | null => {
  if (!fieldMeta || typeof fieldMeta !== 'object') {
    return null;
  }

  const record = fieldMeta as Record<string, unknown>;

  if (!record.formula) {
    return null;
  }

  const parsed = ZFormulaFieldConfigSchema.safeParse(record.formula);

  if (!parsed.success) {
    throw formulaError(parsed.error.issues[0]?.message ?? 'Invalid formula configuration');
  }

  return parsed.data;
};

/**
 * Validates every formula field's AST and enforces a strictly acyclic dependency graph (DAG)
 * using Kahn's topological sort. Returns formula field entries in topological evaluation order.
 */
export const validateFormulaFieldGraph = <TField extends FormulaFieldNodeInput>(
  fields: readonly TField[],
): Array<{ field: TField; config: FormulaFieldConfig; ast: FormulaAstNode; deps: string[] }> => {
  const formulaEntries: Array<{
    index: number;
    field: TField;
    config: FormulaFieldConfig;
    ast: FormulaAstNode;
    deps: string[];
  }> = [];

  const externalIdCounts = new Map<string, number>();

  for (const field of fields) {
    if (field.externalId) {
      externalIdCounts.set(field.externalId, (externalIdCounts.get(field.externalId) ?? 0) + 1);
    }
  }

  const formulaIndexByExternalId = new Map<string, number>();

  for (let i = 0; i < fields.length; i += 1) {
    const field = fields[i];
    const config = extractFormulaConfigFromMeta(field.fieldMeta);

    if (!config) {
      continue;
    }

    const ast = parseFormulaAst(config.expression);
    const deps = extractFormulaDependencies(ast);

    for (const dep of deps) {
      if ((externalIdCounts.get(dep) ?? 0) > 1) {
        throw formulaError(`Formula references ambiguous duplicate field externalId "${dep}"`);
      }

      if (field.externalId && dep === field.externalId) {
        throw formulaError(`Circular formula dependency: field "${field.externalId}" cannot reference itself`);
      }
    }

    const entryIndex = formulaEntries.length;
    formulaEntries.push({
      index: entryIndex,
      field,
      config,
      ast,
      deps,
    });

    if (field.externalId) {
      formulaIndexByExternalId.set(field.externalId, entryIndex);
    }
  }

  if (formulaEntries.length === 0) {
    return [];
  }

  const inDegree = new Array<number>(formulaEntries.length).fill(0);
  const dependents: number[][] = Array.from({ length: formulaEntries.length }, () => []);

  for (const entry of formulaEntries) {
    for (const dep of entry.deps) {
      const depFormulaIdx = formulaIndexByExternalId.get(dep);

      if (depFormulaIdx !== undefined) {
        dependents[depFormulaIdx].push(entry.index);
        inDegree[entry.index] += 1;
      }
    }
  }

  const queue: number[] = [];

  for (let i = 0; i < inDegree.length; i += 1) {
    if (inDegree[i] === 0) {
      queue.push(i);
    }
  }

  const ordered: Array<{ field: TField; config: FormulaFieldConfig; ast: FormulaAstNode; deps: string[] }> = [];

  while (queue.length > 0) {
    const current = queue.shift() as number;
    const entry = formulaEntries[current];
    ordered.push({
      field: entry.field,
      config: entry.config,
      ast: entry.ast,
      deps: entry.deps,
    });

    for (const next of dependents[current]) {
      inDegree[next] -= 1;

      if (inDegree[next] === 0) {
        queue.push(next);
      }
    }
  }

  if (ordered.length !== formulaEntries.length) {
    throw formulaError('Circular dependency detected among formula fields');
  }

  return ordered;
};

export const extractNumericFixedFromField = (field: FormulaFieldNodeInput): bigint | null => {
  if (!field.inserted || !field.customText || !field.customText.trim()) {
    return null;
  }

  const trimmed = field.customText.trim();
  const metaRecord =
    field.fieldMeta && typeof field.fieldMeta === 'object' ? (field.fieldMeta as Record<string, unknown>) : null;

  // Respect explicit NUMBER field formatting before plain decimal parsing so European `1.500` reads as 1500, not 1.5.
  if (metaRecord && typeof metaRecord.numberFormat === 'string') {
    const separators = NUMBER_FORMAT_SEPARATORS[metaRecord.numberFormat];

    if (separators) {
      const normalized = trimmed.split(separators.group).join('').replace(separators.decimal, '.');
      const parsedFormatted = parseDecimalToFixed(normalized);

      if (parsedFormatted !== null) {
        return parsedFormatted;
      }
    }
  }

  const direct = parseDecimalToFixed(trimmed);

  if (direct !== null) {
    return direct;
  }

  // Handle unformatted numbers containing thousands separators when unambiguously formatted.
  if (/^[+-]?\d{1,3}(?:,\d{3})+(?:\.\d+)?$/.test(trimmed)) {
    const parsedUs = parseDecimalToFixed(trimmed.replace(/,/g, ''));

    if (parsedUs !== null) {
      return parsedUs;
    }
  }

  if (/^[+-]?\d{1,3}(?:\.\d{3})+(?:,\d+)?$/.test(trimmed)) {
    const parsedEu = parseDecimalToFixed(trimmed.replace(/\./g, '').replace(',', '.'));

    if (parsedEu !== null) {
      return parsedEu;
    }
  }

  if (/^[+-]?\d*,\d+$/.test(trimmed)) {
    const parsedCommaDecimal = parseDecimalToFixed(trimmed.replace(',', '.'));

    if (parsedCommaDecimal !== null) {
      return parsedCommaDecimal;
    }
  }

  if (metaRecord?.lineItemTable && trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed) as { kind?: unknown; grandTotalMinor?: unknown };

      if (
        parsed.kind === 'line_item_table' &&
        typeof parsed.grandTotalMinor === 'number' &&
        Number.isSafeInteger(parsed.grandTotalMinor)
      ) {
        return BigInt(parsed.grandTotalMinor) * FIXED_SCALE;
      }
    } catch {
      return null;
    }
  }

  return null;
};

/**
 * Deterministically recomputes all formula fields in topological order using exact
 * fixed-point BigInt arithmetic. Completely ignores any client-submitted formula values.
 */
export const recomputeEnvelopeFormulaFields = <TField extends FormulaFieldNodeInput & { id: number }>(
  fields: readonly TField[],
): Map<number, string> => {
  const orderedFormulas = validateFormulaFieldGraph(fields);
  const results = new Map<number, string>();

  if (orderedFormulas.length === 0) {
    return results;
  }

  const formulaFieldIds = new Set(orderedFormulas.map((entry) => entry.field.id));
  const valuesByExternalId = new Map<string, bigint>();

  for (const field of fields) {
    if (!field.externalId || formulaFieldIds.has(field.id)) {
      continue;
    }

    const numericVal = extractNumericFixedFromField(field);

    if (numericVal !== null) {
      valuesByExternalId.set(field.externalId, numericVal);
    }
  }

  for (const entry of orderedFormulas) {
    const computedFixed = evaluateFormulaAst(entry.ast, valuesByExternalId);
    const roundedFixed = roundHalfUpFixed(
      computedFixed,
      entry.config.outputMode === 'integer_minor' ? 0 : entry.config.precision,
    );
    const formatted = formatFixedValue(roundedFixed, entry.config.precision, entry.config.outputMode);

    results.set(entry.field.id, formatted);

    if (entry.field.externalId) {
      valuesByExternalId.set(entry.field.externalId, roundedFixed);
    }
  }

  return results;
};
