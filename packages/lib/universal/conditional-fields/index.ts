import { z } from 'zod';

import { AppError, AppErrorCode } from '../../errors/app-error';
import {
  evaluateFormulaAst,
  extractFormulaConfigFromMeta,
  extractFormulaDependencies,
  extractNumericFixedFromField,
  formatFixedValue,
  parseDecimalToFixed,
  parseFormulaAst,
  roundHalfUpFixed,
} from '../formula-ast';
import { parseAndRecomputeLineItemTableValue, ZLineItemTableConfigSchema } from '../line-item-table';

export const MAX_CONDITIONAL_RULE_DEPTH = 3;
export const MAX_CONDITIONAL_RULE_PREDICATES = 32;

export const ZFieldConditionOpSchema = z.enum(['eq', 'neq', 'in', 'checked', 'gt', 'lt']);
export type FieldConditionOp = z.infer<typeof ZFieldConditionOpSchema>;

export const ZFieldConditionLeafSchema = z.object({
  fieldExternalId: z.string().min(1).max(128),
  op: ZFieldConditionOpSchema,
  value: z.union([z.string(), z.number(), z.boolean(), z.array(z.union([z.string(), z.number()]))]).optional(),
});

export type FieldConditionLeaf = z.infer<typeof ZFieldConditionLeafSchema>;

export type FieldConditionRule =
  | FieldConditionLeaf
  | { all: FieldConditionRule[] }
  | { any: FieldConditionRule[] }
  | { not: FieldConditionRule };

// Non-lazy 3-level combinator schema aligned with MAX_CONDITIONAL_RULE_DEPTH so `zod-openapi`
// emits valid OpenAPI 3.0.3 JSON Schema with zero circular `$ref` errors.
const ZFieldRuleDepth1Schema = z.union([
  ZFieldConditionLeafSchema,
  z.object({
    all: z.array(ZFieldConditionLeafSchema).min(1).max(MAX_CONDITIONAL_RULE_PREDICATES),
  }),
  z.object({
    any: z.array(ZFieldConditionLeafSchema).min(1).max(MAX_CONDITIONAL_RULE_PREDICATES),
  }),
  z.object({
    not: ZFieldConditionLeafSchema,
  }),
]);

const ZFieldRuleDepth2Schema = z.union([
  ZFieldConditionLeafSchema,
  z.object({
    all: z.array(ZFieldRuleDepth1Schema).min(1).max(MAX_CONDITIONAL_RULE_PREDICATES),
  }),
  z.object({
    any: z.array(ZFieldRuleDepth1Schema).min(1).max(MAX_CONDITIONAL_RULE_PREDICATES),
  }),
  z.object({
    not: ZFieldRuleDepth1Schema,
  }),
]);

export const ZFieldRuleSchema = z.union([
  ZFieldConditionLeafSchema,
  z.object({
    all: z.array(ZFieldRuleDepth2Schema).min(1).max(MAX_CONDITIONAL_RULE_PREDICATES),
  }),
  z.object({
    any: z.array(ZFieldRuleDepth2Schema).min(1).max(MAX_CONDITIONAL_RULE_PREDICATES),
  }),
  z.object({
    not: ZFieldRuleDepth2Schema,
  }),
]);

const ruleError = (message: string): AppError => {
  return new AppError(AppErrorCode.UNPROCESSABLE_ENTITY, {
    message,
    statusCode: 422,
  });
};

const isLeafRule = (rule: FieldConditionRule): rule is FieldConditionLeaf => {
  return 'fieldExternalId' in rule;
};

export const validateFieldRuleStructure = (rule: FieldConditionRule): void => {
  let predicateCount = 0;

  const walk = (node: FieldConditionRule, depth: number): void => {
    if (depth > MAX_CONDITIONAL_RULE_DEPTH) {
      throw ruleError(`Conditional rule exceeds maximum nesting depth of ${MAX_CONDITIONAL_RULE_DEPTH}`);
    }

    if (isLeafRule(node)) {
      predicateCount += 1;

      if (predicateCount > MAX_CONDITIONAL_RULE_PREDICATES) {
        throw ruleError(`Conditional rule exceeds maximum of ${MAX_CONDITIONAL_RULE_PREDICATES} predicates`);
      }

      if (node.op === 'in' && !Array.isArray(node.value)) {
        throw ruleError('Conditional operator "in" requires an array value');
      }

      if ((node.op === 'gt' || node.op === 'lt') && (typeof node.value !== 'number' || !Number.isFinite(node.value))) {
        throw ruleError(`Conditional operator "${node.op}" requires a finite numeric value`);
      }

      return;
    }

    if ('not' in node) {
      walk(node.not, depth + 1);
      return;
    }

    const children = 'all' in node ? node.all : node.any;

    for (const child of children) {
      walk(child, depth + 1);
    }
  };

  walk(rule, 0);
};

export const extractRuleDependencies = (rule: FieldConditionRule): string[] => {
  const deps = new Set<string>();

  const walk = (node: FieldConditionRule): void => {
    if (isLeafRule(node)) {
      deps.add(node.fieldExternalId);
      return;
    }

    if ('not' in node) {
      walk(node.not);
      return;
    }

    const children = 'all' in node ? node.all : node.any;

    for (const child of children) {
      walk(child);
    }
  };

  walk(rule);

  return Array.from(deps);
};

export type ConditionalFieldMetaRules = {
  visibilityRule: FieldConditionRule | null;
  requiredRule: FieldConditionRule | null;
  baseRequired: boolean;
};

export const extractConditionalRulesFromMeta = (fieldMeta: unknown): ConditionalFieldMetaRules => {
  if (!fieldMeta || typeof fieldMeta !== 'object') {
    return {
      visibilityRule: null,
      requiredRule: null,
      baseRequired: false,
    };
  }

  const record = fieldMeta as Record<string, unknown>;
  let visibilityRule: FieldConditionRule | null = null;
  let requiredRule: FieldConditionRule | null = null;

  if (record.visibilityRule !== undefined && record.visibilityRule !== null) {
    const parsed = ZFieldRuleSchema.safeParse(record.visibilityRule);

    if (!parsed.success) {
      throw ruleError(parsed.error.issues[0]?.message ?? 'Invalid visibilityRule definition');
    }

    validateFieldRuleStructure(parsed.data);
    visibilityRule = parsed.data;
  }

  if (record.requiredRule !== undefined && record.requiredRule !== null) {
    const parsed = ZFieldRuleSchema.safeParse(record.requiredRule);

    if (!parsed.success) {
      throw ruleError(parsed.error.issues[0]?.message ?? 'Invalid requiredRule definition');
    }

    validateFieldRuleStructure(parsed.data);
    requiredRule = parsed.data;
  }

  return {
    visibilityRule,
    requiredRule,
    baseRequired: record.required === true,
  };
};

export type ConditionalFieldNodeInput = {
  id?: number;
  externalId?: string | null;
  type?: string;
  customText?: string;
  inserted?: boolean;
  fieldMeta?: unknown;
  recipientId?: number;
};

/**
 * Validates that the combined conditional-rule and formula dependency graph across all
 * envelope fields is strictly acyclic (Kahn's topological sort). Rejects cycles with 422.
 */
export const validateConditionalRuleGraph = <TField extends ConditionalFieldNodeInput>(
  fields: readonly TField[],
): number[] => {
  const externalIdCounts = new Map<string, number>();
  const indexByExternalId = new Map<string, number>();

  for (let i = 0; i < fields.length; i += 1) {
    const extId = fields[i].externalId;

    if (extId) {
      externalIdCounts.set(extId, (externalIdCounts.get(extId) ?? 0) + 1);
      indexByExternalId.set(extId, i);
    }
  }

  const inDegree = new Array<number>(fields.length).fill(0);
  const dependents: number[][] = Array.from({ length: fields.length }, () => []);

  for (let i = 0; i < fields.length; i += 1) {
    const field = fields[i];
    const { visibilityRule, requiredRule } = extractConditionalRulesFromMeta(field.fieldMeta);
    const deps = new Set<string>();

    if (visibilityRule) {
      for (const dep of extractRuleDependencies(visibilityRule)) {
        deps.add(dep);
      }
    }

    if (requiredRule) {
      for (const dep of extractRuleDependencies(requiredRule)) {
        deps.add(dep);
      }
    }

    const formulaConfig = extractFormulaConfigFromMeta(field.fieldMeta);

    if (formulaConfig) {
      const ast = parseFormulaAst(formulaConfig.expression);

      for (const dep of extractFormulaDependencies(ast)) {
        deps.add(dep);
      }
    }

    for (const dep of deps) {
      if ((externalIdCounts.get(dep) ?? 0) > 1) {
        throw ruleError(`Conditional rule references ambiguous duplicate field externalId "${dep}"`);
      }

      if (field.externalId && dep === field.externalId) {
        throw ruleError(`Circular conditional rule: field "${field.externalId}" cannot reference itself`);
      }

      const depIndex = indexByExternalId.get(dep);

      if (depIndex !== undefined) {
        dependents[depIndex].push(i);
        inDegree[i] += 1;
      }
    }
  }

  const queue: number[] = [];

  for (let i = 0; i < inDegree.length; i += 1) {
    if (inDegree[i] === 0) {
      queue.push(i);
    }
  }

  const topoOrder: number[] = [];

  while (queue.length > 0) {
    const current = queue.shift() as number;
    topoOrder.push(current);

    for (const next of dependents[current]) {
      inDegree[next] -= 1;

      if (inDegree[next] === 0) {
        queue.push(next);
      }
    }
  }

  if (topoOrder.length !== fields.length) {
    throw ruleError('Circular conditional field rule dependency detected');
  }

  return topoOrder;
};

type ResolvedFieldSnapshot = {
  inserted: boolean;
  rawText: string;
  selectedValues: string[];
  isChecked: boolean;
  numericFixed: bigint | null;
};

const extractOptionValuesFromMeta = (fieldMeta: unknown): Array<{ value: string }> => {
  if (!fieldMeta || typeof fieldMeta !== 'object') {
    return [];
  }

  const values = (fieldMeta as { values?: unknown }).values;

  if (!Array.isArray(values)) {
    return [];
  }

  return values.filter(
    (entry): entry is { value: string } =>
      Boolean(entry) && typeof entry === 'object' && typeof (entry as { value?: unknown }).value === 'string',
  );
};

const buildFieldSnapshot = (
  field: ConditionalFieldNodeInput,
  visible: boolean,
  effectiveInserted: boolean,
  effectiveCustomText: string,
  overrideNumericFixed?: bigint | null,
): ResolvedFieldSnapshot => {
  if (!visible || !effectiveInserted) {
    return {
      inserted: false,
      rawText: '',
      selectedValues: [],
      isChecked: false,
      numericFixed: null,
    };
  }

  const trimmed = effectiveCustomText.trim();
  const fieldType = field.type?.toUpperCase();
  const options = extractOptionValuesFromMeta(field.fieldMeta);

  if (fieldType === 'CHECKBOX') {
    let selectedValues: string[] = [];
    let hasSelection = false;

    if (trimmed.startsWith('[')) {
      let parsedIndices: number[] | null = null;

      try {
        const rawParsed = JSON.parse(trimmed) as unknown;

        if (
          Array.isArray(rawParsed) &&
          rawParsed.every((item) => typeof item === 'number' && Number.isInteger(item) && item >= 0)
        ) {
          parsedIndices = rawParsed;
        }
      } catch {
        parsedIndices = null;
      }

      if (parsedIndices !== null) {
        hasSelection = parsedIndices.length > 0;
        selectedValues = parsedIndices.map((idx) => options[idx]?.value ?? String(idx)).filter((val) => val.length > 0);
      } else {
        selectedValues = trimmed
          .split(',')
          .map((item) => item.trim())
          .filter((item) => item.length > 0);
        hasSelection = selectedValues.length > 0;
      }
    } else if (trimmed.length > 0) {
      selectedValues = trimmed
        .split(',')
        .map((item) => item.trim())
        .filter((item) => item.length > 0);
      hasSelection = selectedValues.length > 0;
    }

    return {
      inserted: hasSelection,
      rawText: selectedValues.join(','),
      selectedValues,
      isChecked: hasSelection,
      numericFixed: null,
    };
  }

  if (fieldType === 'RADIO') {
    let resolvedValue = trimmed;
    let matchedOptionIndex = false;

    if (/^\d+$/.test(trimmed) && options.length > 0) {
      const idx = Number(trimmed);

      if (options[idx] !== undefined) {
        resolvedValue = options[idx].value;
        matchedOptionIndex = true;
      }
    }

    const hasSelection = matchedOptionIndex || resolvedValue.length > 0;

    return {
      inserted: hasSelection,
      rawText: resolvedValue,
      selectedValues: resolvedValue.length > 0 ? [resolvedValue] : [],
      isChecked: hasSelection,
      numericFixed: resolvedValue.length > 0 ? parseDecimalToFixed(resolvedValue) : null,
    };
  }

  const numericFixed =
    overrideNumericFixed !== undefined
      ? overrideNumericFixed
      : extractNumericFixedFromField({
          ...field,
          inserted: true,
          customText: effectiveCustomText,
        });

  const normalizedLower = trimmed.toLowerCase();
  const isChecked = trimmed.length > 0 && normalizedLower !== 'false' && trimmed !== '0';

  return {
    inserted: trimmed.length > 0,
    rawText: trimmed,
    selectedValues: trimmed.length > 0 ? [trimmed] : [],
    isChecked,
    numericFixed,
  };
};

const evaluateLeafPredicate = (
  leaf: FieldConditionLeaf,
  snapshotsByExternalId: ReadonlyMap<string, ResolvedFieldSnapshot>,
): boolean => {
  const snapshot = snapshotsByExternalId.get(leaf.fieldExternalId);
  const inserted = snapshot?.inserted ?? false;
  const rawText = snapshot?.rawText ?? '';
  const selectedValues = snapshot?.selectedValues ?? [];

  switch (leaf.op) {
    case 'checked': {
      const expected = leaf.value === undefined ? true : leaf.value;

      if (typeof expected === 'boolean') {
        const isChecked = snapshot?.isChecked ?? false;
        return expected ? isChecked : !isChecked;
      }

      if (typeof expected === 'string') {
        return inserted && selectedValues.includes(expected);
      }

      return false;
    }

    case 'eq': {
      if (leaf.value === undefined) {
        return false;
      }

      if (typeof leaf.value === 'number') {
        const leftFixed = snapshot?.numericFixed ?? parseDecimalToFixed(rawText);
        const rightFixed = parseDecimalToFixed(String(leaf.value));

        return leftFixed !== null && rightFixed !== null && leftFixed === rightFixed;
      }

      if (typeof leaf.value === 'boolean') {
        const boolVal = snapshot?.isChecked ?? false;
        return boolVal === leaf.value;
      }

      if (typeof leaf.value === 'string') {
        if (selectedValues.length === 1) {
          return selectedValues[0] === leaf.value;
        }

        return rawText === leaf.value;
      }

      return false;
    }

    case 'neq': {
      if (leaf.value === undefined) {
        return false;
      }

      if (typeof leaf.value === 'number') {
        const leftFixed = snapshot?.numericFixed ?? parseDecimalToFixed(rawText);
        const rightFixed = parseDecimalToFixed(String(leaf.value));

        return leftFixed === null || rightFixed === null || leftFixed !== rightFixed;
      }

      if (typeof leaf.value === 'boolean') {
        const boolVal = snapshot?.isChecked ?? false;
        return boolVal !== leaf.value;
      }

      if (typeof leaf.value === 'string') {
        if (selectedValues.length === 1) {
          return selectedValues[0] !== leaf.value;
        }

        return rawText !== leaf.value;
      }

      return true;
    }

    case 'in': {
      if (!Array.isArray(leaf.value) || !inserted || selectedValues.length === 0) {
        return false;
      }

      return leaf.value.some((target) => {
        if (typeof target === 'number') {
          const rightFixed = parseDecimalToFixed(String(target));

          return selectedValues.some((item) => {
            const leftFixed = parseDecimalToFixed(item);

            return leftFixed !== null && rightFixed !== null && leftFixed === rightFixed;
          });
        }

        return selectedValues.includes(target);
      });
    }

    case 'gt':
    case 'lt': {
      if (typeof leaf.value !== 'number' || !Number.isFinite(leaf.value) || !inserted) {
        return false;
      }

      const leftFixed = snapshot?.numericFixed ?? parseDecimalToFixed(rawText);
      const rightFixed = parseDecimalToFixed(String(leaf.value));

      if (leftFixed === null || rightFixed === null) {
        return false;
      }

      return leaf.op === 'gt' ? leftFixed > rightFixed : leftFixed < rightFixed;
    }
  }
};

export const evaluateFieldRule = (
  rule: FieldConditionRule,
  snapshotsByExternalId: ReadonlyMap<string, ResolvedFieldSnapshot>,
): boolean => {
  if (isLeafRule(rule)) {
    return evaluateLeafPredicate(rule, snapshotsByExternalId);
  }

  if ('not' in rule) {
    return !evaluateFieldRule(rule.not, snapshotsByExternalId);
  }

  if ('all' in rule) {
    return rule.all.every((child) => evaluateFieldRule(child, snapshotsByExternalId));
  }

  return rule.any.some((child) => evaluateFieldRule(child, snapshotsByExternalId));
};

export type EvaluatedFieldRuleState = {
  visible: boolean;
  required: boolean;
  conditionallyRequired: boolean;
};

export type EvaluateEnvelopeSmartFieldsOptions<TField> = {
  /**
   * Optional predicate controlling which visible formula fields are evaluated in this pass
   * (e.g., skipping unsigned future recipients' formulas to prevent sequential division-by-zero deadlocks).
   */
  shouldEvaluateFormula?: (field: TField) => boolean;
  /**
   * When true (UI live preview), formula evaluation errors (e.g., transient division by zero
   * while the signer has not filled the denominator yet) are caught per-field instead of throwing.
   */
  tolerateFormulaErrors?: boolean;
};

export type EvaluatedEnvelopeSmartFieldsResult = {
  ruleStates: Map<number, EvaluatedFieldRuleState>;
  recomputedLineItemValues: Map<number, string>;
  recomputedFormulaValues: Map<number, string>;
};

/**
 * Unified single-pass topological evaluator for conditional visibility/requirement rules,
 * inserted line-item tables, and AST formula fields. Hidden fields are never evaluated
 * as formulas and always present empty snapshots to downstream dependent fields.
 */
export const evaluateEnvelopeSmartFields = <TField extends ConditionalFieldNodeInput & { id: number }>(
  fields: readonly TField[],
  options: EvaluateEnvelopeSmartFieldsOptions<TField> = {},
): EvaluatedEnvelopeSmartFieldsResult => {
  const topoOrder = validateConditionalRuleGraph(fields);
  const snapshots = new Map<string, ResolvedFieldSnapshot>();
  const numericValues = new Map<string, bigint>();
  const ruleStates = new Map<number, EvaluatedFieldRuleState>();
  const recomputedLineItemValues = new Map<number, string>();
  const recomputedFormulaValues = new Map<number, string>();

  for (const idx of topoOrder) {
    const field = fields[idx];
    const { visibilityRule, requiredRule, baseRequired } = extractConditionalRulesFromMeta(field.fieldMeta);

    const visible = visibilityRule ? evaluateFieldRule(visibilityRule, snapshots) : true;

    if (!visible) {
      ruleStates.set(field.id, {
        visible: false,
        required: false,
        conditionallyRequired: false,
      });

      if (field.externalId) {
        snapshots.set(field.externalId, buildFieldSnapshot(field, false, false, ''));
      }

      continue;
    }

    const conditionallyRequired = requiredRule ? evaluateFieldRule(requiredRule, snapshots) : false;
    const required = baseRequired || conditionallyRequired;

    ruleStates.set(field.id, {
      visible: true,
      required,
      conditionallyRequired,
    });

    let effectiveInserted = Boolean(field.inserted);
    let effectiveCustomText = field.customText ?? '';
    let resolvedNumeric: bigint | null | undefined;

    const metaRecord =
      field.fieldMeta && typeof field.fieldMeta === 'object' ? (field.fieldMeta as Record<string, unknown>) : null;

    // Recompute inserted visible line-item tables in topological order so downstream formulas & rules see canonical totals.
    if (effectiveInserted && metaRecord?.lineItemTable) {
      const parsedTableConfig = ZLineItemTableConfigSchema.safeParse(metaRecord.lineItemTable);

      if (parsedTableConfig.success) {
        const computedTable = parseAndRecomputeLineItemTableValue(parsedTableConfig.data, effectiveCustomText, {
          allowExistingComputed: true,
        });
        effectiveCustomText = JSON.stringify(computedTable);
        recomputedLineItemValues.set(field.id, effectiveCustomText);
        resolvedNumeric = BigInt(computedTable.grandTotalMinor) * BigInt(1_000_000);
      }
    }

    const formulaConfig = extractFormulaConfigFromMeta(field.fieldMeta);

    if (formulaConfig && (!options.shouldEvaluateFormula || options.shouldEvaluateFormula(field))) {
      try {
        const ast = parseFormulaAst(formulaConfig.expression);
        const computedFixed = evaluateFormulaAst(ast, numericValues);
        const roundedFixed = roundHalfUpFixed(
          computedFixed,
          formulaConfig.outputMode === 'integer_minor' ? 0 : formulaConfig.precision,
        );
        const formatted = formatFixedValue(roundedFixed, formulaConfig.precision, formulaConfig.outputMode);

        effectiveInserted = true;
        effectiveCustomText = formatted;
        resolvedNumeric = roundedFixed;
        recomputedFormulaValues.set(field.id, formatted);
      } catch (err) {
        if (!options.tolerateFormulaErrors) {
          throw err;
        }

        effectiveInserted = false;
        effectiveCustomText = '';
        resolvedNumeric = null;
      }
    }

    if (field.externalId) {
      const snapshot = buildFieldSnapshot(field, true, effectiveInserted, effectiveCustomText, resolvedNumeric);
      snapshots.set(field.externalId, snapshot);

      if (snapshot.numericFixed !== null) {
        numericValues.set(field.externalId, snapshot.numericFixed);
      }
    }
  }

  return {
    ruleStates,
    recomputedLineItemValues,
    recomputedFormulaValues,
  };
};

/**
 * Evaluates all conditional visibility & requirement rules in topological order.
 * Hidden fields have their effective values cleared for downstream rules and are never required.
 */
export const evaluateEnvelopeFieldRules = <TField extends ConditionalFieldNodeInput & { id: number }>(
  fields: readonly TField[],
): Map<number, EvaluatedFieldRuleState> => {
  return evaluateEnvelopeSmartFields(fields, {
    tolerateFormulaErrors: true,
  }).ruleStates;
};
