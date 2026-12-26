import { z } from 'zod';

import { AppError, AppErrorCode } from '../../errors/app-error';
import {
  extractFormulaConfigFromMeta,
  extractFormulaDependencies,
  parseDecimalToFixed,
  parseFormulaAst,
} from '../formula-ast';

export const MAX_CONDITIONAL_RULE_DEPTH = 5;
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

// Non-lazy bounded combinator schema so `zod-openapi` emits clean OpenAPI 3.0.3 JSON Schema
// without unregistered circular `$ref` errors while supporting nested all/any/not expressions.
const ZFieldRuleNestedSchema = z.union([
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

export const ZFieldRuleSchema = z.union([
  ZFieldConditionLeafSchema,
  z.object({
    all: z.array(ZFieldRuleNestedSchema).min(1).max(MAX_CONDITIONAL_RULE_PREDICATES),
  }),
  z.object({
    any: z.array(ZFieldRuleNestedSchema).min(1).max(MAX_CONDITIONAL_RULE_PREDICATES),
  }),
  z.object({
    not: ZFieldRuleNestedSchema,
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

    // Include formula dependencies so mixed conditional-rule + formula cycles are also caught.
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
  type?: string;
};

const evaluateLeafPredicate = (
  leaf: FieldConditionLeaf,
  snapshotsByExternalId: ReadonlyMap<string, ResolvedFieldSnapshot>,
): boolean => {
  const snapshot = snapshotsByExternalId.get(leaf.fieldExternalId);
  const inserted = snapshot?.inserted ?? false;
  const rawText = inserted ? (snapshot?.rawText ?? '').trim() : '';

  switch (leaf.op) {
    case 'checked': {
      const expected = leaf.value === undefined ? true : leaf.value;

      if (typeof expected === 'boolean') {
        const isChecked = inserted && rawText.length > 0 && rawText.toLowerCase() !== 'false' && rawText !== '0';

        return expected ? isChecked : !isChecked;
      }

      if (typeof expected === 'string') {
        const items = rawText
          .split(',')
          .map((item) => item.trim())
          .filter(Boolean);

        return inserted && items.includes(expected);
      }

      return false;
    }

    case 'eq': {
      if (leaf.value === undefined) {
        return false;
      }

      if (typeof leaf.value === 'number') {
        const leftFixed = parseDecimalToFixed(rawText);
        const rightFixed = parseDecimalToFixed(String(leaf.value));

        return leftFixed !== null && rightFixed !== null && leftFixed === rightFixed;
      }

      if (typeof leaf.value === 'boolean') {
        const normalized = rawText.toLowerCase();
        const boolVal = inserted && normalized !== '' && normalized !== 'false' && normalized !== '0';

        return boolVal === leaf.value;
      }

      if (typeof leaf.value === 'string') {
        return rawText === leaf.value;
      }

      return false;
    }

    case 'neq': {
      if (leaf.value === undefined) {
        return false;
      }

      if (typeof leaf.value === 'number') {
        const leftFixed = parseDecimalToFixed(rawText);
        const rightFixed = parseDecimalToFixed(String(leaf.value));

        return leftFixed === null || rightFixed === null || leftFixed !== rightFixed;
      }

      if (typeof leaf.value === 'boolean') {
        const normalized = rawText.toLowerCase();
        const boolVal = inserted && normalized !== '' && normalized !== 'false' && normalized !== '0';

        return boolVal !== leaf.value;
      }

      if (typeof leaf.value === 'string') {
        return rawText !== leaf.value;
      }

      return true;
    }

    case 'in': {
      if (!Array.isArray(leaf.value) || !inserted || rawText.length === 0) {
        return false;
      }

      const candidateItems = rawText.includes(',') ? rawText.split(',').map((item) => item.trim()) : [rawText];

      return leaf.value.some((target) => {
        if (typeof target === 'number') {
          const rightFixed = parseDecimalToFixed(String(target));

          return candidateItems.some((item) => {
            const leftFixed = parseDecimalToFixed(item);

            return leftFixed !== null && rightFixed !== null && leftFixed === rightFixed;
          });
        }

        return candidateItems.includes(target);
      });
    }

    case 'gt':
    case 'lt': {
      if (typeof leaf.value !== 'number' || !Number.isFinite(leaf.value) || !inserted) {
        return false;
      }

      const leftFixed = parseDecimalToFixed(rawText);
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
};

/**
 * Evaluates all conditional visibility & requirement rules in topological order.
 * Hidden fields have their effective values cleared for downstream rules and are never required.
 */
export const evaluateEnvelopeFieldRules = <TField extends ConditionalFieldNodeInput & { id: number }>(
  fields: readonly TField[],
): Map<number, EvaluatedFieldRuleState> => {
  const topoOrder = validateConditionalRuleGraph(fields);
  const snapshots = new Map<string, ResolvedFieldSnapshot>();
  const states = new Map<number, EvaluatedFieldRuleState>();

  for (const idx of topoOrder) {
    const field = fields[idx];
    const { visibilityRule, requiredRule, baseRequired } = extractConditionalRulesFromMeta(field.fieldMeta);

    const visible = visibilityRule ? evaluateFieldRule(visibilityRule, snapshots) : true;
    const required = visible
      ? baseRequired || (requiredRule ? evaluateFieldRule(requiredRule, snapshots) : false)
      : false;

    states.set(field.id, {
      visible,
      required,
    });

    if (field.externalId) {
      snapshots.set(field.externalId, {
        inserted: visible && Boolean(field.inserted),
        rawText: visible && field.inserted ? (field.customText ?? '') : '',
        type: field.type,
      });
    }
  }

  return states;
};
