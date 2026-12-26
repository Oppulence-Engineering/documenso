import { z } from 'zod';

export const ZRecipientRoutingConditionOperatorSchema = z.enum([
  'eq',
  'neq',
  'gt',
  'gte',
  'lt',
  'lte',
  'in',
  'checked',
]);

export type TRecipientRoutingConditionOperator = z.infer<typeof ZRecipientRoutingConditionOperatorSchema>;

export const ZRecipientRoutingConditionSchema = z
  .object({
    whenFieldExternalId: z.string().trim().min(1).max(128),
    operator: ZRecipientRoutingConditionOperatorSchema,
    value: z.union([z.string().max(1000), z.number().finite(), z.boolean(), z.array(z.string().max(500)).max(100)]),
  })
  .superRefine((condition, ctx) => {
    if (condition.operator === 'in' && !Array.isArray(condition.value)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['value'],
        message: 'Operator "in" requires an array of strings',
      });
    }

    if (condition.operator === 'checked' && typeof condition.value !== 'boolean') {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['value'],
        message: 'Operator "checked" requires a boolean value',
      });
    }

    if (
      (condition.operator === 'gt' ||
        condition.operator === 'gte' ||
        condition.operator === 'lt' ||
        condition.operator === 'lte') &&
      typeof condition.value !== 'number'
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['value'],
        message: `Operator "${condition.operator}" requires a finite numeric value`,
      });
    }
  });

export type TRecipientRoutingCondition = z.infer<typeof ZRecipientRoutingConditionSchema>;

export type RoutingConditionFieldSnapshot = {
  externalId: string | null;
  customText: string;
  inserted: boolean;
};

const parseStrictFiniteNumber = (raw: string): number | null => {
  const cleaned = raw.replace(/[$,\s]/g, '').trim();

  if (!cleaned) {
    return null;
  }

  const parsed = Number(cleaned);

  return Number.isFinite(parsed) ? parsed : null;
};

const isFieldChecked = (field: RoutingConditionFieldSnapshot | undefined): boolean => {
  if (!field || !field.inserted) {
    return false;
  }

  const normalized = field.customText.trim().toLowerCase();

  if (!normalized || normalized === 'false' || normalized === '0' || normalized === 'no') {
    return false;
  }

  return true;
};

/**
 * Deterministically evaluates a declarative recipient routing predicate against
 * envelope fields (zero `eval()`, zero dynamic code execution).
 *
 * Returns `true` when the recipient should be routed/activated, or `false` when
 * the recipient should be marked `SKIPPED_BY_CONDITION`.
 */
export const evaluateRecipientRoutingCondition = (
  rawCondition: unknown,
  fields: readonly RoutingConditionFieldSnapshot[],
): { matched: boolean; condition: TRecipientRoutingCondition | null } => {
  if (rawCondition === null || rawCondition === undefined) {
    return {
      matched: true,
      condition: null,
    };
  }

  const parsed = ZRecipientRoutingConditionSchema.safeParse(rawCondition);

  if (!parsed.success) {
    // Malformed stored condition fails safe by not silently skipping a required signer.
    return {
      matched: true,
      condition: null,
    };
  }

  const condition = parsed.data;
  const targetField =
    fields.find((field) => field.externalId === condition.whenFieldExternalId && field.inserted) ??
    fields.find((field) => field.externalId === condition.whenFieldExternalId);

  const rawValue = targetField && targetField.inserted ? targetField.customText.trim() : '';

  switch (condition.operator) {
    case 'checked': {
      return {
        matched: isFieldChecked(targetField) === Boolean(condition.value),
        condition,
      };
    }

    case 'eq': {
      if (typeof condition.value === 'number') {
        const numeric = parseStrictFiniteNumber(rawValue);
        return {
          matched: numeric !== null && numeric === condition.value,
          condition,
        };
      }

      if (typeof condition.value === 'boolean') {
        return {
          matched: isFieldChecked(targetField) === condition.value,
          condition,
        };
      }

      return {
        matched: rawValue === String(condition.value),
        condition,
      };
    }

    case 'neq': {
      if (typeof condition.value === 'number') {
        const numeric = parseStrictFiniteNumber(rawValue);
        return {
          matched: numeric === null || numeric !== condition.value,
          condition,
        };
      }

      if (typeof condition.value === 'boolean') {
        return {
          matched: isFieldChecked(targetField) !== condition.value,
          condition,
        };
      }

      return {
        matched: rawValue !== String(condition.value),
        condition,
      };
    }

    case 'gt':
    case 'gte':
    case 'lt':
    case 'lte': {
      const numeric = parseStrictFiniteNumber(rawValue);
      const threshold = Number(condition.value);

      if (numeric === null || !Number.isFinite(threshold)) {
        return {
          matched: false,
          condition,
        };
      }

      if (condition.operator === 'gt') {
        return { matched: numeric > threshold, condition };
      }

      if (condition.operator === 'gte') {
        return { matched: numeric >= threshold, condition };
      }

      if (condition.operator === 'lt') {
        return { matched: numeric < threshold, condition };
      }

      return { matched: numeric <= threshold, condition };
    }

    case 'in': {
      const allowedValues = Array.isArray(condition.value) ? condition.value : [];

      if (!rawValue) {
        return { matched: false, condition };
      }

      const tokens = rawValue
        .split(',')
        .map((part) => part.trim())
        .filter((part) => part.length > 0);

      const matched = allowedValues.includes(rawValue) || tokens.some((token) => allowedValues.includes(token));

      return { matched, condition };
    }
  }
};
