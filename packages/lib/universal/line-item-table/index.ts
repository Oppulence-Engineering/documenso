import { z } from 'zod';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { formatCurrencyMinorDisplay } from '../typed-fields';

const ISO_CURRENCY_RE = /^[A-Z]{3}$/;
const ITEM_KEY_RE = /^[A-Za-z0-9_.-]+$/;

export const ZLineItemRowDefinitionSchema = z.object({
  itemKey: z
    .string()
    .min(1)
    .max(64)
    .regex(ITEM_KEY_RE, 'itemKey must contain only alphanumeric, _, ., or - characters'),
  label: z.string().min(1).max(200),
  unitAmountMinor: z.number().int().min(-Number.MAX_SAFE_INTEGER).max(Number.MAX_SAFE_INTEGER),
  allowNegative: z.boolean().optional().default(false),
  selectionGroup: z
    .string()
    .min(1)
    .max(64)
    .regex(ITEM_KEY_RE, 'selectionGroup must contain only alphanumeric, _, ., or - characters')
    .optional(),
  currency: z.string().regex(ISO_CURRENCY_RE, 'Currency must be a 3-letter uppercase ISO-4217 code'),
  selectable: z.boolean().optional().default(true),
  selectedDefault: z.boolean().optional().default(true),
  quantityEditable: z.boolean().optional().default(false),
  defaultQty: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER).optional().default(1),
  minQty: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER).optional().default(1),
  maxQty: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER).optional().default(100),
  taxRateBps: z.number().int().min(0).max(10_000).optional().default(0),
});

export type LineItemRowDefinition = z.infer<typeof ZLineItemRowDefinitionSchema>;

export const ZLineItemTableConfigSchema = z.object({
  currency: z.string().regex(ISO_CURRENCY_RE, 'Currency must be a 3-letter uppercase ISO-4217 code'),
  allowNegativeTotal: z.boolean().optional().default(false),
  requiredSelectionGroups: z.array(z.string().min(1).max(64).regex(ITEM_KEY_RE)).max(32).optional(),
  rows: z.array(ZLineItemRowDefinitionSchema).min(1).max(100),
});

export type LineItemTableConfig = z.infer<typeof ZLineItemTableConfigSchema>;
export type LineItemTableConfigInput = z.input<typeof ZLineItemTableConfigSchema>;

export const ZLineItemSignerRowInputSchema = z
  .object({
    itemKey: z.string().min(1).max(64),
    selected: z.boolean().optional(),
    quantity: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER).optional(),
  })
  .strict();

export const ZLineItemSignerPayloadSchema = z
  .object({
    selections: z.array(ZLineItemSignerRowInputSchema).max(100),
  })
  .strict();

export type LineItemSignerSelection = z.infer<typeof ZLineItemSignerRowInputSchema>;

export const ZComputedLineItemRowSchema = z.object({
  itemKey: z.string(),
  label: z.string(),
  selectionGroup: z.string().optional(),
  selected: z.boolean(),
  quantity: z.number().int().min(0),
  unitAmountMinor: z.number().int(),
  taxRateBps: z.number().int().min(0).max(10_000),
  lineSubtotalMinor: z.number().int(),
  lineTaxMinor: z.number().int(),
  lineTotalMinor: z.number().int(),
});

export const ZComputedLineItemTableSchema = z.object({
  kind: z.literal('line_item_table'),
  currency: z.string().regex(ISO_CURRENCY_RE),
  items: z.array(ZComputedLineItemRowSchema),
  subtotalMinor: z.number().int(),
  taxTotalMinor: z.number().int(),
  grandTotalMinor: z.number().int(),
});

export type ComputedLineItemTable = z.infer<typeof ZComputedLineItemTableSchema>;

const lineItemError = (message: string): AppError => {
  return new AppError(AppErrorCode.UNPROCESSABLE_ENTITY, {
    message,
    statusCode: 422,
  });
};

const assertSafeMinorInt = (val: bigint, label: string, allowNegative = false): number => {
  const minVal = allowNegative ? -BigInt(Number.MAX_SAFE_INTEGER) : BigInt(0);

  if (val < minVal || val > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw lineItemError(`${label} exceeds safe integer minor-unit bounds`);
  }

  return Number(val);
};

export const validateLineItemTableConfig = (config: LineItemTableConfigInput): void => {
  const seenKeys = new Set<string>();
  const rowsPerGroup = new Map<string, number>();
  const selectableOrDefaultPerGroup = new Map<string, number>();
  const defaultSelectedPerGroup = new Map<string, number>();

  for (const row of config.rows) {
    if (seenKeys.has(row.itemKey)) {
      throw lineItemError(`Duplicate line item key "${row.itemKey}"`);
    }

    seenKeys.add(row.itemKey);

    if (row.currency !== config.currency) {
      throw lineItemError(
        `Line item "${row.itemKey}" currency (${row.currency}) must match table currency (${config.currency})`,
      );
    }

    const minQty = row.minQty ?? 1;
    const maxQty = row.maxQty ?? 100;
    const defaultQty = row.defaultQty ?? 1;
    const selectable = row.selectable ?? true;
    const selectedDefault = row.selectedDefault ?? true;

    if (minQty > maxQty) {
      throw lineItemError(`Line item "${row.itemKey}" minQty (${minQty}) cannot exceed maxQty (${maxQty})`);
    }

    if (defaultQty < minQty || defaultQty > maxQty) {
      throw lineItemError(
        `Line item "${row.itemKey}" defaultQty (${defaultQty}) must be between ${minQty} and ${maxQty}`,
      );
    }

    if (!Number.isSafeInteger(row.unitAmountMinor)) {
      throw lineItemError(`Line item "${row.itemKey}" unitAmountMinor exceeds safe integer bounds`);
    }

    if (!row.allowNegative && row.unitAmountMinor < 0) {
      throw lineItemError(`Line item "${row.itemKey}" has negative unitAmountMinor without allowNegative enabled`);
    }

    if (row.selectionGroup) {
      rowsPerGroup.set(row.selectionGroup, (rowsPerGroup.get(row.selectionGroup) ?? 0) + 1);

      if (selectable || selectedDefault) {
        selectableOrDefaultPerGroup.set(
          row.selectionGroup,
          (selectableOrDefaultPerGroup.get(row.selectionGroup) ?? 0) + 1,
        );
      }

      if (selectedDefault) {
        const nextCount = (defaultSelectedPerGroup.get(row.selectionGroup) ?? 0) + 1;

        if (nextCount > 1) {
          throw lineItemError(
            `Line item selection group "${row.selectionGroup}" cannot have multiple default selected rows`,
          );
        }

        defaultSelectedPerGroup.set(row.selectionGroup, nextCount);
      }
    }

    if (!Number.isSafeInteger(minQty) || !Number.isSafeInteger(maxQty) || !Number.isSafeInteger(defaultQty)) {
      throw lineItemError(`Line item "${row.itemKey}" quantity bounds exceed safe integer limits`);
    }
  }

  if (config.requiredSelectionGroups && config.requiredSelectionGroups.length > 0) {
    const seenGroups = new Set<string>();

    for (const group of config.requiredSelectionGroups) {
      if (seenGroups.has(group)) {
        throw lineItemError(`Duplicate required selection group "${group}"`);
      }

      seenGroups.add(group);

      if ((rowsPerGroup.get(group) ?? 0) === 0) {
        throw lineItemError(`Required selection group "${group}" has no rows in table configuration`);
      }

      if ((selectableOrDefaultPerGroup.get(group) ?? 0) === 0) {
        throw lineItemError(`Required selection group "${group}" has no selectable or default-selected rows`);
      }

      if ((defaultSelectedPerGroup.get(group) ?? 0) !== 1) {
        throw lineItemError(`Required selection group "${group}" must have exactly one default selected row`);
      }
    }
  }
};

/**
 * Recomputes line totals, subtotal, tax, and grand total strictly in integer minor units
 * using BigInt `ROUND_HALF_UP` arithmetic. Only `selected` (for selectable rows) and bounded
 * `quantity` (for quantityEditable rows) are signer-mutable.
 */
export const computeLineItemTableTotals = (
  configInput: LineItemTableConfigInput,
  selections: readonly LineItemSignerSelection[] = [],
): ComputedLineItemTable => {
  const config = ZLineItemTableConfigSchema.parse(configInput);
  validateLineItemTableConfig(config);

  const selectionMap = new Map<string, LineItemSignerSelection>();
  const validKeys = new Set(config.rows.map((row) => row.itemKey));

  for (const selection of selections) {
    if (!validKeys.has(selection.itemKey)) {
      throw lineItemError(`Unknown line item key "${selection.itemKey}"`);
    }

    if (selectionMap.has(selection.itemKey)) {
      throw lineItemError(`Duplicate selection for line item "${selection.itemKey}"`);
    }

    selectionMap.set(selection.itemKey, selection);
  }

  let subtotalBig = BigInt(0);
  let taxTotalBig = BigInt(0);
  const selectedCountByGroup = new Map<string, number>();
  const items: ComputedLineItemTable['items'] = [];

  for (const row of config.rows) {
    const selection = selectionMap.get(row.itemKey);

    let selected = row.selectedDefault;

    if (selection?.selected !== undefined) {
      if (!row.selectable && selection.selected !== row.selectedDefault) {
        throw lineItemError(`Line item "${row.itemKey}" is not selectable by signers`);
      }

      selected = row.selectable ? selection.selected : row.selectedDefault;
    }

    if (row.selectionGroup && selected) {
      const groupCount = (selectedCountByGroup.get(row.selectionGroup) ?? 0) + 1;

      if (groupCount > 1) {
        throw lineItemError(`Line item selection group "${row.selectionGroup}" allows at most one selected option`);
      }

      selectedCountByGroup.set(row.selectionGroup, groupCount);
    }

    let quantity = row.defaultQty;

    if (selection?.quantity !== undefined) {
      if (!row.quantityEditable && selection.quantity !== row.defaultQty) {
        throw lineItemError(`Quantity for line item "${row.itemKey}" is not editable`);
      }

      if (row.quantityEditable) {
        if (!Number.isSafeInteger(selection.quantity)) {
          throw lineItemError(`Quantity for line item "${row.itemKey}" must be a safe integer`);
        }

        if (selected && (selection.quantity < row.minQty || selection.quantity > row.maxQty)) {
          throw lineItemError(
            `Quantity for line item "${row.itemKey}" must be between ${row.minQty} and ${row.maxQty}`,
          );
        }

        quantity = selected ? selection.quantity : 0;
      }
    } else if (!selected) {
      quantity = 0;
    }

    const effectiveQty = selected ? quantity : 0;
    const lineSubtotalBig = BigInt(row.unitAmountMinor) * BigInt(effectiveQty);
    // Exact signed integer ROUND_HALF_UP tax in minor units: sign * floor((|subtotal| * bps + 5000) / 10000).
    const isNegativeLine = lineSubtotalBig < BigInt(0);
    const absSubtotalBig = isNegativeLine ? -lineSubtotalBig : lineSubtotalBig;
    const absTaxBig = (absSubtotalBig * BigInt(row.taxRateBps) + BigInt(5000)) / BigInt(10_000);
    const lineTaxBig = isNegativeLine ? -absTaxBig : absTaxBig;
    const lineTotalBig = lineSubtotalBig + lineTaxBig;

    subtotalBig += lineSubtotalBig;
    taxTotalBig += lineTaxBig;

    const allowNegativeRow = Boolean(row.allowNegative);

    items.push({
      itemKey: row.itemKey,
      label: row.label,
      ...(row.selectionGroup ? { selectionGroup: row.selectionGroup } : {}),
      selected,
      quantity: effectiveQty,
      unitAmountMinor: row.unitAmountMinor,
      taxRateBps: row.taxRateBps,
      lineSubtotalMinor: assertSafeMinorInt(lineSubtotalBig, `${row.itemKey} subtotal`, allowNegativeRow),
      lineTaxMinor: assertSafeMinorInt(lineTaxBig, `${row.itemKey} tax`, allowNegativeRow),
      lineTotalMinor: assertSafeMinorInt(lineTotalBig, `${row.itemKey} total`, allowNegativeRow),
    });
  }

  for (const requiredGroup of config.requiredSelectionGroups ?? []) {
    if ((selectedCountByGroup.get(requiredGroup) ?? 0) !== 1) {
      throw lineItemError(`Line item selection group "${requiredGroup}" requires exactly one selected option`);
    }
  }

  const grandTotalBig = subtotalBig + taxTotalBig;
  const allowNegativeTotal = Boolean(config.allowNegativeTotal);

  if (!allowNegativeTotal && grandTotalBig < BigInt(0)) {
    throw lineItemError('Table grand total cannot be negative unless allowNegativeTotal is enabled');
  }

  return {
    kind: 'line_item_table',
    currency: config.currency,
    items,
    subtotalMinor: assertSafeMinorInt(subtotalBig, 'Table subtotal', true),
    taxTotalMinor: assertSafeMinorInt(taxTotalBig, 'Table tax total', true),
    grandTotalMinor: assertSafeMinorInt(grandTotalBig, 'Table grand total', allowNegativeTotal),
  };
};

/**
 * Parses a JSON line-item payload and recomputes totals authoritatively from `config`.
 * When `allowExistingComputed` is false (all signer API submissions), strictly rejects any
 * payload containing tampered financial fields (`unitAmountMinor`, `grandTotalMinor`, etc.).
 */
export const parseAndRecomputeLineItemTableValue = (
  configInput: LineItemTableConfigInput,
  rawJson: string,
  options: { allowExistingComputed?: boolean } = {},
): ComputedLineItemTable => {
  const config = ZLineItemTableConfigSchema.parse(configInput);
  const trimmed = rawJson.trim();

  if (!trimmed) {
    return computeLineItemTableTotals(config, []);
  }

  let parsedJson: unknown;

  try {
    parsedJson = JSON.parse(trimmed);
  } catch {
    throw lineItemError('Line item table submission must be valid JSON');
  }

  const strictSignerPayload = ZLineItemSignerPayloadSchema.safeParse(parsedJson);

  if (strictSignerPayload.success) {
    return computeLineItemTableTotals(config, strictSignerPayload.data.selections);
  }

  if (options.allowExistingComputed && parsedJson && typeof parsedJson === 'object' && 'items' in parsedJson) {
    const rawItems = (parsedJson as { items?: unknown }).items;

    if (Array.isArray(rawItems)) {
      const extractedSelections: LineItemSignerSelection[] = [];

      for (const item of rawItems) {
        if (!item || typeof item !== 'object') {
          continue;
        }

        const rec = item as Record<string, unknown>;

        if (typeof rec.itemKey === 'string') {
          const rowDef = config.rows.find((r) => r.itemKey === rec.itemKey);

          if (!rowDef) {
            continue;
          }

          const isSelected =
            rowDef.selectable && typeof rec.selected === 'boolean' ? rec.selected : rowDef.selectedDefault;
          const qty =
            typeof rec.quantity === 'number' && Number.isSafeInteger(rec.quantity) ? rec.quantity : rowDef.defaultQty;

          extractedSelections.push({
            itemKey: rec.itemKey,
            ...(rowDef.selectable ? { selected: isSelected } : {}),
            ...(rowDef.quantityEditable && isSelected ? { quantity: qty } : {}),
          });
        }
      }

      return computeLineItemTableTotals(config, extractedSelections);
    }
  }

  throw lineItemError(
    'Invalid line item table submission: only itemKey, selected, and bounded quantity may be submitted',
  );
};

export const extractLineItemSelectionsPayload = (
  configInput: LineItemTableConfigInput,
  rawJson: string,
): { selections: LineItemSignerSelection[] } => {
  const config = ZLineItemTableConfigSchema.parse(configInput);
  const computed = parseAndRecomputeLineItemTableValue(config, rawJson, {
    allowExistingComputed: true,
  });

  const selections: LineItemSignerSelection[] = [];

  for (const rowDef of config.rows) {
    const computedRow = computed.items.find((item) => item.itemKey === rowDef.itemKey);
    const isSelected = computedRow ? computedRow.selected : rowDef.selectedDefault;
    const qty = computedRow ? computedRow.quantity : rowDef.defaultQty;

    selections.push({
      itemKey: rowDef.itemKey,
      ...(rowDef.selectable ? { selected: isSelected } : {}),
      ...(rowDef.quantityEditable && isSelected ? { quantity: qty } : {}),
    });
  }

  return { selections };
};

export type LineItemTableSummaryLabels = {
  noItemsSelected?: string;
  subtotal?: string;
  tax?: string;
  total?: string;
};

export const formatLineItemTableSummaryText = (
  computed: ComputedLineItemTable,
  labels?: LineItemTableSummaryLabels,
): string => {
  const selectedItems = computed.items.filter((item) => item.selected && item.quantity > 0);
  const lines: string[] = [];

  for (const item of selectedItems) {
    const unit = formatCurrencyMinorDisplay(item.unitAmountMinor, computed.currency);
    const total = formatCurrencyMinorDisplay(item.lineTotalMinor, computed.currency);
    lines.push(`${item.label} x${item.quantity} (${unit}) = ${total}`);
  }

  if (lines.length === 0) {
    lines.push(labels?.noItemsSelected ?? 'No items selected');
  }

  lines.push(
    `${labels?.subtotal ?? 'Subtotal'}: ${formatCurrencyMinorDisplay(computed.subtotalMinor, computed.currency)}`,
  );

  if (computed.taxTotalMinor !== 0) {
    lines.push(`${labels?.tax ?? 'Tax'}: ${formatCurrencyMinorDisplay(computed.taxTotalMinor, computed.currency)}`);
  }

  lines.push(`${labels?.total ?? 'Total'}: ${formatCurrencyMinorDisplay(computed.grandTotalMinor, computed.currency)}`);

  return lines.join('\n');
};
