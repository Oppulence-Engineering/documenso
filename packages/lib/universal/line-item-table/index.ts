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
  unitAmountMinor: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER),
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
  rows: z.array(ZLineItemRowDefinitionSchema).min(1).max(100),
});

export type LineItemTableConfig = z.infer<typeof ZLineItemTableConfigSchema>;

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
  selected: z.boolean(),
  quantity: z.number().int().min(0),
  unitAmountMinor: z.number().int().min(0),
  taxRateBps: z.number().int().min(0).max(10_000),
  lineSubtotalMinor: z.number().int().min(0),
  lineTaxMinor: z.number().int().min(0),
  lineTotalMinor: z.number().int().min(0),
});

export const ZComputedLineItemTableSchema = z.object({
  kind: z.literal('line_item_table'),
  currency: z.string().regex(ISO_CURRENCY_RE),
  items: z.array(ZComputedLineItemRowSchema),
  subtotalMinor: z.number().int().min(0),
  taxTotalMinor: z.number().int().min(0),
  grandTotalMinor: z.number().int().min(0),
});

export type ComputedLineItemTable = z.infer<typeof ZComputedLineItemTableSchema>;

const lineItemError = (message: string): AppError => {
  return new AppError(AppErrorCode.UNPROCESSABLE_ENTITY, {
    message,
    statusCode: 422,
  });
};

const assertSafeMinorInt = (val: bigint, label: string): number => {
  if (val < BigInt(0) || val > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw lineItemError(`${label} exceeds safe integer minor-unit bounds`);
  }

  return Number(val);
};

export const validateLineItemTableConfig = (config: LineItemTableConfig): void => {
  const seenKeys = new Set<string>();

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

    if (row.minQty > row.maxQty) {
      throw lineItemError(`Line item "${row.itemKey}" minQty (${row.minQty}) cannot exceed maxQty (${row.maxQty})`);
    }

    if (row.defaultQty < row.minQty || row.defaultQty > row.maxQty) {
      throw lineItemError(
        `Line item "${row.itemKey}" defaultQty (${row.defaultQty}) must be between ${row.minQty} and ${row.maxQty}`,
      );
    }

    if (!Number.isSafeInteger(row.unitAmountMinor)) {
      throw lineItemError(`Line item "${row.itemKey}" unitAmountMinor exceeds safe integer bounds`);
    }

    if (
      !Number.isSafeInteger(row.minQty) ||
      !Number.isSafeInteger(row.maxQty) ||
      !Number.isSafeInteger(row.defaultQty)
    ) {
      throw lineItemError(`Line item "${row.itemKey}" quantity bounds exceed safe integer limits`);
    }
  }
};

/**
 * Recomputes line totals, subtotal, tax, and grand total strictly in integer minor units
 * using BigInt `ROUND_HALF_UP` arithmetic. Only `selected` (for selectable rows) and bounded
 * `quantity` (for quantityEditable rows) are signer-mutable.
 */
export const computeLineItemTableTotals = (
  config: LineItemTableConfig,
  selections: readonly LineItemSignerSelection[] = [],
): ComputedLineItemTable => {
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
    // Exact integer ROUND_HALF_UP tax in minor units: floor((subtotal * bps + 5000) / 10000).
    const lineTaxBig = (lineSubtotalBig * BigInt(row.taxRateBps) + BigInt(5000)) / BigInt(10_000);
    const lineTotalBig = lineSubtotalBig + lineTaxBig;

    subtotalBig += lineSubtotalBig;
    taxTotalBig += lineTaxBig;

    items.push({
      itemKey: row.itemKey,
      label: row.label,
      selected,
      quantity: effectiveQty,
      unitAmountMinor: row.unitAmountMinor,
      taxRateBps: row.taxRateBps,
      lineSubtotalMinor: assertSafeMinorInt(lineSubtotalBig, `${row.itemKey} subtotal`),
      lineTaxMinor: assertSafeMinorInt(lineTaxBig, `${row.itemKey} tax`),
      lineTotalMinor: assertSafeMinorInt(lineTotalBig, `${row.itemKey} total`),
    });
  }

  const grandTotalBig = subtotalBig + taxTotalBig;

  return {
    kind: 'line_item_table',
    currency: config.currency,
    items,
    subtotalMinor: assertSafeMinorInt(subtotalBig, 'Table subtotal'),
    taxTotalMinor: assertSafeMinorInt(taxTotalBig, 'Table tax total'),
    grandTotalMinor: assertSafeMinorInt(grandTotalBig, 'Table grand total'),
  };
};

/**
 * Parses a JSON line-item payload and recomputes totals authoritatively from `config`.
 * When `allowExistingComputed` is false (all signer API submissions), strictly rejects any
 * payload containing tampered financial fields (`unitAmountMinor`, `grandTotalMinor`, etc.).
 */
export const parseAndRecomputeLineItemTableValue = (
  config: LineItemTableConfig,
  rawJson: string,
  options: { allowExistingComputed?: boolean } = {},
): ComputedLineItemTable => {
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
  config: LineItemTableConfig,
  rawJson: string,
): { selections: LineItemSignerSelection[] } => {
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

  if (computed.taxTotalMinor > 0) {
    lines.push(`${labels?.tax ?? 'Tax'}: ${formatCurrencyMinorDisplay(computed.taxTotalMinor, computed.currency)}`);
  }

  lines.push(`${labels?.total ?? 'Total'}: ${formatCurrencyMinorDisplay(computed.grandTotalMinor, computed.currency)}`);

  return lines.join('\n');
};
