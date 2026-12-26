import { describe, expect, it } from 'vitest';

import {
  computeLineItemTableTotals,
  extractLineItemSelectionsPayload,
  formatLineItemTableSummaryText,
  parseAndRecomputeLineItemTableValue,
  validateLineItemTableConfig,
} from './index';

describe('selectable line-item & quantity table block (F015 / #47)', () => {
  const sampleConfig = {
    currency: 'USD',
    rows: [
      {
        itemKey: 'base_license',
        label: 'Enterprise Base License',
        unitAmountMinor: 100_000,
        currency: 'USD',
        selectable: false,
        selectedDefault: true,
        quantityEditable: false,
        defaultQty: 1,
        minQty: 1,
        maxQty: 1,
        taxRateBps: 825,
      },
      {
        itemKey: 'extra_seats',
        label: 'Additional Seats',
        unitAmountMinor: 1999,
        currency: 'USD',
        selectable: true,
        selectedDefault: true,
        quantityEditable: true,
        defaultQty: 2,
        minQty: 1,
        maxQty: 10,
        taxRateBps: 825,
      },
      {
        itemKey: 'premium_support',
        label: '24/7 Priority Support',
        unitAmountMinor: 25_000,
        currency: 'USD',
        selectable: true,
        selectedDefault: false,
        quantityEditable: false,
        defaultQty: 1,
        minQty: 1,
        maxQty: 1,
        taxRateBps: 0,
      },
    ],
  };

  it('recomputes line totals, subtotal, tax, and grand total strictly in integer minor units (ROUND_HALF_UP)', () => {
    const computed = computeLineItemTableTotals(sampleConfig, [
      { itemKey: 'extra_seats', selected: true, quantity: 3 },
      { itemKey: 'premium_support', selected: true },
    ]);

    // base_license: 100000 * 1 = 100000, tax = round_half_up(100000 * 825 / 10000) = 8250
    // extra_seats: 1999 * 3 = 5997, tax = round_half_up(5997 * 825 / 10000 = 494.7525) = 495
    // premium_support: 25000 * 1 = 25000, tax = 0
    expect(computed.subtotalMinor).toBe(130_997);
    expect(computed.taxTotalMinor).toBe(8745);
    expect(computed.grandTotalMinor).toBe(139_742);

    const summary = formatLineItemTableSummaryText(computed);
    expect(summary).toContain('Enterprise Base License x1');
    expect(summary).toContain('Additional Seats x3');
    expect(summary).toContain('Subtotal: USD 1309.97');
    expect(summary).toContain('Tax: USD 87.45');
    expect(summary).toContain('Total: USD 1397.42');
  });

  it('rejects signer tampering of unitAmountMinor, grandTotalMinor, non-selectable items, and out-of-bounds quantities with 422', () => {
    // Forged unitAmountMinor inside selections
    expect(() =>
      parseAndRecomputeLineItemTableValue(
        sampleConfig,
        JSON.stringify({
          selections: [{ itemKey: 'extra_seats', selected: true, quantity: 3, unitAmountMinor: 1 }],
        }),
        { allowExistingComputed: false },
      ),
    ).toThrow();

    // Forged top-level grandTotalMinor
    expect(() =>
      parseAndRecomputeLineItemTableValue(
        sampleConfig,
        JSON.stringify({
          selections: [{ itemKey: 'extra_seats', selected: true, quantity: 3 }],
          grandTotalMinor: 1,
        }),
        { allowExistingComputed: false },
      ),
    ).toThrow();

    // Attempting to deselect a non-selectable row
    expect(() => computeLineItemTableTotals(sampleConfig, [{ itemKey: 'base_license', selected: false }])).toThrow(
      /not selectable/i,
    );

    // Attempting to edit quantity on non-editable row
    expect(() => computeLineItemTableTotals(sampleConfig, [{ itemKey: 'base_license', quantity: 5 }])).toThrow(
      /not editable/i,
    );

    // Out-of-bounds quantity (> maxQty)
    expect(() =>
      computeLineItemTableTotals(sampleConfig, [{ itemKey: 'extra_seats', selected: true, quantity: 11 }]),
    ).toThrow(/between 1 and 10/i);

    // Server-side recomputation overwrites tampered stored DB totals cleanly
    const recomputed = parseAndRecomputeLineItemTableValue(
      sampleConfig,
      JSON.stringify({
        kind: 'line_item_table',
        currency: 'USD',
        items: [
          { itemKey: 'base_license', selected: false, quantity: 0, unitAmountMinor: 1 },
          { itemKey: 'extra_seats', selected: true, quantity: 3, unitAmountMinor: 1 },
        ],
        grandTotalMinor: 1,
      }),
      { allowExistingComputed: true },
    );

    // base_license forced back to selected=true, qty=1, unitAmountMinor=100000
    expect(recomputed.items[0]?.selected).toBe(true);
    expect(recomputed.items[0]?.unitAmountMinor).toBe(100_000);
    expect(recomputed.grandTotalMinor).toBe(100_000 + 8250 + 5997 + 495);
  });

  it('rejects invalid table configs (duplicate itemKey, mismatched currency, minQty > maxQty)', () => {
    expect(() =>
      validateLineItemTableConfig({
        currency: 'USD',
        rows: [{ ...sampleConfig.rows[0], currency: 'EUR' }],
      }),
    ).toThrow(/currency/i);

    expect(() =>
      validateLineItemTableConfig({
        currency: 'USD',
        rows: [sampleConfig.rows[0], sampleConfig.rows[0]],
      }),
    ).toThrow(/Duplicate/i);

    // Unsafe integer quantity bounds rejected
    expect(() =>
      validateLineItemTableConfig({
        currency: 'USD',
        rows: [{ ...sampleConfig.rows[1], maxQty: Number.MAX_SAFE_INTEGER + 10 }],
      }),
    ).toThrow(/safe integer/i);

    // Non-selectable editable-quantity row forced back to selectedDefault retains its stored quantity
    const nonSelectableEditableConfig = {
      currency: 'USD',
      rows: [
        {
          ...sampleConfig.rows[1],
          itemKey: 'mandatory_seats',
          selectable: false,
          selectedDefault: true,
          quantityEditable: true,
          defaultQty: 2,
          minQty: 1,
          maxQty: 10,
        },
      ],
    };
    const preserved = parseAndRecomputeLineItemTableValue(
      nonSelectableEditableConfig,
      JSON.stringify({
        kind: 'line_item_table',
        currency: 'USD',
        items: [{ itemKey: 'mandatory_seats', selected: false, quantity: 5 }],
      }),
      { allowExistingComputed: true },
    );
    expect(preserved.items[0]?.selected).toBe(true);
    expect(preserved.items[0]?.quantity).toBe(5);

    const extracted = extractLineItemSelectionsPayload(
      sampleConfig,
      JSON.stringify(
        computeLineItemTableTotals(sampleConfig, [{ itemKey: 'extra_seats', selected: true, quantity: 4 }]),
      ),
    );
    expect(extracted.selections).toContainEqual({ itemKey: 'extra_seats', selected: true, quantity: 4 });
  });

  it('enforces mutually exclusive selectionGroup tiers and supports negative credit rows', () => {
    const tieredConfig = {
      currency: 'USD',
      requiredSelectionGroups: ['plan_tier'],
      rows: [
        {
          itemKey: 'tier_good',
          label: 'Good Tier',
          unitAmountMinor: 50_000,
          currency: 'USD',
          selectionGroup: 'plan_tier',
          selectable: true,
          selectedDefault: false,
          quantityEditable: false,
          defaultQty: 1,
          minQty: 1,
          maxQty: 1,
          taxRateBps: 0,
        },
        {
          itemKey: 'tier_better',
          label: 'Better Tier',
          unitAmountMinor: 100_000,
          currency: 'USD',
          selectionGroup: 'plan_tier',
          selectable: true,
          selectedDefault: true,
          quantityEditable: false,
          defaultQty: 1,
          minQty: 1,
          maxQty: 1,
          taxRateBps: 0,
        },
        {
          itemKey: 'promo_credit',
          label: 'Loyalty Credit',
          unitAmountMinor: -15_000,
          allowNegative: true,
          currency: 'USD',
          selectable: true,
          selectedDefault: true,
          quantityEditable: false,
          defaultQty: 1,
          minQty: 1,
          maxQty: 1,
          taxRateBps: 0,
        },
      ],
    };

    const result = computeLineItemTableTotals(tieredConfig, [
      { itemKey: 'tier_good', selected: true },
      { itemKey: 'tier_better', selected: false },
    ]);
    expect(result.subtotalMinor).toBe(35_000);
    expect(result.grandTotalMinor).toBe(35_000);

    // Selecting two options in same selectionGroup must fail
    expect(() =>
      computeLineItemTableTotals(tieredConfig, [
        { itemKey: 'tier_good', selected: true },
        { itemKey: 'tier_better', selected: true },
      ]),
    ).toThrow(/at most one selected option/i);

    // Selecting zero options in requiredSelectionGroups must fail
    expect(() => computeLineItemTableTotals(tieredConfig, [{ itemKey: 'tier_better', selected: false }])).toThrow(
      /requires exactly one selected option/i,
    );

    // Negative unitAmountMinor without allowNegative must fail
    expect(() =>
      validateLineItemTableConfig({
        currency: 'USD',
        rows: [{ ...tieredConfig.rows[2], allowNegative: false }],
      }),
    ).toThrow(/allowNegative/i);

    // Negative grandTotalMinor rejected unless allowNegativeTotal is true, and signed tax is symmetric
    const negativeCreditOnlyConfig = {
      currency: 'USD',
      rows: [{ ...tieredConfig.rows[2], taxRateBps: 1000 }],
    };

    expect(() => computeLineItemTableTotals(negativeCreditOnlyConfig, [])).toThrow(/allowNegativeTotal/i);

    const allowedNegative = computeLineItemTableTotals(
      {
        ...negativeCreditOnlyConfig,
        allowNegativeTotal: true,
      },
      [],
    );
    expect(allowedNegative.subtotalMinor).toBe(-15_000);
    expect(allowedNegative.taxTotalMinor).toBe(-1_500);
    expect(allowedNegative.grandTotalMinor).toBe(-16_500);

    // Duplicate default selection or missing requiredSelectionGroups row must fail config validation
    expect(() =>
      validateLineItemTableConfig({
        currency: 'USD',
        requiredSelectionGroups: ['nonexistent_group'],
        rows: [tieredConfig.rows[0]],
      }),
    ).toThrow(/has no rows/i);

    expect(() =>
      validateLineItemTableConfig({
        currency: 'USD',
        rows: [
          { ...tieredConfig.rows[0], selectedDefault: true },
          { ...tieredConfig.rows[1], selectedDefault: true },
        ],
      }),
    ).toThrow(/multiple default selected rows/i);
  });
});
