import { describe, expect, it } from 'vitest';

import {
  appendHandoffTokenToRedirectUrl,
  extractCompletionFinancialSummary,
  signCompletionHandoffToken,
  verifyCompletionHandoffToken,
} from './completion-handoff';

describe('signed post-completion handoff tokens', () => {
  const secret = 'test-secondary-encryption-key-for-handoff-32bytes!';

  it('signs and verifies deterministic financial handoff payloads and rejects tampered, expired, or wrong-secret tokens', () => {
    const summary = extractCompletionFinancialSummary([
      {
        id: 1,
        externalId: 'proposal.packages',
        type: 'TEXT',
        inserted: true,
        customText: JSON.stringify({
          selections: [{ itemKey: 'platform', selected: true, quantity: 2 }],
        }),
        fieldMeta: {
          lineItemTable: {
            currency: 'USD',
            rows: [
              {
                itemKey: 'platform',
                label: 'Platform',
                unitAmountMinor: 80_000,
                currency: 'USD',
                selectable: false,
                selectedDefault: true,
                quantityEditable: true,
                defaultQty: 1,
                minQty: 1,
                maxQty: 10,
                taxRateBps: 0,
              },
            ],
          },
        },
      },
      {
        id: 2,
        externalId: 'proposal.net_total_minor',
        type: 'TEXT',
        inserted: true,
        customText: '136000',
        fieldMeta: {
          typedFormat: { kind: 'currency_minor', currency: 'USD' },
        },
      },
      {
        id: 3,
        externalId: 'proposal.deposit_minor',
        type: 'TEXT',
        inserted: true,
        customText: '34000',
        fieldMeta: {
          typedFormat: { kind: 'currency_minor', currency: 'USD' },
        },
      },
      {
        id: 4,
        externalId: 'proposal.uninserted_spoof',
        type: 'TEXT',
        inserted: false,
        customText: '99999999',
        fieldMeta: null,
      },
    ]);

    expect(summary.netTotalMinor).toBe(136_000);
    expect(summary.depositMinor).toBe(34_000);
    expect(summary.currency).toBe('USD');

    const now = 1_766_700_000;
    const token = signCompletionHandoffToken(
      {
        envelopeId: 'envelope_pay_1',
        recipientId: 42,
        externalId: 'deal_900',
        ...summary,
      },
      { secret, ttlSeconds: 300, nowSeconds: now },
    );

    const verified = verifyCompletionHandoffToken(token, { secret, nowSeconds: now + 60 });
    expect(verified.valid).toBe(true);
    if (verified.valid) {
      expect(verified.payload.netTotalMinor).toBe(136_000);
      expect(verified.payload.depositMinor).toBe(34_000);
    }

    expect(
      verifyCompletionHandoffToken(token, {
        secret: 'wrong-secret-key',
        nowSeconds: now,
      }),
    ).toEqual({
      valid: false,
      reason: 'signature_mismatch',
    });

    expect(verifyCompletionHandoffToken('v2.abc.def', { secret, nowSeconds: now })).toEqual({
      valid: false,
      reason: 'malformed',
    });

    const tampered = `${token.slice(0, -4)}AAAA`;
    expect(verifyCompletionHandoffToken(tampered, { secret, nowSeconds: now })).toEqual({
      valid: false,
      reason: 'signature_mismatch',
    });

    expect(verifyCompletionHandoffToken(token, { secret, nowSeconds: now + 600 })).toEqual({
      valid: false,
      reason: 'expired',
    });

    const redirect = appendHandoffTokenToRedirectUrl('https://app.conduitt.io/checkout?deal=900', token);
    expect(redirect).toContain(`handoff=${encodeURIComponent(token)}`);
    expect(() => appendHandoffTokenToRedirectUrl('javascript:alert(1)', token)).toThrow(/http\(s\)/i);
  });

  it('extracts currency from typedFormat without lineItemTable and ignores uninserted/spoofed JSON', () => {
    const summary = extractCompletionFinancialSummary([
      {
        id: 10,
        externalId: 'deal.net_total_minor',
        type: 'TEXT',
        inserted: true,
        customText: '50000',
        fieldMeta: {
          typedFormat: { kind: 'currency_minor', currency: 'EUR' },
        },
      },
      {
        id: 11,
        externalId: 'deal.spoofed_json',
        type: 'TEXT',
        inserted: true,
        customText: JSON.stringify({
          kind: 'line_item_table',
          currency: 'GBP',
          grandTotalMinor: 1,
        }),
        fieldMeta: null,
      },
    ]);

    expect(summary.netTotalMinor).toBe(50_000);
    expect(summary.currency).toBe('EUR');
  });

  it('sums same-currency tables, nulls on cross-currency or overflow, and binds currency strictly to the total field', () => {
    const usdTableA = {
      currency: 'USD',
      rows: [
        {
          itemKey: 'r1',
          label: 'Plan A',
          unitAmountMinor: 1000,
          currency: 'USD',
          defaultQty: 1,
          minQty: 1,
          maxQty: 5,
        },
      ],
    };
    const usdTableB = {
      currency: 'USD',
      rows: [
        {
          itemKey: 'r2',
          label: 'Add-on B',
          unitAmountMinor: 2000,
          currency: 'USD',
          defaultQty: 1,
          minQty: 1,
          maxQty: 5,
        },
      ],
    };
    const eurTable = {
      currency: 'EUR',
      rows: [
        {
          itemKey: 'r3',
          label: 'EU Module',
          unitAmountMinor: 2000,
          currency: 'EUR',
          defaultQty: 1,
          minQty: 1,
          maxQty: 5,
        },
      ],
    };
    const hugeUsdTable = {
      currency: 'USD',
      rows: [
        {
          itemKey: 'big',
          label: 'Max Safe Row',
          unitAmountMinor: Number.MAX_SAFE_INTEGER - 10,
          currency: 'USD',
          defaultQty: 1,
          minQty: 1,
          maxQty: 1,
        },
      ],
    };

    const sameCurrency = extractCompletionFinancialSummary([
      {
        id: 1,
        externalId: 'table_a',
        type: 'TEXT',
        inserted: true,
        customText: JSON.stringify({ selections: [{ itemKey: 'r1', selected: true, quantity: 1 }] }),
        fieldMeta: { lineItemTable: usdTableA },
      },
      {
        id: 2,
        externalId: 'table_b',
        type: 'TEXT',
        inserted: true,
        customText: JSON.stringify({ selections: [{ itemKey: 'r2', selected: true, quantity: 1 }] }),
        fieldMeta: { lineItemTable: usdTableB },
      },
    ]);

    expect(sameCurrency.netTotalMinor).toBe(3000);
    expect(sameCurrency.currency).toBe('USD');

    const crossCurrency = extractCompletionFinancialSummary([
      {
        id: 1,
        externalId: 'table_a',
        type: 'TEXT',
        inserted: true,
        customText: JSON.stringify({ selections: [{ itemKey: 'r1', selected: true, quantity: 1 }] }),
        fieldMeta: { lineItemTable: usdTableA },
      },
      {
        id: 2,
        externalId: 'table_b',
        type: 'TEXT',
        inserted: true,
        customText: JSON.stringify({ selections: [{ itemKey: 'r3', selected: true, quantity: 1 }] }),
        fieldMeta: { lineItemTable: eurTable },
      },
    ]);

    expect(crossCurrency.netTotalMinor).toBeNull();
    expect(crossCurrency.currency).toBeNull();

    const overflow = extractCompletionFinancialSummary([
      {
        id: 1,
        externalId: 'table_big_1',
        type: 'TEXT',
        inserted: true,
        customText: JSON.stringify({ selections: [{ itemKey: 'big', selected: true, quantity: 1 }] }),
        fieldMeta: { lineItemTable: hugeUsdTable },
      },
      {
        id: 2,
        externalId: 'table_big_2',
        type: 'TEXT',
        inserted: true,
        customText: JSON.stringify({ selections: [{ itemKey: 'r1', selected: true, quantity: 1 }] }),
        fieldMeta: { lineItemTable: usdTableA },
      },
    ]);

    expect(overflow.netTotalMinor).toBeNull();
    expect(overflow.currency).toBeNull();

    const scopedCurrency = extractCompletionFinancialSummary([
      {
        id: 1,
        externalId: 'aaa_unrelated_fee',
        type: 'TEXT',
        inserted: true,
        customText: '500',
        fieldMeta: { typedFormat: { kind: 'currency_minor', currency: 'EUR' } },
      },
      {
        id: 2,
        externalId: 'zzz_net_total_minor',
        type: 'TEXT',
        inserted: true,
        customText: '95000',
        fieldMeta: { typedFormat: { kind: 'currency_minor', currency: 'USD' } },
      },
    ]);

    expect(scopedCurrency.netTotalMinor).toBe(95_000);
    expect(scopedCurrency.currency).toBe('USD');
  });
});
