import { describe, expect, it } from 'vitest';

import {
  appendHandoffTokenToRedirectUrl,
  extractCompletionFinancialSummary,
  signCompletionHandoffToken,
  verifyCompletionHandoffToken,
} from './completion-handoff';

describe('signed post-completion handoff tokens', () => {
  const secret = 'test-secondary-encryption-key-for-handoff-32bytes!';

  it('signs and verifies financial handoff payloads and rejects tampered or expired tokens', () => {
    const summary = extractCompletionFinancialSummary([
      {
        externalId: 'proposal.packages',
        type: 'TEXT',
        inserted: true,
        customText: JSON.stringify({
          kind: 'line_item_table',
          currency: 'USD',
          grandTotalMinor: 160_000,
        }),
        fieldMeta: { lineItemTable: { currency: 'USD', rows: [] } },
      },
      {
        externalId: 'proposal.net_total_minor',
        type: 'TEXT',
        inserted: true,
        customText: '136000',
        fieldMeta: { formula: { currency: 'USD' } },
      },
      {
        externalId: 'proposal.deposit_minor',
        type: 'TEXT',
        inserted: true,
        customText: '34000',
        fieldMeta: { formula: { currency: 'USD' } },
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

    // Tampered token must fail signature check
    const tampered = `${token.slice(0, -4)}AAAA`;
    expect(verifyCompletionHandoffToken(tampered, { secret, nowSeconds: now })).toEqual({
      valid: false,
      reason: 'signature_mismatch',
    });

    // Expired token must fail
    expect(verifyCompletionHandoffToken(token, { secret, nowSeconds: now + 600 })).toEqual({
      valid: false,
      reason: 'expired',
    });

    const redirect = appendHandoffTokenToRedirectUrl('https://app.conduitt.io/checkout?deal=900', token);
    expect(redirect).toContain(`handoff=${encodeURIComponent(token)}`);
    expect(() => appendHandoffTokenToRedirectUrl('javascript:alert(1)', token)).toThrow(/http\(s\)/i);
  });
});
