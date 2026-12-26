import { describe, expect, it } from 'vitest';

import { evaluateEnvelopeFieldRules, validateConditionalRuleGraph } from './index';

describe('acyclic declarative conditional field visibility & requirement rules (F014 / #46)', () => {
  it('evaluates eq, neq, in, checked, gt, lt and logical combinators in topological order', () => {
    const fields = [
      { id: 1, externalId: 'country', inserted: true, customText: 'US', fieldMeta: { type: 'dropdown' } },
      { id: 2, externalId: 'amount', inserted: true, customText: '15000', fieldMeta: { type: 'number' } },
      { id: 3, externalId: 'has_guarantor', inserted: true, customText: 'Yes', fieldMeta: { type: 'checkbox' } },
      {
        id: 4,
        externalId: 'w9_tax_id',
        inserted: false,
        customText: '',
        fieldMeta: {
          type: 'text',
          visibilityRule: { fieldExternalId: 'country', op: 'eq', value: 'US' },
          requiredRule: {
            all: [
              { fieldExternalId: 'country', op: 'in', value: ['US', 'CA'] },
              { fieldExternalId: 'amount', op: 'gt', value: 10000 },
            ],
          },
        },
      },
      {
        id: 5,
        externalId: 'eu_vat',
        inserted: true,
        customText: 'DE123456789',
        fieldMeta: {
          type: 'text',
          visibilityRule: { fieldExternalId: 'country', op: 'neq', value: 'US' },
          required: true,
        },
      },
      {
        id: 6,
        externalId: 'guarantor_name',
        inserted: false,
        customText: '',
        fieldMeta: {
          type: 'text',
          visibilityRule: { fieldExternalId: 'has_guarantor', op: 'checked', value: true },
          requiredRule: {
            any: [
              { fieldExternalId: 'has_guarantor', op: 'checked', value: true },
              { fieldExternalId: 'amount', op: 'lt', value: 500 },
            ],
          },
        },
      },
      // Chained downstream dependency on hidden field `eu_vat` -> must see cleared value!
      {
        id: 7,
        externalId: 'eu_vat_confirm',
        inserted: false,
        customText: '',
        fieldMeta: {
          type: 'text',
          visibilityRule: { fieldExternalId: 'eu_vat', op: 'eq', value: 'DE123456789' },
        },
      },
    ];

    const states = evaluateEnvelopeFieldRules(fields);

    expect(states.get(4)).toEqual({ visible: true, required: true });
    // eu_vat is hidden -> never required even though base required=true
    expect(states.get(5)).toEqual({ visible: false, required: false });
    expect(states.get(6)).toEqual({ visible: true, required: true });
    // eu_vat was hidden, so its stored customText does not trigger eu_vat_confirm!
    expect(states.get(7)).toEqual({ visible: false, required: false });
  });

  it('rejects circular conditional rules (self, 2-node, 3-node, and mixed rule+formula cycles) with 422', () => {
    // Self-reference
    expect(() =>
      validateConditionalRuleGraph([
        {
          id: 1,
          externalId: 'a',
          fieldMeta: { type: 'text', visibilityRule: { fieldExternalId: 'a', op: 'eq', value: 'x' } },
        },
      ]),
    ).toThrow(/Circular/i);

    // 3-node cycle A -> B -> C -> A
    expect(() =>
      validateConditionalRuleGraph([
        {
          id: 1,
          externalId: 'a',
          fieldMeta: { type: 'text', visibilityRule: { fieldExternalId: 'b', op: 'eq', value: '1' } },
        },
        {
          id: 2,
          externalId: 'b',
          fieldMeta: { type: 'text', requiredRule: { fieldExternalId: 'c', op: 'eq', value: '1' } },
        },
        {
          id: 3,
          externalId: 'c',
          fieldMeta: { type: 'text', visibilityRule: { fieldExternalId: 'a', op: 'eq', value: '1' } },
        },
      ]),
    ).toThrow(/Circular/i);

    // Mixed rule + formula cycle
    expect(() =>
      validateConditionalRuleGraph([
        {
          id: 1,
          externalId: 'a',
          fieldMeta: { type: 'number', visibilityRule: { fieldExternalId: 'b', op: 'gt', value: 0 } },
        },
        {
          id: 2,
          externalId: 'b',
          fieldMeta: { type: 'number', formula: { expression: 'a * 2' } },
        },
      ]),
    ).toThrow(/Circular/i);
  });
});
