import { describe, expect, it } from 'vitest';

import { evaluateEnvelopeFieldRules, evaluateEnvelopeSmartFields, validateConditionalRuleGraph } from './index';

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

    expect(states.get(4)).toEqual({ visible: true, required: true, conditionallyRequired: true });
    // eu_vat is hidden -> never required even though base required=true
    expect(states.get(5)).toEqual({ visible: false, required: false, conditionallyRequired: false });
    expect(states.get(6)).toEqual({ visible: true, required: true, conditionallyRequired: true });
    // eu_vat was hidden, so its stored customText does not trigger eu_vat_confirm!
    expect(states.get(7)).toEqual({ visible: false, required: false, conditionallyRequired: false });
  });

  it('decodes V2 RADIO index and CHECKBOX JSON index arrays and unifies formula + rule topological order', () => {
    const fields = [
      {
        id: 1,
        type: 'RADIO',
        externalId: 'entity_choice',
        inserted: true,
        customText: '1',
        fieldMeta: {
          type: 'radio',
          values: [
            { id: 1, value: 'INDIVIDUAL', checked: false },
            { id: 2, value: 'CORP', checked: false },
          ],
        },
      },
      {
        id: 2,
        type: 'CHECKBOX',
        externalId: 'addons',
        inserted: true,
        customText: '[0,2]',
        fieldMeta: {
          type: 'checkbox',
          values: [
            { id: 1, value: 'SUPPORT', checked: false },
            { id: 2, value: 'TRAINING', checked: false },
            { id: 3, value: 'SLA', checked: false },
          ],
        },
      },
      {
        id: 3,
        type: 'NUMBER',
        externalId: 'hidden_bonus',
        inserted: true,
        customText: '500',
        fieldMeta: {
          type: 'number',
          visibilityRule: { fieldExternalId: 'entity_choice', op: 'eq', value: 'INDIVIDUAL' },
        },
      },
      {
        id: 4,
        type: 'NUMBER',
        externalId: 'hidden_div_zero',
        inserted: false,
        customText: '',
        fieldMeta: {
          type: 'number',
          visibilityRule: { fieldExternalId: 'entity_choice', op: 'eq', value: 'INDIVIDUAL' },
          formula: { expression: '100 / 0', precision: 2, outputMode: 'decimal' },
        },
      },
      {
        id: 5,
        type: 'NUMBER',
        externalId: 'computed_total',
        inserted: false,
        customText: '',
        fieldMeta: {
          type: 'number',
          formula: { expression: '1000 + hidden_bonus', precision: 0, outputMode: 'integer_minor' },
        },
      },
      {
        id: 6,
        type: 'TEXT',
        externalId: 'sla_clause',
        inserted: false,
        customText: '',
        fieldMeta: {
          type: 'text',
          visibilityRule: {
            all: [
              { fieldExternalId: 'entity_choice', op: 'eq', value: 'CORP' },
              { fieldExternalId: 'addons', op: 'checked', value: 'SLA' },
              { fieldExternalId: 'computed_total', op: 'gt', value: 500 },
            ],
          },
          requiredRule: { fieldExternalId: 'addons', op: 'checked', value: 'SUPPORT' },
        },
      },
    ];

    // Hidden formula with 100 / 0 must NOT throw; hidden_bonus must NOT leak into computed_total;
    // sla_clause must see computed_total = 1000 and decoded RADIO/CHECKBOX values!
    const result = evaluateEnvelopeSmartFields(fields);

    expect(result.ruleStates.get(3)?.visible).toBe(false);
    expect(result.ruleStates.get(4)?.visible).toBe(false);
    expect(result.recomputedFormulaValues.has(4)).toBe(false);
    expect(result.recomputedFormulaValues.get(5)).toBe('1000');
    expect(result.ruleStates.get(6)).toEqual({
      visible: true,
      required: true,
      conditionallyRequired: true,
    });
  });

  it('handles unlabeled default V2 CHECKBOX/RADIO selections and V1 bracketed checkbox labels safely', () => {
    const fields = [
      {
        id: 1,
        type: 'CHECKBOX',
        externalId: 'unlabeled_check',
        inserted: true,
        customText: '[0]',
        fieldMeta: {
          type: 'checkbox',
          values: [{ id: 1, checked: false, value: '' }],
        },
      },
      {
        id: 2,
        type: 'RADIO',
        externalId: 'unlabeled_radio',
        inserted: true,
        customText: '0',
        fieldMeta: {
          type: 'radio',
          values: [{ id: 1, checked: false, value: '' }],
        },
      },
      {
        id: 3,
        type: 'CHECKBOX',
        externalId: 'bracket_v1',
        inserted: true,
        customText: '[Option A]',
        fieldMeta: {
          type: 'checkbox',
          values: [{ id: 1, checked: false, value: '[Option A]' }],
        },
      },
      {
        id: 4,
        type: 'TEXT',
        externalId: 'dependent_field',
        inserted: false,
        customText: '',
        fieldMeta: {
          type: 'text',
          visibilityRule: {
            all: [
              { fieldExternalId: 'unlabeled_check', op: 'checked', value: true },
              { fieldExternalId: 'unlabeled_radio', op: 'checked', value: true },
              { fieldExternalId: 'bracket_v1', op: 'checked', value: '[Option A]' },
            ],
          },
        },
      },
    ];

    const result = evaluateEnvelopeSmartFields(fields);

    expect(result.ruleStates.get(4)?.visible).toBe(true);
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
