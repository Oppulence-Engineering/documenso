import { describe, expect, it } from 'vitest';

import { evaluateRecipientRoutingCondition, ZRecipientRoutingConditionSchema } from './routing-condition';

describe('routing-condition deterministic predicate evaluator (F103 / #37)', () => {
  const fields = [
    { externalId: 'deal_amount', customText: '$250,000', inserted: true },
    { externalId: 'jurisdiction', customText: 'NY', inserted: true },
    { externalId: 'exception_flag', customText: 'true', inserted: true },
    { externalId: 'unchecked_flag', customText: '', inserted: false },
    { externalId: 'multi_choice', customText: 'legal, finance', inserted: true },
  ];

  it('validates schema operator/value compatibility strictly', () => {
    expect(
      ZRecipientRoutingConditionSchema.safeParse({
        whenFieldExternalId: 'deal_amount',
        operator: 'gt',
        value: 100000,
      }).success,
    ).toBe(true);

    expect(
      ZRecipientRoutingConditionSchema.safeParse({
        whenFieldExternalId: 'deal_amount',
        operator: 'gt',
        value: 'not-a-number',
      }).success,
    ).toBe(false);

    expect(
      ZRecipientRoutingConditionSchema.safeParse({
        whenFieldExternalId: 'jurisdiction',
        operator: 'in',
        value: 'NY',
      }).success,
    ).toBe(false);

    expect(
      ZRecipientRoutingConditionSchema.safeParse({
        whenFieldExternalId: 'exception_flag',
        operator: 'checked',
        value: 'yes',
      }).success,
    ).toBe(false);
  });

  it('evaluates eq, neq, gt, gte, lt, lte, in, and checked operators deterministically', () => {
    expect(
      evaluateRecipientRoutingCondition({ whenFieldExternalId: 'jurisdiction', operator: 'eq', value: 'NY' }, fields)
        .matched,
    ).toBe(true);

    expect(
      evaluateRecipientRoutingCondition({ whenFieldExternalId: 'jurisdiction', operator: 'neq', value: 'CA' }, fields)
        .matched,
    ).toBe(true);

    expect(
      evaluateRecipientRoutingCondition({ whenFieldExternalId: 'deal_amount', operator: 'gt', value: 200000 }, fields)
        .matched,
    ).toBe(true);

    expect(
      evaluateRecipientRoutingCondition({ whenFieldExternalId: 'deal_amount', operator: 'gte', value: 250000 }, fields)
        .matched,
    ).toBe(true);

    expect(
      evaluateRecipientRoutingCondition({ whenFieldExternalId: 'deal_amount', operator: 'lt', value: 250000 }, fields)
        .matched,
    ).toBe(false);

    expect(
      evaluateRecipientRoutingCondition({ whenFieldExternalId: 'deal_amount', operator: 'lte', value: 250000 }, fields)
        .matched,
    ).toBe(true);

    expect(
      evaluateRecipientRoutingCondition(
        { whenFieldExternalId: 'multi_choice', operator: 'in', value: ['finance', 'tax'] },
        fields,
      ).matched,
    ).toBe(true);

    expect(
      evaluateRecipientRoutingCondition(
        { whenFieldExternalId: 'jurisdiction', operator: 'in', value: ['CA', 'TX'] },
        fields,
      ).matched,
    ).toBe(false);

    expect(
      evaluateRecipientRoutingCondition(
        { whenFieldExternalId: 'exception_flag', operator: 'checked', value: true },
        fields,
      ).matched,
    ).toBe(true);

    expect(
      evaluateRecipientRoutingCondition(
        { whenFieldExternalId: 'unchecked_flag', operator: 'checked', value: true },
        fields,
      ).matched,
    ).toBe(false);

    expect(
      evaluateRecipientRoutingCondition(
        { whenFieldExternalId: 'unchecked_flag', operator: 'checked', value: false },
        fields,
      ).matched,
    ).toBe(true);
  });

  it('defaults to matched=true when no routingConditionJson is configured', () => {
    expect(evaluateRecipientRoutingCondition(null, fields)).toEqual({
      matched: true,
      condition: null,
    });
  });
});
