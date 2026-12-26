import { FieldType } from '@prisma/client';
import { describe, expect, it } from 'vitest';

import { buildAccessibleFieldLabel, isFieldMetaRequired, sortFieldsInReadingOrder } from './accessible-field-order';

describe('WCAG 2.1 AA deterministic keyboard field reading order', () => {
  it('sorts fields by page, then top-to-bottom row (within 2% tolerance), then left-to-right', () => {
    const unsorted = [
      { id: 4, page: 2, positionX: 10, positionY: 20, type: FieldType.SIGNATURE },
      { id: 3, page: 1, positionX: 60, positionY: 31, type: FieldType.DATE },
      { id: 2, page: 1, positionX: 15, positionY: 30, type: FieldType.NAME },
      { id: 1, page: 1, positionX: 50, positionY: 10, type: FieldType.TEXT },
    ];

    const sorted = sortFieldsInReadingOrder(unsorted);

    expect(sorted.map((field) => field.id)).toEqual([1, 2, 3, 4]);
  });

  it('builds descriptive ARIA labels with position, type, page, and status', () => {
    const label = buildAccessibleFieldLabel(
      {
        id: 10,
        page: 2,
        positionX: 10,
        positionY: 80,
        type: FieldType.SIGNATURE,
        inserted: false,
        fieldMeta: {
          label: 'Authorized Signer',
          required: true,
        },
      },
      0,
      3,
    );

    expect(label).toBe('Field 1 of 3: Signature (Authorized Signer), page 2, Required, pending');
  });

  it('produces permutation-invariant order for near-adjacent row chains and respects optional field defaults', () => {
    const a = { id: 1, page: 1, positionX: 70, positionY: 10.0, type: FieldType.TEXT };
    const b = { id: 2, page: 1, positionX: 40, positionY: 11.5, type: FieldType.TEXT };
    const c = { id: 3, page: 1, positionX: 10, positionY: 13.0, type: FieldType.TEXT };

    const order1 = sortFieldsInReadingOrder([a, b, c]).map((f) => f.id);
    const order2 = sortFieldsInReadingOrder([c, b, a]).map((f) => f.id);
    const order3 = sortFieldsInReadingOrder([b, c, a]).map((f) => f.id);

    expect(order1).toEqual(order2);
    expect(order2).toEqual(order3);

    expect(isFieldMetaRequired(null, FieldType.SIGNATURE)).toBe(true);
    expect(isFieldMetaRequired(null, FieldType.TEXT)).toBe(false);
    expect(isFieldMetaRequired({ required: true }, FieldType.TEXT)).toBe(true);
    expect(isFieldMetaRequired({ required: false }, FieldType.SIGNATURE)).toBe(true);

    // Multi-document envelope items must sort by item order and never merge rows across items.
    const doc1Field = { id: 10, envelopeItemId: 'item-1', page: 1, positionX: 60, positionY: 20, type: FieldType.NAME };
    const doc2Field = { id: 11, envelopeItemId: 'item-2', page: 1, positionX: 10, positionY: 20, type: FieldType.NAME };
    const sortedMulti = sortFieldsInReadingOrder(
      [doc2Field, doc1Field],
      [
        { id: 'item-1', order: 1 },
        { id: 'item-2', order: 2 },
      ],
    );
    expect(sortedMulti.map((f) => f.id)).toEqual([10, 11]);
  });

  it('sorts string-serialized Prisma Decimal and Decimal-like coordinates without throwing', () => {
    const serialized = [
      { id: 3, page: 1, positionX: '60.25', positionY: '31.5', type: FieldType.DATE },
      { id: 1, page: 1, positionX: { toNumber: () => 50 }, positionY: { toNumber: () => 10 }, type: FieldType.TEXT },
      { id: 2, page: 1, positionX: '15.5', positionY: '30.25', type: FieldType.NAME },
    ];

    expect(sortFieldsInReadingOrder(serialized).map((field) => field.id)).toEqual([1, 2, 3]);
  });
});
