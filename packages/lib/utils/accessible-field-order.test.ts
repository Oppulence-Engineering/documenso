import { FieldType } from '@prisma/client';
import { describe, expect, it } from 'vitest';

import { buildAccessibleFieldLabel, sortFieldsInReadingOrder } from './accessible-field-order';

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
});
