import { FieldType } from '@prisma/client';

export type OrderableFieldLike = {
  id: number;
  page: number;
  positionX: number | { toNumber: () => number };
  positionY: number | { toNumber: () => number };
  type: FieldType;
  inserted?: boolean;
  fieldMeta?: unknown;
};

const ROW_TOLERANCE_PERCENT = 2;

const toNumeric = (value: number | { toNumber: () => number }): number => {
  return typeof value === 'number' ? value : value.toNumber();
};

/**
 * Sorts signing fields into deterministic top-to-bottom, left-to-right reading order
 * per page so keyboard Tab/Shift+Tab traversal and accessible field summaries match
 * visual document reading order.
 */
export const sortFieldsInReadingOrder = <T extends OrderableFieldLike>(fields: T[]): T[] => {
  return [...fields].sort((a, b) => {
    if (a.page !== b.page) {
      return a.page - b.page;
    }

    const ay = toNumeric(a.positionY);
    const by = toNumeric(b.positionY);

    if (Math.abs(ay - by) > ROW_TOLERANCE_PERCENT) {
      return ay - by;
    }

    const ax = toNumeric(a.positionX);
    const bx = toNumeric(b.positionX);

    if (ax !== bx) {
      return ax - bx;
    }

    return a.id - b.id;
  });
};

export const isFieldMetaRequired = (fieldMeta: unknown): boolean => {
  if (!fieldMeta || typeof fieldMeta !== 'object') {
    return true;
  }

  if ('required' in fieldMeta && typeof (fieldMeta as { required?: unknown }).required === 'boolean') {
    return Boolean((fieldMeta as { required: boolean }).required);
  }

  return true;
};

export const formatFieldTypeName = (type: FieldType): string => {
  switch (type) {
    case FieldType.SIGNATURE:
      return 'Signature';
    case FieldType.FREE_SIGNATURE:
      return 'Signature';
    case FieldType.INITIALS:
      return 'Initials';
    case FieldType.NAME:
      return 'Name';
    case FieldType.EMAIL:
      return 'Email';
    case FieldType.DATE:
      return 'Date';
    case FieldType.TEXT:
      return 'Text';
    case FieldType.NUMBER:
      return 'Number';
    case FieldType.RADIO:
      return 'Radio selection';
    case FieldType.CHECKBOX:
      return 'Checkbox';
    case FieldType.DROPDOWN:
      return 'Dropdown';
    default:
      return String(type);
  }
};

export const buildAccessibleFieldLabel = (field: OrderableFieldLike, index: number, total: number): string => {
  const typeName = formatFieldTypeName(field.type);
  const metaLabel =
    field.fieldMeta &&
    typeof field.fieldMeta === 'object' &&
    'label' in field.fieldMeta &&
    typeof (field.fieldMeta as { label?: unknown }).label === 'string' &&
    (field.fieldMeta as { label: string }).label.trim()
      ? (field.fieldMeta as { label: string }).label.trim()
      : null;

  const isRequired = isFieldMetaRequired(field.fieldMeta);
  const statusText = field.inserted ? 'Completed' : isRequired ? 'Required, pending' : 'Optional, pending';
  const labelPart = metaLabel ? `${typeName} (${metaLabel})` : typeName;

  return `Field ${index + 1} of ${total}: ${labelPart}, page ${field.page}, ${statusText}`;
};
