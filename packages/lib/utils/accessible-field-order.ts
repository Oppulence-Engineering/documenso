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

const OPTIONAL_BY_DEFAULT_TYPES = new Set<FieldType>([
  FieldType.TEXT,
  FieldType.NUMBER,
  FieldType.DROPDOWN,
  FieldType.RADIO,
  FieldType.CHECKBOX,
]);

const toNumeric = (value: number | { toNumber: () => number }): number => {
  return typeof value === 'number' ? value : value.toNumber();
};

/**
 * Sorts signing fields into deterministic top-to-bottom, left-to-right reading order
 * per page using strict-weak-ordering row clustering so output never depends on input order.
 */
export const sortFieldsInReadingOrder = <T extends OrderableFieldLike>(fields: T[]): T[] => {
  const byPageAndY = [...fields].sort((a, b) => {
    if (a.page !== b.page) {
      return a.page - b.page;
    }

    const ay = toNumeric(a.positionY);
    const by = toNumeric(b.positionY);

    if (ay !== by) {
      return ay - by;
    }

    const ax = toNumeric(a.positionX);
    const bx = toNumeric(b.positionX);

    if (ax !== bx) {
      return ax - bx;
    }

    return a.id - b.id;
  });

  const result: T[] = [];
  let rowCluster: T[] = [];
  let rowAnchorY = 0;
  let rowPage = -1;

  const flushCluster = () => {
    if (rowCluster.length === 0) {
      return;
    }

    rowCluster.sort((a, b) => {
      const ax = toNumeric(a.positionX);
      const bx = toNumeric(b.positionX);

      if (ax !== bx) {
        return ax - bx;
      }

      const ay = toNumeric(a.positionY);
      const by = toNumeric(b.positionY);

      if (ay !== by) {
        return ay - by;
      }

      return a.id - b.id;
    });

    result.push(...rowCluster);
    rowCluster = [];
  };

  for (const field of byPageAndY) {
    const fieldY = toNumeric(field.positionY);

    if (rowCluster.length === 0 || field.page !== rowPage || Math.abs(fieldY - rowAnchorY) > ROW_TOLERANCE_PERCENT) {
      flushCluster();
      rowPage = field.page;
      rowAnchorY = fieldY;
    }

    rowCluster.push(field);
  }

  flushCluster();

  return result;
};

/**
 * Matches Documenso's required-field semantics: TEXT, NUMBER, DROPDOWN, RADIO, and CHECKBOX
 * are optional unless `fieldMeta.required === true`; SIGNATURE, INITIALS, NAME, EMAIL, and DATE
 * are required unless explicitly marked optional.
 */
export const isFieldMetaRequired = (fieldMeta: unknown, fieldType?: FieldType): boolean => {
  if (
    fieldMeta &&
    typeof fieldMeta === 'object' &&
    'required' in fieldMeta &&
    typeof (fieldMeta as { required?: unknown }).required === 'boolean'
  ) {
    return Boolean((fieldMeta as { required: boolean }).required);
  }

  if (fieldType && OPTIONAL_BY_DEFAULT_TYPES.has(fieldType)) {
    return false;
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

  const isRequired = isFieldMetaRequired(field.fieldMeta, field.type);
  const statusText = field.inserted ? 'Completed' : isRequired ? 'Required, pending' : 'Optional, pending';
  const labelPart = metaLabel ? `${typeName} (${metaLabel})` : typeName;

  return `Field ${index + 1} of ${total}: ${labelPart}, page ${field.page}, ${statusText}`;
};
