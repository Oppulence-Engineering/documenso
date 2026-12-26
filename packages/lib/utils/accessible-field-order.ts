import { FieldType } from '@prisma/client';

export type OrderableFieldLike = {
  id: number;
  page: number;
  positionX: number | string | { toNumber: () => number };
  positionY: number | string | { toNumber: () => number };
  type: FieldType;
  envelopeItemId?: string;
  inserted?: boolean;
  fieldMeta?: unknown;
};

export type EnvelopeItemOrderLike = {
  id: string;
  order: number;
  title?: string;
};

const ROW_TOLERANCE_PERCENT = 2;

const OPTIONAL_BY_DEFAULT_TYPES = new Set<FieldType>([
  FieldType.TEXT,
  FieldType.NUMBER,
  FieldType.DROPDOWN,
  FieldType.RADIO,
  FieldType.CHECKBOX,
]);

const toNumeric = (value: number | string | { toNumber: () => number }): number => {
  if (typeof value === 'number') {
    return value;
  }

  if (typeof value === 'string') {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : 0;
  }

  if (value && typeof value.toNumber === 'function') {
    return value.toNumber();
  }

  const coerced = Number(value);
  return Number.isFinite(coerced) ? coerced : 0;
};

/**
 * Sorts signing fields into deterministic top-to-bottom, left-to-right reading order
 * per page using strict-weak-ordering row clustering so output never depends on input order.
 */
export const sortFieldsInReadingOrder = <T extends OrderableFieldLike>(
  fields: T[],
  envelopeItems?: EnvelopeItemOrderLike[],
): T[] => {
  const itemOrderMap = new Map<string, number>();

  if (envelopeItems) {
    for (const item of envelopeItems) {
      itemOrderMap.set(item.id, item.order);
    }
  }

  const getItemOrder = (field: T): number => {
    if (!field.envelopeItemId || itemOrderMap.size === 0) {
      return 0;
    }

    return itemOrderMap.get(field.envelopeItemId) ?? Number.MAX_SAFE_INTEGER;
  };

  const byItemPageAndY = [...fields].sort((a, b) => {
    const itemOrderDiff = getItemOrder(a) - getItemOrder(b);

    if (itemOrderDiff !== 0) {
      return itemOrderDiff;
    }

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
  let rowItemId: string | undefined;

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

  for (const field of byItemPageAndY) {
    const fieldY = toNumeric(field.positionY);

    if (
      rowCluster.length === 0 ||
      field.envelopeItemId !== rowItemId ||
      field.page !== rowPage ||
      Math.abs(fieldY - rowAnchorY) > ROW_TOLERANCE_PERCENT
    ) {
      flushCluster();
      rowItemId = field.envelopeItemId;
      rowPage = field.page;
      rowAnchorY = fieldY;
    }

    rowCluster.push(field);
  }

  flushCluster();

  return result;
};

/**
 * Matches Documenso's required-field semantics: SIGNATURE, INITIALS, NAME, EMAIL, and DATE
 * are always required; TEXT, NUMBER, DROPDOWN, RADIO, and CHECKBOX are optional unless
 * `fieldMeta.required === true`.
 */
export const isFieldMetaRequired = (fieldMeta: unknown, fieldType?: FieldType): boolean => {
  if (fieldType && !OPTIONAL_BY_DEFAULT_TYPES.has(fieldType)) {
    return true;
  }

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

export const isFieldMetaReadOnly = (fieldMeta: unknown): boolean => {
  return Boolean(
    fieldMeta &&
      typeof fieldMeta === 'object' &&
      'readOnly' in fieldMeta &&
      (fieldMeta as { readOnly?: unknown }).readOnly === true,
  );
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

export const buildAccessibleFieldLabel = (
  field: OrderableFieldLike,
  index: number,
  total: number,
  options?: {
    documentTitle?: string;
    isIncompleteGroup?: boolean;
    selectionSummary?: string;
  },
): string => {
  const typeName = formatFieldTypeName(field.type);
  const metaLabel =
    field.fieldMeta &&
    typeof field.fieldMeta === 'object' &&
    'label' in field.fieldMeta &&
    typeof (field.fieldMeta as { label?: unknown }).label === 'string' &&
    (field.fieldMeta as { label: string }).label.trim()
      ? (field.fieldMeta as { label: string }).label.trim()
      : null;

  const readOnly = isFieldMetaReadOnly(field.fieldMeta);
  const isRequired = isFieldMetaRequired(field.fieldMeta, field.type);

  let statusText: string;
  if (readOnly) {
    statusText = 'Read-only';
  } else if (options?.isIncompleteGroup) {
    statusText = 'Required, incomplete';
  } else if (field.inserted) {
    statusText = 'Completed';
  } else if (isRequired) {
    statusText = 'Required, pending';
  } else {
    statusText = 'Optional, pending';
  }

  const labelPart = metaLabel ? `${typeName} (${metaLabel})` : typeName;
  const docPart = options?.documentTitle ? `, ${options.documentTitle}` : '';
  const selectionPart = options?.selectionSummary ? `, ${options.selectionSummary}` : '';

  return `Field ${index + 1} of ${total}: ${labelPart}${docPart}, page ${field.page}, ${statusText}${selectionPart}`;
};
