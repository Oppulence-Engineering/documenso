import { createHash } from 'node:crypto';
import { FieldType } from '@prisma/client';
import { z } from 'zod';

import { AppError, AppErrorCode } from '../errors/app-error';
import {
  type ComputedLineItemTable,
  parseAndRecomputeLineItemTableValue,
  ZLineItemTableConfigSchema,
} from '../universal/line-item-table';
import {
  isSensitiveTypedFieldFormat,
  type TypedFieldFormat,
  type TypedFieldStructuredValue,
  validateTypedFieldValue,
  ZTypedFieldFormatSchema,
} from '../universal/typed-fields';
import { AUDIT_LOG_REDACTED_PLACEHOLDER } from '../utils/redact-audit-field';

export const ENVELOPE_METADATA_MAX_BYTES = 16 * 1024;

export type EnvelopeMetadataValue = string | number | boolean | null | EnvelopeMetadata | EnvelopeMetadataValue[];

export type EnvelopeMetadata = {
  [key: string]: EnvelopeMetadataValue;
};

export const getEnvelopeMetadataByteLength = (value: unknown): number => {
  return Buffer.byteLength(JSON.stringify(value), 'utf8');
};

export const ZEnvelopeMetadataSchema = z
  .record(z.string(), z.unknown())
  .superRefine((value, ctx) => {
    let serialized: string;
    try {
      serialized = JSON.stringify(value);
    } catch {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'Envelope metadata must be JSON-serializable',
      });
      return;
    }

    if (Buffer.byteLength(serialized, 'utf8') > ENVELOPE_METADATA_MAX_BYTES) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: `Envelope metadata must not exceed ${ENVELOPE_METADATA_MAX_BYTES} bytes (16 KB)`,
      });
    }
  })
  .transform((value) => value as EnvelopeMetadata);

export const ZEnvelopeManifestSha256Schema = z
  .string()
  .regex(/^[a-f0-9]{64}$/, { message: 'manifestSha256 must be a 64-character lowercase SHA-256 hex digest' });

export const assertValidEnvelopeMetadata = (metadata: unknown): EnvelopeMetadata | undefined => {
  if (metadata === undefined || metadata === null) {
    return undefined;
  }

  const parsed = ZEnvelopeMetadataSchema.safeParse(metadata);

  if (!parsed.success) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: parsed.error.issues[0]?.message ?? 'Invalid envelope metadata',
      statusCode: 400,
    });
  }

  return parsed.data as EnvelopeMetadata;
};

export type EnvelopeChangesCursor = {
  updatedAt: string;
  id: string;
};

const ZEnvelopeChangesCursorSchema = z.object({
  updatedAt: z.string().datetime(),
  id: z.string().min(1).max(128),
});

export const encodeEnvelopeChangesCursor = ({ updatedAt, id }: { updatedAt: Date | string; id: string }): string => {
  const iso = updatedAt instanceof Date ? updatedAt.toISOString() : new Date(updatedAt).toISOString();

  return Buffer.from(JSON.stringify({ updatedAt: iso, id }), 'utf8').toString('base64url');
};

export const decodeEnvelopeChangesCursor = (cursor: string): EnvelopeChangesCursor => {
  try {
    const raw = Buffer.from(cursor, 'base64url').toString('utf8');
    const parsed = ZEnvelopeChangesCursorSchema.safeParse(JSON.parse(raw));

    if (!parsed.success) {
      throw new Error('Malformed cursor payload');
    }

    return parsed.data;
  } catch {
    throw new AppError(AppErrorCode.INVALID_REQUEST, {
      message: 'Invalid changes cursor',
      statusCode: 400,
    });
  }
};

export type StructuredFieldValue = {
  fieldId: string;
  externalId: string | null;
  groupId: string | null;
  type: FieldType;
  value: string | boolean | string[] | null;
  typedValue?: TypedFieldStructuredValue | ComputedLineItemTable | Record<string, unknown> | null;
  redacted: boolean;
  valueSha256: string | null;
  recipientId: number;
  signedAt: string | null;
};

type FieldInputForStructuredValues = {
  secondaryId: string;
  externalId: string | null;
  groupId: string | null;
  type: FieldType;
  customText: string;
  inserted: boolean;
  fieldMeta: unknown;
  recipientId: number;
  recipient?: {
    signedAt: Date | null;
  } | null;
  signature?: {
    created: Date;
    typedSignature: string | null;
    signatureImageAsBase64: string | null;
  } | null;
};

const extractTypedFormatFromMeta = (fieldMeta: unknown): TypedFieldFormat | null => {
  if (!fieldMeta || typeof fieldMeta !== 'object') {
    return null;
  }

  const record = fieldMeta as Record<string, unknown>;

  if (!record.typedFormat) {
    return null;
  }

  const parsed = ZTypedFieldFormatSchema.safeParse(record.typedFormat);

  return parsed.success ? parsed.data : null;
};

export const isPiiFlaggedInMeta = (fieldMeta: unknown): boolean => {
  if (!fieldMeta || typeof fieldMeta !== 'object') {
    return false;
  }

  const record = fieldMeta as Record<string, unknown>;

  if (record.redactPii === true || record.isPii === true || record.sensitive === true) {
    return true;
  }

  const typedFormat = extractTypedFormatFromMeta(fieldMeta);

  return isSensitiveTypedFieldFormat(typedFormat);
};

const hashValue = (raw: string): string => {
  return createHash('sha256').update(raw, 'utf8').digest('hex');
};

/**
 * Normalizes envelope fields into typed, non-binary structured values while
 * enforcing PII redaction flags and hashing sensitive/signature payloads.
 */
export const extractStructuredFieldValues = (
  fields: readonly FieldInputForStructuredValues[],
  options: { redactPii?: boolean } = {},
): StructuredFieldValue[] => {
  const globalRedact = Boolean(options.redactPii);

  return fields.map((field) => {
    const signedAtDate = field.signature?.created ?? (field.inserted ? (field.recipient?.signedAt ?? null) : null);
    const signedAt = signedAtDate ? signedAtDate.toISOString() : null;
    const isBinarySignature =
      field.type === FieldType.SIGNATURE ||
      field.type === FieldType.FREE_SIGNATURE ||
      field.type === FieldType.INITIALS;
    const shouldRedact = globalRedact || isBinarySignature || isPiiFlaggedInMeta(field.fieldMeta);

    if (!field.inserted) {
      return {
        fieldId: field.secondaryId,
        externalId: field.externalId,
        groupId: field.groupId,
        type: field.type,
        value: null,
        redacted: false,
        valueSha256: null,
        recipientId: field.recipientId,
        signedAt,
      };
    }

    const rawText = isBinarySignature
      ? (field.signature?.typedSignature ?? field.signature?.signatureImageAsBase64 ?? field.customText ?? '')
      : field.customText;

    const digest = rawText ? hashValue(rawText) : null;

    if (shouldRedact) {
      return {
        fieldId: field.secondaryId,
        externalId: field.externalId,
        groupId: field.groupId,
        type: field.type,
        value: AUDIT_LOG_REDACTED_PLACEHOLDER,
        redacted: true,
        valueSha256: digest,
        recipientId: field.recipientId,
        signedAt,
      };
    }

    let normalizedValue: string | boolean | string[] = rawText;
    let typedValue: TypedFieldStructuredValue | ComputedLineItemTable | null = null;

    if (field.type === FieldType.CHECKBOX) {
      const items = rawText
        .split(',')
        .map((item) => item.trim())
        .filter((item) => item.length > 0);
      normalizedValue = items.length > 1 ? items : items.length === 1 ? items[0] : false;
    }

    if (
      field.fieldMeta &&
      typeof field.fieldMeta === 'object' &&
      'lineItemTable' in (field.fieldMeta as Record<string, unknown>) &&
      (field.fieldMeta as Record<string, unknown>).lineItemTable
    ) {
      const parsedTableConfig = ZLineItemTableConfigSchema.safeParse(
        (field.fieldMeta as Record<string, unknown>).lineItemTable,
      );

      if (parsedTableConfig.success) {
        try {
          typedValue = parseAndRecomputeLineItemTableValue(parsedTableConfig.data, rawText, {
            allowExistingComputed: true,
          });
        } catch {
          typedValue = null;
        }
      }
    }

    const typedFormat = extractTypedFormatFromMeta(field.fieldMeta);

    if (!typedValue && typedFormat && rawText.trim().length > 0) {
      const validated = validateTypedFieldValue(rawText, typedFormat);

      if (validated.valid) {
        typedValue = validated.typedValue;
      }
    }

    return {
      fieldId: field.secondaryId,
      externalId: field.externalId,
      groupId: field.groupId,
      type: field.type,
      value: normalizedValue,
      ...(typedValue ? { typedValue } : {}),
      redacted: false,
      valueSha256: digest,
      recipientId: field.recipientId,
      signedAt,
    };
  });
};
