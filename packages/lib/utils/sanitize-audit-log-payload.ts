import type { FieldType } from '@prisma/client';

import { DOCUMENT_AUDIT_LOG_TYPE, type TDocumentAuditLog } from '../types/document-audit-logs';
import { AUDIT_LOG_REDACTED_PLACEHOLDER, redactAuditFieldValue } from './redact-audit-field';

export const DISALLOWED_AUDIT_LOG_KEYS = new Set([
  'token',
  'secret',
  'otp',
  'pin',
  'password',
  'customtext',
  'authorization',
  'bearer',
  'code',
  'twofactorsecret',
  'backupcodes',
  'accesstoken',
  'refreshtoken',
  'privatekey',
  'signatureimageasbase64',
  'typedsignature',
]);

const INLINE_SECRET_PATTERNS = [
  /Bearer\s+[A-Za-z0-9._~+/=-]{8,}/gi,
  /\bwhsec_[A-Za-z0-9+/=]{8,}\b/g,
  /\bapi_[A-Za-z0-9_-]{12,}\b/g,
  /\b(?:token|secret|password|apikey|api_key)=[^\s;&]+/gi,
];

const MAX_USER_AGENT_LENGTH = 512;

export const sanitizeAuditString = (value: string): string => {
  let sanitized = value;

  for (const pattern of INLINE_SECRET_PATTERNS) {
    sanitized = sanitized.replace(pattern, AUDIT_LOG_REDACTED_PLACEHOLDER);
  }

  return sanitized;
};

export const sanitizeUserAgent = (userAgent?: string | null): string | null => {
  if (!userAgent) {
    return null;
  }

  return sanitizeAuditString(userAgent).slice(0, MAX_USER_AGENT_LENGTH);
};

const sanitizeValue = (value: unknown, depth: number): unknown => {
  if (depth > 8 || value === null || value === undefined) {
    return value;
  }

  if (typeof value === 'string') {
    return sanitizeAuditString(value);
  }

  if (Array.isArray(value)) {
    return value.map((item) => sanitizeValue(item, depth + 1));
  }

  if (typeof value !== 'object' || value instanceof Date) {
    return value;
  }

  const record = value as Record<string, unknown>;
  const result: Record<string, unknown> = {};

  for (const [key, entryValue] of Object.entries(record)) {
    const normalizedKey = key.toLowerCase();

    if (DISALLOWED_AUDIT_LOG_KEYS.has(normalizedKey)) {
      result[key] = AUDIT_LOG_REDACTED_PLACEHOLDER;
      continue;
    }

    result[key] = sanitizeValue(entryValue, depth + 1);
  }

  return result;
};

/**
 * Centralized privacy-safe sanitizer for all `DocumentAuditLog.data` payloads.
 *
 * Strips disallowed credential/secret keys (token, secret, otp, pin, password,
 * raw customText) and guarantees field insertion/prefill payloads never store
 * plaintext signer text or raw signature image data.
 */
export const sanitizeAuditLogPayload = <TData>(type: TDocumentAuditLog['type'], data: TData): TData => {
  // Capture raw field data before inline-secret sanitization so valueSha256 and byteLength
  // reflect the exact original field input rather than the placeholder string.
  const rawInputField =
    typeof data === 'object' && data !== null && 'field' in data
      ? ((data as Record<string, unknown>).field as { data?: unknown } | null)
      : null;
  const originalRawFieldValue = typeof rawInputField?.data === 'string' ? rawInputField.data : null;

  const sanitized = sanitizeValue(data, 0) as Record<string, unknown>;

  if (
    (type === DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_FIELD_INSERTED ||
      type === DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_FIELD_PREFILLED) &&
    typeof sanitized.field === 'object' &&
    sanitized.field !== null
  ) {
    const fieldRecord = sanitized.field as {
      type?: FieldType;
      data?: unknown;
      fieldId?: string;
      redacted?: boolean;
      valueSha256?: string;
      byteLength?: number;
    };

    const isAlreadyRedacted =
      fieldRecord.redacted === true &&
      fieldRecord.data === AUDIT_LOG_REDACTED_PLACEHOLDER &&
      typeof fieldRecord.valueSha256 === 'string';

    if (!isAlreadyRedacted && fieldRecord.type) {
      const rawValue = originalRawFieldValue ?? (typeof fieldRecord.data === 'string' ? fieldRecord.data : '');
      const fieldId =
        typeof fieldRecord.fieldId === 'string'
          ? fieldRecord.fieldId
          : typeof sanitized.fieldId === 'string'
            ? sanitized.fieldId
            : '';

      sanitized.field = redactAuditFieldValue({
        fieldId,
        fieldType: fieldRecord.type,
        value: rawValue,
      });
    }
  }

  // eslint-disable-next-line @typescript-eslint/consistent-type-assertions
  return sanitized as unknown as TData;
};
