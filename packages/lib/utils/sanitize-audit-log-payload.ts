import type { FieldType } from '@prisma/client';

import { DOCUMENT_AUDIT_LOG_TYPE, type TDocumentAuditLog } from '../types/document-audit-logs';
import { AUDIT_LOG_REDACTED_PLACEHOLDER, redactAuditFieldValue } from './redact-audit-field';

export const DISALLOWED_AUDIT_LOG_KEYS = new Set([
  'token',
  'secret',
  'otp',
  'pin',
  'password',
  'passwd',
  'customtext',
  'authorization',
  'bearer',
  'code',
  'twofactorsecret',
  'backupcodes',
  'accesstoken',
  'refreshtoken',
  'privatekey',
  'apikey',
  'cookie',
  'sad',
  'signatureimageasbase64',
  'typedsignature',
  'iban',
  'routingnumber',
  'bankrouting',
  'taxid',
  'ssn',
  'ein',
]);

const SENSITIVE_KEY_WORDS = new Set([
  'token',
  'secret',
  'password',
  'passwd',
  'otp',
  'pin',
  'cookie',
  'authorization',
  'bearer',
]);

const isDisallowedAuditKey = (rawKey: string): boolean => {
  const collapsed = rawKey.toLowerCase().replace(/[_-]/g, '');

  if (DISALLOWED_AUDIT_LOG_KEYS.has(collapsed)) {
    return true;
  }

  if (
    collapsed.endsWith('apikey') ||
    collapsed.endsWith('privatekey') ||
    collapsed.endsWith('accesstoken') ||
    collapsed.endsWith('refreshtoken') ||
    collapsed.endsWith('customtext')
  ) {
    return true;
  }

  const words = rawKey
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);

  return words.some((word) => SENSITIVE_KEY_WORDS.has(word));
};

const INLINE_SECRET_PATTERNS = [
  /Bearer\s+[A-Za-z0-9._~+/=-]{8,}/gi,
  /\bwhsec_[A-Za-z0-9+/=]{8,}\b/g,
  /\bapi_[A-Za-z0-9_-]{12,}\b/g,
  /\b(?:token|secret|password|passwd|apikey|api_key)=[^\s;&]+/gi,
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
  if (value === null || value === undefined) {
    return value;
  }

  if (depth > 8) {
    return AUDIT_LOG_REDACTED_PLACEHOLDER;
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
    if (isDisallowedAuditKey(key)) {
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
