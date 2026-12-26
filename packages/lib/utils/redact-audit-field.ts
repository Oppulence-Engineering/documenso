import { sha256 } from '@noble/hashes/sha2';
import { bytesToHex } from '@noble/hashes/utils';
import type { FieldType } from '@prisma/client';

export const AUDIT_LOG_REDACTED_PLACEHOLDER = '[redacted]' as const;

export type RedactedAuditFieldPayload<T extends FieldType = FieldType> = {
  type: T;
  data: typeof AUDIT_LOG_REDACTED_PLACEHOLDER;
  fieldId: string;
  fieldType: T;
  valueSha256: string;
  byteLength: number;
  redacted: true;
};

/**
 * Replaces raw signer field text/signature bytes with a privacy-safe SHA-256
 * commitment before persisting to `DocumentAuditLog.data`.
 *
 * Uses `@noble/hashes/sha2` so this module remains universal (safe in both
 * Node server code and client/isomorphic bundles).
 */
export const redactAuditFieldValue = <T extends FieldType>({
  fieldId,
  fieldType,
  value,
}: {
  fieldId: string;
  fieldType: T;
  value: string;
}): RedactedAuditFieldPayload<T> => {
  const encoded = new TextEncoder().encode(value);
  const valueSha256 = bytesToHex(sha256(encoded));

  return {
    type: fieldType,
    data: AUDIT_LOG_REDACTED_PLACEHOLDER,
    fieldId,
    fieldType,
    valueSha256,
    byteLength: encoded.byteLength,
    redacted: true,
  };
};
