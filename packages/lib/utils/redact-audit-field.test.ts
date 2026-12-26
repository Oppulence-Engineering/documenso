import { createHash } from 'node:crypto';
import { FieldType } from '@prisma/client';
import { describe, expect, it } from 'vitest';

import {
  DOCUMENT_AUDIT_LOG_TYPE,
  ZDocumentAuditLogEventDocumentFieldInsertedSchema,
} from '../types/document-audit-logs';
import { AUDIT_LOG_REDACTED_PLACEHOLDER, redactAuditFieldValue } from './redact-audit-field';

describe('redactAuditFieldValue', () => {
  it('replaces sensitive customText with [redacted] and exact SHA-256 digest', () => {
    const sensitiveTaxId = '12-3456789';
    const expectedSha256 = createHash('sha256').update(sensitiveTaxId, 'utf8').digest('hex');

    const redacted = redactAuditFieldValue({
      fieldId: 'field_tax_1',
      fieldType: FieldType.TEXT,
      value: sensitiveTaxId,
    });

    expect(JSON.stringify(redacted)).not.toContain(sensitiveTaxId);
    expect(redacted).toEqual({
      type: FieldType.TEXT,
      data: AUDIT_LOG_REDACTED_PLACEHOLDER,
      fieldId: 'field_tax_1',
      fieldType: FieldType.TEXT,
      valueSha256: expectedSha256,
      byteLength: Buffer.byteLength(sensitiveTaxId, 'utf8'),
      redacted: true,
    });

    const parsed = ZDocumentAuditLogEventDocumentFieldInsertedSchema.safeParse({
      type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_FIELD_INSERTED,
      data: {
        recipientEmail: 'signer@example.com',
        recipientName: 'Jane Signer',
        recipientId: 1,
        recipientRole: 'SIGNER',
        fieldId: 'field_tax_1',
        field: redacted,
      },
    });

    expect(parsed.success).toBe(true);
  });

  it('keeps legacy unredacted audit log rows parseable for backward compatibility', () => {
    const parsed = ZDocumentAuditLogEventDocumentFieldInsertedSchema.safeParse({
      type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_FIELD_INSERTED,
      data: {
        recipientEmail: 'signer@example.com',
        recipientName: 'Jane Signer',
        recipientId: 1,
        recipientRole: 'SIGNER',
        fieldId: 'field_legacy_1',
        field: {
          type: FieldType.TEXT,
          data: 'legacy value',
        },
      },
    });

    expect(parsed.success).toBe(true);
  });
});
