import { FieldType, UserSecurityAuditLogType } from '@prisma/client';
import { describe, expect, it } from 'vitest';

import {
  formatSiemExportCsvRow,
  formatSiemExportJsonlLine,
  normalizeDocumentAuditLogForSiemExport,
  normalizeUserSecurityAuditLogForSiemExport,
} from './export-audit-logs';

describe('SIEM redacted JSONL/CSV audit export (F030 / #24)', () => {
  it('strips API keys, signing tokens, webhook secrets, and raw customText PII from JSONL export', () => {
    const record = normalizeDocumentAuditLogForSiemExport({
      id: 'log_1',
      createdAt: new Date('2026-12-26T12:00:00.000Z'),
      type: 'DOCUMENT_FIELD_INSERTED',
      envelopeId: 'env_1',
      organisationId: 'org_1',
      teamId: 5,
      userId: 99,
      email: 'alice@example.com',
      ipAddress: '198.51.100.10',
      userAgent: 'Mozilla/5.0 Bearer supersecrettoken12345',
      data: {
        token: 'raw_signing_token_xyz',
        secret: 'whsec_dGVzdHNlY3JldGtleTEyMzQ1Njc4OTA=',
        customText: 'SSN 123-45-6789',
        recipientEmail: 'bob@example.com',
        recipientName: 'Bob Smith',
        changes: [
          {
            type: 'EMAIL',
            from: 'old-bob@example.com',
            to: 'new-bob@example.com',
          },
        ],
        note: 'leaked api_abcdefghijklmnop key',
        field: {
          fieldId: 'fld_1',
          type: FieldType.TEXT,
          data: 'Confidential Salary $250,000',
        },
      },
    });

    const jsonl = formatSiemExportJsonlLine(record);
    const parsed = JSON.parse(jsonl);

    expect(parsed.schemaVersion).toBe('1.0');
    expect(parsed.eventType).toBe('DOCUMENT_FIELD_INSERTED');
    expect(jsonl).not.toContain('raw_signing_token_xyz');
    expect(jsonl).not.toContain('whsec_dGVzdHNlY3JldGtleTEyMzQ1Njc4OTA=');
    expect(jsonl).not.toContain('123-45-6789');
    expect(jsonl).not.toContain('api_abcdefghijklmnop');
    expect(jsonl).not.toContain('Confidential Salary');
    expect(jsonl).not.toContain('supersecrettoken12345');
    expect(jsonl).not.toContain('alice@example.com');
    expect(jsonl).not.toContain('bob@example.com');
    expect(jsonl).not.toContain('Bob Smith');
    expect(jsonl).not.toContain('old-bob@example.com');
    expect(jsonl).not.toContain('new-bob@example.com');
    expect(parsed.actorIdHash).toMatch(/^[a-f0-9]{32}$/);
    expect(parsed.metadata.field.byteLength).toBe(Buffer.byteLength('Confidential Salary $250,000', 'utf8'));
  });

  it('neutralizes CSV formula injection and formats UserSecurityAuditLog rows cleanly', () => {
    const record = normalizeUserSecurityAuditLogForSiemExport({
      id: 77,
      createdAt: new Date('2026-12-26T12:05:00.000Z'),
      type: UserSecurityAuditLogType.SIGN_IN_FAIL,
      userId: 12,
      organisationId: 'org_1',
      ipAddress: '203.0.113.9',
      userAgent: '=HYPERLINK("http://evil.example")',
    });

    const csv = formatSiemExportCsvRow(record);
    expect(csv).toContain('USER_SECURITY_AUDIT_LOG');
    expect(csv).toContain('usal_77');
    expect(csv).toContain("'=HYPERLINK");
  });
});
