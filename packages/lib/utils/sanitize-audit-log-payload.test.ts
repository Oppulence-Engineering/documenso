import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { FieldType, RecipientRole, UserSecurityAuditLogType } from '@prisma/client';
import { describe, expect, it } from 'vitest';

import { DOCUMENT_AUDIT_LOG_TYPE } from '../types/document-audit-logs';
import { createDocumentAuditLogData } from './document-audit-logs';
import { AUDIT_LOG_REDACTED_PLACEHOLDER } from './redact-audit-field';
import { sanitizeAuditLogPayload } from './sanitize-audit-log-payload';
import { createUserSecurityAuditLogData } from './user-security-audit-logs';

const REPO_ROOT = path.resolve(import.meta.dirname, '../../..');

const walkTsFiles = (dir: string, acc: string[] = []): string[] => {
  if (!fs.existsSync(dir)) {
    return acc;
  }

  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === 'generated' || entry.name === 'dist') {
      continue;
    }

    const fullPath = path.join(dir, entry.name);

    if (entry.isDirectory()) {
      walkTsFiles(fullPath, acc);
    } else if (entry.isFile() && /\.(ts|tsx)$/.test(entry.name) && !/\.(test|spec)\.(ts|tsx)$/.test(entry.name)) {
      acc.push(fullPath);
    }
  }

  return acc;
};

describe('sanitizeAuditLogPayload & centralized audit log writers', () => {
  it('redacts raw values across every FieldType while preserving exact SHA-256 and byteLength', () => {
    const allFieldTypes = Object.values(FieldType);

    for (const fieldType of allFieldTypes) {
      const canary = `CANARY_PII_${fieldType}_987-65-4321`;
      const expectedHash = createHash('sha256').update(canary, 'utf8').digest('hex');

      const row = createDocumentAuditLogData({
        type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_FIELD_INSERTED,
        envelopeId: 'envelope_test_1',
        user: {
          email: 'signer@example.com',
          name: 'Jane Signer',
        },
        requestMetadata: {
          ipAddress: '203.0.113.10',
          userAgent: 'Mozilla/5.0 Bearer super_secret_token_123456',
        },
        data: {
          recipientEmail: 'signer@example.com',
          recipientName: 'Jane Signer',
          recipientId: 1,
          recipientRole: RecipientRole.SIGNER,
          fieldId: `field_${fieldType}`,
          field: {
            type: fieldType,
            data: canary,
          },
        },
      });

      const serialized = JSON.stringify(row);
      expect(serialized).not.toContain(canary);
      expect(serialized).not.toContain('super_secret_token_123456');

      const fieldData = (row.data as { field: Record<string, unknown> }).field;
      expect(fieldData.data).toBe(AUDIT_LOG_REDACTED_PLACEHOLDER);
      expect(fieldData.valueSha256).toBe(expectedHash);
      expect(fieldData.byteLength).toBe(Buffer.byteLength(canary, 'utf8'));
      expect(fieldData.redacted).toBe(true);
    }
  });

  it('strips disallowed credential keys (token, secret, otp, pin, password, customText)', () => {
    const sanitized = sanitizeAuditLogPayload(DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_VIEWED, {
      recipientEmail: 'signer@example.com',
      recipientName: 'Jane Signer',
      recipientId: 1,
      recipientRole: RecipientRole.SIGNER,
      // Simulate accidental secret/OTP injection into audit payload.
      ...({
        token: 'raw_recipient_token_abc',
        secret: 'whsec_supersecretkeyvalue',
        otp: '654321',
        pin: '9999',
        password: 'CorrectHorseBatteryStaple',
        customText: 'SSN 123-45-6789',
      } as Record<string, unknown>),
    } as never) as Record<string, unknown>;

    const serialized = JSON.stringify(sanitized);
    expect(serialized).not.toContain('raw_recipient_token_abc');
    expect(serialized).not.toContain('whsec_supersecretkeyvalue');
    expect(serialized).not.toContain('654321');
    expect(serialized).not.toContain('9999');
    expect(serialized).not.toContain('CorrectHorseBatteryStaple');
    expect(serialized).not.toContain('SSN 123-45-6789');
    expect(sanitized.otp).toBe(AUDIT_LOG_REDACTED_PLACEHOLDER);
    expect(sanitized.secret).toBe(AUDIT_LOG_REDACTED_PLACEHOLDER);
  });

  it('preserves CSC sadExpiresAt metadata while redacting exact sad credential values', () => {
    const sanitized = sanitizeAuditLogPayload(DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_RECIPIENT_CSC_AUTHORIZED, {
      recipientId: 1,
      recipientEmail: 'signer@example.com',
      recipientName: 'Jane Signer',
      provider: 'csc-tsp',
      credentialId: 'cred_123',
      sadExpiresAt: '2026-12-26T12:00:00.000Z',
      ...({
        sad: 'raw-signature-activation-data-secret',
      } as Record<string, unknown>),
    } as never) as Record<string, unknown>;

    expect(sanitized.sadExpiresAt).toBe('2026-12-26T12:00:00.000Z');
    expect(sanitized.sad).toBe(AUDIT_LOG_REDACTED_PLACEHOLDER);
  });

  it('sanitizes UserSecurityAuditLog userAgent strings against leaked bearer/API tokens', () => {
    const entry = createUserSecurityAuditLogData({
      userId: 42,
      type: UserSecurityAuditLogType.SIGN_IN,
      ipAddress: '198.51.100.7',
      userAgent: 'CustomClient/1.0 Bearer eyJhbGciOiJIUzI1NiJ9.secret api_live_1234567890abcdef',
    });

    expect(entry.userAgent).not.toContain('eyJhbGciOiJIUzI1NiJ9');
    expect(entry.userAgent).not.toContain('api_live_1234567890abcdef');
    expect(entry.userAgent).toContain(AUDIT_LOG_REDACTED_PLACEHOLDER);
  });

  it('enforces statically that 100% of DocumentAuditLog and UserSecurityAuditLog writers use centralized sanitizers', () => {
    const scanDirs = [
      path.join(REPO_ROOT, 'packages/lib'),
      path.join(REPO_ROOT, 'packages/trpc'),
      path.join(REPO_ROOT, 'packages/auth'),
      path.join(REPO_ROOT, 'packages/api'),
      path.join(REPO_ROOT, 'apps/remix/server'),
      path.join(REPO_ROOT, 'apps/remix/app'),
    ];

    const files = scanDirs.flatMap((dir) => walkTsFiles(dir));
    const violations: string[] = [];

    for (const file of files) {
      const content = fs.readFileSync(file, 'utf8');
      const relPath = path.relative(REPO_ROOT, file);

      if (/documentAuditLog\.create(?:Many)?\s*\(/.test(content) && !content.includes('createDocumentAuditLogData')) {
        violations.push(`${relPath}: writes to documentAuditLog without createDocumentAuditLogData`);
      }

      if (
        /userSecurityAuditLog\.create(?:Many)?\s*\(/.test(content) &&
        !content.includes('createUserSecurityAuditLogData')
      ) {
        violations.push(`${relPath}: writes to userSecurityAuditLog without createUserSecurityAuditLogData`);
      }
    }

    expect(violations).toEqual([]);
  });
});
