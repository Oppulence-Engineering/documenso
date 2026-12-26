import { FieldType, UserSecurityAuditLogType } from '@prisma/client';
import { describe, expect, it } from 'vitest';

import { ZDocumentAuditLogTypeSchema } from '../../types/document-audit-logs';
import {
  buildDocumentSiemAuditEvent,
  buildUserSecuritySiemAuditEvent,
  DOCUMENT_AUDIT_LOG_SIEM_CATEGORY_MAP,
  matchesSiemCategoryFilter,
  USER_SECURITY_AUDIT_LOG_SIEM_CATEGORY_MAP,
  ZSiemAuditEventPayloadSchema,
} from './siem-event-stream';

describe('real-time Standard Webhooks V2 SIEM event stream (F030b / #43)', () => {
  it('covers 100% of DocumentAuditLog and all 18 UserSecurityAuditLog event types with valid SIEM schemas', () => {
    const docTypes = ZDocumentAuditLogTypeSchema.options;
    const userSecTypes = Object.values(UserSecurityAuditLogType);

    expect(docTypes.length).toBeGreaterThanOrEqual(44);
    expect(userSecTypes.length).toBe(18);

    for (const eventType of docTypes) {
      expect(DOCUMENT_AUDIT_LOG_SIEM_CATEGORY_MAP[eventType]).toBeDefined();

      const event = buildDocumentSiemAuditEvent({
        organisationId: 'org_siem',
        teamId: 1,
        envelopeId: 'env_1',
        eventType,
        actorType: 'RECIPIENT',
        actorIdentifier: 'signer@example.com',
      });
      expect(ZSiemAuditEventPayloadSchema.safeParse(event).success).toBe(true);
    }

    for (const eventType of userSecTypes) {
      expect(USER_SECURITY_AUDIT_LOG_SIEM_CATEGORY_MAP[eventType]).toBeDefined();

      const event = buildUserSecuritySiemAuditEvent({
        organisationId: 'org_siem',
        eventType,
        userId: 42,
      });
      expect(ZSiemAuditEventPayloadSchema.safeParse(event).success).toBe(true);
    }
  });

  it('strictly redacts secrets/PII via SH-05b and evaluates category filters accurately', () => {
    const event = buildDocumentSiemAuditEvent({
      organisationId: 'org_siem',
      teamId: 1,
      envelopeId: 'env_1',
      eventType: 'DOCUMENT_FIELD_INSERTED',
      actorType: 'RECIPIENT',
      actorIdentifier: 'bob@example.com',
      rawMetadata: {
        secret: 'whsec_supersecretvalue123456',
        token: 'tok_secret_value',
        field: {
          fieldId: 'fld_9',
          type: FieldType.TEXT,
          data: 'Private Bank Account 999888777',
        },
      },
    });

    const serialized = JSON.stringify(event);
    expect(serialized).not.toContain('whsec_supersecretvalue123456');
    expect(serialized).not.toContain('tok_secret_value');
    expect(serialized).not.toContain('999888777');
    expect(serialized).not.toContain('bob@example.com');

    expect(matchesSiemCategoryFilter('security', [])).toBe(true);
    expect(matchesSiemCategoryFilter('security', ['auth', 'security'])).toBe(true);
    expect(matchesSiemCategoryFilter('signing', ['auth', 'security'])).toBe(false);
  });

  it('redacts PII and credentials in buildUserSecuritySiemAuditEvent', () => {
    const event = buildUserSecuritySiemAuditEvent({
      organisationId: 'org_siem',
      eventType: UserSecurityAuditLogType.SIGN_IN_2FA_FAIL,
      userId: 99,
      rawMetadata: {
        email: 'admin@corp.example',
        twoFactorSecret: 'JBSWY3DPEHPK3PXP',
        backupCodes: ['1111-2222'],
        password: 'SuperSecretPassword!',
        token: 'raw_session_token',
        ipAddress: '198.51.100.7',
      },
    });

    const serialized = JSON.stringify(event);
    expect(serialized).not.toContain('admin@corp.example');
    expect(serialized).not.toContain('JBSWY3DPEHPK3PXP');
    expect(serialized).not.toContain('1111-2222');
    expect(serialized).not.toContain('SuperSecretPassword!');
    expect(serialized).not.toContain('raw_session_token');
    expect(event.actorIdHash).toMatch(/^[a-f0-9]{32}$/);
    expect(event.category).toBe('security');
  });
});
