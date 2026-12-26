import { DOCUMENT_AUDIT_LOG_TYPE } from '@documenso/lib/types/document-audit-logs';
import { createDocumentAuditLogData } from '@documenso/lib/utils/document-audit-logs';
import { createUserSecurityAuditLogData } from '@documenso/lib/utils/user-security-audit-logs';
import { prisma } from '@documenso/prisma';
import { seedPendingDocument } from '@documenso/prisma/seed/documents';
import { seedTeam } from '@documenso/prisma/seed/teams';
import { expect, test } from '@playwright/test';
import { FieldType, UserSecurityAuditLogType } from '@prisma/client';

test.describe('Drill 5 — Audit Log PII Zero-Leak (F030)', () => {
  test('redacts canary PII across all DocumentAuditLog and UserSecurityAuditLog writes', async () => {
    const { owner, team } = await seedTeam();
    const envelope = await seedPendingDocument(owner, team.id, ['pii-drill@test.documenso.com']);

    const recipient = await prisma.recipient.findFirstOrThrow({
      where: {
        envelopeId: envelope.id,
      },
    });

    const canaries = ['CANARY-SSN-999-88-7777', 'CANARY-ROUTING-021000021', 'CANARY-SECRET-PASS-XYZ'];

    const auditEntry = createDocumentAuditLogData({
      type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_FIELD_INSERTED,
      envelopeId: envelope.id,
      user: {
        id: owner.id,
        email: owner.email,
        name: owner.name ?? '',
      },
      requestMetadata: {
        ipAddress: '198.51.100.10',
        userAgent: `DrillAgent token=${canaries[2]}`,
      },
      data: {
        recipientEmail: recipient.email,
        recipientId: recipient.id,
        recipientName: recipient.name,
        recipientRole: recipient.role,
        fieldId: 'field_drill_5',
        field: {
          type: FieldType.TEXT,
          data: canaries[0],
        },
      },
    });

    await prisma.documentAuditLog.create({
      data: auditEntry,
    });

    const securityEntry = createUserSecurityAuditLogData({
      userId: owner.id,
      type: UserSecurityAuditLogType.SIGN_IN_FAIL,
      ipAddress: '198.51.100.10',
      userAgent: `Bearer ${canaries[1]}`,
    });

    await prisma.userSecurityAuditLog.create({
      data: securityEntry,
    });

    const storedDocLogs = await prisma.documentAuditLog.findMany({
      where: {
        envelopeId: envelope.id,
      },
    });

    const storedSecurityLogs = await prisma.userSecurityAuditLog.findMany({
      where: {
        userId: owner.id,
      },
    });

    const serializedDocLogs = JSON.stringify(storedDocLogs);
    const serializedSecurityLogs = JSON.stringify(storedSecurityLogs);

    for (const canary of canaries) {
      expect(serializedDocLogs).not.toContain(canary);
      expect(serializedSecurityLogs).not.toContain(canary);
    }

    expect(serializedDocLogs).toContain('"valueSha256"');
    expect(serializedDocLogs).toContain('"byteLength"');
    expect(serializedDocLogs).toContain('"redacted":true');
  });
});
