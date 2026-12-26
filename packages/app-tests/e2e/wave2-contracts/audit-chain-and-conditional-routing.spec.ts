import { NEXT_PUBLIC_WEBAPP_URL } from '@documenso/lib/constants/app';
import { completeDocumentWithToken } from '@documenso/lib/server-only/document/complete-document-with-token';
import { createApiToken } from '@documenso/lib/server-only/public-api/create-api-token';
import { DOCUMENT_AUDIT_LOG_TYPE } from '@documenso/lib/types/document-audit-logs';
import { verifyAuditLogChain } from '@documenso/lib/utils/audit-log-chain';
import { createDocumentAuditLogData } from '@documenso/lib/utils/document-audit-logs';
import { prisma } from '@documenso/prisma';
import { seedPendingDocument } from '@documenso/prisma/seed/documents';
import { seedTeam } from '@documenso/prisma/seed/teams';
import { expect, test } from '@playwright/test';
import { DocumentSigningOrder, DocumentStatus, FieldType, RecipientRole, SigningStatus } from '@prisma/client';

const WEBAPP_BASE_URL = NEXT_PUBLIC_WEBAPP_URL();
const API_V2 = `${WEBAPP_BASE_URL}/api/v2`;

test.describe('Wave 2 Contract — Audit Hash Chain (#38) & Conditional Sequential Gating (#37)', () => {
  test('20 concurrent audit inserts produce a contiguous SHA-256 chain, DB trigger blocks UPDATE/DELETE, and verifier catches tampering', async ({
    request,
  }) => {
    const { owner, team } = await seedTeam();
    const envelope = await seedPendingDocument(owner, team.id, ['chain-signer@test.documenso.com']);

    const { token: teamToken } = await createApiToken({
      userId: owner.id,
      teamId: team.id,
      tokenName: 'wave2-audit-chain',
      expiresIn: null,
    });

    await Promise.all(
      Array.from({ length: 20 }, (_, idx) =>
        prisma.documentAuditLog.create({
          data: createDocumentAuditLogData({
            type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_VIEWED,
            envelopeId: envelope.id,
            user: {
              id: owner.id,
              email: owner.email,
              name: owner.name ?? '',
            },
            data: {
              accessAuth: [],
              recipientEmail: 'chain-signer@test.documenso.com',
              recipientId: idx + 1,
              recipientName: 'Chain Signer',
              recipientRole: RecipientRole.SIGNER,
            },
          }),
        }),
      ),
    );

    const verifyRes = await request.get(`${API_V2}/envelope/${envelope.id}/audit-chain/verify`, {
      headers: {
        Authorization: `Bearer ${teamToken}`,
      },
    });

    expect(verifyRes.status()).toBe(200);
    const verifyBody = await verifyRes.json();
    expect(verifyBody.valid).toBe(true);
    expect(verifyBody.eventCount).toBeGreaterThanOrEqual(20);
    expect(verifyBody.headSha256).toMatch(/^[a-f0-9]{64}$/);

    // Direct SQL UPDATE and DELETE must fail closed via PostgreSQL immutability trigger.
    const firstLog = await prisma.documentAuditLog.findFirstOrThrow({
      where: {
        envelopeId: envelope.id,
      },
      orderBy: {
        sequenceNumber: 'asc',
      },
    });

    await expect(
      prisma.$executeRaw`UPDATE "DocumentAuditLog" SET "type" = 'TAMPERED' WHERE "id" = ${firstLog.id}`,
    ).rejects.toThrow(/append-only|immutable/i);

    await expect(prisma.$executeRaw`DELETE FROM "DocumentAuditLog" WHERE "id" = ${firstLog.id}`).rejects.toThrow(
      /append-only|immutable/i,
    );

    const rows = await prisma.documentAuditLog.findMany({
      where: {
        envelopeId: envelope.id,
      },
      orderBy: {
        sequenceNumber: 'asc',
      },
    });
    expect(verifyAuditLogChain(rows).valid).toBe(true);

    // Mutating any row's data must cause verifyAuditLogChain to fail at that exact sequenceNumber.
    const tamperedRows = rows.map((row, index) => (index === 5 ? { ...row, data: { tampered: true } } : row));
    const tamperedCheck = verifyAuditLogChain(tamperedRows);
    expect(tamperedCheck.valid).toBe(false);
    expect(tamperedCheck.brokenAtSequence).toBe(rows[5].sequenceNumber);
  });

  test('3-step sequential flow skips conditional signer2, advances to signer3, blocks skipped signer2 with 403, and logs skip event', async ({
    request,
  }) => {
    const { owner, team } = await seedTeam();
    const envelope = await seedPendingDocument(owner, team.id, [
      'signer-1@test.documenso.com',
      'conditional-approver@test.documenso.com',
      'final-countersigner@test.documenso.com',
    ]);

    await prisma.documentMeta.update({
      where: {
        id: envelope.documentMetaId,
      },
      data: {
        signingOrder: DocumentSigningOrder.SEQUENTIAL,
      },
    });

    const [signer1, signer2, signer3] = await prisma.recipient.findMany({
      where: {
        envelopeId: envelope.id,
      },
      orderBy: {
        id: 'asc',
      },
    });

    await prisma.recipient.update({
      where: {
        id: signer1.id,
      },
      data: {
        signingOrder: 1,
      },
    });

    await prisma.recipient.update({
      where: {
        id: signer2.id,
      },
      data: {
        signingOrder: 2,
        routingConditionJson: {
          whenFieldExternalId: 'deal_value',
          operator: 'gt',
          value: 100000,
        },
      },
    });

    await prisma.recipient.update({
      where: {
        id: signer3.id,
      },
      data: {
        signingOrder: 3,
      },
    });

    const envelopeItem = await prisma.envelopeItem.findFirstOrThrow({
      where: {
        envelopeId: envelope.id,
      },
    });

    await prisma.field.create({
      data: {
        envelopeId: envelope.id,
        envelopeItemId: envelopeItem.id,
        recipientId: signer1.id,
        type: FieldType.NUMBER,
        page: 1,
        positionX: 10,
        positionY: 10,
        width: 20,
        height: 5,
        customText: '25000',
        inserted: true,
        externalId: 'deal_value',
      },
    });

    await completeDocumentWithToken({
      token: signer1.token,
      id: { type: 'envelopeId', id: envelope.id },
    });

    const [refreshedSigner2, refreshedSigner3, refreshedEnvelope] = await Promise.all([
      prisma.recipient.findUniqueOrThrow({
        where: {
          id: signer2.id,
        },
      }),
      prisma.recipient.findUniqueOrThrow({
        where: {
          id: signer3.id,
        },
      }),
      prisma.envelope.findUniqueOrThrow({
        where: {
          id: envelope.id,
        },
      }),
    ]);

    expect(refreshedSigner2.signingStatus).toBe(SigningStatus.SKIPPED_BY_CONDITION);
    expect(refreshedSigner3.signingStatus).toBe(SigningStatus.NOT_SIGNED);
    expect(refreshedEnvelope.status).toBe(DocumentStatus.PENDING);

    const skippedAudit = await prisma.documentAuditLog.findFirst({
      where: {
        envelopeId: envelope.id,
        type: DOCUMENT_AUDIT_LOG_TYPE.RECIPIENT_SKIPPED_BY_CONDITION,
      },
    });
    expect(skippedAudit).not.toBeNull();

    // Skipped recipient cannot access /sign/:token (403).
    const signPageRes = await request.get(`${WEBAPP_BASE_URL}/sign/${signer2.token}`);
    expect(signPageRes.status()).toBe(403);

    // Active signer 3 can now complete the envelope without waiting on skipped signer 2.
    await completeDocumentWithToken({
      token: signer3.token,
      id: { type: 'envelopeId', id: envelope.id },
    });

    const finalSigner3 = await prisma.recipient.findUniqueOrThrow({
      where: {
        id: signer3.id,
      },
    });
    expect(finalSigner3.signingStatus).toBe(SigningStatus.SIGNED);
  });
});
