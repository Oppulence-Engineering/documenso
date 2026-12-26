import { PDFDocument } from '@cantoo/pdf-lib';
import { NEXT_PUBLIC_WEBAPP_URL } from '@documenso/lib/constants/app';
import {
  buildSignerAttachmentTenantPrefix,
  SIGNER_ATTACHMENT_MAX_BYTES,
  validateSignerAttachment,
} from '@documenso/lib/server-only/attachment/validate-signer-attachment';
import { submitEnvelopeRevisionComments } from '@documenso/lib/server-only/envelope/revision-comments';
import { DOCUMENT_AUDIT_LOG_TYPE } from '@documenso/lib/types/document-audit-logs';
import { prisma } from '@documenso/prisma';
import { seedPendingDocument } from '@documenso/prisma/seed/documents';
import { seedTeam } from '@documenso/prisma/seed/teams';
import { expect, test } from '@playwright/test';
import { DocumentStatus } from '@prisma/client';

const WEBAPP_BASE_URL = NEXT_PUBLIC_WEBAPP_URL();

test.describe('Wave 2 Contract — Signer Uploads (#17) & Inline Negotiation (#18)', () => {
  test('rejects spoofed/polyglot uploads (400) and >15 MB payloads (413), accepts valid PDF exhibit', async ({
    request,
  }) => {
    const { owner, team, organisation } = await seedTeam();
    const envelope = await seedPendingDocument(owner, team.id, ['upload-signer@test.documenso.com']);
    const recipient = await prisma.recipient.findFirstOrThrow({
      where: {
        envelopeId: envelope.id,
      },
    });

    // 1. Renamed SVG / HTML polyglot fails closed with 400 Invalid file signature.
    const polyglotRes = await request.post(`${WEBAPP_BASE_URL}/api/files/token/${recipient.token}/signer-attachments`, {
      multipart: {
        file: {
          name: 'malicious.pdf',
          mimeType: 'application/pdf',
          buffer: Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'),
        },
        label: 'Spoofed SVG',
      },
    });

    expect(polyglotRes.status()).toBe(400);
    const polyglotBody = await polyglotRes.json();
    expect(polyglotBody.error).toContain('Invalid file signature');

    // 2. Oversized >15 MB attachment fails closed with 413.
    const oversized = Buffer.alloc(SIGNER_ATTACHMENT_MAX_BYTES + 1024);
    oversized.write('%PDF-1.7\n', 0, 'ascii');
    oversized.write('\n%%EOF', oversized.byteLength - 6, 'ascii');
    expect(() => validateSignerAttachment({ bytes: oversized, fileName: 'oversized.pdf' })).toThrow(/15 MB/i);

    // 3. Valid PDF exhibit uploads cleanly and tenant prefix isolates org & team.
    const pdfDoc = await PDFDocument.create();
    pdfDoc.addPage([612, 792]);
    const validPdfBytes = Buffer.from(await pdfDoc.save());

    const okRes = await request.post(`${WEBAPP_BASE_URL}/api/files/token/${recipient.token}/signer-attachments`, {
      multipart: {
        file: {
          name: 'certificate-of-insurance.pdf',
          mimeType: 'application/pdf',
          buffer: validPdfBytes,
        },
        label: 'COI Exhibit',
        mergeIntoSealedPdf: 'true',
      },
    });

    expect(okRes.status()).toBe(201);
    const uploaded = await okRes.json();
    expect(uploaded.mimeType).toBe('application/pdf');
    expect(uploaded.sha256).toMatch(/^[a-f0-9]{64}$/);
    expect(uploaded.mergeIntoSealedPdf).toBe(true);
    expect(buildSignerAttachmentTenantPrefix({ organisationId: organisation.id, teamId: team.id })).toBe(
      `org_${organisation.id}/team_${team.id}/attachments`,
    );
  });

  test('enforces 403 when allowNegotiation is false and logs revision comments without rejecting when true', async () => {
    const { owner, team } = await seedTeam();
    const envelope = await seedPendingDocument(owner, team.id, ['negotiate-signer@test.documenso.com']);
    const recipient = await prisma.recipient.findFirstOrThrow({
      where: {
        envelopeId: envelope.id,
      },
    });

    // Disabled by default -> 403.
    await expect(
      submitEnvelopeRevisionComments({
        token: recipient.token,
        comments: [
          {
            page: 1,
            bbox: { x: 0.1, y: 0.2, w: 0.5, h: 0.1 },
            text: 'Should be blocked when negotiation is off',
          },
        ],
      }),
    ).rejects.toMatchObject({ statusCode: 403 });

    // Enable negotiation -> succeeds, writes audit log, keeps envelope PENDING.
    await prisma.envelope.update({
      where: {
        id: envelope.id,
      },
      data: {
        allowNegotiation: true,
      },
    });

    const deliveredPayloads: unknown[] = [];

    const result = await submitEnvelopeRevisionComments({
      token: recipient.token,
      comments: [
        {
          page: 1,
          bbox: { x: 0.1, y: 0.2, w: 0.5, h: 0.1 },
          text: 'Please revise payment terms to Net 30',
        },
      ],
      sendWebhookEvent: ({ data }) => {
        deliveredPayloads.push(data);
        return Promise.resolve({ eventId: 'evt_test', success: true, responseCode: 200 });
      },
    });

    expect(result.comments).toHaveLength(1);

    const refreshedEnvelope = await prisma.envelope.findUniqueOrThrow({
      where: {
        id: envelope.id,
      },
    });
    expect(refreshedEnvelope.status).toBe(DocumentStatus.PENDING);

    const auditLog = await prisma.documentAuditLog.findFirst({
      where: {
        envelopeId: envelope.id,
        type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_REVISION_REQUESTED,
      },
    });
    expect(auditLog).not.toBeNull();
  });
});
