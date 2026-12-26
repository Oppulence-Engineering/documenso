import { PDFDocument } from '@cantoo/pdf-lib';
import { NEXT_PUBLIC_WEBAPP_URL } from '@documenso/lib/constants/app';
import {
  buildSignerAttachmentTenantPrefix,
  SIGNER_ATTACHMENT_MAX_BYTES,
} from '@documenso/lib/server-only/attachment/validate-signer-attachment';
import { DOCUMENT_AUDIT_LOG_TYPE } from '@documenso/lib/types/document-audit-logs';
import { WEBHOOK_V2_EVENT_TYPE } from '@documenso/lib/types/webhook-v2';
import { prisma } from '@documenso/prisma';
import { seedPendingDocument } from '@documenso/prisma/seed/documents';
import { seedTeam } from '@documenso/prisma/seed/teams';
import { expect, test } from '@playwright/test';
import { DocumentStatus } from '@prisma/client';

import { WEBAPP_ORIGIN_HEADERS } from '../fixtures/authentication';
import {
  canDeliverToWebhookReceiver,
  expectValidWebhookSignature,
  seedWebhookV2,
  startWebhookReceiver,
} from '../fixtures/webhook-receiver';

const WEBAPP_BASE_URL = NEXT_PUBLIC_WEBAPP_URL();
const API_V2 = `${WEBAPP_BASE_URL}/api/v2`;

test.describe('Wave 2 Contract — Signer Uploads (#17) & Inline Negotiation (#18)', () => {
  test('rejects spoofed/polyglot uploads (400) and >15 MB HTTP payloads (413), accepts & persists valid PDF exhibit', async ({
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
      headers: WEBAPP_ORIGIN_HEADERS,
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

    // 2. Oversized >15 MB attachment fails closed over HTTP with 413.
    const oversized = Buffer.alloc(SIGNER_ATTACHMENT_MAX_BYTES + 4096);
    oversized.write('%PDF-1.7\n', 0, 'ascii');
    oversized.write('\n%%EOF', oversized.byteLength - 6, 'ascii');
    const oversizedRes = await request.post(
      `${WEBAPP_BASE_URL}/api/files/token/${recipient.token}/signer-attachments`,
      {
        headers: WEBAPP_ORIGIN_HEADERS,
        multipart: {
          file: {
            name: 'oversized.pdf',
            mimeType: 'application/pdf',
            buffer: oversized,
          },
          label: 'Too Big',
        },
      },
    );
    expect(oversizedRes.status()).toBe(413);

    // 3. Valid PDF exhibit uploads cleanly, persists in DB, and tenant prefix isolates org & team.
    const pdfDoc = await PDFDocument.create();
    pdfDoc.addPage([612, 792]);
    const validPdfBytes = Buffer.from(await pdfDoc.save());

    const okRes = await request.post(`${WEBAPP_BASE_URL}/api/files/token/${recipient.token}/signer-attachments`, {
      headers: WEBAPP_ORIGIN_HEADERS,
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

    const persisted = await prisma.envelopeSignerAttachment.findUnique({
      where: {
        id: uploaded.id,
      },
    });
    expect(persisted).not.toBeNull();
    expect(persisted?.sha256).toBe(uploaded.sha256);
    expect(persisted?.envelopeId).toBe(envelope.id);
    expect(buildSignerAttachmentTenantPrefix({ organisationId: organisation.id, teamId: team.id })).toBe(
      `org_${organisation.id}/team_${team.id}/attachments`,
    );
  });

  test('enforces HTTP 403 when allowNegotiation is false, persists comments, and delivers signed webhook when true', async ({
    request,
  }) => {
    const { owner, team } = await seedTeam();
    const envelope = await seedPendingDocument(owner, team.id, ['negotiate-signer@test.documenso.com']);
    const recipient = await prisma.recipient.findFirstOrThrow({
      where: {
        envelopeId: envelope.id,
      },
    });

    // Disabled by default -> HTTP 403 over real V2 endpoint.
    const blockedRes = await request.post(`${API_V2}/envelope/revision-comments/submit`, {
      headers: WEBAPP_ORIGIN_HEADERS,
      data: {
        token: recipient.token,
        comments: [
          {
            page: 1,
            bbox: { x: 0.1, y: 0.2, w: 0.5, h: 0.1 },
            text: 'Should be blocked when negotiation is off',
          },
        ],
      },
    });
    expect(blockedRes.status()).toBe(403);

    // Enable negotiation -> succeeds, writes audit log, keeps envelope PENDING, delivers signed webhook.
    await prisma.envelope.update({
      where: {
        id: envelope.id,
      },
      data: {
        allowNegotiation: true,
      },
    });

    const receiver = canDeliverToWebhookReceiver ? await startWebhookReceiver() : null;
    const webhook = receiver
      ? await seedWebhookV2({
          webhookUrl: receiver.url,
          events: [WEBHOOK_V2_EVENT_TYPE.ENVELOPE_REVISION_REQUESTED],
          userId: owner.id,
          teamId: team.id,
        })
      : null;

    try {
      const okRes = await request.post(`${API_V2}/envelope/revision-comments/submit`, {
        headers: WEBAPP_ORIGIN_HEADERS,
        data: {
          token: recipient.token,
          comments: [
            {
              page: 1,
              bbox: { x: 0.1, y: 0.2, w: 0.5, h: 0.1 },
              text: 'Please revise payment terms to Net 30',
            },
          ],
        },
      });
      expect(okRes.status()).toBe(200);
      const body = await okRes.json();
      expect(body.comments).toHaveLength(1);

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

      if (receiver && webhook) {
        expect(receiver.requests).toHaveLength(1);
        expectValidWebhookSignature(receiver.requests[0], webhook.secret!);
        const parsedWebhookBody = JSON.parse(receiver.requests[0].body);
        expect(parsedWebhookBody.type).toBe(WEBHOOK_V2_EVENT_TYPE.ENVELOPE_REVISION_REQUESTED);
      }
    } finally {
      if (receiver) {
        await receiver.close();
      }
    }
  });
});
