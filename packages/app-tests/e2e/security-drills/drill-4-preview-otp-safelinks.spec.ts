import { NEXT_PUBLIC_WEBAPP_URL } from '@documenso/lib/constants/app';
import { DocumentAccessAuth } from '@documenso/lib/types/document-auth';
import { prisma } from '@documenso/prisma';
import { seedPendingDocument } from '@documenso/prisma/seed/documents';
import { seedTeam } from '@documenso/prisma/seed/teams';
import { expect, test } from '@playwright/test';
import { ReadStatus } from '@prisma/client';

const WEBAPP_BASE_URL = NEXT_PUBLIC_WEBAPP_URL();

test.describe('Drill 4 — Pre-View OTP Confidentiality & SafeLinks Probe (F023)', () => {
  test('blocks unauthenticated /sign/:token and /api/files/token/* with 403 and zero PDF bytes while surviving GET pre-fetches', async ({
    request,
  }) => {
    const { owner, team } = await seedTeam();
    const envelope = await seedPendingDocument(owner, team.id, ['otp-drill@test.documenso.com'], {
      createDocumentOptions: {
        authOptions: {
          globalAccessAuth: [DocumentAccessAuth.TWO_FACTOR_AUTH],
          globalActionAuth: [],
        },
      },
    });

    const recipient = await prisma.recipient.findFirstOrThrow({
      where: {
        envelopeId: envelope.id,
      },
    });

    await prisma.recipient.update({
      where: {
        id: recipient.id,
      },
      data: {
        readStatus: ReadStatus.NOT_OPENED,
      },
    });

    const envelopeItem = envelope.envelopeItems[0];
    const consumedBefore = await prisma.consumedRecipientOtp.count();

    // Simulate repeated SafeLinks / Mimecast GET link-scanner pre-fetches.
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const signPageResponse = await request.get(`${WEBAPP_BASE_URL}/sign/${recipient.token}`);
      expect(signPageResponse.status()).toBe(403);
    }

    // Recipient must NOT be marked opened and zero OTPs should have been consumed by GET scans.
    const refreshedRecipient = await prisma.recipient.findUniqueOrThrow({
      where: {
        id: recipient.id,
      },
    });
    expect(refreshedRecipient.readStatus).toBe(ReadStatus.NOT_OPENED);

    const consumedAfter = await prisma.consumedRecipientOtp.count();
    expect(consumedAfter).toBe(consumedBefore);

    // Direct token PDF download endpoints must fail closed with 403, no-store, and zero PDF bytes.
    for (const fileUrl of [
      `${WEBAPP_BASE_URL}/api/files/token/${recipient.token}/envelopeItem/${envelopeItem.id}`,
      `${WEBAPP_BASE_URL}/api/files/token/${recipient.token}/envelopeItem/${envelopeItem.id}/download/original`,
      `${WEBAPP_BASE_URL}/api/files/token/${recipient.token}/envelope/${envelope.id}/envelopeItem/${envelopeItem.id}/dataId/${envelopeItem.documentDataId}/original/item.pdf`,
    ]) {
      const fileResponse = await request.get(fileUrl);
      expect(fileResponse.status()).toBe(403);
      expect(fileResponse.headers()['cache-control'] ?? '').toMatch(/no-store/i);

      const bytes = await fileResponse.body();
      expect(bytes.subarray(0, 5).toString('utf8')).not.toBe('%PDF-');
    }
  });
});
