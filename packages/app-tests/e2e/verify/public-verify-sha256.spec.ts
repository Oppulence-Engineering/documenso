import { createHash } from 'node:crypto';
import { buildDetachedSealProof } from '@documenso/lib/types/seal-proof';
import { prisma } from '@documenso/prisma';
import { seedCompletedDocument } from '@documenso/prisma/seed/documents';
import { seedUser } from '@documenso/prisma/seed/users';
import { expect, test } from '@playwright/test';
import type { Prisma } from '@prisma/client';

import { waitForHydration } from '../fixtures/hydration';

test.describe('Public client-side SHA-256 /verify page', () => {
  test('hashes PDF 100% in browser with zero upload requests and detects 1-byte tampering against live DB', async ({
    page,
  }) => {
    const validPdfBytes = Buffer.from(
      `%PDF-1.7\n% unique-${Date.now()}\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n`,
    );
    const validHash = createHash('sha256').update(validPdfBytes).digest('hex');

    const tamperedPdfBytes = Buffer.from(validPdfBytes);
    tamperedPdfBytes[tamperedPdfBytes.length - 2] ^= 0x01;
    const tamperedHash = createHash('sha256').update(tamperedPdfBytes).digest('hex');

    const { user, team } = await seedUser();
    const completedDoc = await seedCompletedDocument(user, team.id, ['signer@example.com'], {
      internalVersion: 2,
    });

    const proof = buildDetachedSealProof({
      envelopeId: completedDoc.id,
      externalId: null,
      status: 'COMPLETED',
      sealedAt: new Date().toISOString(),
      aatlCertThumbprint: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      certSubject: 'CN=Oppulence Sign E2E',
      tsaUrl: 'https://tsa.example.com',
      items: [
        {
          envelopeItemId: completedDoc.envelopeItems[0]?.id ?? 'item_e2e_1',
          title: 'sealed-contract.pdf',
          preSealSha256: validHash,
          postSealSha256: validHash,
          byteLength: validPdfBytes.byteLength,
        },
      ],
    });

    await prisma.envelopeSealProof.upsert({
      where: {
        envelopeId: completedDoc.id,
      },
      create: {
        envelopeId: completedDoc.id,
        postSealSha256: validHash,
        itemHashes: [validHash],
        // eslint-disable-next-line @typescript-eslint/consistent-type-assertions
        proof: proof as unknown as Prisma.InputJsonValue,
      },
      update: {
        postSealSha256: validHash,
        itemHashes: [validHash],
        // eslint-disable-next-line @typescript-eslint/consistent-type-assertions
        proof: proof as unknown as Prisma.InputJsonValue,
      },
    });

    const observedRequests: Array<{ method: string; url: string; hasBody: boolean }> = [];
    page.on('request', (request) => {
      observedRequests.push({
        method: request.method(),
        url: request.url(),
        hasBody: Boolean(request.postDataBuffer()),
      });
    });

    await page.goto('/verify');
    await waitForHydration(page, '[data-testid="verify-pdf-file-input"]');

    const fileInput = page.getByTestId('verify-pdf-file-input');

    await fileInput.setInputFiles({
      name: 'sealed-contract.pdf',
      mimeType: 'application/pdf',
      buffer: validPdfBytes,
    });

    await expect(page.getByTestId('verify-result-valid')).toBeVisible();
    await expect(page.getByTestId('verify-result-valid')).toContainText(completedDoc.id);
    await expect(page.getByTestId('verify-result-valid')).toContainText(validHash);

    // Mutate 1 byte and verify tamper-detected status against live /api/v2/verify/:sha256.
    await fileInput.setInputFiles({
      name: 'tampered-contract.pdf',
      mimeType: 'application/pdf',
      buffer: tamperedPdfBytes,
    });

    await expect(page.getByTestId('verify-result-tampered')).toBeVisible();

    // Confirm ZERO file upload requests (POST/PUT/PATCH with body) left the browser.
    const uploadRequests = observedRequests.filter(
      (req) => req.method !== 'GET' && req.method !== 'HEAD' && req.hasBody,
    );
    expect(uploadRequests).toEqual([]);

    const verifyGetRequests = observedRequests.filter((req) => req.url.includes('/api/v2/verify/'));
    expect(verifyGetRequests.some((req) => req.url.endsWith(`/api/v2/verify/${validHash}`))).toBe(true);
    expect(verifyGetRequests.some((req) => req.url.endsWith(`/api/v2/verify/${tamperedHash}`))).toBe(true);
  });
});
