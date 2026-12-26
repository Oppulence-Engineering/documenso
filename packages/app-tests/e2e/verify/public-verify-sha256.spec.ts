import { createHash } from 'node:crypto';
import { expect, test } from '@playwright/test';

test.describe('Public client-side SHA-256 /verify page', () => {
  test('hashes PDF 100% in browser with zero upload requests and detects 1-byte tampering', async ({ page }) => {
    const validPdfBytes = Buffer.from('%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n');
    const validHash = createHash('sha256').update(validPdfBytes).digest('hex');

    const tamperedPdfBytes = Buffer.from(validPdfBytes);
    tamperedPdfBytes[tamperedPdfBytes.length - 2] ^= 0x01;
    const tamperedHash = createHash('sha256').update(tamperedPdfBytes).digest('hex');

    const observedRequests: Array<{ method: string; url: string; hasBody: boolean }> = [];
    page.on('request', (request) => {
      observedRequests.push({
        method: request.method(),
        url: request.url(),
        hasBody: Boolean(request.postDataBuffer()),
      });
    });

    await page.route(`**/api/v2/verify/${validHash}`, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          verified: true,
          sha256: validHash,
          envelopeUuid: 'envelope_e2e_verify_1',
          completedAt: '2026-12-26T00:00:00.000Z',
          aatlCertThumbprint: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
          tsaSerial: 'tsa-serial-99',
          tsaUrl: 'https://tsa.example.com',
          signerCount: 2,
          status: 'COMPLETED',
        }),
      });
    });

    await page.route(`**/api/v2/verify/${tamperedHash}`, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          verified: false,
          sha256: tamperedHash,
          envelopeUuid: null,
          completedAt: null,
          aatlCertThumbprint: null,
          tsaSerial: null,
          tsaUrl: null,
          signerCount: 0,
          status: null,
        }),
      });
    });

    await page.goto('/verify');

    const fileInput = page.getByTestId('verify-pdf-file-input');

    await fileInput.setInputFiles({
      name: 'sealed-contract.pdf',
      mimeType: 'application/pdf',
      buffer: validPdfBytes,
    });

    await expect(page.getByTestId('verify-result-valid')).toBeVisible();
    await expect(page.getByTestId('verify-result-valid')).toContainText('envelope_e2e_verify_1');
    await expect(page.getByTestId('verify-result-valid')).toContainText('tsa-serial-99');

    // Mutate 1 byte and verify tamper-detected status.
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
