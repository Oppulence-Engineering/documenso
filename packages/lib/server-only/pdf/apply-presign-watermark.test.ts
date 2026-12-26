import { PDF } from '@libpdf/core';
import { DocumentStatus } from '@prisma/client';
import { describe, expect, it } from 'vitest';

import { applyPresignWatermarkToPdf, buildWatermarkText, parseWatermarkConfig } from './apply-presign-watermark';

describe('viewer-attributed pre-sign watermarking', () => {
  it('builds sanitized viewer-attributed watermark text with email, date, and optional IP hash', () => {
    const config = parseWatermarkConfig({
      enabled: true,
      textTemplate: 'DEAL ROOM\nCOPY',
      opacity: 0.2,
      fontSize: 20,
      includeEmail: true,
      includeDate: true,
      includeIpHash: true,
    });

    expect(config).not.toBeNull();

    const text = buildWatermarkText({
      config: config!,
      recipientEmail: 'Buyer@Acme.com',
      viewerIp: '203.0.113.42',
      now: new Date('2026-12-26T15:00:00.000Z'),
    });

    expect(text).toContain('DEAL ROOM COPY');
    expect(text).toContain('buyer@acme.com');
    expect(text).toContain('2026-12-26');
    expect(text).toMatch(/IP:[0-9a-f]{10}$/);
    expect(text).not.toContain('203.0.113.42');
  });

  it('stamps pre-sign PDF bytes while leaving COMPLETED sealed PDF bytes byte-identical', async () => {
    const doc = PDF.create();
    doc.addPage({ width: 612, height: 792 });
    const rawBytes = await doc.save();

    const config = parseWatermarkConfig({
      enabled: true,
      textTemplate: 'PREVIEW ONLY',
      includeEmail: true,
      includeDate: false,
    })!;

    const completedOutput = await applyPresignWatermarkToPdf({
      pdfBytes: rawBytes,
      config,
      envelopeStatus: DocumentStatus.COMPLETED,
      recipientEmail: 'signer@acme.com',
    });

    expect(completedOutput).toBe(rawBytes);

    const pendingOutput = await applyPresignWatermarkToPdf({
      pdfBytes: rawBytes,
      config,
      envelopeStatus: DocumentStatus.PENDING,
      recipientEmail: 'signer@acme.com',
    });

    expect(pendingOutput.byteLength).toBeGreaterThan(rawBytes.byteLength);

    const reloaded = await PDF.load(pendingOutput);
    expect(reloaded.getPages()).toHaveLength(1);
  });
});
