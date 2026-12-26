import { PDF } from '@libpdf/core';
import { DocumentStatus } from '@prisma/client';
import { describe, expect, it } from 'vitest';

import { applyPresignWatermarkToPdf, buildWatermarkText, parseWatermarkConfig } from './apply-presign-watermark';

describe('viewer-attributed pre-sign watermarking', () => {
  it('builds sanitized viewer-attributed watermark text and rejects out-of-bounds configs', () => {
    expect(parseWatermarkConfig(null)).toBeNull();
    expect(parseWatermarkConfig({ enabled: true, opacity: 0.95 })).toBeNull();
    expect(parseWatermarkConfig({ enabled: true, fontSize: 4 })).toBeNull();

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
    if (!config) {
      throw new Error('Expected valid watermark config');
    }

    const text = buildWatermarkText({
      config,
      recipientEmail: 'Buyer@Acme.com',
      viewerIp: '203.0.113.42',
      now: new Date('2026-12-26T15:00:00.000Z'),
    });

    expect(text).toContain('DEAL ROOM COPY');
    expect(text).toContain('buyer@acme.com');
    expect(text).toContain('2026-12-26');
    expect(text).toMatch(/IP:[0-9a-f]{10}$/);
    expect(text).not.toContain('203.0.113.42');

    const fallbackText = buildWatermarkText({
      config: {
        enabled: true,
        textTemplate: '\u2603\u2603\u2603',
        opacity: 0.2,
        fontSize: 20,
        includeEmail: false,
        includeDate: false,
        includeIpHash: false,
      },
    });
    expect(fallbackText).toBe('CONFIDENTIAL');
  });

  it('stamps pre-sign PDFs (including rotated pages) while leaving COMPLETED or disabled PDFs untouched', async () => {
    const doc = PDF.create();
    doc.addPage({ width: 612, height: 792 });
    const rotatedPage = doc.addPage({ width: 612, height: 792 });
    rotatedPage.setRotation(90);
    const rawBytes = await doc.save();

    const config = parseWatermarkConfig({
      enabled: true,
      textTemplate: 'PREVIEW ONLY',
      includeEmail: true,
      includeDate: false,
    });

    if (!config) {
      throw new Error('Expected valid watermark config');
    }

    const completedOutput = await applyPresignWatermarkToPdf({
      pdfBytes: rawBytes,
      config,
      envelopeStatus: DocumentStatus.COMPLETED,
      recipientEmail: 'signer@acme.com',
    });

    expect(completedOutput).toBe(rawBytes);

    const disabledOutput = await applyPresignWatermarkToPdf({
      pdfBytes: rawBytes,
      config: { ...config, enabled: false },
      envelopeStatus: DocumentStatus.PENDING,
      recipientEmail: 'signer@acme.com',
    });

    expect(disabledOutput).toBe(rawBytes);

    const pendingOutput = await applyPresignWatermarkToPdf({
      pdfBytes: rawBytes,
      config,
      envelopeStatus: DocumentStatus.PENDING,
      recipientEmail: 'signer@acme.com',
    });

    expect(pendingOutput.byteLength).toBeGreaterThan(rawBytes.byteLength);

    const reloaded = await PDF.load(pendingOutput);
    expect(reloaded.getPages()).toHaveLength(2);
  });

  it('preserves date and IP attribution even when textTemplate and recipientEmail are very long', () => {
    const config = parseWatermarkConfig({
      enabled: true,
      textTemplate: 'A'.repeat(120),
      includeEmail: true,
      includeDate: true,
      includeIpHash: true,
    });

    if (!config) {
      throw new Error('Expected valid watermark config');
    }

    const text = buildWatermarkText({
      config,
      recipientEmail: `${'very.long.recipient.name'.repeat(3)}@enterprise-customer.example.com`,
      viewerIp: '198.51.100.42',
      now: new Date('2026-06-15T00:00:00Z'),
      secretOverride: 'unit-test-watermark-secret-key',
    });

    expect(text).toContain('2026-06-15');
    expect(text).toMatch(/IP:[a-f0-9]{10}$/);
  });
});
