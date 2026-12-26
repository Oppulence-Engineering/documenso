import { PDFDocument } from '@cantoo/pdf-lib';
import { PDF } from '@libpdf/core';
import { describe, expect, it } from 'vitest';

import { AppError } from '../../errors/app-error';
import { appendSignerExhibitsToPdf } from './merge-signer-exhibits';
import {
  buildSignerAttachmentTenantPrefix,
  SIGNER_ATTACHMENT_MAX_BYTES,
  validateSignerAttachment,
} from './validate-signer-attachment';

// Minimal valid 1x1 transparent PNG (67 bytes)
const VALID_PNG = Buffer.from(
  '89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082',
  'hex',
);

const createMinimalPdfBytes = async (): Promise<Buffer> => {
  const doc = await PDFDocument.create();
  doc.addPage([612, 792]);
  return Buffer.from(await doc.save());
};

describe('signer binary attachment validation & exhibit merge (F019 / #17)', () => {
  it('rejects renamed EXE, SVG, HTML, and PDF+HTML polyglots with 400 Invalid file signature', () => {
    const exeRenamedAsPdf = Buffer.concat([Buffer.from('MZ\x90\x00'), Buffer.alloc(64)]);
    const svgRenamedAsPdf = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>');
    const htmlRenamedAsPng = Buffer.from('<!DOCTYPE html><html><body>xss</body></html>');
    const pdfPolyglot = Buffer.from('%PDF-1.7\n<html><script>alert(1)</script></html>\n%%EOF');

    for (const [bytes, fileName] of [
      [exeRenamedAsPdf, 'invoice.pdf'],
      [svgRenamedAsPdf, 'coi.pdf'],
      [htmlRenamedAsPng, 'id.png'],
      [pdfPolyglot, 'polyglot.pdf'],
    ] as const) {
      let caught: unknown;
      try {
        validateSignerAttachment({ bytes, fileName });
      } catch (err) {
        caught = err;
      }

      expect(caught).toBeInstanceOf(AppError);
      expect((caught as AppError).statusCode).toBe(400);
      expect((caught as AppError).message).toBe('Invalid file signature');
    }
  });

  it('rejects files > 15 MB with 413', () => {
    const oversized = Buffer.alloc(SIGNER_ATTACHMENT_MAX_BYTES + 1);
    oversized.write('%PDF-1.7\n', 0, 'ascii');
    oversized.write('\n%%EOF', oversized.byteLength - 6, 'ascii');

    let caught: unknown;
    try {
      validateSignerAttachment({ bytes: oversized, fileName: 'huge.pdf' });
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(AppError);
    expect((caught as AppError).statusCode).toBe(413);
  });

  it('accepts valid PDF and PNG exhibits, computes SHA-256, builds tenant prefix, and merges cleanly', async () => {
    const basePdfBytes = await createMinimalPdfBytes();
    const exhibitPdfBytes = await createMinimalPdfBytes();

    const validatedPdf = validateSignerAttachment({
      bytes: exhibitPdfBytes,
      fileName: '../../COI 2026.exe',
    });
    expect(validatedPdf.mimeType).toBe('application/pdf');
    expect(validatedPdf.fileName).toBe('COI_2026.pdf');
    expect(validatedPdf.sha256).toMatch(/^[a-f0-9]{64}$/);

    const validatedPng = validateSignerAttachment({
      bytes: VALID_PNG,
      fileName: 'voided-check.png',
    });
    expect(validatedPng.mimeType).toBe('image/png');
    expect(validatedPng.fileName).toBe('voided-check.png');

    expect(
      buildSignerAttachmentTenantPrefix({
        organisationId: 'org_abc',
        teamId: 42,
      }),
    ).toBe('org_org_abc/team_42/attachments');

    const pdfDoc = await PDF.load(basePdfBytes);
    expect(pdfDoc.getPageCount()).toBe(1);

    const added = await appendSignerExhibitsToPdf(pdfDoc, [
      { mimeType: validatedPdf.mimeType, bytes: validatedPdf.bytes, label: 'COI' },
      { mimeType: validatedPng.mimeType, bytes: validatedPng.bytes, label: 'Check' },
    ]);

    expect(added).toBe(2);
    expect(pdfDoc.getPageCount()).toBe(3);
  });
});
