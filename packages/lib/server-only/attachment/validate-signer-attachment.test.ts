import { PDFDocument } from '@cantoo/pdf-lib';
import { PDF } from '@libpdf/core';
import { describe, expect, it } from 'vitest';

import { AppError } from '../../errors/app-error';
import { appendSignerExhibitsToPdf } from './merge-signer-exhibits';
import {
  assertSignerAttachmentParseable,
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

  it('rejects ZIP/PDF polyglots, APNG acTL frames, oversized PNG dimensions, and unparseable PDFs, while allowing valid XMP metadata', async () => {
    // ZIP/JAR polyglot embedded in a PDF (local file header + EOCD record)
    const zipPolyglotPdf = Buffer.concat([
      Buffer.from('%PDF-1.7\n'),
      Buffer.from([0x50, 0x4b, 0x03, 0x04]),
      Buffer.from('payload'),
      Buffer.from([0x50, 0x4b, 0x05, 0x06]),
      Buffer.from('\n%%EOF'),
    ]);
    expect(() => validateSignerAttachment({ bytes: zipPolyglotPdf, fileName: 'polyglot.pdf' })).toThrow(
      'Invalid file signature',
    );

    // PNG with oversized 16384x16384 IHDR decompression bomb dimensions
    const hugePng = Buffer.from(VALID_PNG);
    hugePng.writeUInt32BE(16384, 16);
    hugePng.writeUInt32BE(16384, 20);
    expect(() => validateSignerAttachment({ bytes: hugePng, fileName: 'bomb.png' })).toThrow('Invalid file signature');

    // APNG containing an acTL chunk before IDAT
    const apngHeader = VALID_PNG.subarray(0, 33);
    const apngRest = VALID_PNG.subarray(33);
    const acTlChunk = Buffer.from([
      0x00,
      0x00,
      0x00,
      0x08, // length = 8
      0x61,
      0x63,
      0x54,
      0x4c, // 'acTL'
      0x00,
      0x00,
      0x00,
      0x02, // num_frames
      0x00,
      0x00,
      0x00,
      0x00, // num_plays
      0x00,
      0x00,
      0x00,
      0x00, // crc placeholder
    ]);
    const apngBytes = Buffer.concat([apngHeader, acTlChunk, apngRest]);
    expect(() => validateSignerAttachment({ bytes: apngBytes, fileName: 'anim.png' })).toThrow(
      'Invalid file signature',
    );

    // Valid PDF containing standard XMP <?xml processing instruction must NOT false-positive
    const pdfWithXmp = Buffer.concat([
      await createMinimalPdfBytes(),
      Buffer.from('\n% <?xml version="1.0"?><x:xmpmeta/>\n%%EOF'),
    ]);
    expect(validateSignerAttachment({ bytes: pdfWithXmp, fileName: 'with-xmp.pdf' }).mimeType).toBe('application/pdf');

    // Corrupt PDF passes cheap header check but fails deep parse validation
    const corruptPdf = Buffer.from('%PDF-1.7\nnot a real pdf body\n%%EOF');
    const validatedCorrupt = validateSignerAttachment({ bytes: corruptPdf, fileName: 'corrupt.pdf' });
    await expect(assertSignerAttachmentParseable(validatedCorrupt)).rejects.toMatchObject({
      statusCode: 400,
    });
  });
});
