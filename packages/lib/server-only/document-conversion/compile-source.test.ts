import { describe, expect, it } from 'vitest';

import { compileDocumentSourceToPdf, decodeBase64Strict, inspectBase64, normalizePdfFilename } from './compile-source';

const MINIMAL_PDF = Buffer.from(
  '%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >> endobj\nxref\n0 4\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n0000000115 00000 n \ntrailer << /Size 4 /Root 1 0 R >>\nstartxref\n190\n%%EOF\n',
  'utf8',
);

describe('compile-source pure validation & pdf_base64', () => {
  it('validates pdf_base64 payloads and normalizes adversarial filenames safely', async () => {
    const pdfRes = await compileDocumentSourceToPdf({
      sourceType: 'pdf_base64',
      source: MINIMAL_PDF.toString('base64'),
      filename: 'signed-ready',
    });

    expect(pdfRes.filename).toBe('signed-ready.pdf');
    expect(pdfRes.buffer.byteLength).toBe(MINIMAL_PDF.byteLength);

    expect(normalizePdfFilename('QUOTE.PDF', 'document.pdf')).toBe('QUOTE.pdf');
    expect(normalizePdfFilename('..', 'document.pdf')).toBe('document.pdf');
    expect(normalizePdfFilename('.pdf', 'document.pdf')).toBe('document.pdf');
    expect(normalizePdfFilename('../../etc/passwd', 'document.pdf')).toBe('___etc_passwd.pdf');
    expect(normalizePdfFilename('   ', 'document.pdf')).toBe('document.pdf');
  });

  it('counts the actual bytes of wrapped, padded base64 before conversion', () => {
    const wrapped = 'Y W\r\nJj ZA== ';
    expect(inspectBase64(wrapped, 'Source', 4).decodedBytes).toBe(4);
    expect(decodeBase64Strict(wrapped, 'Source', 4).toString()).toBe('abcd');
    expect(() => inspectBase64(wrapped, 'Source', 3)).toThrow();
  });

  it('rejects malformed base64, oversized payloads before decode, and non-PDF payloads', async () => {
    expect(() => decodeBase64Strict('not-valid-base64!!!', 'Test')).toThrow(/valid base64/i);
    expect(() => decodeBase64Strict(Buffer.alloc(1024, 0x61).toString('base64'), 'Oversized', 512)).toThrow(
      /exceeds limit/i,
    );

    await expect(
      compileDocumentSourceToPdf({
        sourceType: 'pdf_base64',
        source: Buffer.from('plain text masquerading as pdf').toString('base64'),
      }),
    ).rejects.toThrow();

    await expect(
      compileDocumentSourceToPdf({
        sourceType: 'docx_base64',
        source: '!!!not-base64!!!',
      }),
    ).rejects.toThrow(/valid base64/i);

    await expect(
      compileDocumentSourceToPdf({
        sourceType: 'typst',
        source: '= Proposal',
        assets: [
          {
            filename: 'logo.png',
            contentBase64: 'not*base64',
          },
        ],
      }),
    ).rejects.toThrow(/valid base64/i);
  });
});
