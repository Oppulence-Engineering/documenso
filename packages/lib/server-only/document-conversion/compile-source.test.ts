import { describe, expect, it } from 'vitest';

import { compileDocumentSourceToPdf } from './compile-source';

const MINIMAL_PDF = Buffer.from(
  '%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >> endobj\nxref\n0 4\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n0000000115 00000 n \ntrailer << /Size 4 /Root 1 0 R >>\nstartxref\n190\n%%EOF\n',
  'utf8',
);

describe('compileDocumentSourceToPdf', () => {
  it('routes typst, html, docx_base64, and pdf_base64 sources through their hardened adapters', async () => {
    const typstRes = await compileDocumentSourceToPdf(
      {
        sourceType: 'typst',
        source: '= Proposal',
        filename: 'proposal-q1',
      },
      {
        typstCompiler: async ({ source }) => {
          expect(source).toBe('= Proposal');
          return MINIMAL_PDF;
        },
      },
    );
    expect(typstRes.filename).toBe('proposal-q1.pdf');
    expect(typstRes.buffer.subarray(0, 5).toString('ascii')).toBe('%PDF-');

    const htmlRes = await compileDocumentSourceToPdf(
      {
        sourceType: 'html',
        source: '<html><body><h1>Quote</h1></body></html>',
        filename: 'quote.pdf',
      },
      {
        htmlConverter: async ({ html }) => {
          expect(html).toContain('<h1>Quote</h1>');
          return MINIMAL_PDF;
        },
      },
    );
    expect(htmlRes.filename).toBe('quote.pdf');

    const docxRes = await compileDocumentSourceToPdf(
      {
        sourceType: 'docx_base64',
        source: Buffer.from('PK\x03\x04dummy-docx').toString('base64'),
        filename: 'msa.docx',
      },
      {
        docxConverter: async ({ filename }) => {
          expect(filename).toBe('msa.docx');
          return MINIMAL_PDF;
        },
      },
    );
    expect(docxRes.filename).toBe('msa.pdf');

    const pdfRes = await compileDocumentSourceToPdf({
      sourceType: 'pdf_base64',
      source: MINIMAL_PDF.toString('base64'),
      filename: 'signed-ready',
    });
    expect(pdfRes.filename).toBe('signed-ready.pdf');
    expect(pdfRes.buffer.byteLength).toBe(MINIMAL_PDF.byteLength);
  });

  it('rejects malformed base64 and non-PDF payloads on pdf_base64', async () => {
    await expect(
      compileDocumentSourceToPdf({
        sourceType: 'pdf_base64',
        source: 'not-valid-base64!!!',
      }),
    ).rejects.toThrow(/valid base64/i);

    await expect(
      compileDocumentSourceToPdf({
        sourceType: 'pdf_base64',
        source: Buffer.from('plain text masquerading as pdf').toString('base64'),
      }),
    ).rejects.toThrow();
  });
});
