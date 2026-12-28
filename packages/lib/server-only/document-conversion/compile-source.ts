import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import type { Logger } from 'pino';
import { z } from 'zod';

import { DOCUMENT_CONVERSION_MAX_BYTES } from '../../constants/document-conversion';
import { convertDocxToPdf } from './docx-to-pdf';
import { convertHtmlToPdfViaGotenberg } from './gotenberg';
import { assertConversionPayloadSize, assertValidConvertedPdf } from './guards';
import { compileTypstToPdf } from './typst';

export const ZCompileDocumentAssetSchema = z.object({
  filename: z.string().min(1).max(128),
  contentBase64: z.string().min(1),
  mimeType: z.string().max(128).optional(),
});

export const ZCompileDocumentSourceSchema = z.object({
  sourceType: z.enum(['typst', 'html', 'docx_base64', 'pdf_base64']),
  source: z.string().min(1),
  filename: z.string().min(1).max(200).optional(),
  assets: z.array(ZCompileDocumentAssetSchema).max(50).optional(),
});

export type CompileDocumentSourceInput = z.infer<typeof ZCompileDocumentSourceSchema>;

export const inspectBase64 = (raw: string, label: string, maxBytes: number = DOCUMENT_CONVERSION_MAX_BYTES()) => {
  // Reject extreme whitespace-padded payloads before stripping or allocating.
  const maxRawChars = Math.ceil(maxBytes / 3) * 4 + Math.max(4096, Math.ceil(maxBytes / 4));

  if (raw.length > maxRawChars) {
    assertConversionPayloadSize(maxBytes + 1, maxBytes);
  }

  const cleaned = raw.replace(/\s+/g, '');

  if (cleaned.length === 0 || cleaned.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned)) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: `${label} is not valid base64`,
      statusCode: 400,
    });
  }

  const padding = cleaned.endsWith('==') ? 2 : cleaned.endsWith('=') ? 1 : 0;
  const decodedBytes = (cleaned.length / 4) * 3 - padding;
  assertConversionPayloadSize(decodedBytes, maxBytes);

  return { cleaned, decodedBytes };
};

export const decodeBase64Strict = (raw: string, label: string, maxBytes?: number): Buffer => {
  const { cleaned } = inspectBase64(raw, label, maxBytes);
  return Buffer.from(cleaned, 'base64');
};

export const normalizePdfFilename = (filename: string | undefined, fallback: string): string => {
  let sanitized = (filename ?? fallback).trim().replace(/[^a-zA-Z0-9._ -]/g, '_');

  if (sanitized.toLowerCase().endsWith('.pdf')) {
    sanitized = sanitized.slice(0, -4).trim();
  }

  let start = 0;

  while (start < sanitized.length && (sanitized[start] === '.' || sanitized[start] === ' ')) {
    start += 1;
  }

  const stem = sanitized
    .slice(start)
    .replace(/\.{2,}/g, '_')
    .trim();

  if (!stem || /^[_.\s]+$/.test(stem)) {
    return fallback;
  }

  return `${stem}.pdf`;
};

const normalizeDocxFilename = (filename: string | undefined): string => {
  const pdfName = normalizePdfFilename(filename?.replace(/\.docx$/i, '.pdf'), 'document.pdf');
  return `${pdfName.slice(0, -4)}.docx`;
};

/**
 * Compiles Typst, HTML, base64 DOCX, or raw base64 PDF into a validated PDF buffer
 * through Documenso's hardened sandbox/Gotenberg conversion pipelines.
 */
export const compileDocumentSourceToPdf = async (
  input: CompileDocumentSourceInput,
  options: {
    logger?: Logger;
    typstCompiler?: typeof compileTypstToPdf;
    htmlConverter?: typeof convertHtmlToPdfViaGotenberg;
    docxConverter?: typeof convertDocxToPdf;
  } = {},
): Promise<{ buffer: Buffer; filename: string }> => {
  const parsed = ZCompileDocumentSourceSchema.parse(input);
  const typstCompiler = options.typstCompiler ?? compileTypstToPdf;
  const htmlConverter = options.htmlConverter ?? convertHtmlToPdfViaGotenberg;
  const docxConverter = options.docxConverter ?? convertDocxToPdf;
  const maxBytes = DOCUMENT_CONVERSION_MAX_BYTES();

  if (parsed.sourceType === 'typst') {
    const sourceBytes = Buffer.byteLength(parsed.source, 'utf8');
    assertConversionPayloadSize(sourceBytes, maxBytes);
    let remainingBudget = maxBytes - sourceBytes;

    const assets = (parsed.assets ?? []).map((asset) => {
      const content = decodeBase64Strict(
        asset.contentBase64,
        `Asset "${asset.filename}"`,
        Math.max(1, remainingBudget),
      );
      remainingBudget -= content.byteLength;
      if (remainingBudget < 0) {
        assertConversionPayloadSize(maxBytes + 1, maxBytes);
      }

      return {
        filename: asset.filename,
        content,
      };
    });

    const buffer = await typstCompiler({
      source: parsed.source,
      assets,
    });

    return {
      buffer,
      filename: normalizePdfFilename(parsed.filename, 'document.pdf'),
    };
  }

  if (parsed.sourceType === 'html') {
    const sourceBytes = Buffer.byteLength(parsed.source, 'utf8');
    assertConversionPayloadSize(sourceBytes, maxBytes);
    let remainingBudget = maxBytes - sourceBytes;

    const assets = (parsed.assets ?? []).map((asset) => {
      const content = decodeBase64Strict(
        asset.contentBase64,
        `Asset "${asset.filename}"`,
        Math.max(1, remainingBudget),
      );
      remainingBudget -= content.byteLength;
      if (remainingBudget < 0) {
        assertConversionPayloadSize(maxBytes + 1, maxBytes);
      }

      return {
        filename: asset.filename,
        content,
        mimeType: asset.mimeType,
      };
    });

    const buffer = await htmlConverter({
      html: parsed.source,
      assets,
    });

    return {
      buffer,
      filename: normalizePdfFilename(parsed.filename, 'document.pdf'),
    };
  }

  if (parsed.sourceType === 'docx_base64') {
    const docxBuffer = decodeBase64Strict(parsed.source, 'DOCX source', maxBytes);
    const safeDocxName = normalizeDocxFilename(parsed.filename);

    const buffer = await docxConverter(
      {
        buffer: docxBuffer,
        filename: safeDocxName,
      },
      options.logger,
    );

    return {
      buffer,
      filename: normalizePdfFilename(safeDocxName.replace(/\.docx$/i, '.pdf'), 'document.pdf'),
    };
  }

  const pdfBuffer = decodeBase64Strict(parsed.source, 'PDF source', maxBytes);
  await assertValidConvertedPdf(pdfBuffer);

  return {
    buffer: pdfBuffer,
    filename: normalizePdfFilename(parsed.filename, 'document.pdf'),
  };
};
