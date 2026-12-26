import { createHash } from 'node:crypto';
import { PDFDocument } from '@cantoo/pdf-lib';
import { PDF } from '@libpdf/core';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { buildTenantKeyPrefix } from '../../universal/upload/tenant-key';

export const SIGNER_ATTACHMENT_MAX_BYTES = 15 * 1024 * 1024;
export const SIGNER_ATTACHMENT_MAX_COUNT_PER_ENVELOPE = 10;
export const SIGNER_ATTACHMENT_MAX_TOTAL_BYTES_PER_ENVELOPE = 30 * 1024 * 1024;
export const SIGNER_ATTACHMENT_MAX_IMAGE_DIMENSION = 8192;
export const SIGNER_ATTACHMENT_MAX_IMAGE_PIXELS = 25_000_000;
export const SIGNER_ATTACHMENT_MAX_PDF_PAGES = 100;

export type SignerAttachmentMimeType = 'application/pdf' | 'image/png' | 'image/jpeg';

const PDF_MAGIC = Buffer.from([0x25, 0x50, 0x44, 0x46, 0x2d]); // %PDF-
const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const JPEG_SOI = Buffer.from([0xff, 0xd8, 0xff]);
const ZIP_LOCAL_HEADER = Buffer.from([0x50, 0x4b, 0x03, 0x04]);
const ZIP_EOCD_HEADER = Buffer.from([0x50, 0x4b, 0x05, 0x06]);

// Note: `<?xml` is intentionally NOT blocked because legitimate PDFs and JPEGs carry
// standard XMP metadata packets starting with `<?xml version="1.0"...?>`.
const POLYGLOT_MARKUP_PATTERNS = [/<html\b/i, /<!doctype\s+html/i, /<svg\b/i, /<script\b/i];

const EXTENSION_BY_MIME: Record<SignerAttachmentMimeType, string> = {
  'application/pdf': '.pdf',
  'image/png': '.png',
  'image/jpeg': '.jpg',
};

const containsPolyglotMarkup = (bytes: Buffer): boolean => {
  // Scan full payload in latin1 (1:1 byte-to-char mapping) so mid-file HTML/SVG/script smuggling is caught.
  const text = bytes.toString('latin1');

  for (const pattern of POLYGLOT_MARKUP_PATTERNS) {
    if (pattern.test(text)) {
      return true;
    }
  }

  return false;
};

const isExecutableOrArchivePolyglot = (bytes: Buffer): boolean => {
  if (bytes.byteLength >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a) {
    return true; // PE / EXE (MZ)
  }

  if (bytes.byteLength >= 4 && bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) {
    return true; // ELF
  }

  if (bytes.byteLength >= 4 && bytes.subarray(0, 4).equals(ZIP_LOCAL_HEADER)) {
    return true; // ZIP / DOCX / JAR
  }

  // Reject ZIP/JAR polyglots appended inside PDF/image containers (ZIP parsers read EOCD from tail).
  if (bytes.indexOf(ZIP_LOCAL_HEADER) !== -1 && bytes.lastIndexOf(ZIP_EOCD_HEADER) !== -1) {
    return true;
  }

  return false;
};

/**
 * Walks PNG chunks structurally from offset 8 through IEND, rejecting APNG (`acTL`),
 * oversized decompression bombs, malformed chunk bounds, and trailing data after IEND.
 */
const isValidPngContainer = (bytes: Buffer): boolean => {
  if (bytes.byteLength < 33 || !bytes.subarray(0, 8).equals(PNG_MAGIC)) {
    return false;
  }

  let offset = 8;
  let seenIhdr = false;
  let seenIdat = false;
  let seenIend = false;

  while (offset + 12 <= bytes.byteLength) {
    const length = bytes.readUInt32BE(offset);
    const chunkType = bytes.subarray(offset + 4, offset + 8).toString('ascii');
    const chunkTotal = 12 + length;

    if (offset + chunkTotal > bytes.byteLength) {
      return false;
    }

    if (!seenIhdr) {
      if (chunkType !== 'IHDR' || length !== 13) {
        return false;
      }

      const width = bytes.readUInt32BE(offset + 8);
      const height = bytes.readUInt32BE(offset + 12);

      if (
        width <= 0 ||
        height <= 0 ||
        width > SIGNER_ATTACHMENT_MAX_IMAGE_DIMENSION ||
        height > SIGNER_ATTACHMENT_MAX_IMAGE_DIMENSION ||
        width * height > SIGNER_ATTACHMENT_MAX_IMAGE_PIXELS
      ) {
        return false;
      }

      seenIhdr = true;
    } else if (chunkType === 'acTL') {
      // Animated PNGs crash pdf-lib's PngEmbedder during sealing.
      return false;
    } else if (chunkType === 'IDAT') {
      seenIdat = true;
    } else if (chunkType === 'IEND') {
      if (length !== 0) {
        return false;
      }

      seenIend = true;
      offset += chunkTotal;
      break;
    }

    offset += chunkTotal;
  }

  // Require IHDR + IDAT + IEND and zero trailing bytes after IEND.
  return seenIhdr && seenIdat && seenIend && offset === bytes.byteLength;
};

const JPEG_SOF_MARKERS = new Set([0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf]);

/**
 * Walks JPEG segments from SOI (`FF D8`) through SOF & SOS to EOI (`FF D9`),
 * validating image dimensions and asserting any bytes after EOI are strictly 0x00 padding.
 */
const isValidJpegContainer = (bytes: Buffer): boolean => {
  if (bytes.byteLength < 16 || !bytes.subarray(0, 3).equals(JPEG_SOI)) {
    return false;
  }

  let offset = 2;
  let seenSof = false;
  let seenSos = false;

  while (offset + 2 <= bytes.byteLength) {
    if (bytes[offset] !== 0xff) {
      return false;
    }

    while (offset < bytes.byteLength && bytes[offset] === 0xff) {
      offset += 1;
    }

    if (offset >= bytes.byteLength) {
      return false;
    }

    const marker = bytes[offset];
    offset += 1;

    if (marker === 0xd9) {
      // EOI encountered before SOS.
      return false;
    }

    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      continue;
    }

    if (offset + 2 > bytes.byteLength) {
      return false;
    }

    const segmentLength = bytes.readUInt16BE(offset);

    if (segmentLength < 2 || offset + segmentLength > bytes.byteLength) {
      return false;
    }

    if (JPEG_SOF_MARKERS.has(marker)) {
      if (segmentLength < 8) {
        return false;
      }

      const height = bytes.readUInt16BE(offset + 3);
      const width = bytes.readUInt16BE(offset + 5);

      if (
        width <= 0 ||
        height <= 0 ||
        width > SIGNER_ATTACHMENT_MAX_IMAGE_DIMENSION ||
        height > SIGNER_ATTACHMENT_MAX_IMAGE_DIMENSION ||
        width * height > SIGNER_ATTACHMENT_MAX_IMAGE_PIXELS
      ) {
        return false;
      }

      seenSof = true;
    }

    offset += segmentLength;

    if (marker === 0xda) {
      seenSos = true;
      break;
    }
  }

  if (!seenSof || !seenSos) {
    return false;
  }

  // Locate final EOI (`FF D9`) after SOS and verify any trailing bytes are 0x00 only.
  let eoiPos = -1;

  for (let i = bytes.byteLength - 2; i >= offset; i -= 1) {
    if (bytes[i] === 0xff && bytes[i + 1] === 0xd9) {
      eoiPos = i;
      break;
    }
  }

  if (eoiPos === -1) {
    return false;
  }

  for (let i = eoiPos + 2; i < bytes.byteLength; i += 1) {
    if (bytes[i] !== 0x00) {
      return false;
    }
  }

  return true;
};

/**
 * Strictly detects MIME type from binary magic bytes and structural markers.
 * Never trusts client-supplied Content-Type or filename extensions.
 */
export const detectSignerAttachmentMimeType = (bytes: Buffer): SignerAttachmentMimeType | null => {
  if (bytes.byteLength < 16) {
    return null;
  }

  if (isExecutableOrArchivePolyglot(bytes) || containsPolyglotMarkup(bytes)) {
    return null;
  }

  if (bytes.subarray(0, 5).equals(PDF_MAGIC)) {
    const tail = bytes.subarray(Math.max(0, bytes.byteLength - 2048)).toString('latin1');

    if (!tail.includes('%%EOF')) {
      return null;
    }

    return 'application/pdf';
  }

  if (bytes.subarray(0, 8).equals(PNG_MAGIC)) {
    return isValidPngContainer(bytes) ? 'image/png' : null;
  }

  if (bytes.subarray(0, 3).equals(JPEG_SOI)) {
    return isValidJpegContainer(bytes) ? 'image/jpeg' : null;
  }

  return null;
};

export const sanitizeSignerAttachmentFileName = (rawName: string, mimeType: SignerAttachmentMimeType): string => {
  const base = rawName
    .split(/[\\/]/)
    .pop()
    ?.replace(/[^\w.\- ]+/g, '_')
    .replace(/\s+/g, '_')
    .replace(/^\.+/, '')
    .slice(0, 120);

  const expectedExt = EXTENSION_BY_MIME[mimeType];
  const stem = (base || 'attachment').replace(/\.[^.]+$/, '') || 'attachment';

  return `${stem}${expectedExt}`;
};

export const buildSignerAttachmentTenantPrefix = ({
  organisationId,
  teamId,
}: {
  organisationId: string;
  teamId: number;
}): string => {
  const base = buildTenantKeyPrefix({
    organisationId,
    teamId,
  });

  if (!base) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, {
      message: 'Valid organisationId and teamId are required for attachment storage prefix',
      statusCode: 400,
    });
  }

  return `${base}/attachments`;
};

export type ValidatedSignerAttachment = {
  mimeType: SignerAttachmentMimeType;
  fileName: string;
  byteLength: number;
  sha256: string;
  bytes: Buffer;
};

export const validateSignerAttachment = ({
  bytes,
  fileName,
}: {
  bytes: Uint8Array | Buffer;
  fileName: string;
}): ValidatedSignerAttachment => {
  const buffer = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);

  if (buffer.byteLength > SIGNER_ATTACHMENT_MAX_BYTES) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: 'File exceeds maximum allowed attachment size of 15 MB',
      statusCode: 413,
    });
  }

  const detectedMime = detectSignerAttachmentMimeType(buffer);

  if (!detectedMime) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: 'Invalid file signature',
      statusCode: 400,
    });
  }

  return {
    mimeType: detectedMime,
    fileName: sanitizeSignerAttachmentFileName(fileName, detectedMime),
    byteLength: buffer.byteLength,
    sha256: createHash('sha256').update(buffer).digest('hex'),
    bytes: buffer,
  };
};

/**
 * Full structural verification executed at upload time so corrupt/encrypted PDFs,
 * malformed PNGs/JPEGs, or oversized page counts fail fast with 400 instead of
 * poisoning asynchronous envelope sealing.
 */
export const assertSignerAttachmentParseable = async (validated: ValidatedSignerAttachment): Promise<void> => {
  if (validated.mimeType === 'application/pdf') {
    let pdfDoc: PDF;

    try {
      pdfDoc = await PDF.load(validated.bytes);
    } catch {
      throw new AppError(AppErrorCode.INVALID_BODY, {
        message: 'Invalid file signature',
        statusCode: 400,
      });
    }

    if (pdfDoc.isEncrypted && !pdfDoc.isAuthenticated) {
      throw new AppError(AppErrorCode.INVALID_BODY, {
        message: 'Encrypted PDF attachments are not supported',
        statusCode: 400,
      });
    }

    const pageCount = pdfDoc.getPageCount();

    if (pageCount < 1 || pageCount > SIGNER_ATTACHMENT_MAX_PDF_PAGES) {
      throw new AppError(AppErrorCode.INVALID_BODY, {
        message: `PDF attachment must contain between 1 and ${SIGNER_ATTACHMENT_MAX_PDF_PAGES} pages`,
        statusCode: 400,
      });
    }

    return;
  }

  try {
    const probeDoc = await PDFDocument.create();

    if (validated.mimeType === 'image/png') {
      await probeDoc.embedPng(validated.bytes);
    } else {
      await probeDoc.embedJpg(validated.bytes);
    }
  } catch {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: 'Invalid file signature',
      statusCode: 400,
    });
  }
};
