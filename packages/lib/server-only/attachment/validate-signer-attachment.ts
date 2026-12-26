import { createHash } from 'node:crypto';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { buildTenantKeyPrefix } from '../../universal/upload/tenant-key';

export const SIGNER_ATTACHMENT_MAX_BYTES = 15 * 1024 * 1024;

export type SignerAttachmentMimeType = 'application/pdf' | 'image/png' | 'image/jpeg';

const PDF_MAGIC = Buffer.from([0x25, 0x50, 0x44, 0x46, 0x2d]); // %PDF-
const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const PNG_IHDR = Buffer.from([0x49, 0x48, 0x44, 0x52]);
const PNG_IEND = Buffer.from([0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82]);
const JPEG_SOI = Buffer.from([0xff, 0xd8, 0xff]);
const JPEG_EOI = Buffer.from([0xff, 0xd9]);

const POLYGLOT_HEADER_PATTERNS = [/<html\b/i, /<!doctype\s+html/i, /<svg\b/i, /<script\b/i, /<\?xml\b/i];

const EXTENSION_BY_MIME: Record<SignerAttachmentMimeType, string> = {
  'application/pdf': '.pdf',
  'image/png': '.png',
  'image/jpeg': '.jpg',
};

const containsPolyglotMarkup = (bytes: Buffer): boolean => {
  // Inspect first 4 KB and last 2 KB for HTML/SVG/script polyglot smuggling.
  const head = bytes.subarray(0, Math.min(bytes.byteLength, 4096)).toString('latin1');
  const tail = bytes.subarray(Math.max(0, bytes.byteLength - 2048)).toString('latin1');

  for (const pattern of POLYGLOT_HEADER_PATTERNS) {
    if (pattern.test(head) || pattern.test(tail)) {
      return true;
    }
  }

  return false;
};

const isExecutableOrArchiveHeader = (bytes: Buffer): boolean => {
  if (bytes.byteLength >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a) {
    return true; // PE / EXE (MZ)
  }

  if (bytes.byteLength >= 4 && bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) {
    return true; // ELF
  }

  if (bytes.byteLength >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04) {
    return true; // ZIP / DOCX / JAR
  }

  return false;
};

/**
 * Strictly detects MIME type from binary magic bytes and structural markers.
 * Never trusts client-supplied Content-Type or filename extensions.
 */
export const detectSignerAttachmentMimeType = (bytes: Buffer): SignerAttachmentMimeType | null => {
  if (bytes.byteLength < 8) {
    return null;
  }

  if (isExecutableOrArchiveHeader(bytes) || containsPolyglotMarkup(bytes)) {
    return null;
  }

  if (bytes.subarray(0, 5).equals(PDF_MAGIC)) {
    const tail = bytes.subarray(Math.max(0, bytes.byteLength - 2048)).toString('latin1');

    if (!tail.includes('%%EOF')) {
      return null;
    }

    return 'application/pdf';
  }

  if (bytes.byteLength >= 24 && bytes.subarray(0, 8).equals(PNG_MAGIC) && bytes.subarray(12, 16).equals(PNG_IHDR)) {
    const tail = bytes.subarray(Math.max(0, bytes.byteLength - 64));

    if (tail.indexOf(PNG_IEND) === -1) {
      return null;
    }

    return 'image/png';
  }

  if (bytes.subarray(0, 3).equals(JPEG_SOI)) {
    // Allow trailing zero padding after EOI while requiring FF D9 near end.
    const tail = bytes.subarray(Math.max(0, bytes.byteLength - 64));

    if (tail.indexOf(JPEG_EOI) === -1) {
      return null;
    }

    return 'image/jpeg';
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
