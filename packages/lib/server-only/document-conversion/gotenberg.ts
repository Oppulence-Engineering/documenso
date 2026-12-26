import { AppError } from '@documenso/lib/errors/app-error';

import {
  DOCUMENT_CONVERSION_AUTH,
  DOCUMENT_CONVERSION_MAX_BYTES,
  DOCUMENT_CONVERSION_MAX_PAGES,
  DOCUMENT_CONVERSION_MIME_TYPE_DOCX,
  DOCUMENT_CONVERSION_PDFA_FORMAT,
  DOCUMENT_CONVERSION_TIMEOUT_MS,
  DOCUMENT_CONVERSION_URL,
  type DocumentConversionPdfaFormat,
} from '../../constants/document-conversion';
import {
  assertConversionPayloadSize,
  assertHtmlNoSsrfReferences,
  assertValidConvertedPdf,
  decodeHtmlAndCssEscapes,
  stripCssComments,
} from './guards';

type ConvertDocxToPdfViaGotenbergOptions = {
  buffer: Buffer;
  filename: string;
  pdfa?: DocumentConversionPdfaFormat;
  maxBytes?: number;
  maxOutputBytes?: number;
  maxPages?: number;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
};

export type ConvertHtmlToPdfViaGotenbergOptions = {
  html: string;
  assets?: Array<{
    filename: string;
    content: Buffer | string;
    mimeType?: string;
  }>;
  pdfa?: DocumentConversionPdfaFormat;
  maxBytes?: number;
  maxOutputBytes?: number;
  maxPages?: number;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
};

export type GotenbergHealthStatus = {
  status: 'ok' | 'unconfigured' | 'degraded';
  latencyMs?: number;
  detail?: string;
};

const UNAVAILABLE_USER_MESSAGE =
  'Document conversion is temporarily unavailable. Please try again shortly or upload a PDF.';

const NOT_CONFIGURED_USER_MESSAGE = "Document conversion isn't enabled on this instance. Please upload a PDF.";

const CONVERSION_FAILED_USER_MESSAGE =
  "We couldn't convert this file. Please check it's a valid document or upload a PDF instead.";

const MAX_ERROR_BODY_CHARS = 500;
const MAX_ERROR_BODY_BYTES = 16 * 1024;
const DEFAULT_MAX_OUTPUT_PDF_BYTES = 50 * 1024 * 1024;
const HEALTH_PROBE_TIMEOUT_MS = 1_500;
const HEALTH_CACHE_TTL_MS = 5_000;
const MAX_HTML_ASSETS = 50;
const SAFE_ASSET_FILENAME = /^[a-zA-Z0-9._-]+$/;
const RESERVED_HTML_ASSET_NAMES = new Set(['index.html', 'header.html', 'footer.html']);
const RASTER_IMAGE_EXTENSION = /\.(?:png|jpe?g|gif|webp)$/i;
const ALLOWED_RASTER_MIMES: Record<string, string[]> = {
  '.png': ['image/png'],
  '.jpg': ['image/jpeg', 'image/jpg'],
  '.jpeg': ['image/jpeg', 'image/jpg'],
  '.gif': ['image/gif'],
  '.webp': ['image/webp'],
};

let cachedHealthStatus: { baseUrl: string; expiresAtMs: number; value: GotenbergHealthStatus } | null = null;
let inFlightHealthCheck: { baseUrl: string; promise: Promise<GotenbergHealthStatus> } | null = null;

const hasMatchingRasterMagicBytes = (filename: string, buf: Buffer): boolean => {
  const lower = filename.toLowerCase();

  if (lower.endsWith('.png')) {
    return (
      buf.length >= 8 &&
      buf[0] === 0x89 &&
      buf[1] === 0x50 &&
      buf[2] === 0x4e &&
      buf[3] === 0x47 &&
      buf[4] === 0x0d &&
      buf[5] === 0x0a &&
      buf[6] === 0x1a &&
      buf[7] === 0x0a
    );
  }

  if (lower.endsWith('.jpg') || lower.endsWith('.jpeg')) {
    return buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
  }

  if (lower.endsWith('.gif')) {
    return (
      buf.length >= 6 &&
      (buf.subarray(0, 6).toString('ascii') === 'GIF87a' || buf.subarray(0, 6).toString('ascii') === 'GIF89a')
    );
  }

  if (lower.endsWith('.webp')) {
    return (
      buf.length >= 12 &&
      buf.subarray(0, 4).toString('ascii') === 'RIFF' &&
      buf.subarray(8, 12).toString('ascii') === 'WEBP'
    );
  }

  return false;
};

const buildAuthHeaders = (): Record<string, string> => {
  const auth = DOCUMENT_CONVERSION_AUTH();

  if (!auth) {
    return {};
  }

  const encoded = Buffer.from(`${auth.username}:${auth.password}`).toString('base64');

  return {
    Authorization: `Basic ${encoded}`,
  };
};

const readBoundedBuffer = async (response: Response, maxBytes: number, errorCode: string): Promise<Buffer> => {
  const contentLength = Number(response.headers.get('content-length'));

  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    await response.body?.cancel();
    throw new AppError(errorCode, {
      message: `Conversion output size (${contentLength} bytes) exceeds limit (${maxBytes} bytes)`,
      userMessage: 'Converted PDF exceeds the maximum allowed file size.',
      statusCode: 422,
    });
  }

  if (!response.body) {
    const ab = await response.arrayBuffer();
    if (ab.byteLength > maxBytes) {
      throw new AppError(errorCode, {
        message: `Conversion output size (${ab.byteLength} bytes) exceeds limit (${maxBytes} bytes)`,
        userMessage: 'Converted PDF exceeds the maximum allowed file size.',
        statusCode: 422,
      });
    }
    return Buffer.from(ab);
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();

      if (done) {
        break;
      }

      total += value.byteLength;

      if (total > maxBytes) {
        await reader.cancel();
        throw new AppError(errorCode, {
          message: `Conversion output exceeded limit (${maxBytes} bytes)`,
          userMessage: 'Converted PDF exceeds the maximum allowed file size.',
          statusCode: 422,
        });
      }

      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  return Buffer.concat(chunks);
};

const postGotenbergForm = async ({
  endpointPath,
  formData,
  maxOutputBytes = DEFAULT_MAX_OUTPUT_PDF_BYTES,
  maxPages,
  timeoutMs = DOCUMENT_CONVERSION_TIMEOUT_MS(),
  fetchImpl = fetch,
}: {
  endpointPath: string;
  formData: FormData;
  maxOutputBytes?: number;
  maxPages?: number;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}): Promise<Buffer> => {
  const url = DOCUMENT_CONVERSION_URL();

  if (!url) {
    throw new AppError('CONVERSION_SERVICE_UNAVAILABLE', {
      message: 'Conversion service URL is not configured',
      userMessage: NOT_CONFIGURED_USER_MESSAGE,
      statusCode: 503,
    });
  }

  const headers = buildAuthHeaders();
  const controller = new AbortController();
  const timeoutHandle = setTimeout(() => controller.abort(), timeoutMs);
  const convertEndpoint = new URL(endpointPath, url).toString();

  try {
    const response = await fetchImpl(convertEndpoint, {
      method: 'POST',
      body: formData,
      headers,
      redirect: 'error',
      signal: controller.signal,
    });

    if (!response.ok) {
      let body = '';

      try {
        const errBuf = await readBoundedBuffer(response, MAX_ERROR_BODY_BYTES, 'CONVERSION_FAILED');
        body = errBuf.toString('utf-8');
      } catch {
        body = '';
      }

      const truncatedBody = body.length > MAX_ERROR_BODY_CHARS ? `${body.slice(0, MAX_ERROR_BODY_CHARS)}...` : body;

      if (
        response.status === 504 ||
        response.status === 408 ||
        (response.status === 503 && /deadline\s+exceeded|timed?\s*out/i.test(truncatedBody))
      ) {
        throw new AppError('CONVERSION_TIMEOUT', {
          message: `Conversion service timed out (${response.status}): ${truncatedBody}`,
          userMessage: UNAVAILABLE_USER_MESSAGE,
          statusCode: 504,
        });
      }

      if (response.status === 429 || response.status === 401 || response.status === 403 || response.status >= 500) {
        throw new AppError('CONVERSION_SERVICE_UNAVAILABLE', {
          message: `Conversion service returned ${response.status}: ${truncatedBody}`,
          userMessage: UNAVAILABLE_USER_MESSAGE,
          statusCode: 503,
        });
      }

      throw new AppError('CONVERSION_FAILED', {
        message: `Conversion service returned ${response.status}: ${truncatedBody}`,
        userMessage: CONVERSION_FAILED_USER_MESSAGE,
        statusCode: 422,
      });
    }

    const pdfBuffer = await readBoundedBuffer(response, maxOutputBytes, 'CONVERSION_OUTPUT_TOO_LARGE');

    await assertValidConvertedPdf(pdfBuffer, maxPages ?? DOCUMENT_CONVERSION_MAX_PAGES());

    return pdfBuffer;
  } catch (err) {
    if (err instanceof AppError) {
      throw err;
    }

    const isAbortError = err instanceof Error && err.name === 'AbortError';

    if (isAbortError) {
      throw new AppError('CONVERSION_TIMEOUT', {
        message: `Conversion service timed out after ${timeoutMs}ms`,
        userMessage: UNAVAILABLE_USER_MESSAGE,
        statusCode: 504,
      });
    }

    const errMessage = err instanceof Error ? err.message : String(err);

    throw new AppError('CONVERSION_SERVICE_UNAVAILABLE', {
      message: `Conversion service request failed: ${errMessage}`,
      userMessage: UNAVAILABLE_USER_MESSAGE,
      statusCode: 503,
    });
  } finally {
    clearTimeout(timeoutHandle);
  }
};

/**
 * Posts a DOCX file to the configured Gotenberg-compatible conversion
 * service and returns the resulting PDF bytes after payload and page-cap validation.
 */
export const convertDocxToPdfViaGotenberg = async ({
  buffer,
  filename: _filename,
  pdfa = DOCUMENT_CONVERSION_PDFA_FORMAT(),
  maxBytes = DOCUMENT_CONVERSION_MAX_BYTES(),
  maxOutputBytes = DEFAULT_MAX_OUTPUT_PDF_BYTES,
  maxPages = DOCUMENT_CONVERSION_MAX_PAGES(),
  timeoutMs = DOCUMENT_CONVERSION_TIMEOUT_MS(),
  fetchImpl = fetch,
}: ConvertDocxToPdfViaGotenbergOptions): Promise<Buffer> => {
  assertConversionPayloadSize(buffer.byteLength, maxBytes);

  // Verify ZIP local-file-header magic bytes (`PK\x03\x04`) and always dispatch with a fixed `.docx`
  // filename so untrusted user extensions cannot trigger non-DOCX LibreOffice import filters.
  const isZipHeader =
    buffer.byteLength >= 4 && buffer[0] === 0x50 && buffer[1] === 0x4b && buffer[2] === 0x03 && buffer[3] === 0x04;

  if (!isZipHeader) {
    throw new AppError('CONVERSION_INVALID_DOCX', {
      message: 'Input buffer does not have a valid DOCX ZIP header',
      userMessage: CONVERSION_FAILED_USER_MESSAGE,
      statusCode: 422,
    });
  }

  const formData = new FormData();
  const blob = new Blob([buffer], {
    type: DOCUMENT_CONVERSION_MIME_TYPE_DOCX,
  });

  formData.append('files', blob, 'document.docx');
  formData.append('exportFormFields', 'false');

  if (pdfa) {
    formData.append('pdfa', pdfa);
  }

  return postGotenbergForm({
    endpointPath: '/forms/libreoffice/convert',
    formData,
    maxOutputBytes,
    maxPages,
    timeoutMs,
    fetchImpl,
  });
};

/**
 * Converts HTML (plus optional local assets) to PDF via Gotenberg Chromium with
 * strict client-side SSRF URL blocking, payload byte caps, timeout enforcement,
 * optional PDF/A-2b archival output, and post-render page count verification.
 */
export const convertHtmlToPdfViaGotenberg = async ({
  html,
  assets = [],
  pdfa = DOCUMENT_CONVERSION_PDFA_FORMAT(),
  maxBytes = DOCUMENT_CONVERSION_MAX_BYTES(),
  maxOutputBytes = DEFAULT_MAX_OUTPUT_PDF_BYTES,
  maxPages = DOCUMENT_CONVERSION_MAX_PAGES(),
  timeoutMs = DOCUMENT_CONVERSION_TIMEOUT_MS(),
  fetchImpl = fetch,
}: ConvertHtmlToPdfViaGotenbergOptions): Promise<Buffer> => {
  const htmlBuffer = Buffer.from(html, 'utf-8');
  let totalBytes = htmlBuffer.byteLength;
  const textAssetsToScan: string[] = [];

  if (assets.length > MAX_HTML_ASSETS) {
    throw new AppError('CONVERSION_INVALID_ASSET', {
      message: `Too many HTML conversion assets (${assets.length} > ${MAX_HTML_ASSETS})`,
      userMessage: 'Too many embedded assets in document conversion payload.',
      statusCode: 422,
    });
  }

  for (const asset of assets) {
    const lowerName = asset.filename.toLowerCase();

    if (
      !SAFE_ASSET_FILENAME.test(asset.filename) ||
      asset.filename === '.' ||
      asset.filename === '..' ||
      RESERVED_HTML_ASSET_NAMES.has(lowerName)
    ) {
      throw new AppError('CONVERSION_INVALID_ASSET', {
        message: `Invalid HTML conversion asset filename: ${asset.filename}`,
        userMessage: 'Invalid attachment filename for HTML conversion.',
        statusCode: 422,
      });
    }

    const assetBuf = typeof asset.content === 'string' ? Buffer.from(asset.content, 'utf-8') : asset.content;
    totalBytes += assetBuf.byteLength;

    const extMatch = RASTER_IMAGE_EXTENSION.exec(lowerName);
    const allowedMimes = extMatch ? ALLOWED_RASTER_MIMES[extMatch[0]] : undefined;
    const hasValidRasterMime =
      !asset.mimeType || (allowedMimes !== undefined && allowedMimes.includes(asset.mimeType.toLowerCase().trim()));

    const isVerifiedRasterImage =
      Buffer.isBuffer(asset.content) &&
      Boolean(extMatch) &&
      hasValidRasterMime &&
      hasMatchingRasterMagicBytes(asset.filename, assetBuf);

    if (!isVerifiedRasterImage) {
      textAssetsToScan.push(assetBuf.toString('utf-8'));
    }
  }

  assertConversionPayloadSize(totalBytes, maxBytes);
  assertHtmlNoSsrfReferences(html, textAssetsToScan);

  // Prevent raster-magic polyglot assets (e.g. GIF89a{} body{background:url(...)}) from being parsed as CSS.
  const linkTagRegex = /<\s*link\b((?:\s|\/)(?:"[^"]*"|'[^']*'|[^>"'])*)>/gi;
  for (const tagMatch of html.matchAll(linkTagRegex)) {
    const rawAttrs = tagMatch[1] ?? '';
    const decodedAttrs = decodeHtmlAndCssEscapes(rawAttrs);

    if (!/(?:^|[\s/"'])rel\s*=\s*["']?[^"'>]*stylesheet\b/i.test(decodedAttrs)) {
      continue;
    }

    const hrefMatch = /(?:^|[\s/"'])href\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/i.exec(decodedAttrs);
    const href = (hrefMatch?.[1] ?? hrefMatch?.[2] ?? hrefMatch?.[3] ?? '').split(/[?#]/)[0];

    if (href && RASTER_IMAGE_EXTENSION.test(href)) {
      throw new AppError('CONVERSION_SSRF_BLOCKED', {
        message: `Blocked stylesheet reference to raster asset: ${href}`,
        userMessage: 'Stylesheets must reference valid CSS resources.',
        statusCode: 422,
      });
    }
  }

  const cssImportRegex = /@import\s+(?:url\(\s*(?:"([^"]+)"|'([^']+)'|([^)\s]+))\s*\)|"([^"]+)"|'([^']+)')/gi;
  for (const textSource of [html, ...textAssetsToScan]) {
    const decodedSource = decodeHtmlAndCssEscapes(textSource);
    const views = [decodedSource, stripCssComments(decodedSource)];

    for (const styleBlock of textSource.matchAll(
      /<\s*style\b(?:"[^"]*"|'[^']*'|[^>"'])*>([\s\S]*?)<\s*\/\s*style\s*>/gi,
    )) {
      const decodedBlock = decodeHtmlAndCssEscapes(styleBlock[1] ?? '');
      views.push(decodedBlock, stripCssComments(decodedBlock));
    }

    for (const view of views) {
      for (const imp of view.matchAll(cssImportRegex)) {
        const target = (imp[1] ?? imp[2] ?? imp[3] ?? imp[4] ?? imp[5] ?? '').split(/[?#]/)[0];

        if (target && RASTER_IMAGE_EXTENSION.test(target)) {
          throw new AppError('CONVERSION_SSRF_BLOCKED', {
            message: `Blocked CSS @import reference to raster asset: ${target}`,
            userMessage: 'Stylesheets must reference valid CSS resources.',
            statusCode: 422,
          });
        }
      }
    }
  }

  const formData = new FormData();
  formData.append(
    'files',
    new Blob([htmlBuffer], {
      type: 'text/html',
    }),
    'index.html',
  );

  for (const asset of assets) {
    const assetBuf = typeof asset.content === 'string' ? Buffer.from(asset.content, 'utf-8') : asset.content;
    formData.append(
      'files',
      new Blob([assetBuf], {
        type: asset.mimeType ?? 'application/octet-stream',
      }),
      asset.filename,
    );
  }

  if (pdfa) {
    formData.append('pdfa', pdfa);
  }

  return postGotenbergForm({
    endpointPath: '/forms/chromium/convert/html',
    formData,
    maxOutputBytes,
    maxPages,
    timeoutMs,
    fetchImpl,
  });
};

/**
 * Probes Gotenberg `/health` with a bounded timeout and short cache TTL for
 * non-fatal reporting in `/api/health`.
 */
export const checkGotenbergHealth = async ({
  fetchImpl = fetch,
  timeoutMs = HEALTH_PROBE_TIMEOUT_MS,
  baseUrl = DOCUMENT_CONVERSION_URL(),
  bypassCache = false,
}: {
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  baseUrl?: string;
  bypassCache?: boolean;
} = {}): Promise<GotenbergHealthStatus> => {
  if (!baseUrl) {
    return {
      status: 'unconfigured',
    };
  }

  const nowMs = Date.now();

  if (
    !bypassCache &&
    fetchImpl === fetch &&
    cachedHealthStatus &&
    cachedHealthStatus.baseUrl === baseUrl &&
    cachedHealthStatus.expiresAtMs > nowMs
  ) {
    return cachedHealthStatus.value;
  }

  if (!bypassCache && fetchImpl === fetch && inFlightHealthCheck && inFlightHealthCheck.baseUrl === baseUrl) {
    return inFlightHealthCheck.promise;
  }

  const runProbe = async (): Promise<GotenbergHealthStatus> => {
    const startedAt = nowMs;
    const controller = new AbortController();
    const timeoutHandle = setTimeout(() => controller.abort(), timeoutMs);

    let result: GotenbergHealthStatus;

    try {
      const healthEndpoint = new URL('/health', baseUrl).toString();
      const response = await fetchImpl(healthEndpoint, {
        method: 'GET',
        headers: buildAuthHeaders(),
        redirect: 'error',
        signal: controller.signal,
      });

      await response.body?.cancel();

      const latencyMs = Date.now() - startedAt;

      if (!response.ok) {
        result = {
          status: 'degraded',
          latencyMs,
          detail: `HTTP ${response.status}`,
        };
      } else {
        result = {
          status: 'ok',
          latencyMs,
        };
      }
    } catch (err) {
      result = {
        status: 'degraded',
        latencyMs: Date.now() - startedAt,
        detail: err instanceof Error ? err.message : String(err),
      };
    } finally {
      clearTimeout(timeoutHandle);
    }

    if (fetchImpl === fetch) {
      cachedHealthStatus = {
        baseUrl,
        expiresAtMs: Date.now() + HEALTH_CACHE_TTL_MS,
        value: result,
      };
    }

    return result;
  };

  if (fetchImpl !== fetch || bypassCache) {
    return runProbe();
  }

  const promise = runProbe().finally(() => {
    if (inFlightHealthCheck?.promise === promise) {
      inFlightHealthCheck = null;
    }
  });

  inFlightHealthCheck = {
    baseUrl,
    promise,
  };

  return promise;
};
