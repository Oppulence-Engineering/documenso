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
import { assertConversionPayloadSize, assertHtmlNoSsrfReferences, assertValidConvertedPdf } from './guards';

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
const HEALTH_PROBE_TIMEOUT_MS = 3_000;
const HEALTH_CACHE_TTL_MS = 5_000;
const SAFE_ASSET_FILENAME = /^[a-zA-Z0-9._-]+$/;
const SCANNABLE_ASSET_EXTENSIONS = /\.(?:css|svg|html|htm|xhtml|xml|js|mjs|cjs)$/i;

let cachedHealthStatus: { baseUrl: string; expiresAtMs: number; value: GotenbergHealthStatus } | null = null;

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

      if (response.status === 504 || response.status === 408) {
        throw new AppError('CONVERSION_TIMEOUT', {
          message: `Conversion service timed out (${response.status}): ${truncatedBody}`,
          userMessage: UNAVAILABLE_USER_MESSAGE,
          statusCode: 504,
        });
      }

      throw new AppError('CONVERSION_FAILED', {
        message: `Conversion service returned ${response.status}: ${truncatedBody}`,
        userMessage: CONVERSION_FAILED_USER_MESSAGE,
        statusCode: response.status >= 400 && response.status < 500 ? 422 : 503,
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
  filename,
  pdfa = DOCUMENT_CONVERSION_PDFA_FORMAT(),
  maxBytes = DOCUMENT_CONVERSION_MAX_BYTES(),
  maxOutputBytes = DEFAULT_MAX_OUTPUT_PDF_BYTES,
  maxPages = DOCUMENT_CONVERSION_MAX_PAGES(),
  timeoutMs = DOCUMENT_CONVERSION_TIMEOUT_MS(),
  fetchImpl = fetch,
}: ConvertDocxToPdfViaGotenbergOptions): Promise<Buffer> => {
  assertConversionPayloadSize(buffer.byteLength, maxBytes);

  const formData = new FormData();
  const blob = new Blob([buffer], {
    type: DOCUMENT_CONVERSION_MIME_TYPE_DOCX,
  });

  formData.append('files', blob, filename);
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

  for (const asset of assets) {
    const lowerName = asset.filename.toLowerCase();

    if (
      !SAFE_ASSET_FILENAME.test(asset.filename) ||
      asset.filename === '.' ||
      asset.filename === '..' ||
      lowerName === 'index.html'
    ) {
      throw new AppError('CONVERSION_INVALID_ASSET', {
        message: `Invalid HTML conversion asset filename: ${asset.filename}`,
        userMessage: 'Invalid attachment filename for HTML conversion.',
        statusCode: 422,
      });
    }

    const assetBuf = typeof asset.content === 'string' ? Buffer.from(asset.content, 'utf-8') : asset.content;
    totalBytes += assetBuf.byteLength;

    const lowerMime = asset.mimeType?.toLowerCase() ?? '';
    const isRasterImage = lowerMime.startsWith('image/') && !lowerMime.includes('svg');

    if (typeof asset.content === 'string' || !isRasterImage || SCANNABLE_ASSET_EXTENSIONS.test(asset.filename)) {
      textAssetsToScan.push(assetBuf.toString('utf-8'));
    }
  }

  assertConversionPayloadSize(totalBytes, maxBytes);
  assertHtmlNoSsrfReferences(html, textAssetsToScan);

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
