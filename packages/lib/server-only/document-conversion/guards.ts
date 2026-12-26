import net from 'node:net';
import { AppError } from '@documenso/lib/errors/app-error';
import { PDF } from '@libpdf/core';

import { DOCUMENT_CONVERSION_MAX_BYTES, DOCUMENT_CONVERSION_MAX_PAGES } from '../../constants/document-conversion';

const ALLOWED_NETWORK_SCHEMES = new Set(['http:', 'https:']);
const SAFE_RASTER_DATA_URI = /^data:image\/(?:png|jpeg|jpg|gif|webp);base64,/i;
const SCRIPT_TAG_REGEX = /<\s*script\b/i;

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
]);

const isPrivateIpv4 = (ip: string): boolean => {
  const parts = ip.split('.').map((part) => Number(part));

  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }

  const [a, b, c] = parts;

  // 0.0.0.0/8 (current network)
  if (a === 0) {
    return true;
  }

  // 10.0.0.0/8 (RFC 1918)
  if (a === 10) {
    return true;
  }

  // 100.64.0.0/10 (CGNAT / Tailscale)
  if (a === 100 && b >= 64 && b <= 127) {
    return true;
  }

  // 127.0.0.0/8 (loopback)
  if (a === 127) {
    return true;
  }

  // 169.254.0.0/16 (link-local & cloud metadata 169.254.169.254)
  if (a === 169 && b === 254) {
    return true;
  }

  // 172.16.0.0/12 (RFC 1918)
  if (a === 172 && b >= 16 && b <= 31) {
    return true;
  }

  // 192.0.0.0/24 (IETF protocol assignments)
  if (a === 192 && b === 0 && c === 0) {
    return true;
  }

  // 192.168.0.0/16 (RFC 1918)
  if (a === 192 && b === 168) {
    return true;
  }

  // 198.18.0.0/15 (benchmarking / internal testing)
  if (a === 198 && (b === 18 || b === 19)) {
    return true;
  }

  // 224.0.0.0/4+ (multicast, reserved, broadcast)
  if (a >= 224) {
    return true;
  }

  return false;
};

const extractEmbeddedIpv4FromIpv6Tail = (tail: string): string | null => {
  if (net.isIPv4(tail)) {
    return tail;
  }

  const hexMatch = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(tail);

  if (!hexMatch) {
    return null;
  }

  const hi = parseInt(hexMatch[1], 16);
  const lo = parseInt(hexMatch[2], 16);

  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
};

const isPrivateIpv6 = (rawIp: string): boolean => {
  const normalized = rawIp.toLowerCase().replace(/^\[|\]$/g, '');

  if (normalized === '::' || normalized === '::1') {
    return true;
  }

  // IPv4-mapped (::ffff:0:0/96), IPv4-translated (::ffff:0:0:0/96), NAT64 (64:ff9b::/96),
  // and deprecated IPv4-compatible (::/96) addresses.
  const embeddedPrefixes = ['::ffff:0:', '::ffff:', '64:ff9b::', '::'];

  for (const prefix of embeddedPrefixes) {
    if (normalized.startsWith(prefix)) {
      const tail = normalized.slice(prefix.length);
      const embeddedIpv4 = extractEmbeddedIpv4FromIpv6Tail(tail);

      if (embeddedIpv4) {
        return isPrivateIpv4(embeddedIpv4);
      }
    }
  }

  // fc00::/7 (Unique Local), fe80::/10 (Link-Local), ff00::/8 (Multicast)
  if (
    normalized.startsWith('fc') ||
    normalized.startsWith('fd') ||
    normalized.startsWith('fe8') ||
    normalized.startsWith('fe9') ||
    normalized.startsWith('fea') ||
    normalized.startsWith('feb') ||
    normalized.startsWith('ff')
  ) {
    return true;
  }

  return false;
};

const decodeHtmlAndCssEscapes = (input: string): string => {
  const htmlDecoded = input
    .replace(/&#x([0-9a-f]+);?/gi, (_, hex) => {
      const codePoint = parseInt(hex, 16);
      return Number.isFinite(codePoint) && codePoint <= 0x10ffff ? String.fromCodePoint(codePoint) : '';
    })
    .replace(/&#(\d+);?/g, (_, dec) => {
      const codePoint = parseInt(dec, 10);
      return Number.isFinite(codePoint) && codePoint <= 0x10ffff ? String.fromCodePoint(codePoint) : '';
    })
    .replace(/&colon;/gi, ':')
    .replace(/&sol;/gi, '/')
    .replace(/&amp;/gi, '&');

  return htmlDecoded.replace(/\\([0-9a-f]{1,6})\s?/gi, (_, hex) => {
    const codePoint = parseInt(hex, 16);
    return Number.isFinite(codePoint) && codePoint <= 0x10ffff ? String.fromCodePoint(codePoint) : '';
  });
};

/**
 * Checks whether a URL targets a blocked SSRF destination (cloud metadata,
 * RFC 1918 private networks, loopback, link-local, or non-allowlisted schemes).
 */
export const isBlockedConversionUrl = (rawUrl: string): boolean => {
  const trimmed = decodeHtmlAndCssEscapes(rawUrl).trim();

  if (!trimmed) {
    return false;
  }

  if (trimmed.startsWith('#')) {
    return false;
  }

  if (/^data:/i.test(trimmed)) {
    // Allow safe static raster data URIs only; reject SVG/HTML/XHTML/arbitrary data payloads.
    return !SAFE_RASTER_DATA_URI.test(trimmed);
  }

  if (trimmed.startsWith('//')) {
    return isBlockedConversionUrl(`https:${trimmed}`);
  }

  let parsed: URL;

  try {
    parsed = new URL(trimmed);
  } catch {
    // Relative asset URLs like `./logo.png` or `assets/style.css` do not trigger outbound fetches.
    return false;
  }

  // Strict scheme allowlist: block file:, ws:, wss:, view-source:, ftp:, gopher:, javascript:, etc.
  if (!ALLOWED_NETWORK_SCHEMES.has(parsed.protocol.toLowerCase())) {
    return true;
  }

  const hostname = parsed.hostname
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/\.+$/, '');

  if (!hostname) {
    return true;
  }

  if (
    BLOCKED_HOSTNAMES.has(hostname) ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname.endsWith('.localhost')
  ) {
    return true;
  }

  const ipType = net.isIP(hostname);

  if (ipType === 4) {
    return isPrivateIpv4(hostname);
  }

  if (ipType === 6) {
    return isPrivateIpv6(hostname);
  }

  // Reject decimal/octal/hex obfuscated IPv4 literals (e.g. http://2130706433 or http://0x7f000001).
  if (/^(?:0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(hostname)) {
    return true;
  }

  return false;
};

const extractCandidateUrlsFromText = (rawContent: string): string[] => {
  const content = decodeHtmlAndCssEscapes(rawContent);
  const candidates = new Set<string>();

  const attributeRegex = /(?:src|href|action|data|poster|cite|xlink:href)\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/gi;
  for (const match of content.matchAll(attributeRegex)) {
    const value = match[1] ?? match[2] ?? match[3];
    if (value) {
      candidates.add(value.trim());
    }
  }

  const srcsetRegex = /srcset\s*=\s*(?:"([^"]+)"|'([^']+)')/gi;
  for (const match of content.matchAll(srcsetRegex)) {
    const rawList = match[1] ?? match[2] ?? '';
    for (const item of rawList.split(',')) {
      const candidate = item.trim().split(/\s+/)[0];
      if (candidate) {
        candidates.add(candidate);
      }
    }
  }

  const metaRefreshRegex = /content\s*=\s*(?:"[^"]*url\s*=\s*([^"';\s]+)[^"]*"|'[^']*url\s*=\s*([^"';\s]+)[^']*')/gi;
  for (const match of content.matchAll(metaRefreshRegex)) {
    const value = match[1] ?? match[2];
    if (value) {
      candidates.add(value.trim());
    }
  }

  const cssUrlRegex = /url\(\s*(?:"([^"]+)"|'([^']+)'|([^)\s]+))\s*\)/gi;
  for (const match of content.matchAll(cssUrlRegex)) {
    const value = match[1] ?? match[2] ?? match[3];
    if (value) {
      candidates.add(value.trim());
    }
  }

  const cssImportRegex = /@import\s+(?:"([^"]+)"|'([^']+)')/gi;
  for (const match of content.matchAll(cssImportRegex)) {
    const value = match[1] ?? match[2];
    if (value) {
      candidates.add(value.trim());
    }
  }

  const rawSchemeRegex = /\b(?:https?|wss?|file|ftp|gopher|view-source|data):[^\s"'<>)]+/gi;
  for (const match of content.matchAll(rawSchemeRegex)) {
    candidates.add(match[0].trim());
  }

  return Array.from(candidates);
};

/**
 * Inspects HTML and optional text assets for `<script>` tags and SSRF references targeting
 * private networks, loopback addresses, cloud metadata (`169.254.169.254`), or disallowed schemes.
 */
export const assertHtmlNoSsrfReferences = (html: string, textAssets: string[] = []): void => {
  const sources = [html, ...textAssets];

  for (const source of sources) {
    if (SCRIPT_TAG_REGEX.test(source)) {
      throw new AppError('CONVERSION_SSRF_BLOCKED', {
        message: 'Disallowed <script> tag detected in HTML-to-PDF conversion payload',
        userMessage: 'Scripts are not permitted in HTML-to-PDF conversion.',
        statusCode: 422,
      });
    }

    const urls = extractCandidateUrlsFromText(source);

    for (const url of urls) {
      if (isBlockedConversionUrl(url)) {
        throw new AppError('CONVERSION_SSRF_BLOCKED', {
          message: `Blocked disallowed SSRF URL reference during PDF conversion: ${url}`,
          userMessage: 'The document references a disallowed network or local address.',
          statusCode: 422,
        });
      }
    }
  }
};

/**
 * Enforces a hard upper bound on input bytes before dispatching to Gotenberg or Typst.
 */
export const assertConversionPayloadSize = (
  byteLength: number,
  maxBytes: number = DOCUMENT_CONVERSION_MAX_BYTES(),
): void => {
  if (byteLength <= 0) {
    throw new AppError('CONVERSION_EMPTY_PAYLOAD', {
      message: 'Conversion payload is empty',
      userMessage: 'The file is empty and cannot be converted.',
      statusCode: 422,
    });
  }

  if (byteLength > maxBytes) {
    throw new AppError('CONVERSION_PAYLOAD_TOO_LARGE', {
      message: `Conversion payload size (${byteLength} bytes) exceeds limit (${maxBytes} bytes)`,
      userMessage: `This file exceeds the maximum allowed conversion size of ${Math.round(maxBytes / (1024 * 1024))} MB.`,
      statusCode: 422,
    });
  }
};

/**
 * Validates that a converted buffer is a structurally valid PDF whose page count
 * does not exceed the configured maximum page cap.
 */
export const assertValidConvertedPdf = async (
  pdfBuffer: Buffer,
  maxPages: number = DOCUMENT_CONVERSION_MAX_PAGES(),
): Promise<{ pageCount: number }> => {
  if (pdfBuffer.byteLength < 5 || pdfBuffer.subarray(0, 5).toString('ascii') !== '%PDF-') {
    throw new AppError('CONVERSION_INVALID_PDF', {
      message: 'Conversion output does not have a valid %PDF- header',
      userMessage: 'Document conversion produced an invalid PDF.',
      statusCode: 422,
    });
  }

  let pageCount: number;

  try {
    const pdf = await PDF.load(pdfBuffer);
    pageCount = pdf.getPageCount();
  } catch (err) {
    throw new AppError('CONVERSION_INVALID_PDF', {
      message: `Converted PDF could not be parsed: ${err instanceof Error ? err.message : String(err)}`,
      userMessage: 'Document conversion produced a corrupted PDF.',
      statusCode: 422,
    });
  }

  if (pageCount <= 0 || pageCount > maxPages) {
    throw new AppError('CONVERSION_PAGE_LIMIT_EXCEEDED', {
      message: `Converted PDF page count (${pageCount}) exceeds limit (${maxPages})`,
      userMessage: `This document exceeds the maximum supported page count of ${maxPages} pages.`,
      statusCode: 422,
    });
  }

  return {
    pageCount,
  };
};
