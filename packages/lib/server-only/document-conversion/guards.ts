import net from 'node:net';
import { AppError } from '@documenso/lib/errors/app-error';
import { PDF } from '@libpdf/core';

import { DOCUMENT_CONVERSION_MAX_BYTES, DOCUMENT_CONVERSION_MAX_PAGES } from '../../constants/document-conversion';

const ALLOWED_NETWORK_SCHEMES = new Set(['http:', 'https:']);
const ALLOWED_NON_NETWORK_SCHEMES = new Set(['mailto:', 'tel:']);
const SAFE_RASTER_DATA_URI = /^data:image\/(?:png|jpeg|jpg|gif|webp);base64,/i;
const DISALLOWED_HTML_PATTERNS = [/<\s*script\b/i, /<\s*(?:iframe|object|embed|base|animate|set|foreignobject)\b/i];

const hasDisallowedTagOrAttribute = (source: string): boolean => {
  // Quote-aware opening tag matcher so `>` inside `"..."` or `'...'` never truncates tag scanning.
  const openingTagRegex = /<([a-z][a-z0-9:-]*)((?:\s|\/)(?:"[^"]*"|'[^']*'|[^>"'])*)>/gi;

  for (const match of source.matchAll(openingTagRegex)) {
    const tagName = (match[1] ?? '').toLowerCase();
    const rawAttrs = match[2] ?? '';

    if (tagName === 'meta') {
      const decodedMetaAttrs = decodeHtmlAndCssEscapes(rawAttrs);
      if (/(?:^|[\s/"'])http-equiv\s*=\s*["']?\s*refresh\b/i.test(decodedMetaAttrs)) {
        return true;
      }
    }

    // Replace quoted attribute values with a single space so URLs/query params never false-positive,
    // while adjacent attributes without whitespace (e.g. `src="x"onerror=...`) stay separated and caught.
    const attrsWithoutQuotedValues = rawAttrs.replace(/"[^"]*"|'[^']*'/g, ' ');

    if (/(?:^|[\s/])(?:on[a-z]{2,}|srcdoc)\s*=/i.test(attrsWithoutQuotedValues)) {
      return true;
    }
  }

  return false;
};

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

const expandIpv6Hextets = (rawIp: string): number[] | null => {
  const normalized = rawIp
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .split('%')[0];

  let working = normalized;

  // Convert trailing dotted-quad IPv4 (e.g. ::ffff:169.254.169.254) into two 16-bit hextets.
  const lastColon = working.lastIndexOf(':');
  if (lastColon !== -1 && working.slice(lastColon + 1).includes('.')) {
    const ipv4Part = working.slice(lastColon + 1);
    if (!net.isIPv4(ipv4Part)) {
      return null;
    }

    const octets = ipv4Part.split('.').map((part) => Number(part));
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    working = `${working.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const doubleColonParts = working.split('::');
  if (doubleColonParts.length > 2) {
    return null;
  }

  const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
  const right = doubleColonParts.length === 2 && doubleColonParts[1] ? doubleColonParts[1].split(':') : [];

  const totalExplicit = left.length + right.length;
  if (doubleColonParts.length === 1 && totalExplicit !== 8) {
    return null;
  }

  if (doubleColonParts.length === 2 && totalExplicit >= 8) {
    return null;
  }

  const missingZeros = doubleColonParts.length === 2 ? 8 - totalExplicit : 0;
  const fullParts = [...left, ...Array.from({ length: missingZeros }, () => '0'), ...right];

  if (fullParts.length !== 8) {
    return null;
  }

  const hextets: number[] = [];

  for (const part of fullParts) {
    if (!/^[0-9a-f]{1,4}$/.test(part)) {
      return null;
    }
    hextets.push(parseInt(part, 16));
  }

  return hextets;
};

const ipv4FromTwoHextets = (hi: number, lo: number): string => {
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
};

const isPrivateIpv6 = (rawIp: string): boolean => {
  const hextets = expandIpv6Hextets(rawIp);

  if (!hextets) {
    return true;
  }

  const [h0, h1, h2, h3, h4, h5, h6, h7] = hextets;

  // ::/128 (unspecified) and ::1/128 (loopback)
  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0 && h6 === 0 && (h7 === 0 || h7 === 1)) {
    return true;
  }

  // ::/96 (deprecated IPv4-compatible), ::ffff:0:0/96 (IPv4-mapped), ::ffff:0:0:0/96 (IPv4-translated)
  if (
    h0 === 0 &&
    h1 === 0 &&
    h2 === 0 &&
    h3 === 0 &&
    ((h4 === 0 && (h5 === 0 || h5 === 0xffff)) || (h4 === 0xffff && h5 === 0))
  ) {
    return isPrivateIpv4(ipv4FromTwoHextets(h6, h7));
  }

  // 64:ff9b::/96 (well-known NAT64)
  if (h0 === 0x0064 && h1 === 0xff9b && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0) {
    return isPrivateIpv4(ipv4FromTwoHextets(h6, h7));
  }

  // 64:ff9b:1::/48 (RFC 8215 local-use NAT64)
  if (h0 === 0x0064 && h1 === 0xff9b && h2 === 0x0001) {
    return true;
  }

  // 2002::/16 (6to4 embedding IPv4 in h1:h2)
  if (h0 === 0x2002) {
    return isPrivateIpv4(ipv4FromTwoHextets(h1, h2));
  }

  // 100::/64 (RFC 6666 discard-only)
  if (h0 === 0x0100 && h1 === 0 && h2 === 0 && h3 === 0) {
    return true;
  }

  // 2001:db8::/32 (documentation)
  if (h0 === 0x2001 && h1 === 0x0db8) {
    return true;
  }

  // fc00::/7 (Unique Local), fe80::/10 (Link-Local), fec0::/10 (Site-Local), ff00::/8 (Multicast)
  if ((h0 & 0xfe00) === 0xfc00 || (h0 & 0xffc0) === 0xfe80 || (h0 & 0xffc0) === 0xfec0 || (h0 & 0xff00) === 0xff00) {
    return true;
  }

  return false;
};

const HTML_NAMED_ENTITIES: Record<string, string> = {
  colon: ':',
  sol: '/',
  bsol: '\\',
  amp: '&',
  period: '.',
  tab: '\t',
  newline: '\n',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  quest: '?',
  num: '#',
  lpar: '(',
  rpar: ')',
  commat: '@',
  equals: '=',
  comma: ',',
  semi: ';',
  lsqb: '[',
  rsqb: ']',
  lbrace: '{',
  rbrace: '}',
  plus: '+',
  hyphen: '-',
  dash: '-',
  lowbar: '_',
  ast: '*',
  percnt: '%',
  excl: '!',
  nbsp: ' ',
};

export const decodeHtmlAndCssEscapes = (input: string): string => {
  const htmlDecoded = input
    .replace(/&#x([0-9a-f]+);?/gi, (_, hex) => {
      const codePoint = parseInt(hex, 16);
      return Number.isFinite(codePoint) && codePoint <= 0x10ffff ? String.fromCodePoint(codePoint) : '';
    })
    .replace(/&#(\d+);?/g, (_, dec) => {
      const codePoint = parseInt(dec, 10);
      return Number.isFinite(codePoint) && codePoint <= 0x10ffff ? String.fromCodePoint(codePoint) : '';
    })
    .replace(/&([a-z]+);/gi, (match, name: string) => HTML_NAMED_ENTITIES[name.toLowerCase()] ?? match);

  return htmlDecoded
    .replace(/\r\n|\r|\f/g, '\n')
    .replace(/\\\n/g, '')
    .replace(/\\([0-9a-f]{1,6})[ \t\n]?/gi, (_, hex) => {
      const codePoint = parseInt(hex, 16);
      return Number.isFinite(codePoint) && codePoint <= 0x10ffff ? String.fromCodePoint(codePoint) : '';
    })
    .replace(/\\([^\n0-9a-f])/gi, '$1');
};

/**
 * Strips CSS block comments while preserving `"..."` and `'...'` string literals so
 * `/*` inside strings cannot swallow subsequent CSS rules.
 */
export const stripCssComments = (css: string): string => {
  let result = '';
  let quote: '"' | "'" | null = null;

  for (let i = 0; i < css.length; i += 1) {
    const ch = css[i];
    const next = css[i + 1];

    if (quote) {
      result += ch;
      if (ch === '\\' && i + 1 < css.length) {
        result += next;
        i += 1;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }

    if (ch === '"' || ch === "'") {
      quote = ch;
      result += ch;
      continue;
    }

    if (ch === '/' && next === '*') {
      const end = css.indexOf('*/', i + 2);
      result += ' ';
      if (end === -1) {
        break;
      }
      i = end + 1;
      continue;
    }

    result += ch;
  }

  return result;
};

/**
 * Checks whether a URL targets a blocked SSRF destination (cloud metadata,
 * RFC 1918 private networks, loopback, link-local, or non-allowlisted schemes).
 */
export const isBlockedConversionUrl = (rawUrl: string): boolean => {
  const trimmed = decodeHtmlAndCssEscapes(rawUrl)
    .replace(/[\t\r\n]/g, '')
    .trim();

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

  // Reject protocol-relative backslash variants (\\host, /\host, \/host) that Chromium normalizes to //.
  if (/^(?:\/\/|\\\\|\/\\|\\\/)/.test(trimmed)) {
    return isBlockedConversionUrl(`https://${trimmed.replace(/^[/\\]+/, '')}`);
  }

  // Reject unresolved HTML entities, backslashes, root-relative filesystem paths, and parent traversals.
  if (
    trimmed.includes('\\') ||
    /&[a-z0-9#]+;/i.test(trimmed) ||
    trimmed.startsWith('/') ||
    /(?:^|\/)\.\.(?:\/|$)/.test(trimmed)
  ) {
    return true;
  }

  let parsed: URL;

  try {
    parsed = new URL(trimmed);
  } catch {
    // Allow only simple relative local asset paths (e.g. `./logo.png` or `assets/style.css`).
    return !/^(?:\.\/)?[a-zA-Z0-9._-]+(?:\/[a-zA-Z0-9._-]+)*$/.test(trimmed);
  }

  const protocol = parsed.protocol.toLowerCase();

  if (ALLOWED_NON_NETWORK_SCHEMES.has(protocol)) {
    return false;
  }

  // Strict scheme allowlist: block file:, ws:, wss:, view-source:, ftp:, gopher:, javascript:, etc.
  if (!ALLOWED_NETWORK_SCHEMES.has(protocol)) {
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
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.svc') ||
    hostname.includes('.svc.')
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

  // Reject decimal/octal/hex obfuscated IPv4 literals and single-label internal hostnames (e.g. http://gotenberg:3000).
  if (/^(?:0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(hostname) || !hostname.includes('.')) {
    return true;
  }

  return false;
};

const extractBalancedImageSetUrls = (cssContent: string, candidates: Set<string>): void => {
  const imageSetStartRegex = /(?:-webkit-)?image-set\(/gi;

  for (const match of cssContent.matchAll(imageSetStartRegex)) {
    const startIdx = (match.index ?? 0) + match[0].length;
    let depth = 1;
    let idx = startIdx;
    let quote: '"' | "'" | null = null;

    while (idx < cssContent.length && depth > 0) {
      const ch = cssContent[idx];
      if (quote) {
        if (ch === '\\') {
          idx += 2;
          continue;
        }
        if (ch === quote) {
          quote = null;
        }
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (ch === '(') {
        depth += 1;
      } else if (ch === ')') {
        depth -= 1;
      }
      idx += 1;
    }

    const body = cssContent.slice(startIdx, depth === 0 ? idx - 1 : idx);

    for (const quoted of body.matchAll(/"([^"]+)"|'([^']+)'/g)) {
      const val = quoted[1] ?? quoted[2];
      if (val) {
        candidates.add(val.trim());
      }
    }

    for (const urlMatch of body.matchAll(/url\(\s*(?:"([^"]+)"|'([^']+)'|([^)\s]+))\s*\)/gi)) {
      const val = urlMatch[1] ?? urlMatch[2] ?? urlMatch[3];
      if (val) {
        candidates.add(val.trim());
      }
    }
  }
};

const extractCssSurfaces = (rawContent: string, decodedContent: string): string[] => {
  const surfaces = new Set<string>([decodedContent]);
  const looksLikeHtml = /<[a-z][a-z0-9:-]*[\s/>]/i.test(rawContent);

  if (!looksLikeHtml) {
    surfaces.add(stripCssComments(decodedContent));
    return Array.from(surfaces);
  }

  for (const styleBlock of rawContent.matchAll(
    /<\s*style\b(?:"[^"]*"|'[^']*'|[^>"'])*>([\s\S]*?)<\s*\/\s*style\s*>/gi,
  )) {
    const cssBody = decodeHtmlAndCssEscapes(styleBlock[1] ?? '');
    surfaces.add(cssBody);
    surfaces.add(stripCssComments(cssBody));
  }

  for (const styleAttr of rawContent.matchAll(/(?:^|[\s</"'])style\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/gi)) {
    const cssInline = decodeHtmlAndCssEscapes(styleAttr[1] ?? styleAttr[2] ?? styleAttr[3] ?? '');
    if (cssInline) {
      surfaces.add(cssInline);
      surfaces.add(stripCssComments(cssInline));
    }
  }

  return Array.from(surfaces);
};

const extractCandidateUrlsFromText = (rawContent: string): string[] => {
  const content = decodeHtmlAndCssEscapes(rawContent);
  const candidates = new Set<string>();

  const attributeRegex =
    /(?:^|[\s</"'])(?:src|href|action|formaction|data|poster|cite|background|xlink:href)\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/gi;
  for (const sourceView of [rawContent, content]) {
    for (const match of sourceView.matchAll(attributeRegex)) {
      const value = match[1] ?? match[2] ?? match[3];
      if (value) {
        candidates.add(value.trim());
      }
    }
  }

  const srcsetRegex = /(?:^|[\s</"'])(?:srcset|imagesrcset)\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/gi;
  for (const sourceView of [rawContent, content]) {
    for (const match of sourceView.matchAll(srcsetRegex)) {
      const rawList = (match[1] ?? match[2] ?? match[3] ?? '').trim();
      // Preserve commas inside `data:image/...;base64,...` URIs when splitting srcset candidates.
      const entries = rawList.match(/(?:data:[^,\s]+,[^\s,]*|[^,\s]+)(?:\s+[^,]+)?/gi) ?? [];
      for (const item of entries) {
        const candidate = item.trim().split(/\s+/)[0];
        if (candidate) {
          candidates.add(candidate);
        }
      }
    }
  }

  const metaRefreshRegex =
    /(?:^|[\s</"'])content\s*=\s*(?:"[^"]*url\s*=\s*([^"';\s]+)[^"]*"|'[^']*url\s*=\s*([^"';\s]+)[^']*'|[^\s>]*url\s*=\s*([^\s>;]+))/gi;
  for (const match of content.matchAll(metaRefreshRegex)) {
    const value = match[1] ?? match[2] ?? match[3];
    if (value) {
      candidates.add(value.trim());
    }
  }

  const cssUrlRegex = /url\(\s*(?:"([^"]+)"|'([^']+)'|([^)\s]+))\s*\)/gi;
  const cssImportRegex = /@import\s+(?:url\(\s*(?:"([^"]+)"|'([^']+)'|([^)\s]+))\s*\)|"([^"]+)"|'([^']+)')/gi;
  const rawSchemeRegex = /\b(?:https?|wss?|file|ftp|gopher|view-source|data):[^\s"'<>)]+/gi;

  for (const surface of extractCssSurfaces(rawContent, content)) {
    for (const match of surface.matchAll(cssUrlRegex)) {
      const value = match[1] ?? match[2] ?? match[3];
      if (value) {
        candidates.add(value.trim());
      }
    }

    for (const match of surface.matchAll(cssImportRegex)) {
      const value = match[1] ?? match[2] ?? match[3] ?? match[4] ?? match[5];
      if (value) {
        candidates.add(value.trim());
      }
    }

    extractBalancedImageSetUrls(surface, candidates);

    for (const match of surface.matchAll(rawSchemeRegex)) {
      candidates.add(match[0].trim());
    }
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
    if (DISALLOWED_HTML_PATTERNS.some((pattern) => pattern.test(source)) || hasDisallowedTagOrAttribute(source)) {
      throw new AppError('CONVERSION_SSRF_BLOCKED', {
        message: 'Disallowed active HTML tag or script event handler detected in HTML-to-PDF payload',
        userMessage: 'Scripts and active embeds are not permitted in HTML-to-PDF conversion.',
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
