import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { AppError } from '@documenso/lib/errors/app-error';

import {
  DOCUMENT_CONVERSION_MAX_BYTES,
  DOCUMENT_CONVERSION_MAX_PAGES,
  DOCUMENT_CONVERSION_TIMEOUT_MS,
  IS_TYPST_CONVERSION_ENABLED,
  TYPST_BINARY_PATH,
} from '../../constants/document-conversion';
import { assertConversionPayloadSize, assertValidConvertedPdf } from './guards';

const execFileAsync = promisify(execFile);

const SAFE_ASSET_NAME = /^[a-zA-Z0-9._-]+$/;
const RESERVED_ASSET_NAMES = new Set(['main.typ', 'output.pdf']);
const DEFAULT_MAX_OUTPUT_PDF_BYTES = 50 * 1024 * 1024;
const MAX_TYPST_ASSETS = 50;
const RASTER_ASSET_EXT = /\.(?:png|jpe?g|gif|webp)$/i;
const ALLOWED_TYPST_ASSET_EXTENSIONS = new Set([
  '.typ',
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.svg',
  '.ttf',
  '.otf',
  '.csv',
  '.json',
  '.toml',
  '.yaml',
  '.yml',
  '.xml',
  '.txt',
]);

const hasValidTypstRasterMagicBytes = (filename: string, buf: Buffer): boolean => {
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

const isWasmBinary = (buf: Buffer): boolean => {
  return buf.length >= 4 && buf[0] === 0x00 && buf[1] === 0x61 && buf[2] === 0x73 && buf[3] === 0x6d;
};

type TypstCodeToken =
  | { kind: 'ident'; value: string }
  | { kind: 'string'; value: string }
  | { kind: 'punct'; value: string }
  | { kind: 'newline' };

const TYPST_FORBIDDEN_CODE_IDENTS = new Set(['eval', 'plugin', 'std']);
const TYPST_STATEMENT_KEYWORDS = new Set([
  'let',
  'set',
  'show',
  'import',
  'include',
  'if',
  'for',
  'while',
  'return',
  'context',
]);
const TYPST_DISALLOWED_PATH_PATTERN = /(?:\.\.|\/etc\/|\/proc\/|\/sys\/|file:\/\/|@(?:preview|local)\/)/i;

const skipTypstBlockComment = (src: string, start: number): number => {
  let i = start + 2;
  let depth = 1;

  while (i < src.length && depth > 0) {
    if (src[i] === '/' && src[i + 1] === '*') {
      depth += 1;
      i += 2;
    } else if (src[i] === '*' && src[i + 1] === '/') {
      depth -= 1;
      i += 2;
    } else {
      i += 1;
    }
  }

  return i;
};

const skipTypstRaw = (src: string, start: number): number => {
  let ticks = 0;
  while (start + ticks < src.length && src[start + ticks] === '`') {
    ticks += 1;
  }

  // In Typst syntax, exactly two backticks `` is an empty raw literal closing immediately.
  if (ticks === 2) {
    return start + 2;
  }

  const closeMarker = '`'.repeat(ticks);
  const endIdx = src.indexOf(closeMarker, start + ticks);

  return endIdx === -1 ? src.length : endIdx + ticks;
};

const readTypstString = (src: string, start: number): { value: string; next: number } => {
  let i = start + 1;
  let value = '';

  while (i < src.length) {
    const ch = src[i];
    if (ch === '\\' && i + 1 < src.length) {
      const esc = src[i + 1];
      if (esc === 'u' && src[i + 2] === '{') {
        const closeBrace = src.indexOf('}', i + 3);
        if (closeBrace !== -1) {
          const hex = src.slice(i + 3, closeBrace);
          const cp = parseInt(hex, 16);
          if (/^[0-9a-fA-F]+$/.test(hex) && Number.isFinite(cp) && cp <= 0x10ffff) {
            value += String.fromCodePoint(cp);
            i = closeBrace + 1;
            continue;
          }
        }
      }
      if (esc === 'n') {
        value += '\n';
      } else if (esc === 'r') {
        value += '\r';
      } else if (esc === 't') {
        value += '\t';
      } else {
        value += esc;
      }
      i += 2;
      continue;
    }
    if (ch === '"') {
      return { value, next: i + 1 };
    }
    value += ch;
    i += 1;
  }

  return { value, next: i };
};

const isTypstIdentStart = (ch: string | undefined): boolean => Boolean(ch && /[a-zA-Z_]/.test(ch));
const isTypstIdentPart = (ch: string | undefined): boolean => Boolean(ch && /[a-zA-Z0-9_-]/.test(ch));

/**
 * Lexes all Typst code-mode regions (`#{...}`, `#(...)`, `#let`, `#include`, `#import`, `#ident`, etc.)
 * while skipping markup prose, comments, and raw backtick blocks.
 */
const extractTypstCodeTokenStreams = (src: string): TypstCodeToken[][] => {
  const streams: TypstCodeToken[][] = [];

  const scanMarkup = (start: number, stopOnCloseBracket: boolean): number => {
    let i = start;
    let bracketDepth = 0;

    while (i < src.length) {
      const ch = src[i];

      if (ch === '\\' && i + 1 < src.length) {
        i += 2;
        continue;
      }

      if (ch === '/' && src[i + 1] === '/') {
        const nl = src.indexOf('\n', i + 2);
        i = nl === -1 ? src.length : nl + 1;
        continue;
      }

      if (ch === '/' && src[i + 1] === '*') {
        i = skipTypstBlockComment(src, i);
        continue;
      }

      if (ch === '`') {
        i = skipTypstRaw(src, i);
        continue;
      }

      if (stopOnCloseBracket) {
        if (ch === '[') {
          bracketDepth += 1;
          i += 1;
          continue;
        }
        if (ch === ']') {
          if (bracketDepth === 0) {
            return i + 1;
          }
          bracketDepth -= 1;
          i += 1;
          continue;
        }
      }

      if (ch === '#') {
        i = scanHashCodeEntry(i + 1, stopOnCloseBracket);
        continue;
      }

      i += 1;
    }

    return i;
  };

  const scanBalancedCode = (start: number, closeChar: '}' | ')', tokens: TypstCodeToken[]): number => {
    let i = start;
    let parenDepth = closeChar === ')' ? 1 : 0;
    let braceDepth = closeChar === '}' ? 1 : 0;

    while (i < src.length && (parenDepth > 0 || braceDepth > 0)) {
      const ch = src[i];

      if (ch === '/' && src[i + 1] === '/') {
        const nl = src.indexOf('\n', i + 2);
        i = nl === -1 ? src.length : nl + 1;
        tokens.push({ kind: 'newline' });
        continue;
      }

      if (ch === '/' && src[i + 1] === '*') {
        i = skipTypstBlockComment(src, i);
        continue;
      }

      if (ch === '\n') {
        tokens.push({ kind: 'newline' });
        i += 1;
        continue;
      }

      if (ch === ' ' || ch === '\t' || ch === '\r') {
        i += 1;
        continue;
      }

      if (ch === '"') {
        const { value, next } = readTypstString(src, i);
        tokens.push({ kind: 'string', value });
        i = next;
        continue;
      }

      if (ch === '`') {
        i = skipTypstRaw(src, i);
        continue;
      }

      if (ch === '[') {
        tokens.push({ kind: 'punct', value: '[' });
        i = scanMarkup(i + 1, true);
        tokens.push({ kind: 'punct', value: ']' });
        continue;
      }

      if (ch === '(') {
        parenDepth += 1;
        tokens.push({ kind: 'punct', value: '(' });
        i += 1;
        continue;
      }

      if (ch === ')') {
        parenDepth -= 1;
        tokens.push({ kind: 'punct', value: ')' });
        i += 1;
        continue;
      }

      if (ch === '{') {
        braceDepth += 1;
        tokens.push({ kind: 'punct', value: '{' });
        i += 1;
        continue;
      }

      if (ch === '}') {
        braceDepth -= 1;
        tokens.push({ kind: 'punct', value: '}' });
        i += 1;
        continue;
      }

      if (isTypstIdentStart(ch)) {
        const identStart = i;
        while (i < src.length && isTypstIdentPart(src[i])) {
          i += 1;
        }
        tokens.push({ kind: 'ident', value: src.slice(identStart, i) });
        continue;
      }

      tokens.push({ kind: 'punct', value: ch });
      i += 1;
    }

    return i;
  };

  const peekNextNonSpace = (from: number): { char: string | undefined; index: number } => {
    let j = from;
    while (j < src.length) {
      if (src[j] === ' ' || src[j] === '\t' || src[j] === '\r' || src[j] === '\n') {
        j += 1;
        continue;
      }
      if (src[j] === '/' && src[j + 1] === '/') {
        const nl = src.indexOf('\n', j + 2);
        j = nl === -1 ? src.length : nl + 1;
        continue;
      }
      if (src[j] === '/' && src[j + 1] === '*') {
        j = skipTypstBlockComment(src, j);
        continue;
      }
      return { char: src[j], index: j };
    }
    return { char: undefined, index: j };
  };

  const scanHashCodeEntry = (start: number, stopOnCloseBracket: boolean): number => {
    if (start >= src.length) {
      return start;
    }

    const first = src[start];

    if (first === '{' || first === '(') {
      const tokens: TypstCodeToken[] = [];
      let i = scanBalancedCode(start + 1, first === '{' ? '}' : ')', tokens);
      // Capture trailing calls/indexing on `#(expr)(...)` or `#(expr).foo`.
      while (i < src.length && (src[i] === '(' || src[i] === '[' || src[i] === '.')) {
        if (src[i] === '(') {
          tokens.push({ kind: 'punct', value: '(' });
          i = scanBalancedCode(i + 1, ')', tokens);
        } else if (src[i] === '[') {
          tokens.push({ kind: 'punct', value: '[' });
          i = scanMarkup(i + 1, true);
          tokens.push({ kind: 'punct', value: ']' });
        } else {
          tokens.push({ kind: 'punct', value: '.' });
          i += 1;
          const idStart = i;
          while (i < src.length && isTypstIdentPart(src[i])) {
            i += 1;
          }
          if (i > idStart) {
            tokens.push({ kind: 'ident', value: src.slice(idStart, i) });
          }
        }
      }
      streams.push(tokens);
      return i;
    }

    if (!isTypstIdentStart(first)) {
      return start;
    }

    const tokens: TypstCodeToken[] = [];
    let i = start;
    const kwStart = i;
    while (i < src.length && isTypstIdentPart(src[i])) {
      i += 1;
    }
    const firstIdent = src.slice(kwStart, i);
    tokens.push({ kind: 'ident', value: firstIdent });

    const isStatement = TYPST_STATEMENT_KEYWORDS.has(firstIdent);
    let parenDepth = 0;
    let braceDepth = 0;

    if (!isStatement) {
      // Inline `#ident.prop(args)[body]` expression in markup mode.
      while (i < src.length) {
        if (src[i] === '.') {
          tokens.push({ kind: 'punct', value: '.' });
          i += 1;
          const idStart = i;
          while (i < src.length && isTypstIdentPart(src[i])) {
            i += 1;
          }
          if (i > idStart) {
            tokens.push({ kind: 'ident', value: src.slice(idStart, i) });
          }
        } else if (src[i] === '(') {
          tokens.push({ kind: 'punct', value: '(' });
          i = scanBalancedCode(i + 1, ')', tokens);
        } else if (src[i] === '[') {
          tokens.push({ kind: 'punct', value: '[' });
          i = scanMarkup(i + 1, true);
          tokens.push({ kind: 'punct', value: ']' });
        } else {
          break;
        }
      }
      streams.push(tokens);
      return i;
    }

    // Statement mode (`#let`, `#include`, `#import`, `#show`, `#set`, `#if`, `#for`, `#while`, `#context`, etc.).
    let hasSeenLetEquals = false;
    let controlFlowNeedsBody =
      firstIdent === 'if' || firstIdent === 'for' || firstIdent === 'while' || firstIdent === 'context';
    const CONTINUATION_KEYWORDS = new Set(['and', 'or', 'not', 'in', 'as', 'else', 'let', 'context', 'return']);
    const CONTINUATION_TRAILING_PUNCTS = new Set(['=', '>', '+', '-', '*', '/', ',', ':']);

    while (i < src.length) {
      const ch = src[i];

      if (ch === '/' && src[i + 1] === '/') {
        const nl = src.indexOf('\n', i + 2);
        i = nl === -1 ? src.length : nl;
        continue;
      }

      if (ch === '/' && src[i + 1] === '*') {
        i = skipTypstBlockComment(src, i);
        continue;
      }

      if (ch === ';' && parenDepth === 0 && braceDepth === 0) {
        i += 1;
        break;
      }

      if (ch === ']' && stopOnCloseBracket && parenDepth === 0 && braceDepth === 0) {
        break;
      }

      if (ch === '\n' && parenDepth === 0 && braceDepth === 0) {
        const { char: nextChar, index: nextIdx } = peekNextNonSpace(i + 1);
        const lastTok = tokens[tokens.length - 1];
        const nextIsElse = src.slice(nextIdx, nextIdx + 4) === 'else' && !isTypstIdentPart(src[nextIdx + 4]);
        const continuesLetAssignment = firstIdent === 'let' && !hasSeenLetEquals && nextChar === '=';
        const continuesAfterControlFlow = controlFlowNeedsBody && nextChar !== undefined;
        const continuesExpression =
          continuesLetAssignment ||
          continuesAfterControlFlow ||
          nextIsElse ||
          nextChar === '.' ||
          (lastTok?.kind === 'punct' && CONTINUATION_TRAILING_PUNCTS.has(lastTok.value)) ||
          (lastTok?.kind === 'ident' && CONTINUATION_KEYWORDS.has(lastTok.value));

        if (!continuesExpression) {
          i += 1;
          break;
        }
        tokens.push({ kind: 'newline' });
        i += 1;
        continue;
      }

      if (ch === ' ' || ch === '\t' || ch === '\r') {
        i += 1;
        continue;
      }

      if (ch === '"') {
        const { value, next } = readTypstString(src, i);
        tokens.push({ kind: 'string', value });
        i = next;
        continue;
      }

      if (ch === '`') {
        i = skipTypstRaw(src, i);
        continue;
      }

      if (ch === '[') {
        tokens.push({ kind: 'punct', value: '[' });
        i = scanMarkup(i + 1, true);
        tokens.push({ kind: 'punct', value: ']' });
        if (controlFlowNeedsBody) {
          controlFlowNeedsBody = false;
        }
        continue;
      }

      if (ch === '(') {
        parenDepth += 1;
        tokens.push({ kind: 'punct', value: '(' });
        i += 1;
        continue;
      }

      if (ch === ')') {
        if (parenDepth === 0) {
          break;
        }
        parenDepth -= 1;
        tokens.push({ kind: 'punct', value: ')' });
        i += 1;
        continue;
      }

      if (ch === '{') {
        if (parenDepth === 0 && braceDepth === 0) {
          tokens.push({ kind: 'punct', value: '{' });
          i = scanBalancedCode(i + 1, '}', tokens);
          if (controlFlowNeedsBody) {
            controlFlowNeedsBody = false;
          }
          continue;
        }
        braceDepth += 1;
        tokens.push({ kind: 'punct', value: '{' });
        i += 1;
        continue;
      }

      if (ch === '}') {
        if (braceDepth === 0) {
          break;
        }
        braceDepth -= 1;
        tokens.push({ kind: 'punct', value: '}' });
        i += 1;
        continue;
      }

      if (isTypstIdentStart(ch)) {
        const idStart = i;
        while (i < src.length && isTypstIdentPart(src[i])) {
          i += 1;
        }
        const identVal = src.slice(idStart, i);
        tokens.push({ kind: 'ident', value: identVal });
        if (identVal === 'else') {
          controlFlowNeedsBody = true;
        }
        continue;
      }

      if (ch === '=' && parenDepth === 0 && braceDepth === 0) {
        hasSeenLetEquals = true;
      }

      tokens.push({ kind: 'punct', value: ch });
      i += 1;
    }

    streams.push(tokens);
    return i;
  };

  scanMarkup(0, false);

  return streams;
};

const isStatementTerminatorToken = (token: TypstCodeToken | undefined): boolean => {
  if (!token || token.kind === 'newline') {
    return true;
  }

  return (
    token.kind === 'punct' && (token.value === ';' || token.value === '}' || token.value === ')' || token.value === ']')
  );
};

const hasDisallowedTypstCode = (source: string): boolean => {
  const streams = extractTypstCodeTokenStreams(source);

  for (const tokens of streams) {
    for (let idx = 0; idx < tokens.length; idx += 1) {
      const tok = tokens[idx];

      if (tok.kind === 'string' && TYPST_DISALLOWED_PATH_PATTERN.test(tok.value)) {
        return true;
      }

      if (tok.kind === 'ident' && TYPST_FORBIDDEN_CODE_IDENTS.has(tok.value)) {
        return true;
      }

      if (tok.kind === 'ident' && (tok.value === 'include' || tok.value === 'import')) {
        let argIdx = idx + 1;
        while (tokens[argIdx]?.kind === 'newline') {
          argIdx += 1;
        }

        let wrappedInParens = false;
        const openParenTok = tokens[argIdx];
        if (openParenTok?.kind === 'punct' && openParenTok.value === '(') {
          wrappedInParens = true;
          argIdx += 1;
          while (tokens[argIdx]?.kind === 'newline') {
            argIdx += 1;
          }
        }

        const pathTok = tokens[argIdx];
        if (
          !pathTok ||
          pathTok.kind !== 'string' ||
          !pathTok.value.trim().toLowerCase().endsWith('.typ') ||
          TYPST_DISALLOWED_PATH_PATTERN.test(pathTok.value)
        ) {
          return true;
        }

        let afterIdx = argIdx + 1;
        if (wrappedInParens) {
          while (tokens[afterIdx]?.kind === 'newline') {
            afterIdx += 1;
          }
          const closeParenTok = tokens[afterIdx];
          if (!(closeParenTok?.kind === 'punct' && closeParenTok.value === ')')) {
            return true;
          }
          afterIdx += 1;
        }

        const nextTok = tokens[afterIdx];

        if (tok.value === 'include') {
          if (!isStatementTerminatorToken(nextTok)) {
            return true;
          }
        } else {
          const isValidImportContinuation =
            isStatementTerminatorToken(nextTok) ||
            (nextTok?.kind === 'punct' && nextTok.value === ':') ||
            (nextTok?.kind === 'ident' && nextTok.value === 'as');

          if (!isValidImportContinuation) {
            return true;
          }
        }
      }
    }
  }

  return false;
};

export type TypstCompileExecutor = (options: {
  binaryPath: string;
  inputPath: string;
  outputPath: string;
  rootDir: string;
  timeoutMs: number;
  maxOutputBytes: number;
  maxPages: number;
}) => Promise<Buffer>;

export type CompileTypstToPdfOptions = {
  source: string;
  assets?: Array<{
    filename: string;
    content: Buffer | string;
  }>;
  maxBytes?: number;
  maxOutputBytes?: number;
  maxPages?: number;
  timeoutMs?: number;
  enabledOverride?: boolean;
  executor?: TypstCompileExecutor;
};

const defaultTypstExecutor: TypstCompileExecutor = async ({
  binaryPath,
  inputPath,
  outputPath,
  rootDir,
  timeoutMs,
  maxOutputBytes,
  maxPages,
}) => {
  // Isolate environment, disable system fonts & package registries, cap serialized pages, and force SIGKILL on timeout.
  await execFileAsync(
    binaryPath,
    [
      'compile',
      '--root',
      rootDir,
      '--ignore-system-fonts',
      '--package-path',
      '/dev/null',
      '--package-cache-path',
      '/dev/null',
      '--pages',
      `1-${maxPages + 1}`,
      inputPath,
      outputPath,
    ],
    {
      timeout: timeoutMs,
      killSignal: 'SIGKILL',
      maxBuffer: 4 * 1024 * 1024,
      env: {
        PATH: process.env.PATH ?? '/usr/local/bin:/usr/bin:/bin',
        HOME: rootDir,
        XDG_CACHE_HOME: rootDir,
        XDG_DATA_HOME: rootDir,
        HTTP_PROXY: 'http://127.0.0.1:0',
        HTTPS_PROXY: 'http://127.0.0.1:0',
        http_proxy: 'http://127.0.0.1:0',
        https_proxy: 'http://127.0.0.1:0',
        NO_PROXY: '',
      } as unknown as NodeJS.ProcessEnv,
    },
  );

  const fileStat = await stat(outputPath);

  if (fileStat.size > maxOutputBytes) {
    throw new AppError('CONVERSION_OUTPUT_TOO_LARGE', {
      message: `Typst output PDF (${fileStat.size} bytes) exceeds limit (${maxOutputBytes} bytes)`,
      userMessage: 'Compiled PDF exceeds the maximum allowed size.',
      statusCode: 422,
    });
  }

  return readFile(outputPath);
};

/**
 * Optional deterministic Typst-to-PDF compiler adapter gated behind
 * `NEXT_PRIVATE_TYPST_ENABLED="true"`. Executes in an isolated per-request
 * `--root` temporary directory with strict payload size, timeout, and page limits.
 */
export const compileTypstToPdf = async ({
  source,
  assets = [],
  maxBytes = DOCUMENT_CONVERSION_MAX_BYTES(),
  maxOutputBytes = DEFAULT_MAX_OUTPUT_PDF_BYTES,
  maxPages = DOCUMENT_CONVERSION_MAX_PAGES(),
  timeoutMs = DOCUMENT_CONVERSION_TIMEOUT_MS(),
  enabledOverride,
  executor = defaultTypstExecutor,
}: CompileTypstToPdfOptions): Promise<Buffer> => {
  const isEnabled = enabledOverride ?? IS_TYPST_CONVERSION_ENABLED();

  if (!isEnabled) {
    throw new AppError('TYPST_NOT_ENABLED', {
      message: 'Typst PDF compiler adapter is disabled (set NEXT_PRIVATE_TYPST_ENABLED=true to enable)',
      userMessage: 'Typst template compilation is not enabled on this instance.',
      statusCode: 403,
    });
  }

  const sourceBuffer = Buffer.from(source, 'utf-8');
  let totalBytes = sourceBuffer.byteLength;
  const typstSourcesToScan: string[] = [source];

  if (assets.length > MAX_TYPST_ASSETS) {
    throw new AppError('CONVERSION_INVALID_ASSET', {
      message: `Too many Typst assets (${assets.length} > ${MAX_TYPST_ASSETS})`,
      userMessage: 'Too many embedded assets in template compilation payload.',
      statusCode: 422,
    });
  }

  for (const asset of assets) {
    const lowerName = asset.filename.toLowerCase();
    const ext = path.extname(lowerName);

    if (
      !SAFE_ASSET_NAME.test(asset.filename) ||
      asset.filename === '.' ||
      asset.filename === '..' ||
      RESERVED_ASSET_NAMES.has(lowerName) ||
      !ALLOWED_TYPST_ASSET_EXTENSIONS.has(ext)
    ) {
      throw new AppError('CONVERSION_INVALID_ASSET', {
        message: `Invalid or disallowed Typst asset filename: ${asset.filename}`,
        userMessage: 'Invalid template asset filename.',
        statusCode: 422,
      });
    }

    const buf = typeof asset.content === 'string' ? Buffer.from(asset.content, 'utf-8') : asset.content;

    if (isWasmBinary(buf)) {
      throw new AppError('CONVERSION_SSRF_BLOCKED', {
        message: `Disallowed WebAssembly binary asset in Typst payload: ${asset.filename}`,
        userMessage: 'WebAssembly plugins are not permitted in template compilation.',
        statusCode: 422,
      });
    }

    totalBytes += buf.byteLength;

    if (RASTER_ASSET_EXT.test(lowerName)) {
      if (typeof asset.content === 'string' || !hasValidTypstRasterMagicBytes(lowerName, buf)) {
        throw new AppError('CONVERSION_INVALID_ASSET', {
          message: `Invalid raster image magic bytes for Typst asset: ${asset.filename}`,
          userMessage: 'Invalid image asset in template compilation payload.',
          statusCode: 422,
        });
      }
    } else {
      typstSourcesToScan.push(buf.toString('utf-8'));
    }
  }

  assertConversionPayloadSize(totalBytes, maxBytes);

  for (const candidateSource of typstSourcesToScan) {
    if (hasDisallowedTypstCode(candidateSource)) {
      throw new AppError('CONVERSION_SSRF_BLOCKED', {
        message: 'Typst source contains disallowed filesystem path traversal or external package import',
        userMessage: 'Template references a disallowed file path or external package.',
        statusCode: 422,
      });
    }
  }

  const workDir = await mkdtemp(path.join(os.tmpdir(), 'documenso-typst-'));

  try {
    const inputPath = path.join(workDir, 'main.typ');
    const outputPath = path.join(workDir, 'output.pdf');

    await writeFile(inputPath, sourceBuffer);

    for (const asset of assets) {
      const assetPath = path.join(workDir, asset.filename);
      const buf = typeof asset.content === 'string' ? Buffer.from(asset.content, 'utf-8') : asset.content;
      await writeFile(assetPath, buf);
    }

    const pdfBuffer = await executor({
      binaryPath: TYPST_BINARY_PATH(),
      inputPath,
      outputPath,
      rootDir: workDir,
      timeoutMs,
      maxOutputBytes,
      maxPages,
    });

    if (pdfBuffer.byteLength > maxOutputBytes) {
      throw new AppError('CONVERSION_OUTPUT_TOO_LARGE', {
        message: `Typst output PDF (${pdfBuffer.byteLength} bytes) exceeds limit (${maxOutputBytes} bytes)`,
        userMessage: 'Compiled PDF exceeds the maximum allowed size.',
        statusCode: 422,
      });
    }

    await assertValidConvertedPdf(pdfBuffer, maxPages);

    return pdfBuffer;
  } catch (err) {
    if (err instanceof AppError) {
      throw err;
    }

    const isKilled = err instanceof Error && 'killed' in err && Boolean((err as { killed?: unknown }).killed);
    const isTimeout =
      isKilled || (err instanceof Error && (err.name === 'AbortError' || /timed?\s*out/i.test(err.message)));

    if (isTimeout) {
      throw new AppError('CONVERSION_TIMEOUT', {
        message: `Typst compilation timed out after ${timeoutMs}ms`,
        userMessage: 'Document compilation timed out.',
        statusCode: 504,
      });
    }

    throw new AppError('CONVERSION_FAILED', {
      message: `Typst compilation failed: ${err instanceof Error ? err.message : String(err)}`,
      userMessage: 'Template compilation failed.',
      statusCode: 422,
    });
  } finally {
    await rm(workDir, {
      recursive: true,
      force: true,
    });
  }
};
