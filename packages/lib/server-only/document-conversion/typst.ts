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

// Reject Typst directives that attempt filesystem traversal, dynamic eval/wasm plugins (including aliases/std.*), or external packages.
// Typst identifiers are lowercase and case-sensitive; scoping to code/directive syntax avoids false positives on prose/headings.
const TYPST_DISALLOWED_PATTERNS = [
  /(?:#|\b)(?:read|include|import|image|csv|json|toml|yaml|xml|bytes)\s*\([^)]*(?:\.\.|\/etc\/|\/proc\/|\/sys\/|file:\/\/|@preview\/|@local\/)/i,
  /(?:#|[;{]\s*)(?:include|import)\s+["'][^"']*(?:\.\.|\/etc\/|\/proc\/|\/sys\/|file:\/\/|@preview\/|@local\/)/,
  /["']@(?:preview|local)\/[^"']+["']/,
  /#\s*(?:eval|plugin)\b/,
  /\b(?:eval|plugin)\s*\(/,
  /(?:\.|::)\s*(?:eval|plugin)\b/,
  /#let\b[^;\n]*=\s*(?:eval|plugin)\b/,
  /(?:[(,[{;])\s*(?:eval|plugin)\b/,
  /\b(?:eval|plugin)\s*\.\s*[a-zA-Z_]/,
];

const hasNonTypIncludeOrImport = (source: string): boolean => {
  // In Typst, include/import execute after `#` in markup mode or after `{`/`;` inside code blocks.
  // Require a static quoted `.typ` filename literal to prevent dynamic `#include f` of raster polyglots.
  const directiveRegex = /(?:#|[;{]\s*)(?:include|import)\b(?:\s*\(\s*|\s+)([^\n;]+)/g;

  for (const match of source.matchAll(directiveRegex)) {
    const rest = match[1]?.trim() ?? '';
    const literalMatch = /^["']([^"']+)["']/.exec(rest);

    if (!literalMatch || !literalMatch[1].trim().toLowerCase().endsWith('.typ')) {
      return true;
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
      },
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
    if (
      TYPST_DISALLOWED_PATTERNS.some((pattern) => pattern.test(candidateSource)) ||
      hasNonTypIncludeOrImport(candidateSource)
    ) {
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
