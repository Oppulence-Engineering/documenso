import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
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

// Reject Typst source directives that attempt to escape the sandboxed --root directory.
const TYPST_TRAVERSAL_PATTERN =
  /#(?:read|include|import|image|csv|json|toml|yaml|xml|bytes)\s*\([^)]*(?:\.\.|\/etc\/|\/proc\/|\/sys\/|file:\/\/)/i;

export type TypstCompileExecutor = (options: {
  binaryPath: string;
  inputPath: string;
  outputPath: string;
  rootDir: string;
  timeoutMs: number;
}) => Promise<Buffer>;

export type CompileTypstToPdfOptions = {
  source: string;
  assets?: Array<{
    filename: string;
    content: Buffer | string;
  }>;
  maxBytes?: number;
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
}) => {
  await execFileAsync(binaryPath, ['compile', '--root', rootDir, inputPath, outputPath], {
    timeout: timeoutMs,
    maxBuffer: 4 * 1024 * 1024,
  });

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

  for (const asset of assets) {
    if (!SAFE_ASSET_NAME.test(asset.filename) || asset.filename === '.' || asset.filename === '..') {
      throw new AppError('CONVERSION_INVALID_ASSET', {
        message: `Invalid Typst asset filename: ${asset.filename}`,
        userMessage: 'Invalid template asset filename.',
        statusCode: 422,
      });
    }

    const buf = typeof asset.content === 'string' ? Buffer.from(asset.content, 'utf-8') : asset.content;
    totalBytes += buf.byteLength;
  }

  assertConversionPayloadSize(totalBytes, maxBytes);

  if (TYPST_TRAVERSAL_PATTERN.test(source)) {
    throw new AppError('CONVERSION_SSRF_BLOCKED', {
      message: 'Typst source contains disallowed filesystem path traversal reference',
      userMessage: 'Template references a disallowed file path.',
      statusCode: 422,
    });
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
    });

    await assertValidConvertedPdf(pdfBuffer, maxPages);

    return pdfBuffer;
  } catch (err) {
    if (err instanceof AppError) {
      throw err;
    }

    const isTimeout =
      err instanceof Error && ('killed' in err || err.name === 'AbortError' || /timed?\s*out/i.test(err.message));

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
