import { AppError } from '@documenso/lib/errors/app-error';
import type { Logger } from 'pino';

import {
  DOCUMENT_CONVERSION_MIME_TYPE_DOCX,
  IS_DOCUMENT_CONVERSION_ENABLED,
} from '../../constants/document-conversion';
import { isCircuitOpen, recordFailure, recordSuccess } from './circuit-breaker';
import { convertDocxToPdfViaGotenberg } from './gotenberg';

type ConvertDocxToPdfOptions = {
  buffer: Buffer;
  filename: string;
};

const NOT_CONFIGURED_USER_MESSAGE = "Document conversion isn't enabled on this instance. Please upload a PDF.";

const UNAVAILABLE_USER_MESSAGE =
  'Document conversion is temporarily unavailable. Please try again shortly or upload a PDF.';

/**
 * Converts a DOCX buffer to a PDF buffer via the configured Gotenberg
 * conversion service. Guards on feature-enabled and circuit-open state,
 * and emits a structured log line for each attempt.
 */
export const convertDocxToPdf = async (
  { buffer, filename }: ConvertDocxToPdfOptions,
  logger?: Logger,
): Promise<Buffer> => {
  if (!IS_DOCUMENT_CONVERSION_ENABLED()) {
    throw new AppError('CONVERSION_SERVICE_UNAVAILABLE', {
      message: 'Conversion service not configured',
      userMessage: NOT_CONFIGURED_USER_MESSAGE,
      statusCode: 503,
    });
  }

  if (isCircuitOpen()) {
    throw new AppError('CONVERSION_SERVICE_UNAVAILABLE', {
      message: 'Conversion circuit is open; failing fast',
      userMessage: UNAVAILABLE_USER_MESSAGE,
      statusCode: 503,
    });
  }

  const startedAt = Date.now();

  try {
    const outputBuffer = await convertDocxToPdfViaGotenberg({ buffer, filename });

    recordSuccess();

    logger?.info({
      event: 'document_conversion_attempt',
      sourceMimeType: DOCUMENT_CONVERSION_MIME_TYPE_DOCX,
      durationMs: Date.now() - startedAt,
      inputBytes: buffer.byteLength,
      outputBytes: outputBuffer.byteLength,
    });

    return outputBuffer;
  } catch (err) {
    if (!(err instanceof AppError) || (err.statusCode ?? 500) >= 500) {
      recordFailure();
    }

    const errCode = err instanceof AppError ? err.code : 'UNKNOWN';

    const logData = {
      event: 'document_conversion_attempt',
      sourceMimeType: DOCUMENT_CONVERSION_MIME_TYPE_DOCX,
      durationMs: Date.now() - startedAt,
      inputBytes: buffer.byteLength,
      failed: true,
      errorCode: errCode,
    };

    if (errCode === 'CONVERSION_FAILED') {
      logger?.error(logData);
    } else {
      logger?.info(logData);
    }

    throw err;
  }
};
