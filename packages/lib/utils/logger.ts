import { pino, type TransportTargetOptions } from 'pino';

import type { BaseApiLog } from '../types/api-logs';
import { extractRequestMetadata } from '../universal/extract-request-metadata';
import { env } from './env';

const transports: TransportTargetOptions[] = [];

if (env('NODE_ENV') !== 'production' && !env('INTERNAL_FORCE_JSON_LOGGER')) {
  transports.push({
    target: 'pino-pretty',
    level: 'info',
  });
}

const loggingFilePath = env('NEXT_PRIVATE_LOGGER_FILE_PATH');

if (loggingFilePath) {
  transports.push({
    target: 'pino/file',
    level: 'info',
    options: {
      destination: loggingFilePath,
      mkdir: true,
    },
  });
}

const safeLogFields = new Set([
  'requestId',
  'nonBatchedRequestId',
  'event',
  'userId',
  'teamId',
  'apiTokenId',
  'documentId',
  'webhookId',
  'eventId',
  'status',
  'statusCode',
  'durationMs',
  'method',
  'auth',
  'source',
  'position',
  'trpcMiddleware',
]);

const restrictLog = (record: Record<string, unknown>) =>
  Object.fromEntries(
    Object.entries(record).filter(
      ([key, value]) => safeLogFields.has(key) && (typeof value === 'number' || typeof value === 'string'),
    ),
  );

export const logger = pino({
  ...(env('NEXT_PRIVATE_REDACT_REQUEST_LOGS') === 'true'
    ? {
        formatters: {
          log: restrictLog,
        },
        // Child bindings skip the object formatter. Pino also copies err.message into msg.
        redact: ['path', 'requestPath', 'userAgent', 'ipAddress', 'url', 'msg', 'token', 'authorization', 'appError'],
      }
    : {}),
  level: 'info',
  transport:
    transports.length > 0
      ? {
          targets: transports,
        }
      : undefined,
});

export const logDocumentAccess = ({
  request,
  documentId,
  userId,
}: {
  request: Request;
  documentId: number;
  userId: number;
}) => {
  const metadata = extractRequestMetadata(request);

  const data: BaseApiLog = {
    ipAddress: metadata.ipAddress,
    userAgent: metadata.userAgent,
    path: new URL(request.url).pathname,
    auth: 'session',
    source: 'app',
    userId,
  };

  logger.info({
    ...data,
    input: {
      documentId,
    },
  });
};
