import { env } from '../../../utils/env';
import type { JobRunIO } from './job';

type LogLevel = keyof JobRunIO['logger'];

// Job names, identifiers, exception messages and handler arguments can carry request data.
export const logJob = (level: LogLevel, event: string, ...details: unknown[]) => {
  if (env('NEXT_PRIVATE_REDACT_REQUEST_LOGS') === 'true') {
    console[level](event);
    return;
  }

  console[level](...details);
};

export const createJobLogger = (jobId: string): JobRunIO['logger'] => {
  const method =
    (level: LogLevel) =>
    (...args: unknown[]) =>
      logJob(level, `[JOBS]: Handler ${level}`, `[${jobId}]`, ...args);

  return {
    debug: method('debug'),
    error: method('error'),
    info: method('info'),
    log: method('log'),
    warn: method('warn'),
  };
};
