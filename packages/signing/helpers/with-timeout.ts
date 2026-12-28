import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';

export const withTimeout = async <T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> => {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          reject(new AppError(AppErrorCode.UNKNOWN_ERROR, { message: `${label} timed out after ${timeoutMs}ms` }));
        }, timeoutMs);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
};
