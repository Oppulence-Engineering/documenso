import { AppError } from '@documenso/lib/errors/app-error';
import { env } from '@documenso/lib/utils/env';
import { z } from 'zod';

const limit = z.coerce.number().int().positive().optional();

export const envelopeLimits = () => ({
  files: limit.parse(env('NEXT_PRIVATE_ENVELOPE_MAX_FILES')),
  bytes: limit.parse(env('NEXT_PRIVATE_ENVELOPE_MAX_BYTES')),
  pages: limit.parse(env('NEXT_PRIVATE_ENVELOPE_MAX_PAGES')),
});

export const canSaveEmbeddedFilesTogether = (
  {
    additions,
    replacements,
    deletions,
    hasNewImages,
  }: { additions: number; replacements: number; deletions: number; hasNewImages?: boolean },
  limits = envelopeLimits(),
) => {
  if (!limits.files && !limits.bytes && !limits.pages) {
    return true;
  }

  // Additions commit as one batch. Each replacement and deletion commits independently.
  const uploadTransactions = replacements + (additions > 0 ? 1 : 0);
  return uploadTransactions === 0 || (uploadTransactions === 1 && deletions === 0 && !hasNewImages);
};

export const createEnvelopeBudget = (limits = envelopeLimits()) => {
  let count = 0;
  let inputs = 0;
  let outputs = 0;
  let pageCount = 0;

  const check = () => {
    if (
      (limits.files && count > limits.files) ||
      (limits.bytes && Math.max(inputs, outputs) > limits.bytes) ||
      (limits.pages && pageCount > limits.pages)
    ) {
      throw new AppError('ENVELOPE_ITEM_LIMIT_EXCEEDED', {
        message: 'Combined files, bytes or pages exceed the configured envelope limit',
        userMessage: 'Reduce the number, size or page count of your files.',
        statusCode: 422,
      });
    }
  };

  return {
    input: (bytes: number) => {
      count++;
      inputs += bytes;
      check();
    },
    output: (bytes: number, pages: number) => {
      outputs += bytes;
      pageCount += pages;
      check();
    },
  };
};
