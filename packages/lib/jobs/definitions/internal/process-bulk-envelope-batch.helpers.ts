import { EnvelopeBatchItemStatus, EnvelopeBatchStatus } from '@prisma/client';

export const ENVELOPE_BATCH_MAX_ITEMS = 250;
export const DEFAULT_ORG_BATCH_CONCURRENCY = 5;
export const MAX_ORG_BATCH_CONCURRENCY = 10;

export const resolveOrgBatchConcurrency = (raw?: string | number | null): number => {
  if (raw === undefined || raw === null || raw === '') {
    return DEFAULT_ORG_BATCH_CONCURRENCY;
  }

  const parsed = typeof raw === 'number' ? raw : Number(raw);

  if (!Number.isInteger(parsed) || parsed < 1) {
    return DEFAULT_ORG_BATCH_CONCURRENCY;
  }

  return Math.min(parsed, MAX_ORG_BATCH_CONCURRENCY);
};

export type BatchItemKeyable = {
  itemIndex: number;
  itemIdempotencyKey?: string | null;
};

/**
 * Deduplicates items sharing an `itemIdempotencyKey` within a single batch request
 * or against previously persisted keys for the same team.
 */
export const partitionBatchItemsByIdempotency = <T extends BatchItemKeyable>(
  items: readonly T[],
  existingKeys: ReadonlySet<string>,
): {
  uniqueNewItems: T[];
  skippedDuplicateKeys: string[];
} => {
  const seenInBatch = new Set<string>();
  const uniqueNewItems: T[] = [];
  const skippedDuplicateKeys: string[] = [];

  for (const item of items) {
    const key = item.itemIdempotencyKey?.trim();

    if (key) {
      if (existingKeys.has(key) || seenInBatch.has(key)) {
        skippedDuplicateKeys.push(key);
        continue;
      }

      seenInBatch.add(key);
    }

    uniqueNewItems.push(item);
  }

  return {
    uniqueNewItems,
    skippedDuplicateKeys,
  };
};

/**
 * Runs an async worker over `items` with strict bounded concurrency and full
 * per-item error isolation so one malformed item never fails valid siblings.
 */
export const runWithBoundedConcurrency = async <TItem, TResult>(
  items: readonly TItem[],
  concurrency: number,
  worker: (item: TItem) => Promise<TResult>,
): Promise<Array<{ ok: true; item: TItem; value: TResult } | { ok: false; item: TItem; error: Error }>> => {
  const effectiveConcurrency = Math.max(1, Math.min(concurrency, items.length || 1));
  const results = new Array<{ ok: true; item: TItem; value: TResult } | { ok: false; item: TItem; error: Error }>(
    items.length,
  );

  let nextIndex = 0;

  const workerLoop = async () => {
    while (true) {
      const current = nextIndex;
      nextIndex += 1;

      if (current >= items.length) {
        return;
      }

      const item = items[current];

      try {
        const value = await worker(item);
        results[current] = { ok: true, item, value };
      } catch (err) {
        results[current] = {
          ok: false,
          item,
          error: err instanceof Error ? err : new Error(String(err)),
        };
      }
    }
  };

  await Promise.all(Array.from({ length: effectiveConcurrency }, () => workerLoop()));

  return results;
};

export const computeEnvelopeBatchSummary = (
  items: ReadonlyArray<{ status: EnvelopeBatchItemStatus }>,
): {
  status: EnvelopeBatchStatus;
  succeededItems: number;
  failedItems: number;
} => {
  let succeededItems = 0;
  let failedItems = 0;
  let inFlightItems = 0;

  for (const item of items) {
    if (item.status === EnvelopeBatchItemStatus.SUCCEEDED) {
      succeededItems += 1;
    } else if (item.status === EnvelopeBatchItemStatus.FAILED) {
      failedItems += 1;
    } else {
      inFlightItems += 1;
    }
  }

  let status: EnvelopeBatchStatus;

  if (inFlightItems > 0) {
    status = EnvelopeBatchStatus.PROCESSING;
  } else if (failedItems === 0) {
    status = EnvelopeBatchStatus.COMPLETED;
  } else if (succeededItems === 0) {
    status = EnvelopeBatchStatus.FAILED;
  } else {
    status = EnvelopeBatchStatus.PARTIAL_FAILED;
  }

  return {
    status,
    succeededItems,
    failedItems,
  };
};
