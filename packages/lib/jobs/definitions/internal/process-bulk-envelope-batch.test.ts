import { EnvelopeBatchItemStatus, EnvelopeBatchStatus } from '@prisma/client';
import { describe, expect, it } from 'vitest';

import {
  computeEnvelopeBatchSummary,
  DEFAULT_ORG_BATCH_CONCURRENCY,
  MAX_ORG_BATCH_CONCURRENCY,
  partitionBatchItemsByIdempotency,
  resolveOrgBatchConcurrency,
  runWithBoundedConcurrency,
} from './process-bulk-envelope-batch.helpers';

describe('bulk envelope batch orchestration helpers (F104b / #40)', () => {
  it('deduplicates overlapping itemIdempotencyKey within batch and against persisted keys', () => {
    const existing = new Set(['idem_existing_1']);
    const items = [
      { itemIndex: 0, itemIdempotencyKey: 'idem_existing_1' },
      { itemIndex: 1, itemIdempotencyKey: 'idem_new_1' },
      { itemIndex: 2, itemIdempotencyKey: 'idem_new_1' },
      { itemIndex: 3, itemIdempotencyKey: null },
      { itemIndex: 4, itemIdempotencyKey: 'idem_new_2' },
    ];

    const { uniqueNewItems, skippedDuplicateKeys } = partitionBatchItemsByIdempotency(items, existing);

    expect(uniqueNewItems.map((item) => item.itemIndex)).toEqual([1, 3, 4]);
    expect(skippedDuplicateKeys).toEqual(['idem_existing_1', 'idem_new_1']);
  });

  it('enforces bounded worker concurrency and isolates per-item failures without failing valid siblings', async () => {
    let active = 0;
    let peakActive = 0;

    const items = Array.from({ length: 12 }, (_, idx) => ({
      index: idx,
      shouldFail: idx === 4,
    }));

    const results = await runWithBoundedConcurrency(items, 3, async (item) => {
      active += 1;
      peakActive = Math.max(peakActive, active);

      await new Promise((resolve) => setTimeout(resolve, 5));

      active -= 1;

      if (item.shouldFail) {
        throw new Error('Malformed email address');
      }

      return `envelope_${item.index}`;
    });

    expect(peakActive).toBeLessThanOrEqual(3);
    expect(results).toHaveLength(12);
    expect(results.filter((r) => r.ok)).toHaveLength(11);
    expect(results[4].ok).toBe(false);
    if (!results[4].ok) {
      expect(results[4].error.message).toBe('Malformed email address');
    }
  });

  it('computes accurate batch status for COMPLETED, PARTIAL_FAILED, and FAILED runs', () => {
    expect(
      computeEnvelopeBatchSummary([
        { status: EnvelopeBatchItemStatus.SUCCEEDED },
        { status: EnvelopeBatchItemStatus.SUCCEEDED },
      ]),
    ).toEqual({ status: EnvelopeBatchStatus.COMPLETED, succeededItems: 2, failedItems: 0 });

    expect(
      computeEnvelopeBatchSummary([
        { status: EnvelopeBatchItemStatus.SUCCEEDED },
        { status: EnvelopeBatchItemStatus.FAILED },
      ]),
    ).toEqual({ status: EnvelopeBatchStatus.PARTIAL_FAILED, succeededItems: 1, failedItems: 1 });

    expect(computeEnvelopeBatchSummary([{ status: EnvelopeBatchItemStatus.FAILED }])).toEqual({
      status: EnvelopeBatchStatus.FAILED,
      succeededItems: 0,
      failedItems: 1,
    });

    expect(
      computeEnvelopeBatchSummary([
        { status: EnvelopeBatchItemStatus.SUCCEEDED },
        { status: EnvelopeBatchItemStatus.PROCESSING },
      ]),
    ).toEqual({
      status: EnvelopeBatchStatus.PROCESSING,
      succeededItems: 1,
      failedItems: 0,
    });

    expect(computeEnvelopeBatchSummary([{ status: EnvelopeBatchItemStatus.PENDING }])).toEqual({
      status: EnvelopeBatchStatus.PROCESSING,
      succeededItems: 0,
      failedItems: 0,
    });
  });

  it('clamps per-org concurrency within safe bounds', () => {
    expect(resolveOrgBatchConcurrency(undefined)).toBe(DEFAULT_ORG_BATCH_CONCURRENCY);
    expect(resolveOrgBatchConcurrency('999')).toBe(MAX_ORG_BATCH_CONCURRENCY);
    expect(resolveOrgBatchConcurrency('0')).toBe(DEFAULT_ORG_BATCH_CONCURRENCY);
    expect(resolveOrgBatchConcurrency('4')).toBe(4);
  });
});
