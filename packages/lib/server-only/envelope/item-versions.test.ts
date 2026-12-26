import { RevisionCommentStatus } from '@prisma/client';
import { describe, expect, it } from 'vitest';

import { computeSha256Hex, computeVersionDiffSummary } from './item-versions';

describe('envelope item redline versions & comment resolution', () => {
  it('computes SHA-256 diff, page delta, and resolved/rejected/open comments between versions', () => {
    const diff = computeVersionDiffSummary({
      fromVersion: {
        envelopeItemId: 'item_1',
        versionNumber: 1,
        sha256: computeSha256Hex('pdf-v1'),
        pageCount: 4,
      },
      toVersion: {
        envelopeItemId: 'item_1',
        versionNumber: 3,
        sha256: computeSha256Hex('pdf-v3'),
        pageCount: 6,
      },
      comments: [
        {
          id: 'c_resolved_v2',
          envelopeItemId: 'item_1',
          status: RevisionCommentStatus.RESOLVED,
          resolvedInVersion: 2,
        },
        {
          id: 'c_resolved_v3_global',
          envelopeItemId: null,
          status: RevisionCommentStatus.RESOLVED,
          resolvedInVersion: 3,
        },
        {
          id: 'c_rejected_v3',
          envelopeItemId: 'item_1',
          status: RevisionCommentStatus.REJECTED,
          resolvedInVersion: 3,
        },
        {
          id: 'c_open',
          envelopeItemId: 'item_1',
          status: RevisionCommentStatus.OPEN,
          resolvedInVersion: null,
        },
        {
          id: 'c_other_item',
          envelopeItemId: 'item_2',
          status: RevisionCommentStatus.RESOLVED,
          resolvedInVersion: 2,
        },
        {
          id: 'c_resolved_before_range',
          envelopeItemId: 'item_1',
          status: RevisionCommentStatus.RESOLVED,
          resolvedInVersion: 1,
        },
      ],
    });

    expect(diff.sha256Changed).toBe(true);
    expect(diff.pageCountDelta).toBe(2);
    expect(diff.resolvedCommentIds).toEqual(['c_resolved_v2', 'c_resolved_v3_global']);
    expect(diff.rejectedCommentIds).toEqual(['c_rejected_v3']);
    expect(diff.openCommentCount).toBe(1);
  });

  it('reports unchanged hash when comparing identical snapshots', () => {
    const hash = computeSha256Hex('same-bytes');

    const diff = computeVersionDiffSummary({
      fromVersion: {
        envelopeItemId: 'item_1',
        versionNumber: 2,
        sha256: hash,
        pageCount: 3,
      },
      toVersion: {
        envelopeItemId: 'item_1',
        versionNumber: 2,
        sha256: hash,
        pageCount: 3,
      },
      comments: [
        {
          id: 'c_v2',
          envelopeItemId: 'item_1',
          status: RevisionCommentStatus.RESOLVED,
          resolvedInVersion: 2,
        },
      ],
    });

    expect(diff.sha256Changed).toBe(false);
    expect(diff.pageCountDelta).toBe(0);
    expect(diff.resolvedCommentIds).toEqual(['c_v2']);
  });
});
