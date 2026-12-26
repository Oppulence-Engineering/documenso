import { EnvelopeEngagementEventType } from '@prisma/client';
import { describe, expect, it } from 'vitest';

import {
  aggregateEnvelopeEngagement,
  hashEngagementSessionId,
  MAX_ENGAGEMENT_DWELL_MS,
  sanitizeDeviceCategory,
  shouldEmitActivityWebhook,
} from './engagement';

describe('envelope engagement telemetry', () => {
  it('aggregates per-page dwell, per-recipient counts, unique sessions, and bounded intent score', () => {
    const t1 = new Date('2026-12-26T10:00:00.000Z');
    const t2 = new Date('2026-12-26T10:01:00.000Z');
    const t3 = new Date('2026-12-26T10:03:00.000Z');
    const t4 = new Date('2026-12-26T10:05:00.000Z');

    const summary = aggregateEnvelopeEngagement([
      {
        recipientId: 10,
        eventType: EnvelopeEngagementEventType.OPENED,
        page: null,
        dwellMs: null,
        deviceCategory: 'desktop',
        sessionHash: 'sess_a',
        createdAt: t1,
      },
      {
        recipientId: 10,
        eventType: EnvelopeEngagementEventType.PAGE_VIEWED,
        page: 1,
        dwellMs: 45_000,
        deviceCategory: 'desktop',
        sessionHash: 'sess_a',
        createdAt: t2,
      },
      {
        recipientId: 10,
        eventType: EnvelopeEngagementEventType.PAGE_VIEWED,
        page: 3,
        dwellMs: 120_000,
        deviceCategory: 'desktop',
        sessionHash: 'sess_b',
        createdAt: t3,
      },
      {
        recipientId: 11,
        eventType: EnvelopeEngagementEventType.DOWNLOADED,
        page: null,
        dwellMs: null,
        deviceCategory: 'mobile',
        sessionHash: 'sess_c',
        createdAt: t4,
      },
    ]);

    expect(summary.totalEvents).toBe(4);
    expect(summary.totalOpens).toBe(1);
    expect(summary.uniqueSessions).toBe(3);
    expect(summary.totalDwellMs).toBe(165_000);
    expect(summary.totalDownloads).toBe(1);
    expect(summary.totalPrints).toBe(0);
    expect(summary.lastActivityAt).toBe(t4.toISOString());
    expect(summary.perPageMetrics).toEqual([
      {
        page: 1,
        viewCount: 1,
        totalDwellMs: 45_000,
        avgDwellMs: 45_000,
        uniqueSessions: 1,
      },
      {
        page: 3,
        viewCount: 1,
        totalDwellMs: 120_000,
        avgDwellMs: 120_000,
        uniqueSessions: 1,
      },
    ]);
    expect(summary.perRecipientMetrics).toHaveLength(2);
    expect(summary.intentScore).toBeGreaterThan(40);
    expect(summary.intentScore).toBeLessThanOrEqual(100);
  });

  it('caps adversarial dwell values and hashes session IDs per envelope', () => {
    const summary = aggregateEnvelopeEngagement([
      {
        recipientId: 1,
        eventType: EnvelopeEngagementEventType.PAGE_VIEWED,
        page: 2,
        dwellMs: Number.MAX_SAFE_INTEGER,
        deviceCategory: 'desktop',
        sessionHash: 's1',
        createdAt: new Date('2026-12-26T12:00:00.000Z'),
      },
    ]);

    expect(summary.totalDwellMs).toBe(MAX_ENGAGEMENT_DWELL_MS);
    expect(summary.intentScore).toBeLessThanOrEqual(100);

    const hashA = hashEngagementSessionId('env_1', 'raw-session-123');
    const hashB = hashEngagementSessionId('env_2', 'raw-session-123');

    expect(hashA).toHaveLength(16);
    expect(hashA).not.toBe(hashB);
    expect(sanitizeDeviceCategory('Mobile')).toBe('mobile');
    expect(sanitizeDeviceCategory('curl/8.0')).toBe('other');
  });

  it('throttles noisy sub-5s page view webhooks while always emitting high-intent events', () => {
    expect(
      shouldEmitActivityWebhook({
        eventType: EnvelopeEngagementEventType.PAGE_VIEWED,
        dwellMs: 1_200,
      }),
    ).toBe(false);
    expect(
      shouldEmitActivityWebhook({
        eventType: EnvelopeEngagementEventType.PAGE_VIEWED,
        dwellMs: 5_000,
      }),
    ).toBe(true);
    expect(
      shouldEmitActivityWebhook({
        eventType: EnvelopeEngagementEventType.OPENED,
        dwellMs: null,
      }),
    ).toBe(true);
    expect(
      shouldEmitActivityWebhook({
        eventType: EnvelopeEngagementEventType.DOWNLOADED,
        dwellMs: null,
      }),
    ).toBe(true);
  });
});
