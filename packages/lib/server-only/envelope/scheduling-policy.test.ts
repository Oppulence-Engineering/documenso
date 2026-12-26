import { DocumentStatus } from '@prisma/client';
import { describe, expect, it } from 'vitest';

import {
  assertEnvelopeNotExpired,
  assertValidScheduleWindow,
  computeNextReminderAt,
  isEnvelopeExpired,
  shouldDispatchScheduledEnvelope,
  shouldPauseReminderForOpenRevisions,
} from './scheduling-policy';

describe('envelope scheduling, expiration, and revision-aware reminders', () => {
  it('enforces hard envelope expiration fail-closed for non-completed envelopes', () => {
    const now = new Date('2026-12-26T12:00:00.000Z');

    expect(
      isEnvelopeExpired(
        {
          expiresAt: new Date('2026-12-26T11:59:59.000Z'),
          status: DocumentStatus.PENDING,
        },
        now,
      ),
    ).toBe(true);

    expect(() =>
      assertEnvelopeNotExpired(
        {
          id: 'env_1',
          expiresAt: new Date('2026-12-26T12:00:00.000Z'),
          status: DocumentStatus.PENDING,
        },
        now,
      ),
    ).toThrow(/expired/i);

    expect(
      isEnvelopeExpired(
        {
          expiresAt: new Date('2026-12-26T11:00:00.000Z'),
          status: DocumentStatus.COMPLETED,
        },
        now,
      ),
    ).toBe(false);
  });

  it('validates schedule window ordering and dispatch eligibility', () => {
    const t0 = new Date('2026-12-26T10:00:00.000Z');
    const t1 = new Date('2026-12-26T12:00:00.000Z');

    expect(() =>
      assertValidScheduleWindow({
        scheduledSendAt: t1,
        expiresAt: t0,
      }),
    ).toThrow(/strictly after/i);

    expect(
      shouldDispatchScheduledEnvelope(
        {
          status: DocumentStatus.DRAFT,
          scheduledSendAt: t0,
          expiresAt: new Date('2026-12-27T00:00:00.000Z'),
        },
        t1,
      ),
    ).toBe(true);

    expect(
      shouldDispatchScheduledEnvelope(
        {
          status: DocumentStatus.DRAFT,
          scheduledSendAt: t0,
          expiresAt: t0,
        },
        t1,
      ),
    ).toBe(false);
  });

  it('computes cumulative reminder ladder timestamps and pauses during open revisions', () => {
    const sentAt = new Date('2026-12-26T00:00:00.000Z');
    const schedule = {
      intervalsHours: [24, 48, 72],
      pauseOnOpenRevision: true,
    };

    expect(computeNextReminderAt({ sentAt, reminderCount: 0, schedule })?.toISOString()).toBe(
      '2026-12-27T00:00:00.000Z',
    );
    expect(computeNextReminderAt({ sentAt, reminderCount: 1, schedule })?.toISOString()).toBe(
      '2026-12-29T00:00:00.000Z',
    );
    // Subsequent reminders after a resend or open-revision unpause anchor to lastReminderSentAt
    // rather than computing a past timestamp relative to the original sentAt.
    expect(
      computeNextReminderAt({
        sentAt,
        lastReminderSentAt: new Date('2027-01-05T00:00:00.000Z'),
        reminderCount: 1,
        schedule,
      })?.toISOString(),
    ).toBe('2027-01-07T00:00:00.000Z');
    expect(computeNextReminderAt({ sentAt, reminderCount: 3, schedule })).toBeNull();

    expect(
      shouldPauseReminderForOpenRevisions({
        openRevisionCount: 2,
        reminderScheduleJson: schedule,
      }),
    ).toBe(true);

    expect(
      shouldPauseReminderForOpenRevisions({
        openRevisionCount: 2,
        reminderScheduleJson: {
          intervalsHours: [24],
          pauseOnOpenRevision: false,
        },
      }),
    ).toBe(false);
  });
});
