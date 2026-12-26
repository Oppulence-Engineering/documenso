import { DocumentStatus } from '@prisma/client';
import { z } from 'zod';

import { AppError, AppErrorCode } from '../../errors/app-error';

export const ZReminderScheduleSchema = z.object({
  intervalsHours: z.array(z.number().int().min(1).max(720)).min(1).max(20),
  pauseOnOpenRevision: z.boolean().default(true),
});

export type ReminderSchedule = z.infer<typeof ZReminderScheduleSchema>;

const toDate = (value: Date | string | null | undefined): Date | null => {
  if (!value) {
    return null;
  }

  const parsed = value instanceof Date ? value : new Date(value);

  if (Number.isNaN(parsed.getTime())) {
    return null;
  }

  return parsed;
};

export const assertValidScheduleWindow = ({
  scheduledSendAt,
  expiresAt,
}: {
  scheduledSendAt?: Date | string | null;
  expiresAt?: Date | string | null;
}): void => {
  const scheduled = toDate(scheduledSendAt);
  const expires = toDate(expiresAt);

  if (scheduled && expires && expires.getTime() <= scheduled.getTime()) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: 'expiresAt must be strictly after scheduledSendAt',
      statusCode: 400,
    });
  }
};

export const isEnvelopeExpired = (
  envelope: {
    expiresAt?: Date | string | null;
    status?: DocumentStatus;
  },
  now: Date = new Date(),
): boolean => {
  if (envelope.status === DocumentStatus.COMPLETED) {
    return false;
  }

  const expires = toDate(envelope.expiresAt);

  if (!expires) {
    return false;
  }

  return expires.getTime() <= now.getTime();
};

export const assertEnvelopeNotExpired = (
  envelope: {
    id: string;
    expiresAt?: Date | string | null;
    status?: DocumentStatus;
  },
  now: Date = new Date(),
): void => {
  if (isEnvelopeExpired(envelope, now)) {
    throw new AppError(AppErrorCode.RECIPIENT_EXPIRED, {
      message: `Envelope ${envelope.id} has expired and can no longer be signed`,
      statusCode: 410,
    });
  }
};

export const shouldDispatchScheduledEnvelope = (
  envelope: {
    status: DocumentStatus;
    scheduledSendAt?: Date | string | null;
    expiresAt?: Date | string | null;
  },
  now: Date = new Date(),
): boolean => {
  if (envelope.status !== DocumentStatus.DRAFT) {
    return false;
  }

  const scheduled = toDate(envelope.scheduledSendAt);

  if (!scheduled) {
    return false;
  }

  if (isEnvelopeExpired(envelope, now)) {
    return false;
  }

  return scheduled.getTime() <= now.getTime();
};

export const parseReminderSchedule = (raw: unknown): ReminderSchedule | null => {
  if (!raw || typeof raw !== 'object') {
    return null;
  }

  const parsed = ZReminderScheduleSchema.safeParse(raw);

  if (!parsed.success) {
    return null;
  }

  return parsed.data;
};

export const shouldPauseReminderForOpenRevisions = ({
  openRevisionCount,
  reminderScheduleJson,
}: {
  openRevisionCount: number;
  reminderScheduleJson: unknown;
}): boolean => {
  if (openRevisionCount <= 0) {
    return false;
  }

  const schedule = parseReminderSchedule(reminderScheduleJson);

  if (!schedule) {
    return false;
  }

  return schedule.pauseOnOpenRevision;
};

export const computeNextReminderAt = ({
  sentAt,
  lastReminderSentAt = null,
  reminderCount,
  schedule,
}: {
  sentAt: Date;
  lastReminderSentAt?: Date | null;
  reminderCount: number;
  schedule: ReminderSchedule;
}): Date | null => {
  if (reminderCount < 0 || reminderCount >= schedule.intervalsHours.length) {
    return null;
  }

  // Anchor subsequent reminders to lastReminderSentAt when available so manual resends
  // or open-revision pauses do not emit past timestamps that burst on consecutive sweeps.
  if (reminderCount > 0 && lastReminderSentAt) {
    return new Date(lastReminderSentAt.getTime() + schedule.intervalsHours[reminderCount] * 3_600_000);
  }

  let totalHours = 0;

  for (let i = 0; i <= reminderCount; i++) {
    totalHours += schedule.intervalsHours[i];
  }

  return new Date(sentAt.getTime() + totalHours * 3_600_000);
};
