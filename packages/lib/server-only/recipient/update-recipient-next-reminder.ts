import { prisma } from '@documenso/prisma';
import { DocumentDistributionMethod, type Prisma, RecipientRole, SendStatus, SigningStatus } from '@prisma/client';

import { resolveNextReminderAt, ZEnvelopeReminderSettings } from '../../constants/envelope-reminder';
import { computeNextReminderAt, parseReminderSchedule } from '../envelope/scheduling-policy';
import { shouldDispatchViaWebhook } from '../webhooks/v2/dispatch-multi-channel-delivery';

/**
 * Compute and store `nextReminderAt` for a single recipient.
 *
 * Pass `resetReminderCount: true` to restart the reminder cycle (e.g. on a
 * manual resend): the count is zeroed and the schedule recomputed as if the
 * request was freshly sent at `sentAt`.
 */
export const updateRecipientNextReminder = async (options: {
  recipientId: number;
  recipientToken?: string;
  envelopeId: string;
  sentAt: Date;
  lastReminderSentAt: Date | null;
  reminderCount?: number;
  resetReminderCount?: boolean;
  reminderSettings?: ReturnType<typeof ZEnvelopeReminderSettings.parse> | null;
  tx?: Prisma.TransactionClient;
}) => {
  const {
    recipientId,
    recipientToken,
    envelopeId,
    sentAt,
    lastReminderSentAt,
    reminderCount = 0,
    resetReminderCount,
    tx,
  } = options;
  const db = tx ?? prisma;
  const effectiveReminderCount = resetReminderCount ? 0 : reminderCount;

  const envelope = await db.envelope.findFirst({
    where: {
      id: envelopeId,
    },
    select: {
      reminderScheduleJson: true,
      distributionChannels: true,
      documentMeta: {
        select: {
          reminderSettings: true,
          distributionMethod: true,
        },
      },
    },
  });

  const isEmailDistribution = envelope?.documentMeta?.distributionMethod !== DocumentDistributionMethod.NONE;
  const isWebhookDistribution = shouldDispatchViaWebhook(envelope?.distributionChannels);
  const canDeliverReminders = isEmailDistribution || isWebhookDistribution;
  const customSchedule = parseReminderSchedule(envelope?.reminderScheduleJson);

  let nextReminderAt: Date | null;

  if (!canDeliverReminders) {
    nextReminderAt = null;
  } else if (customSchedule) {
    nextReminderAt = computeNextReminderAt({
      sentAt,
      lastReminderSentAt: resetReminderCount ? null : lastReminderSentAt,
      reminderCount: effectiveReminderCount,
      schedule: customSchedule,
    });
  } else {
    let settings = options.reminderSettings;

    if (settings === undefined) {
      settings = envelope?.documentMeta?.reminderSettings
        ? ZEnvelopeReminderSettings.parse(envelope.documentMeta.reminderSettings)
        : null;
    }

    nextReminderAt = resolveNextReminderAt({
      config: settings,
      sentAt,
      lastReminderSentAt,
      reminderCount: effectiveReminderCount,
    });
  }

  await db.recipient.updateMany({
    where: {
      id: recipientId,
      signingStatus: SigningStatus.NOT_SIGNED,
      ...(recipientToken
        ? {
            token: recipientToken,
          }
        : {}),
      ...(!resetReminderCount
        ? {
            sendStatus: SendStatus.SENT,
            reminderCount: effectiveReminderCount,
          }
        : {}),
    },
    data: {
      nextReminderAt,
      ...(resetReminderCount
        ? {
            reminderCount: 0,
            lastReminderSentAt: null,
          }
        : {}),
    },
  });
};

/**
 * Recompute `nextReminderAt` for all active (unsigned, sent) recipients
 * of a given envelope. Pass `tx` when executing inside a `lockEnvelope`
 * transaction to prevent lost-update races against concurrent signing or
 * reminder sweeps.
 */
export const recomputeNextReminderForEnvelope = async (envelopeId: string, tx?: Prisma.TransactionClient) => {
  const db = tx ?? prisma;

  const envelope = await db.envelope.findFirst({
    where: {
      id: envelopeId,
    },
    select: {
      reminderScheduleJson: true,
      distributionChannels: true,
      documentMeta: {
        select: {
          reminderSettings: true,
          distributionMethod: true,
        },
      },
    },
  });

  const isEmailDistribution = envelope?.documentMeta?.distributionMethod !== DocumentDistributionMethod.NONE;
  const isWebhookDistribution = shouldDispatchViaWebhook(envelope?.distributionChannels);
  const customSchedule = parseReminderSchedule(envelope?.reminderScheduleJson);

  const settings =
    (isEmailDistribution || isWebhookDistribution) && envelope?.documentMeta?.reminderSettings
      ? ZEnvelopeReminderSettings.parse(envelope.documentMeta.reminderSettings)
      : null;

  const now = new Date();

  const recipients = await db.recipient.findMany({
    where: {
      envelopeId,
      signingStatus: SigningStatus.NOT_SIGNED,
      sendStatus: SendStatus.SENT,
      sentAt: {
        not: null,
      },
      role: {
        not: RecipientRole.CC,
      },
      OR: [
        {
          expiresAt: null,
        },
        {
          expiresAt: {
            gt: now,
          },
        },
      ],
    },
    select: {
      id: true,
      sentAt: true,
      lastReminderSentAt: true,
      reminderCount: true,
    },
  });

  for (const recipient of recipients) {
    if (!recipient.sentAt) {
      continue;
    }

    const nextReminderAt =
      customSchedule && (isEmailDistribution || isWebhookDistribution)
        ? computeNextReminderAt({
            sentAt: recipient.sentAt,
            lastReminderSentAt: recipient.lastReminderSentAt,
            reminderCount: recipient.reminderCount,
            schedule: customSchedule,
          })
        : resolveNextReminderAt({
            config: settings,
            sentAt: recipient.sentAt,
            lastReminderSentAt: recipient.lastReminderSentAt,
            reminderCount: recipient.reminderCount,
          });

    await db.recipient.updateMany({
      where: {
        id: recipient.id,
        signingStatus: SigningStatus.NOT_SIGNED,
        reminderCount: recipient.reminderCount,
      },
      data: {
        nextReminderAt,
      },
    });
  }
};
