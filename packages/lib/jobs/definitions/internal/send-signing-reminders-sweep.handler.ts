import { prisma } from '@documenso/prisma';
import { DocumentStatus, RecipientRole, RevisionCommentStatus, SendStatus, SigningStatus } from '@prisma/client';

import { shouldPauseReminderForOpenRevisions } from '../../../server-only/envelope/scheduling-policy';

import { jobs } from '../../client';
import type { JobRunIO } from '../../client/_internal/job';
import type { TSendSigningRemindersSweepJobDefinition } from './send-signing-reminders-sweep';

export const run = async ({ io }: { payload: TSendSigningRemindersSweepJobDefinition; io: JobRunIO }) => {
  const now = new Date();

  const recipients = await prisma.recipient.findMany({
    where: {
      nextReminderAt: { lte: now },
      signingStatus: SigningStatus.NOT_SIGNED,
      sendStatus: SendStatus.SENT,
      role: { not: RecipientRole.CC },
      // Skip recipients whose signing deadline has passed. `expiresAt`
      // is the source of truth — the expiration sweep asynchronously
      // sets `expirationNotifiedAt`, so filtering on `expiresAt` also
      // covers the window before the expiration sweep runs.
      OR: [{ expiresAt: null }, { expiresAt: { gt: now } }],
      envelope: {
        status: DocumentStatus.PENDING,
        deletedAt: null,
        shreddedAt: null,
        OR: [{ expiresAt: null }, { expiresAt: { gt: now } }],
      },
    },
    select: {
      id: true,
      envelope: {
        select: {
          reminderScheduleJson: true,
          _count: {
            select: {
              revisionComments: {
                where: {
                  status: RevisionCommentStatus.OPEN,
                },
              },
            },
          },
        },
      },
    },
    take: 1000,
  });

  const eligibleRecipients = recipients.filter(
    (recipient) =>
      !shouldPauseReminderForOpenRevisions({
        openRevisionCount: recipient.envelope._count.revisionComments,
        reminderScheduleJson: recipient.envelope.reminderScheduleJson,
      }),
  );

  if (eligibleRecipients.length === 0) {
    io.logger.info('No recipients need signing reminders');
    return;
  }

  io.logger.info(`Found ${eligibleRecipients.length} recipients needing signing reminders`);

  await Promise.allSettled(
    eligibleRecipients.map(async (recipient) => {
      await jobs.triggerJob({
        name: 'internal.process-signing-reminder',
        payload: {
          recipientId: recipient.id,
        },
      });
    }),
  );
};
