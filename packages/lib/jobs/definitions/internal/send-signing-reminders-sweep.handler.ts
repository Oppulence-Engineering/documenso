import { prisma } from '@documenso/prisma';
import { DocumentStatus, RecipientRole, RevisionCommentStatus, SendStatus, SigningStatus } from '@prisma/client';

import { shouldPauseReminderForOpenRevisions } from '../../../server-only/envelope/scheduling-policy';
import { jobs } from '../../client';
import type { JobRunIO } from '../../client/_internal/job';
import type { TSendSigningRemindersSweepJobDefinition } from './send-signing-reminders-sweep';

const MAX_ELIGIBLE_PER_SWEEP = 1000;
const PAGE_SIZE = 500;
const MAX_SCAN_PAGES = 20;

export const run = async ({ io }: { payload: TSendSigningRemindersSweepJobDefinition; io: JobRunIO }) => {
  const now = new Date();
  const eligibleRecipientIds: number[] = [];
  let lastNextReminderAt: Date | null = null;
  let lastId: number | null = null;

  for (let page = 0; page < MAX_SCAN_PAGES && eligibleRecipientIds.length < MAX_ELIGIBLE_PER_SWEEP; page += 1) {
    const batch: Array<{
      id: number;
      nextReminderAt: Date | null;
      envelope: {
        reminderScheduleJson: unknown;
        _count: {
          revisionComments: number;
        };
      };
    }> = await prisma.recipient.findMany({
      where: {
        AND: [
          ...(lastNextReminderAt !== null && lastId !== null
            ? [
                {
                  OR: [
                    {
                      nextReminderAt: {
                        gt: lastNextReminderAt,
                        lte: now,
                      },
                    },
                    {
                      nextReminderAt: lastNextReminderAt,
                      id: {
                        gt: lastId,
                      },
                    },
                  ],
                },
              ]
            : [
                {
                  nextReminderAt: {
                    lte: now,
                  },
                },
              ]),
          {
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
        ],
        signingStatus: SigningStatus.NOT_SIGNED,
        sendStatus: SendStatus.SENT,
        role: {
          not: RecipientRole.CC,
        },
        envelope: {
          status: DocumentStatus.PENDING,
          deletedAt: null,
          shreddedAt: null,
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
      },
      orderBy: [
        {
          nextReminderAt: 'asc',
        },
        {
          id: 'asc',
        },
      ],
      select: {
        id: true,
        nextReminderAt: true,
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
      take: PAGE_SIZE,
    });

    if (batch.length === 0) {
      break;
    }

    const lastRow = batch[batch.length - 1];
    lastNextReminderAt = lastRow.nextReminderAt;
    lastId = lastRow.id;

    for (const recipient of batch) {
      if (
        shouldPauseReminderForOpenRevisions({
          openRevisionCount: recipient.envelope._count.revisionComments,
          reminderScheduleJson: recipient.envelope.reminderScheduleJson,
        })
      ) {
        continue;
      }

      eligibleRecipientIds.push(recipient.id);

      if (eligibleRecipientIds.length >= MAX_ELIGIBLE_PER_SWEEP) {
        break;
      }
    }

    if (batch.length < PAGE_SIZE) {
      break;
    }
  }

  if (eligibleRecipientIds.length === 0) {
    io.logger.info('No recipients need signing reminders');
    return;
  }

  io.logger.info(`Found ${eligibleRecipientIds.length} recipients needing signing reminders`);

  await Promise.allSettled(
    eligibleRecipientIds.map(async (recipientId) => {
      await jobs.triggerJob({
        name: 'internal.process-signing-reminder',
        payload: {
          recipientId,
        },
      });
    }),
  );
};
