import { prisma } from '@documenso/prisma';
import { EnvelopeType } from '@prisma/client';

import { isEnvelopeEligibleForRetentionShred, shredEnvelope } from '../../../server-only/envelope/shred-envelope';
import { logJob } from '../../client/_internal/job-log';

const RETENTION_BATCH_SIZE = 100;
const MAX_SHREDS_PER_SWEEP = 500;

export const run = async () => {
  const now = new Date();
  const attemptedIds = new Set<string>();
  let totalProcessed = 0;

  // BullMQ scheduled cron jobs do not create a BackgroundJob row, so this handler
  // runs directly without `io.runTask` to avoid a foreign-key violation on BackgroundJobTask.
  // First resume any interrupted shreds where Phase 1 claimed `shreddedAt` but Phase 2/3 failed transiently.
  while (totalProcessed < MAX_SHREDS_PER_SWEEP) {
    const remainingBudget = Math.min(RETENTION_BATCH_SIZE, MAX_SHREDS_PER_SWEEP - totalProcessed);
    const excludeIds = Array.from(attemptedIds);

    const interruptedShreds = await prisma.envelope.findMany({
      where: {
        type: EnvelopeType.DOCUMENT,
        legalHold: false,
        shreddedAt: {
          not: null,
        },
        shredCertificate: {
          is: null,
        },
        ...(excludeIds.length > 0
          ? {
              id: {
                notIn: excludeIds,
              },
            }
          : {}),
      },
      take: remainingBudget,
      orderBy: [
        {
          shreddedAt: 'asc',
        },
        {
          id: 'asc',
        },
      ],
      select: {
        id: true,
        team: {
          select: {
            organisationId: true,
          },
        },
      },
    });

    if (interruptedShreds.length === 0) {
      break;
    }

    for (const envRow of interruptedShreds) {
      attemptedIds.add(envRow.id);
      totalProcessed += 1;

      try {
        await shredEnvelope({
          envelopeId: envRow.id,
          organisationId: envRow.team.organisationId,
          executedBy: 'RETENTION_WORKER',
        });
      } catch (err) {
        logJob(
          'error',
          '[RETENTION]: Failed to resume interrupted crypto-shred',
          `[RETENTION]: Failed to resume interrupted crypto-shred for envelope ${envRow.id}`,
          err,
        );
      }
    }
  }

  while (totalProcessed < MAX_SHREDS_PER_SWEEP) {
    const remainingBudget = Math.min(RETENTION_BATCH_SIZE, MAX_SHREDS_PER_SWEEP - totalProcessed);
    const excludeIds = Array.from(attemptedIds);

    const explicitExpired = await prisma.envelope.findMany({
      where: {
        type: EnvelopeType.DOCUMENT,
        legalHold: false,
        shreddedAt: null,
        retentionExpiresAt: {
          lte: now,
        },
        ...(excludeIds.length > 0
          ? {
              id: {
                notIn: excludeIds,
              },
            }
          : {}),
      },
      take: remainingBudget,
      orderBy: [
        {
          retentionExpiresAt: 'asc',
        },
        {
          id: 'asc',
        },
      ],
      select: {
        id: true,
        legalHold: true,
        shreddedAt: true,
        retentionExpiresAt: true,
        completedAt: true,
        createdAt: true,
        team: {
          select: {
            organisationId: true,
          },
        },
      },
    });

    if (explicitExpired.length === 0) {
      break;
    }

    for (const envRow of explicitExpired) {
      attemptedIds.add(envRow.id);

      if (
        !isEnvelopeEligibleForRetentionShred({
          legalHold: envRow.legalHold,
          shreddedAt: envRow.shreddedAt,
          retentionExpiresAt: envRow.retentionExpiresAt,
          completedAt: envRow.completedAt,
          createdAt: envRow.createdAt,
          now,
        })
      ) {
        continue;
      }

      totalProcessed += 1;

      try {
        await shredEnvelope({
          envelopeId: envRow.id,
          organisationId: envRow.team.organisationId,
          executedBy: 'RETENTION_WORKER',
        });
      } catch (err) {
        logJob(
          'error',
          '[RETENTION]: Failed to crypto-shred',
          `[RETENTION]: Failed to crypto-shred envelope ${envRow.id}`,
          err,
        );
      }
    }
  }

  const activePolicies = await prisma.retentionPolicy.findMany({
    where: {
      enabled: true,
      retentionDays: {
        gte: 1,
      },
    },
    select: {
      organisationId: true,
      retentionDays: true,
      enabled: true,
    },
  });

  if (activePolicies.length === 0 || totalProcessed >= MAX_SHREDS_PER_SWEEP) {
    return;
  }

  const perOrgQuota = Math.max(10, Math.ceil((MAX_SHREDS_PER_SWEEP - totalProcessed) / activePolicies.length));

  for (const policy of activePolicies) {
    if (totalProcessed >= MAX_SHREDS_PER_SWEEP) {
      break;
    }

    const cutoff = new Date(now.getTime() - policy.retentionDays * 24 * 60 * 60 * 1000);
    let orgProcessed = 0;

    while (orgProcessed < perOrgQuota && totalProcessed < MAX_SHREDS_PER_SWEEP) {
      const batchTake = Math.min(
        RETENTION_BATCH_SIZE,
        perOrgQuota - orgProcessed,
        MAX_SHREDS_PER_SWEEP - totalProcessed,
      );
      const excludeIds = Array.from(attemptedIds);

      const orgExpired = await prisma.envelope.findMany({
        where: {
          type: EnvelopeType.DOCUMENT,
          legalHold: false,
          shreddedAt: null,
          team: {
            organisationId: policy.organisationId,
          },
          ...(excludeIds.length > 0
            ? {
                id: {
                  notIn: excludeIds,
                },
              }
            : {}),
          AND: [
            {
              OR: [
                {
                  retentionExpiresAt: null,
                },
                {
                  retentionExpiresAt: {
                    lte: now,
                  },
                },
              ],
            },
            {
              OR: [
                {
                  completedAt: {
                    lte: cutoff,
                  },
                },
                {
                  completedAt: null,
                  createdAt: {
                    lte: cutoff,
                  },
                },
              ],
            },
          ],
        },
        take: batchTake,
        orderBy: [
          {
            createdAt: 'asc',
          },
          {
            id: 'asc',
          },
        ],
        select: {
          id: true,
          legalHold: true,
          shreddedAt: true,
          retentionExpiresAt: true,
          completedAt: true,
          createdAt: true,
        },
      });

      if (orgExpired.length === 0) {
        break;
      }

      for (const envRow of orgExpired) {
        attemptedIds.add(envRow.id);

        if (
          !isEnvelopeEligibleForRetentionShred({
            legalHold: envRow.legalHold,
            shreddedAt: envRow.shreddedAt,
            retentionExpiresAt: envRow.retentionExpiresAt,
            completedAt: envRow.completedAt,
            createdAt: envRow.createdAt,
            orgPolicy: policy,
            now,
          })
        ) {
          continue;
        }

        orgProcessed += 1;
        totalProcessed += 1;

        try {
          await shredEnvelope({
            envelopeId: envRow.id,
            organisationId: policy.organisationId,
            executedBy: 'RETENTION_WORKER',
          });
        } catch (err) {
          logJob(
            'error',
            '[RETENTION]: Failed to crypto-shred',
            `[RETENTION]: Failed to crypto-shred envelope ${envRow.id}`,
            err,
          );
        }
      }
    }
  }
};
