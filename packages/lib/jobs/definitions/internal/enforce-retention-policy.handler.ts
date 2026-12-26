import { prisma } from '@documenso/prisma';

import { isEnvelopeEligibleForRetentionShred, shredEnvelope } from '../../../server-only/envelope/shred-envelope';
import type { JobRunIO } from '../../client/_internal/job';

const RETENTION_BATCH_SIZE = 100;

export const run = async ({ io }: { io: JobRunIO }) => {
  await io.runTask('enforce-retention-policy-sweep', async () => {
    const now = new Date();

    // 1. Explicitly expired envelopes with retentionExpiresAt <= now and legalHold = false.
    const explicitExpired = await prisma.envelope.findMany({
      where: {
        legalHold: false,
        shreddedAt: null,
        retentionExpiresAt: {
          lte: now,
        },
      },
      take: RETENTION_BATCH_SIZE,
      orderBy: {
        retentionExpiresAt: 'asc',
      },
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

    const candidateIds = new Set<string>();
    const candidates: Array<{ id: string; organisationId: string }> = [];

    for (const envRow of explicitExpired) {
      if (
        isEnvelopeEligibleForRetentionShred({
          legalHold: envRow.legalHold,
          shreddedAt: envRow.shreddedAt,
          retentionExpiresAt: envRow.retentionExpiresAt,
          completedAt: envRow.completedAt,
          createdAt: envRow.createdAt,
          now,
        })
      ) {
        candidateIds.add(envRow.id);
        candidates.push({
          id: envRow.id,
          organisationId: envRow.team.organisationId,
        });
      }
    }

    // 2. Organisation-wide retention schedules (enabled RetentionPolicy).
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

    for (const policy of activePolicies) {
      if (candidates.length >= RETENTION_BATCH_SIZE) {
        break;
      }

      const cutoff = new Date(now.getTime() - policy.retentionDays * 24 * 60 * 60 * 1000);
      const remaining = RETENTION_BATCH_SIZE - candidates.length;

      const orgExpired = await prisma.envelope.findMany({
        where: {
          legalHold: false,
          shreddedAt: null,
          team: {
            organisationId: policy.organisationId,
          },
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
        take: remaining,
        orderBy: {
          createdAt: 'asc',
        },
        select: {
          id: true,
          legalHold: true,
          shreddedAt: true,
          retentionExpiresAt: true,
          completedAt: true,
          createdAt: true,
        },
      });

      for (const envRow of orgExpired) {
        if (candidateIds.has(envRow.id)) {
          continue;
        }

        if (
          isEnvelopeEligibleForRetentionShred({
            legalHold: envRow.legalHold,
            shreddedAt: envRow.shreddedAt,
            retentionExpiresAt: envRow.retentionExpiresAt,
            completedAt: envRow.completedAt,
            createdAt: envRow.createdAt,
            orgPolicy: policy,
            now,
          })
        ) {
          candidateIds.add(envRow.id);
          candidates.push({
            id: envRow.id,
            organisationId: policy.organisationId,
          });
        }
      }
    }

    for (const candidate of candidates) {
      try {
        await shredEnvelope({
          envelopeId: candidate.id,
          organisationId: candidate.organisationId,
          executedBy: 'RETENTION_WORKER',
        });
      } catch (err) {
        console.error(`[RETENTION]: Failed to crypto-shred envelope ${candidate.id}`, err);
      }
    }
  });
};
