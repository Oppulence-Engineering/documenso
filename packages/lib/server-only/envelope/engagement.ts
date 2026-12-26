import crypto from 'node:crypto';

import { prisma } from '@documenso/prisma';
import { DocumentStatus, EnvelopeEngagementEventType, EnvelopeType, SigningStatus, WebhookScope } from '@prisma/client';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { type TWebhookV2EventData, WEBHOOK_V2_EVENT_TYPE, WEBHOOK_VERSION } from '../../types/webhook-v2';
import { isRecipientExpired } from '../../utils/recipients';
import { assertSenderNotDisabled } from '../user/assert-user-not-disabled';
import { type SendWebhookSyncResult, Webhook } from '../webhooks/v2/webhook';
import { isEnvelopeExpired } from './scheduling-policy';

export const MAX_ENGAGEMENT_DWELL_MS = 3_600_000;
export const MAX_ENGAGEMENT_EVENTS_PER_ENVELOPE = 5_000;
export const MIN_PAGE_VIEW_WEBHOOK_DWELL_MS = 5_000;

export type EngagementEventRecord = {
  id?: string;
  recipientId: number | null;
  eventType: EnvelopeEngagementEventType;
  page: number | null;
  dwellMs: number | null;
  deviceCategory: string | null;
  sessionHash: string | null;
  createdAt: Date;
};

export type PageEngagementMetric = {
  page: number;
  viewCount: number;
  totalDwellMs: number;
  avgDwellMs: number;
  uniqueSessions: number;
};

export type RecipientEngagementMetric = {
  recipientId: number;
  openCount: number;
  pageViewCount: number;
  totalDwellMs: number;
  downloadCount: number;
  printCount: number;
  lastActivityAt: string;
};

export type EnvelopeEngagementSummary = {
  totalEvents: number;
  totalOpens: number;
  uniqueSessions: number;
  totalDwellMs: number;
  totalDownloads: number;
  totalPrints: number;
  intentScore: number;
  lastActivityAt: string | null;
  perPageMetrics: PageEngagementMetric[];
  perRecipientMetrics: RecipientEngagementMetric[];
};

export const hashEngagementSessionId = (envelopeId: string, rawSessionId: string): string => {
  return crypto.createHash('sha256').update(`${envelopeId}:${rawSessionId.trim()}`).digest('hex').slice(0, 16);
};

export const sanitizeDeviceCategory = (rawCategory?: string | null): string | null => {
  if (!rawCategory) {
    return null;
  }

  const normalized = rawCategory.trim().toLowerCase();

  if (normalized === 'desktop' || normalized === 'mobile' || normalized === 'tablet') {
    return normalized;
  }

  return 'other';
};

export const aggregateEnvelopeEngagement = (
  events: ReadonlyArray<EngagementEventRecord>,
): EnvelopeEngagementSummary => {
  let totalOpens = 0;
  let totalDwellMs = 0;
  let totalDownloads = 0;
  let totalPrints = 0;
  let latestMs: number | null = null;

  const uniqueSessionSet = new Set<string>();

  const pageMap = new Map<
    number,
    {
      viewCount: number;
      totalDwellMs: number;
      sessions: Set<string>;
    }
  >();

  const recipientMap = new Map<
    number,
    {
      openCount: number;
      pageViewCount: number;
      totalDwellMs: number;
      downloadCount: number;
      printCount: number;
      lastActivityMs: number;
    }
  >();

  for (const event of events) {
    const createdMs = event.createdAt.getTime();

    if (latestMs === null || createdMs > latestMs) {
      latestMs = createdMs;
    }

    if (event.sessionHash) {
      uniqueSessionSet.add(event.sessionHash);
    }

    const boundedDwellMs =
      typeof event.dwellMs === 'number' && Number.isFinite(event.dwellMs) && event.dwellMs > 0
        ? Math.min(Math.trunc(event.dwellMs), MAX_ENGAGEMENT_DWELL_MS)
        : 0;

    if (event.eventType === EnvelopeEngagementEventType.OPENED) {
      totalOpens += 1;
    } else if (event.eventType === EnvelopeEngagementEventType.DOWNLOADED) {
      totalDownloads += 1;
    } else if (event.eventType === EnvelopeEngagementEventType.PRINTED) {
      totalPrints += 1;
    }

    if (event.eventType === EnvelopeEngagementEventType.PAGE_VIEWED) {
      totalDwellMs += boundedDwellMs;

      if (typeof event.page === 'number' && event.page >= 1) {
        const current = pageMap.get(event.page) ?? {
          viewCount: 0,
          totalDwellMs: 0,
          sessions: new Set<string>(),
        };

        current.viewCount += 1;
        current.totalDwellMs += boundedDwellMs;

        if (event.sessionHash) {
          current.sessions.add(event.sessionHash);
        }

        pageMap.set(event.page, current);
      }
    }

    if (typeof event.recipientId === 'number') {
      const currentRecipient = recipientMap.get(event.recipientId) ?? {
        openCount: 0,
        pageViewCount: 0,
        totalDwellMs: 0,
        downloadCount: 0,
        printCount: 0,
        lastActivityMs: createdMs,
      };

      if (createdMs > currentRecipient.lastActivityMs) {
        currentRecipient.lastActivityMs = createdMs;
      }

      if (event.eventType === EnvelopeEngagementEventType.OPENED) {
        currentRecipient.openCount += 1;
      } else if (event.eventType === EnvelopeEngagementEventType.PAGE_VIEWED) {
        currentRecipient.pageViewCount += 1;
        currentRecipient.totalDwellMs += boundedDwellMs;
      } else if (event.eventType === EnvelopeEngagementEventType.DOWNLOADED) {
        currentRecipient.downloadCount += 1;
      } else if (event.eventType === EnvelopeEngagementEventType.PRINTED) {
        currentRecipient.printCount += 1;
      }

      recipientMap.set(event.recipientId, currentRecipient);
    }
  }

  const perPageMetrics: PageEngagementMetric[] = Array.from(pageMap.entries())
    .sort(([a], [b]) => a - b)
    .map(([page, stats]) => ({
      page,
      viewCount: stats.viewCount,
      totalDwellMs: stats.totalDwellMs,
      avgDwellMs: stats.viewCount > 0 ? Math.round(stats.totalDwellMs / stats.viewCount) : 0,
      uniqueSessions: stats.sessions.size,
    }));

  const perRecipientMetrics: RecipientEngagementMetric[] = Array.from(recipientMap.entries())
    .sort(([a], [b]) => a - b)
    .map(([recipientId, stats]) => ({
      recipientId,
      openCount: stats.openCount,
      pageViewCount: stats.pageViewCount,
      totalDwellMs: stats.totalDwellMs,
      downloadCount: stats.downloadCount,
      printCount: stats.printCount,
      lastActivityAt: new Date(stats.lastActivityMs).toISOString(),
    }));

  const openScore = Math.min(20, totalOpens * 10);
  const repeatSessionScore = Math.min(20, Math.max(0, uniqueSessionSet.size - 1) * 10);
  const dwellScore = Math.min(35, Math.round((totalDwellMs / 300_000) * 35));
  const depthScore = Math.min(15, perPageMetrics.length * 3);
  const actionScore = Math.min(10, (totalDownloads + totalPrints) * 5);

  const intentScore = Math.min(100, openScore + repeatSessionScore + dwellScore + depthScore + actionScore);

  return {
    totalEvents: events.length,
    totalOpens,
    uniqueSessions: uniqueSessionSet.size,
    totalDwellMs,
    totalDownloads,
    totalPrints,
    intentScore,
    lastActivityAt: latestMs !== null ? new Date(latestMs).toISOString() : null,
    perPageMetrics,
    perRecipientMetrics,
  };
};

export type EnvelopeActivityWebhookPayload = TWebhookV2EventData[typeof WEBHOOK_V2_EVENT_TYPE.ENVELOPE_ACTIVITY];

export const shouldEmitActivityWebhook = ({
  eventType,
  dwellMs,
}: {
  eventType: EnvelopeEngagementEventType;
  dwellMs: number | null;
}): boolean => {
  if (eventType !== EnvelopeEngagementEventType.PAGE_VIEWED) {
    return true;
  }

  return typeof dwellMs === 'number' && dwellMs >= MIN_PAGE_VIEW_WEBHOOK_DWELL_MS;
};

export type RecordEnvelopeEngagementOptions = {
  token: string;
  eventType: EnvelopeEngagementEventType;
  page?: number | null;
  dwellMs?: number | null;
  deviceCategory?: string | null;
  sessionId?: string | null;
  sendWebhookEvent?: (options: {
    webhook: { id: string; webhookUrl: string; secret: string | null };
    data: EnvelopeActivityWebhookPayload;
  }) => Promise<SendWebhookSyncResult>;
};

export const recordEnvelopeEngagementEvent = async ({
  token,
  eventType,
  page,
  dwellMs,
  deviceCategory,
  sessionId,
  sendWebhookEvent,
}: RecordEnvelopeEngagementOptions) => {
  const recipient = await prisma.recipient.findFirst({
    where: {
      token,
    },
    select: {
      id: true,
      signingStatus: true,
      expiresAt: true,
      envelope: {
        select: {
          id: true,
          userId: true,
          type: true,
          status: true,
          expiresAt: true,
          deletedAt: true,
          shreddedAt: true,
          teamId: true,
          team: {
            select: {
              organisationId: true,
            },
          },
        },
      },
    },
  });

  if (
    !recipient ||
    recipient.envelope.type !== EnvelopeType.DOCUMENT ||
    recipient.envelope.status === DocumentStatus.DRAFT ||
    recipient.envelope.status === DocumentStatus.CANCELLED ||
    recipient.envelope.deletedAt !== null ||
    recipient.envelope.shreddedAt !== null
  ) {
    throw new AppError(AppErrorCode.NOT_FOUND, {
      message: 'Envelope not found',
      statusCode: 404,
    });
  }

  if (recipient.signingStatus === SigningStatus.SKIPPED_BY_CONDITION) {
    throw new AppError(AppErrorCode.FORBIDDEN, {
      message: 'Recipient was skipped and cannot record engagement events',
      statusCode: 403,
    });
  }

  await assertSenderNotDisabled({ userId: recipient.envelope.userId });

  if (
    recipient.envelope.status !== DocumentStatus.COMPLETED &&
    (isEnvelopeExpired(recipient.envelope) || isRecipientExpired(recipient))
  ) {
    throw new AppError(AppErrorCode.RECIPIENT_EXPIRED, {
      message: 'Envelope has expired',
      statusCode: 410,
    });
  }

  const normalizedPage = typeof page === 'number' && Number.isInteger(page) && page >= 1 ? page : null;

  if (eventType === EnvelopeEngagementEventType.PAGE_VIEWED && normalizedPage === null) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: 'page must be a positive integer for PAGE_VIEWED engagement events',
      statusCode: 400,
    });
  }

  const normalizedDwellMs =
    typeof dwellMs === 'number' && Number.isFinite(dwellMs) && dwellMs >= 0
      ? Math.min(Math.trunc(dwellMs), MAX_ENGAGEMENT_DWELL_MS)
      : null;

  const sessionHash = sessionId ? hashEngagementSessionId(recipient.envelope.id, sessionId) : null;
  const sanitizedDevice = sanitizeDeviceCategory(deviceCategory);

  const created = await prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtextextended(${`engagement:${recipient.envelope.id}`}, 0))`;

    const existingCount = await tx.envelopeEngagementEvent.count({
      where: {
        envelopeId: recipient.envelope.id,
      },
    });

    if (existingCount >= MAX_ENGAGEMENT_EVENTS_PER_ENVELOPE) {
      return null;
    }

    return await tx.envelopeEngagementEvent.create({
      data: {
        envelopeId: recipient.envelope.id,
        recipientId: recipient.id,
        eventType,
        page: normalizedPage,
        dwellMs: normalizedDwellMs,
        deviceCategory: sanitizedDevice,
        sessionHash,
      },
      select: {
        id: true,
        createdAt: true,
      },
    });
  });

  if (!created) {
    return {
      recorded: false,
      eventId: null,
      envelopeId: recipient.envelope.id,
      webhooksDelivered: 0,
    };
  }

  let webhooksDelivered = 0;

  if (shouldEmitActivityWebhook({ eventType, dwellMs: normalizedDwellMs })) {
    const payload: EnvelopeActivityWebhookPayload = {
      envelopeId: recipient.envelope.id,
      recipientId: recipient.id,
      eventType,
      page: normalizedPage,
      dwellMs: normalizedDwellMs,
      deviceCategory: sanitizedDevice,
      sessionHash,
      occurredAt: created.createdAt.toISOString(),
    };

    const receivers = await prisma.webhook.findMany({
      where: {
        enabled: true,
        version: WEBHOOK_VERSION.V2,
        events: {
          has: WEBHOOK_V2_EVENT_TYPE.ENVELOPE_ACTIVITY,
        },
        OR: [
          {
            scope: WebhookScope.TEAM,
            teamId: recipient.envelope.teamId,
          },
          {
            scope: WebhookScope.ORGANISATION,
            organisationId: recipient.envelope.team.organisationId,
          },
          {
            scope: WebhookScope.INSTANCE,
          },
        ],
      },
      select: {
        id: true,
        webhookUrl: true,
        secret: true,
      },
    });

    if (receivers.length > 0) {
      const dispatch =
        sendWebhookEvent ??
        (async ({ webhook, data }) =>
          await Webhook.sendSync({
            webhook,
            type: WEBHOOK_V2_EVENT_TYPE.ENVELOPE_ACTIVITY,
            data,
            timeoutMs: 3000,
          }));

      const results = await Promise.allSettled(
        receivers.map((webhook) =>
          dispatch({
            webhook,
            data: payload,
          }),
        ),
      );

      webhooksDelivered = results.filter((result) => result.status === 'fulfilled' && result.value.success).length;
    }
  }

  return {
    recorded: true,
    eventId: created.id,
    envelopeId: recipient.envelope.id,
    webhooksDelivered,
  };
};
