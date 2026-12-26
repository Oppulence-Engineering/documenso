import { randomUUID } from 'node:crypto';
import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { jobs } from '@documenso/lib/jobs/client';
import { ZWebhookPayloadSchema } from '@documenso/lib/types/webhook-payload';
import { isWebhookV2ReplayableEventType } from '@documenso/lib/types/webhook-v2';
import { buildOrganisationWhereQuery } from '@documenso/lib/utils/organisations';
import { buildTeamWhereQuery } from '@documenso/lib/utils/teams';
import { prisma } from '@documenso/prisma';
import type { Prisma } from '@prisma/client';
import { OrganisationMemberRole, WebhookCallStatus } from '@prisma/client';

import { adminProcedure, authenticatedProcedure } from '../trpc';
import {
  findTeamWebhookDlqMeta,
  replayTeamWebhookDlqMeta,
  ZFindInstanceWebhookDlqRequestSchema,
  ZFindInstanceWebhookDlqResponseSchema,
  ZFindOrganisationWebhookDlqRequestSchema,
  ZFindOrganisationWebhookDlqResponseSchema,
  ZFindTeamWebhookDlqRequestSchema,
  ZFindTeamWebhookDlqResponseSchema,
  ZReplayInstanceWebhookDlqRequestSchema,
  ZReplayOrganisationWebhookDlqRequestSchema,
  ZReplayTeamWebhookDlqRequestSchema,
  ZReplayWebhookDlqResponseSchema,
} from './dlq-webhooks.types';

const findOrganisationWebhookDlqMeta = {
  openapi: {
    method: 'GET' as const,
    path: '/organisation/{organisationId}/webhook/dlq' as const,
    summary: 'List dead-letter webhook calls for an organisation',
    description: 'Returns dead-lettered webhook calls belonging to the organisation or its teams.',
    tags: ['Organisations'],
  },
};

const replayOrganisationWebhookDlqMeta = {
  openapi: {
    method: 'POST' as const,
    path: '/organisation/{organisationId}/webhook/dlq/{webhookCallId}/replay' as const,
    summary: 'Replay a dead-letter webhook call for an organisation',
    description:
      'Re-enqueues a dead-lettered webhook call preserving its original Standard Webhooks `webhook-id`. Credential-bearing 2FA events are rejected.',
    tags: ['Organisations'],
  },
};

const findInstanceWebhookDlqMeta = {
  openapi: {
    method: 'GET' as const,
    path: '/admin/webhook/dlq' as const,
    summary: 'List dead-letter webhook calls across the instance',
    description: 'Admin-only list of dead-lettered webhook calls across all webhooks.',
    tags: ['Admin'],
  },
};

const replayInstanceWebhookDlqMeta = {
  openapi: {
    method: 'POST' as const,
    path: '/admin/webhook/dlq/{webhookCallId}/replay' as const,
    summary: 'Replay a dead-letter webhook call (admin)',
    description:
      'Admin-only replay of a dead-lettered webhook call preserving its original Standard Webhooks `webhook-id`.',
    tags: ['Admin'],
  },
};

const extractReplayTeamId = (requestBody: unknown, fallbackTeamId: number | null): number | undefined => {
  if (typeof requestBody === 'object' && requestBody !== null) {
    const rawTeamId = (requestBody as Record<string, unknown>).teamId;
    if (typeof rawTeamId === 'number' && Number.isInteger(rawTeamId)) {
      return rawTeamId;
    }
  }

  return fallbackTeamId ?? undefined;
};

const findWebhookDlqPage = async ({
  where,
  page,
  perPage,
}: {
  where: Prisma.WebhookCallWhereInput;
  page: number;
  perPage: number;
}) => {
  const [data, count] = await Promise.all([
    prisma.webhookCall.findMany({
      where,
      orderBy: {
        createdAt: 'desc',
      },
      skip: (page - 1) * perPage,
      take: perPage,
      select: {
        id: true,
        webhookId: true,
        url: true,
        status: true,
        event: true,
        eventType: true,
        eventId: true,
        responseCode: true,
        createdAt: true,
      },
    }),
    prisma.webhookCall.count({
      where,
    }),
  ]);

  return {
    data,
    count,
    currentPage: page,
    perPage,
    totalPages: Math.ceil(count / perPage),
  };
};

const replayWebhookDlqCall = async (where: Prisma.WebhookCallWhereInput) => {
  const webhookCall = await prisma.webhookCall.findFirst({
    where,
    include: {
      webhook: {
        select: {
          id: true,
          teamId: true,
          enabled: true,
        },
      },
    },
  });

  if (!webhookCall) {
    throw new AppError(AppErrorCode.NOT_FOUND, {
      message: 'Webhook call not found',
    });
  }

  if (webhookCall.status !== WebhookCallStatus.DEAD_LETTER) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, {
      message: 'Only dead-letter webhook calls can be replayed via the DLQ endpoint',
    });
  }

  if (!webhookCall.webhook.enabled) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, {
      message: 'Enable the webhook endpoint before replaying dead-letter calls',
    });
  }

  if (!webhookCall.event || !isWebhookV2ReplayableEventType(webhookCall.eventType)) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, {
      message: 'Credential-bearing webhook calls cannot be replayed',
    });
  }

  const parsedPayload = ZWebhookPayloadSchema.safeParse(webhookCall.requestBody);

  if (!parsedPayload.success) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: 'Stored webhook payload is malformed and cannot be replayed',
    });
  }

  const teamId = extractReplayTeamId(webhookCall.requestBody, webhookCall.webhook.teamId);

  const claimed = await prisma.webhookCall.updateMany({
    where: {
      id: webhookCall.id,
      status: WebhookCallStatus.DEAD_LETTER,
    },
    data: {
      status: WebhookCallStatus.FAILED,
    },
  });

  if (claimed.count !== 1) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, {
      message: 'Dead-letter webhook call was already replayed',
    });
  }

  const eventId = webhookCall.eventId ?? `msg_${randomUUID().replace(/-/g, '')}`;

  try {
    await jobs.triggerJob({
      name: 'internal.execute-webhook',
      payload: {
        event: webhookCall.event,
        webhookId: webhookCall.webhookId,
        data: parsedPayload.data.payload,
        teamId,
        eventId,
      },
    });
  } catch (error) {
    await prisma.webhookCall
      .update({
        where: {
          id: webhookCall.id,
        },
        data: {
          status: WebhookCallStatus.DEAD_LETTER,
        },
      })
      .catch(() => null);

    throw error;
  }

  return {
    replayed: true,
    webhookCallId: webhookCall.id,
    webhookId: webhookCall.webhookId,
    eventId,
  };
};

export const findOrganisationWebhookDlqRoute = authenticatedProcedure
  .meta(findOrganisationWebhookDlqMeta)
  .input(ZFindOrganisationWebhookDlqRequestSchema)
  .output(ZFindOrganisationWebhookDlqResponseSchema)
  .query(async ({ input, ctx }) => {
    const { organisationId, webhookId, page, perPage } = input;

    const organisation = await prisma.organisation.findFirst({
      where: buildOrganisationWhereQuery({
        organisationId,
        userId: ctx.user.id,
        roles: [OrganisationMemberRole.ADMIN, OrganisationMemberRole.MANAGER],
      }),
      select: {
        id: true,
      },
    });

    if (!organisation) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Organisation not found',
      });
    }

    return await findWebhookDlqPage({
      where: {
        status: WebhookCallStatus.DEAD_LETTER,
        ...(webhookId ? { webhookId } : {}),
        webhook: {
          OR: [
            {
              organisationId: organisation.id,
            },
            {
              team: {
                organisationId: organisation.id,
              },
            },
          ],
        },
      },
      page,
      perPage,
    });
  });

export const replayOrganisationWebhookDlqRoute = authenticatedProcedure
  .meta(replayOrganisationWebhookDlqMeta)
  .input(ZReplayOrganisationWebhookDlqRequestSchema)
  .output(ZReplayWebhookDlqResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { organisationId, webhookCallId } = input;

    const organisation = await prisma.organisation.findFirst({
      where: buildOrganisationWhereQuery({
        organisationId,
        userId: ctx.user.id,
        roles: [OrganisationMemberRole.ADMIN, OrganisationMemberRole.MANAGER],
      }),
      select: {
        id: true,
      },
    });

    if (!organisation) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Organisation not found',
      });
    }

    return await replayWebhookDlqCall({
      id: webhookCallId,
      webhook: {
        OR: [
          {
            organisationId: organisation.id,
          },
          {
            team: {
              organisationId: organisation.id,
            },
          },
        ],
      },
    });
  });

export const findInstanceWebhookDlqRoute = adminProcedure
  .meta(findInstanceWebhookDlqMeta)
  .input(ZFindInstanceWebhookDlqRequestSchema)
  .output(ZFindInstanceWebhookDlqResponseSchema)
  .query(async ({ input }) => {
    const { webhookId, page, perPage } = input;

    return await findWebhookDlqPage({
      where: {
        status: WebhookCallStatus.DEAD_LETTER,
        ...(webhookId ? { webhookId } : {}),
      },
      page,
      perPage,
    });
  });

export const replayInstanceWebhookDlqRoute = adminProcedure
  .meta(replayInstanceWebhookDlqMeta)
  .input(ZReplayInstanceWebhookDlqRequestSchema)
  .output(ZReplayWebhookDlqResponseSchema)
  .mutation(async ({ input }) => {
    const { webhookCallId } = input;

    return await replayWebhookDlqCall({
      id: webhookCallId,
    });
  });

export const findTeamWebhookDlqRoute = authenticatedProcedure
  .meta(findTeamWebhookDlqMeta)
  .input(ZFindTeamWebhookDlqRequestSchema)
  .output(ZFindTeamWebhookDlqResponseSchema)
  .query(async ({ input, ctx }) => {
    const { webhookId, page, perPage } = input;

    const team = await prisma.team.findFirst({
      where: buildTeamWhereQuery({
        teamId: ctx.teamId,
        userId: ctx.user.id,
      }),
      select: {
        id: true,
      },
    });

    if (!team) {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'You do not have access to this team',
        statusCode: 403,
      });
    }

    return await findWebhookDlqPage({
      where: {
        status: WebhookCallStatus.DEAD_LETTER,
        ...(webhookId ? { webhookId } : {}),
        webhook: {
          teamId: team.id,
        },
      },
      page,
      perPage,
    });
  });

export const replayTeamWebhookDlqRoute = authenticatedProcedure
  .meta(replayTeamWebhookDlqMeta)
  .input(ZReplayTeamWebhookDlqRequestSchema)
  .output(ZReplayWebhookDlqResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { webhookCallId } = input;

    const team = await prisma.team.findFirst({
      where: buildTeamWhereQuery({
        teamId: ctx.teamId,
        userId: ctx.user.id,
      }),
      select: {
        id: true,
      },
    });

    if (!team) {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'You do not have access to this team',
        statusCode: 403,
      });
    }

    return await replayWebhookDlqCall({
      id: webhookCallId,
      webhook: {
        teamId: team.id,
      },
    });
  });
