import { ORGANISATION_MEMBER_ROLE_PERMISSIONS_MAP } from '@documenso/lib/constants/organisations';
import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { jobs } from '@documenso/lib/jobs/client';
import { ZWebhookPayloadSchema } from '@documenso/lib/types/webhook-payload';
import { isWebhookV2ReplayableEventType } from '@documenso/lib/types/webhook-v2';
import { buildOrganisationWhereQuery } from '@documenso/lib/utils/organisations';
import { prisma } from '@documenso/prisma';
import { WebhookCallStatus } from '@prisma/client';

import { adminProcedure, authenticatedProcedure } from '../trpc';
import {
  findInstanceWebhookDlqMeta,
  findOrganisationWebhookDlqMeta,
  replayInstanceWebhookDlqMeta,
  replayOrganisationWebhookDlqMeta,
  ZFindInstanceWebhookDlqRequestSchema,
  ZFindInstanceWebhookDlqResponseSchema,
  ZFindOrganisationWebhookDlqRequestSchema,
  ZFindOrganisationWebhookDlqResponseSchema,
  ZReplayInstanceWebhookDlqRequestSchema,
  ZReplayOrganisationWebhookDlqRequestSchema,
  ZReplayWebhookDlqResponseSchema,
} from './dlq-webhooks.types';

const extractReplayTeamId = (requestBody: unknown, fallbackTeamId: number | null): number | undefined => {
  if (typeof requestBody === 'object' && requestBody !== null && 'teamId' in requestBody) {
    const candidate = (requestBody as { teamId?: unknown }).teamId;
    if (typeof candidate === 'number' && Number.isInteger(candidate) && candidate > 0) {
      return candidate;
    }
  }

  return fallbackTeamId ?? undefined;
};

export const findOrganisationWebhookDlqRoute = authenticatedProcedure
  .meta(findOrganisationWebhookDlqMeta)
  .input(ZFindOrganisationWebhookDlqRequestSchema)
  .output(ZFindOrganisationWebhookDlqResponseSchema)
  .query(async ({ input, ctx }) => {
    const { organisationId, webhookId, page, perPage } = input;
    const { user } = ctx;

    const organisation = await prisma.organisation.findFirst({
      where: buildOrganisationWhereQuery({
        organisationId,
        userId: user.id,
        roles: ORGANISATION_MEMBER_ROLE_PERMISSIONS_MAP.MANAGE_ORGANISATION,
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

    const where = {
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
    };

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
  });

export const replayOrganisationWebhookDlqRoute = authenticatedProcedure
  .meta(replayOrganisationWebhookDlqMeta)
  .input(ZReplayOrganisationWebhookDlqRequestSchema)
  .output(ZReplayWebhookDlqResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { organisationId, webhookCallId } = input;
    const { user } = ctx;

    const organisation = await prisma.organisation.findFirst({
      where: buildOrganisationWhereQuery({
        organisationId,
        userId: user.id,
        roles: ORGANISATION_MEMBER_ROLE_PERMISSIONS_MAP.MANAGE_ORGANISATION,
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

    const webhookCall = await prisma.webhookCall.findFirst({
      where: {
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
      },
      include: {
        webhook: {
          select: {
            id: true,
            teamId: true,
          },
        },
      },
    });

    if (!webhookCall) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Webhook call not found',
      });
    }

    if (!webhookCall.event || !isWebhookV2ReplayableEventType(webhookCall.eventType)) {
      throw new AppError(AppErrorCode.INVALID_REQUEST, {
        message: 'Credential-bearing webhook calls cannot be replayed',
      });
    }

    const { payload: data } = ZWebhookPayloadSchema.parse(webhookCall.requestBody);
    const teamId = extractReplayTeamId(webhookCall.requestBody, webhookCall.webhook.teamId);

    await jobs.triggerJob({
      name: 'internal.execute-webhook',
      payload: {
        event: webhookCall.event,
        webhookId: webhookCall.webhookId,
        data,
        teamId,
        eventId: webhookCall.eventId ?? undefined,
      },
    });

    return {
      replayed: true,
      webhookCallId: webhookCall.id,
      webhookId: webhookCall.webhookId,
      eventId: webhookCall.eventId,
    };
  });

export const findInstanceWebhookDlqRoute = adminProcedure
  .meta(findInstanceWebhookDlqMeta)
  .input(ZFindInstanceWebhookDlqRequestSchema)
  .output(ZFindInstanceWebhookDlqResponseSchema)
  .query(async ({ input }) => {
    const { webhookId, page, perPage } = input;

    const where = {
      status: WebhookCallStatus.DEAD_LETTER,
      ...(webhookId ? { webhookId } : {}),
    };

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
  });

export const replayInstanceWebhookDlqRoute = adminProcedure
  .meta(replayInstanceWebhookDlqMeta)
  .input(ZReplayInstanceWebhookDlqRequestSchema)
  .output(ZReplayWebhookDlqResponseSchema)
  .mutation(async ({ input }) => {
    const { webhookCallId } = input;

    const webhookCall = await prisma.webhookCall.findFirst({
      where: {
        id: webhookCallId,
      },
      include: {
        webhook: {
          select: {
            id: true,
            teamId: true,
          },
        },
      },
    });

    if (!webhookCall) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Webhook call not found',
      });
    }

    if (!webhookCall.event || !isWebhookV2ReplayableEventType(webhookCall.eventType)) {
      throw new AppError(AppErrorCode.INVALID_REQUEST, {
        message: 'Credential-bearing webhook calls cannot be replayed',
      });
    }

    const { payload: data } = ZWebhookPayloadSchema.parse(webhookCall.requestBody);
    const teamId = extractReplayTeamId(webhookCall.requestBody, webhookCall.webhook.teamId);

    await jobs.triggerJob({
      name: 'internal.execute-webhook',
      payload: {
        event: webhookCall.event,
        webhookId: webhookCall.webhookId,
        data,
        teamId,
        eventId: webhookCall.eventId ?? undefined,
      },
    });

    return {
      replayed: true,
      webhookCallId: webhookCall.id,
      webhookId: webhookCall.webhookId,
      eventId: webhookCall.eventId,
    };
  });
