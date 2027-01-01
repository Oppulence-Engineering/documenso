import { randomUUID } from 'node:crypto';
import { TEAM_MEMBER_ROLE_PERMISSIONS_MAP } from '@documenso/lib/constants/teams';
import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { jobs } from '@documenso/lib/jobs/client';
import { assertWebhookReplayAllowed } from '@documenso/lib/server-only/webhooks/destination-policy';
import { parseQueuedWebhookCall } from '@documenso/lib/types/webhook-payload';
import { isWebhookV2ReplayableEventType } from '@documenso/lib/types/webhook-v2';
import { buildTeamWhereQuery } from '@documenso/lib/utils/teams';
import { prisma } from '@documenso/prisma';
import { WebhookCallStatus } from '@prisma/client';

import { authenticatedProcedure } from '../trpc';
import { ZResendWebhookCallRequestSchema, ZResendWebhookCallResponseSchema } from './resend-webhook-call.types';

export const resendWebhookCallRoute = authenticatedProcedure
  .input(ZResendWebhookCallRequestSchema)
  .output(ZResendWebhookCallResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { teamId, user } = ctx;
    const { webhookId, webhookCallId } = input;

    ctx.logger.info({
      input: {
        webhookId,
        webhookCallId,
      },
    });

    const webhookCall = await prisma.webhookCall.findFirst({
      where: {
        id: webhookCallId,
        webhook: {
          id: webhookId,
          team: buildTeamWhereQuery({
            teamId,
            userId: user.id,
            roles: TEAM_MEMBER_ROLE_PERMISSIONS_MAP.MANAGE_TEAM,
          }),
        },
      },
      include: {
        webhook: {
          select: {
            version: true,
            enabled: true,
          },
        },
      },
    });

    if (!webhookCall) {
      throw new AppError(AppErrorCode.NOT_FOUND);
    }

    if (!webhookCall.webhook.enabled) {
      throw new AppError(AppErrorCode.INVALID_REQUEST, {
        message: 'Enable the webhook endpoint before resending webhook calls',
      });
    }

    assertWebhookReplayAllowed(webhookCall.url);

    // Credential-bearing V2 calls (such as external 2FA OTP deliveries) are redacted and cannot be replayed.
    if (!webhookCall.event || !isWebhookV2ReplayableEventType(webhookCall.eventType)) {
      throw new AppError(AppErrorCode.INVALID_REQUEST, {
        message: 'Credential-bearing webhook calls cannot be resent',
      });
    }

    // `requestBody` stores the full delivery envelope; unwrap to the inner
    // document so the handler doesn't wrap it a second time.
    const parsedPayload = parseQueuedWebhookCall(webhookCall, webhookCall.webhook.version);

    if (!parsedPayload) {
      throw new AppError(AppErrorCode.INVALID_BODY, {
        message: 'Stored webhook payload is malformed and cannot be resent',
      });
    }

    const wasDeadLetter = webhookCall.status === WebhookCallStatus.DEAD_LETTER;

    if (wasDeadLetter) {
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
          message: 'Dead-letter webhook call was already resent',
        });
      }
    }

    const eventId = webhookCall.eventId ?? `msg_${randomUUID().replace(/-/g, '')}`;

    try {
      await jobs.triggerJob({
        name: 'internal.execute-webhook',
        payload: {
          event: webhookCall.event,
          webhookId,
          data: parsedPayload.data,
          eventTimestamp: parsedPayload.eventTimestamp,
          teamId,
          eventId,
        },
      });
    } catch (error) {
      if (wasDeadLetter) {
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
      }

      throw error;
    }
  });
