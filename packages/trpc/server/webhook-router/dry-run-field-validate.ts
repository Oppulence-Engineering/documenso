import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import {
  assertValidationWebhookAccessible,
  evaluateFieldValidationResponse,
  FIELD_VALIDATE_TIMEOUT_MS,
} from '@documenso/lib/server-only/webhooks/v2/run-field-validation-hook';
import { Webhook } from '@documenso/lib/server-only/webhooks/v2/webhook';
import { WEBHOOK_V2_EVENT_TYPE } from '@documenso/lib/types/webhook-v2';
import { buildTeamWhereQuery } from '@documenso/lib/utils/teams';
import { prisma } from '@documenso/prisma';

import { authenticatedProcedure } from '../trpc';
import {
  dryRunFieldValidateMeta,
  ZDryRunFieldValidateRequestSchema,
  ZDryRunFieldValidateResponseSchema,
} from './dry-run-field-validate.types';

export const dryRunFieldValidateRoute = authenticatedProcedure
  .meta(dryRunFieldValidateMeta)
  .input(ZDryRunFieldValidateRequestSchema)
  .output(ZDryRunFieldValidateResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { webhookId, envelopeId, externalId, recipientId, recipientEmail, failMode, fields } = input;

    const team = await prisma.team.findFirst({
      where: buildTeamWhereQuery({
        teamId: ctx.teamId,
        userId: ctx.user.id,
      }),
      select: {
        id: true,
        organisationId: true,
      },
    });

    if (!team) {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'You do not have access to this team',
        statusCode: 403,
      });
    }

    await assertValidationWebhookAccessible({
      validationWebhookId: webhookId,
      teamId: team.id,
      organisationId: team.organisationId,
    });

    const webhook = await prisma.webhook.findUnique({
      where: {
        id: webhookId,
      },
      select: {
        id: true,
        webhookUrl: true,
        secret: true,
        enabled: true,
      },
    });

    if (!webhook || !webhook.enabled) {
      throw new AppError(AppErrorCode.INVALID_REQUEST, {
        message: 'Validation webhook is disabled or unavailable',
        statusCode: 400,
      });
    }

    const startedAt = Date.now();
    const result = await Webhook.sendSync({
      webhook,
      type: WEBHOOK_V2_EVENT_TYPE.FIELD_VALIDATE,
      timeoutMs: FIELD_VALIDATE_TIMEOUT_MS,
      data: {
        envelopeId,
        externalId,
        recipientId,
        recipientEmail,
        fields,
      },
    });
    const latencyMs = Math.max(0, Date.now() - startedAt);

    const outcome = evaluateFieldValidationResponse({
      result,
      failMode,
    });

    if (outcome.ok) {
      return {
        ok: true,
        webhookId: webhook.id,
        eventId: result.eventId,
        httpStatusCode: result.responseCode,
        latencyMs,
        bypassedFailOpen: Boolean(outcome.bypassedFailOpen),
        code: null,
        message: null,
        fieldErrors: [],
      };
    }

    return {
      ok: false,
      webhookId: webhook.id,
      eventId: result.eventId,
      httpStatusCode: result.responseCode,
      latencyMs,
      bypassedFailOpen: false,
      code: outcome.code,
      message: outcome.message,
      fieldErrors: outcome.fieldErrors ?? [],
    };
  });
