import { TEAM_MEMBER_ROLE_PERMISSIONS_MAP } from '@documenso/lib/constants/teams';
import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { assertRateLimit } from '@documenso/lib/server-only/rate-limit/rate-limit-middleware';
import { dryRunFieldValidateRateLimit } from '@documenso/lib/server-only/rate-limit/rate-limits';
import {
  evaluateFieldValidationResponse,
  FIELD_VALIDATE_TIMEOUT_MS,
} from '@documenso/lib/server-only/webhooks/v2/run-field-validation-hook';
import { Webhook } from '@documenso/lib/server-only/webhooks/v2/webhook';
import { WEBHOOK_V2_EVENT_TYPE, WEBHOOK_VERSION } from '@documenso/lib/types/webhook-v2';
import { isAdmin } from '@documenso/lib/utils/is-admin';
import { buildOrganisationWhereQuery } from '@documenso/lib/utils/organisations';
import { buildTeamWhereQuery } from '@documenso/lib/utils/teams';
import { prisma } from '@documenso/prisma';
import { OrganisationMemberRole, type Prisma, WebhookScope } from '@prisma/client';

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
    const { webhookId, externalId, recipientEmail, failMode, fields } = input;

    assertRateLimit(
      await dryRunFieldValidateRateLimit.check({
        ip: ctx.metadata.requestMetadata.ipAddress ?? 'unknown',
        identifier: String(ctx.teamId),
      }),
    );

    const team = await prisma.team.findFirst({
      where: buildTeamWhereQuery({
        teamId: ctx.teamId,
        userId: ctx.user.id,
        roles: TEAM_MEMBER_ROLE_PERMISSIONS_MAP.MANAGE_TEAM,
      }),
      select: {
        id: true,
        organisationId: true,
      },
    });

    if (!team) {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'You do not have permission to test validation webhooks for this team',
        statusCode: 403,
      });
    }

    const canManageOrg = Boolean(
      await prisma.organisation.findFirst({
        where: buildOrganisationWhereQuery({
          organisationId: team.organisationId,
          userId: ctx.user.id,
          roles: [OrganisationMemberRole.ADMIN, OrganisationMemberRole.MANAGER],
        }),
        select: {
          id: true,
        },
      }),
    );

    const actorUser = await prisma.user.findUnique({
      where: {
        id: ctx.user.id,
      },
      select: {
        roles: true,
      },
    });

    const canManageInstance = actorUser ? isAdmin(actorUser) : false;

    const allowedScopes: Prisma.WebhookWhereInput[] = [
      {
        scope: WebhookScope.TEAM,
        teamId: team.id,
      },
    ];

    if (canManageOrg) {
      allowedScopes.push({
        scope: WebhookScope.ORGANISATION,
        organisationId: team.organisationId,
      });
    }

    if (canManageInstance) {
      allowedScopes.push({
        scope: WebhookScope.INSTANCE,
      });
    }

    const webhook = await prisma.webhook.findFirst({
      where: {
        id: webhookId,
        version: WEBHOOK_VERSION.V2,
        events: {
          has: WEBHOOK_V2_EVENT_TYPE.FIELD_VALIDATE,
        },
        OR: allowedScopes,
      },
      select: {
        id: true,
        webhookUrl: true,
        secret: true,
        enabled: true,
      },
    });

    if (!webhook) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Validation webhook not found in your authorized scope',
        statusCode: 404,
      });
    }

    if (!webhook.enabled) {
      throw new AppError(AppErrorCode.INVALID_REQUEST, {
        message: 'Validation webhook is disabled or unavailable',
        statusCode: 400,
      });
    }

    // Force deterministic synthetic dry-run identifiers so callers cannot forge signed payloads
    // referencing production envelope or recipient IDs.
    const startedAt = Date.now();
    const result = await Webhook.sendSync({
      webhook,
      type: WEBHOOK_V2_EVENT_TYPE.FIELD_VALIDATE,
      timeoutMs: FIELD_VALIDATE_TIMEOUT_MS,
      data: {
        envelopeId: 'env_dry_run',
        externalId,
        recipientId: 0,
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
