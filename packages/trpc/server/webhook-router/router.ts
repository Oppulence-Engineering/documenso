import { captureServerEvent } from '@documenso/lib/server-only/analytics/capture-server-event';
import { createWebhook } from '@documenso/lib/server-only/webhooks/create-webhook';
import { deleteWebhookById } from '@documenso/lib/server-only/webhooks/delete-webhook-by-id';
import { editWebhook } from '@documenso/lib/server-only/webhooks/edit-webhook';
import { getWebhookById } from '@documenso/lib/server-only/webhooks/get-webhook-by-id';
import { getWebhooksByTeamId } from '@documenso/lib/server-only/webhooks/get-webhooks-by-team-id';
import { triggerTestWebhook } from '@documenso/lib/server-only/webhooks/trigger-test-webhook';
import { fireAndForget } from '@documenso/lib/universal/fire-and-forget';
import { prisma } from '@documenso/prisma';

import { authenticatedProcedure, router } from '../trpc';
import { createExternal2FAEndpointRoute } from './create-external-2fa-endpoint';
import { deleteExternal2FAEndpointRoute } from './delete-external-2fa-endpoint';
import {
  findInstanceWebhookDlqRoute,
  findOrganisationWebhookDlqRoute,
  findTeamWebhookDlqRoute,
  replayInstanceWebhookDlqRoute,
  replayOrganisationWebhookDlqRoute,
  replayTeamWebhookDlqRoute,
} from './dlq-webhooks';
import { dryRunFieldValidateRoute } from './dry-run-field-validate';
import { findWebhookCallsRoute } from './find-webhook-calls';
import { getExternal2FAEndpointRoute } from './get-external-2fa-endpoint';
import {
  createInstanceWebhookRoute,
  deleteInstanceWebhookRoute,
  findInstanceWebhooksRoute,
  getInstanceWebhookRoute,
  updateInstanceWebhookRoute,
} from './instance/instance-webhooks';
import {
  createOrganisationWebhookRoute,
  deleteOrganisationWebhookRoute,
  findOrganisationWebhooksRoute,
  getOrganisationWebhookRoute,
  updateOrganisationWebhookRoute,
} from './organisation/organisation-webhooks';
import { resendWebhookCallRoute } from './resend-webhook-call';
import {
  ZCreateWebhookRequestSchema,
  ZDeleteWebhookRequestSchema,
  ZEditWebhookRequestSchema,
  ZGetWebhookByIdRequestSchema,
  ZTriggerTestWebhookRequestSchema,
} from './schema';
import { testExternal2FAEndpointRoute } from './test-external-2fa-endpoint';
import { updateExternal2FAEndpointRoute } from './update-external-2fa-endpoint';
import {
  createInstanceV2WebhookSubscriptionRoute,
  createOrganisationV2WebhookSubscriptionRoute,
  createV2WebhookSubscriptionRoute,
  deleteInstanceV2WebhookSubscriptionRoute,
  deleteOrganisationV2WebhookSubscriptionRoute,
  deleteV2WebhookSubscriptionRoute,
  findInstanceV2WebhookSubscriptionsRoute,
  findOrganisationV2WebhookSubscriptionsRoute,
  findV2WebhookSubscriptionsRoute,
  updateInstanceV2WebhookSubscriptionRoute,
  updateOrganisationV2WebhookSubscriptionRoute,
  updateV2WebhookSubscriptionRoute,
} from './v2-subscriptions';

export const webhookRouter = router({
  calls: {
    find: findWebhookCallsRoute,
    resend: resendWebhookCallRoute,
  },

  dlq: {
    find: findTeamWebhookDlqRoute,
    replay: replayTeamWebhookDlqRoute,
  },

  fieldValidate: {
    dryRun: dryRunFieldValidateRoute,
  },

  external2FAEndpoint: {
    get: getExternal2FAEndpointRoute,
    create: createExternal2FAEndpointRoute,
    update: updateExternal2FAEndpointRoute,
    delete: deleteExternal2FAEndpointRoute,
    test: testExternal2FAEndpointRoute,
  },

  v2Subscriptions: {
    find: findV2WebhookSubscriptionsRoute,
    create: createV2WebhookSubscriptionRoute,
    update: updateV2WebhookSubscriptionRoute,
    delete: deleteV2WebhookSubscriptionRoute,
    organisation: {
      find: findOrganisationV2WebhookSubscriptionsRoute,
      create: createOrganisationV2WebhookSubscriptionRoute,
      update: updateOrganisationV2WebhookSubscriptionRoute,
      delete: deleteOrganisationV2WebhookSubscriptionRoute,
    },
    instance: {
      find: findInstanceV2WebhookSubscriptionsRoute,
      create: createInstanceV2WebhookSubscriptionRoute,
      update: updateInstanceV2WebhookSubscriptionRoute,
      delete: deleteInstanceV2WebhookSubscriptionRoute,
    },
  },

  organisation: {
    create: createOrganisationWebhookRoute,
    find: findOrganisationWebhooksRoute,
    dlq: {
      find: findOrganisationWebhookDlqRoute,
      replay: replayOrganisationWebhookDlqRoute,
    },
    get: getOrganisationWebhookRoute,
    update: updateOrganisationWebhookRoute,
    delete: deleteOrganisationWebhookRoute,
  },

  instance: {
    create: createInstanceWebhookRoute,
    find: findInstanceWebhooksRoute,
    dlq: {
      find: findInstanceWebhookDlqRoute,
      replay: replayInstanceWebhookDlqRoute,
    },
    get: getInstanceWebhookRoute,
    update: updateInstanceWebhookRoute,
    delete: deleteInstanceWebhookRoute,
  },

  getTeamWebhooks: authenticatedProcedure.query(async ({ ctx }) => {
    ctx.logger.info({
      input: {
        teamId: ctx.teamId,
      },
    });

    return await getWebhooksByTeamId(ctx.teamId, ctx.user.id);
  }),

  getWebhookById: authenticatedProcedure.input(ZGetWebhookByIdRequestSchema).query(async ({ input, ctx }) => {
    const { id } = input;

    ctx.logger.info({
      input: {
        id,
      },
    });

    return await getWebhookById({
      id,
      userId: ctx.user.id,
      teamId: ctx.teamId,
    });
  }),

  createWebhook: authenticatedProcedure.input(ZCreateWebhookRequestSchema).mutation(async ({ input, ctx }) => {
    const { enabled, eventTriggers, secret, webhookUrl } = input;

    const webhook = await createWebhook({
      enabled,
      secret,
      webhookUrl,
      eventTriggers,
      teamId: ctx.teamId,
      userId: ctx.user.id,
    });

    fireAndForget(async () => {
      const team = await prisma.team.findFirst({
        where: { id: ctx.teamId },
        select: { organisationId: true },
      });

      captureServerEvent({
        event: 'App: Webhook Created',
        userId: ctx.user.id,
        teamId: ctx.teamId,
        organisationId: team?.organisationId,
        properties: {
          triggerCount: eventTriggers.length,
        },
      });
    });

    return webhook;
  }),

  deleteWebhook: authenticatedProcedure.input(ZDeleteWebhookRequestSchema).mutation(async ({ input, ctx }) => {
    const { id } = input;

    ctx.logger.info({
      input: {
        id,
      },
    });

    return await deleteWebhookById({
      id,
      teamId: ctx.teamId,
      userId: ctx.user.id,
    });
  }),

  editWebhook: authenticatedProcedure.input(ZEditWebhookRequestSchema).mutation(async ({ input, ctx }) => {
    const { id, ...data } = input;

    ctx.logger.info({
      input: {
        id,
      },
    });

    return await editWebhook({
      id,
      data,
      userId: ctx.user.id,
      teamId: ctx.teamId,
    });
  }),

  testWebhook: authenticatedProcedure.input(ZTriggerTestWebhookRequestSchema).mutation(async ({ input, ctx }) => {
    const { id, event } = input;

    ctx.logger.info({
      input: {
        id,
        event,
      },
    });

    return await triggerTestWebhook({
      id,
      event,
      userId: ctx.user.id,
      teamId: ctx.teamId,
    });
  }),
});
