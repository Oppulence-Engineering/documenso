import { assertTeamManager } from '@documenso/lib/server-only/team/assert-team-manager';
import { assertCanManageOrganisationWebhooks } from '@documenso/lib/server-only/webhooks/scoped/scoped-webhooks';
import { Webhook } from '@documenso/lib/server-only/webhooks/v2/webhook';
import { WEBHOOK_V2_EVENT_TYPE, WEBHOOK_VERSION } from '@documenso/lib/types/webhook-v2';
import { prisma } from '@documenso/prisma';
import { WebhookScope } from '@prisma/client';
import { z } from 'zod';

import { adminProcedure, authenticatedProcedure } from '../trpc';

const ZV2TeamSubscribableEventSchema = z.enum([
  WEBHOOK_V2_EVENT_TYPE.OTP_DISPATCH,
  WEBHOOK_V2_EVENT_TYPE.ENVELOPE_EMAIL_BOUNCED,
  WEBHOOK_V2_EVENT_TYPE.RECIPIENT_EXTERNAL_2FA_REQUESTED,
  WEBHOOK_V2_EVENT_TYPE.ENVELOPE_REVISION_REQUESTED,
  WEBHOOK_V2_EVENT_TYPE.ENVELOPE_BATCH_COMPLETED,
  WEBHOOK_V2_EVENT_TYPE.FIELD_VALIDATE,
  WEBHOOK_V2_EVENT_TYPE.ENVELOPE_ACTIVITY,
  WEBHOOK_V2_EVENT_TYPE.RECIPIENT_REASSIGNED,
  WEBHOOK_V2_EVENT_TYPE.ENVELOPE_EXPIRED,
  WEBHOOK_V2_EVENT_TYPE.DELIVERY_DISPATCH,
]);

const ZV2SubscribableEventSchema = z.enum([
  WEBHOOK_V2_EVENT_TYPE.OTP_DISPATCH,
  WEBHOOK_V2_EVENT_TYPE.ENVELOPE_EMAIL_BOUNCED,
  WEBHOOK_V2_EVENT_TYPE.RECIPIENT_EXTERNAL_2FA_REQUESTED,
  WEBHOOK_V2_EVENT_TYPE.ENVELOPE_REVISION_REQUESTED,
  WEBHOOK_V2_EVENT_TYPE.ENVELOPE_BATCH_COMPLETED,
  WEBHOOK_V2_EVENT_TYPE.FIELD_VALIDATE,
  WEBHOOK_V2_EVENT_TYPE.SIEM_AUDIT_EVENT,
  WEBHOOK_V2_EVENT_TYPE.ENVELOPE_ACTIVITY,
  WEBHOOK_V2_EVENT_TYPE.RECIPIENT_REASSIGNED,
  WEBHOOK_V2_EVENT_TYPE.ENVELOPE_EXPIRED,
  WEBHOOK_V2_EVENT_TYPE.DELIVERY_DISPATCH,
]);

export const ZCreateV2WebhookSubscriptionRequestSchema = z.object({
  webhookUrl: z.string().url(),
  events: z.array(ZV2TeamSubscribableEventSchema).min(1),
});

export const ZCreateInstanceV2WebhookSubscriptionRequestSchema = z.object({
  webhookUrl: z.string().url(),
  events: z.array(ZV2SubscribableEventSchema).min(1),
});

export const ZCreateV2WebhookSubscriptionResponseSchema = z.object({
  id: z.string(),
  webhookUrl: z.string(),
  events: z.array(z.string()),
  secret: z.string(),
});

export const ZUpdateV2WebhookSubscriptionRequestSchema = z.object({
  id: z.string().min(1),
  data: z.object({
    webhookUrl: z.string().url(),
  }),
});

export const ZDeleteV2WebhookSubscriptionRequestSchema = z.object({
  id: z.string().min(1),
});

export const ZFindOrganisationV2WebhookSubscriptionsRequestSchema = z.object({
  organisationId: z.string().min(1),
});

export const ZCreateOrganisationV2WebhookSubscriptionRequestSchema = z.object({
  organisationId: z.string().min(1),
  webhookUrl: z.string().url(),
  events: z.array(ZV2SubscribableEventSchema).min(1),
});

export const ZUpdateOrganisationV2WebhookSubscriptionRequestSchema = z.object({
  organisationId: z.string().min(1),
  id: z.string().min(1),
  data: z.object({
    webhookUrl: z.string().url(),
  }),
});

export const ZDeleteOrganisationV2WebhookSubscriptionRequestSchema = z.object({
  organisationId: z.string().min(1),
  id: z.string().min(1),
});

export const createV2WebhookSubscriptionRoute = authenticatedProcedure
  .input(ZCreateV2WebhookSubscriptionRequestSchema)
  .output(ZCreateV2WebhookSubscriptionResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { webhookUrl, events } = input;

    await assertTeamManager({
      teamId: ctx.teamId,
      userId: ctx.user.id,
    });

    const webhook = await Webhook.create({
      teamId: ctx.teamId,
      userId: ctx.user.id,
      webhookUrl,
      events,
    });

    return {
      id: webhook.id,
      webhookUrl: webhook.webhookUrl,
      events: webhook.events,
      secret: webhook.secret ?? '',
    };
  });

export const findV2WebhookSubscriptionsRoute = authenticatedProcedure.query(async ({ ctx }) => {
  await assertTeamManager({
    teamId: ctx.teamId,
    userId: ctx.user.id,
  });

  return await prisma.webhook.findMany({
    where: {
      teamId: ctx.teamId,
      scope: WebhookScope.TEAM,
      version: WEBHOOK_VERSION.V2,
    },
    select: {
      id: true,
      webhookUrl: true,
      events: true,
      enabled: true,
      createdAt: true,
      updatedAt: true,
    },
    orderBy: {
      createdAt: 'asc',
    },
  });
});

export const updateV2WebhookSubscriptionRoute = authenticatedProcedure
  .input(ZUpdateV2WebhookSubscriptionRequestSchema)
  .mutation(async ({ input, ctx }) => {
    const { id, data } = input;

    await assertTeamManager({
      teamId: ctx.teamId,
      userId: ctx.user.id,
    });

    const existing = await prisma.webhook.findFirst({
      where: {
        id,
        teamId: ctx.teamId,
        scope: WebhookScope.TEAM,
        version: WEBHOOK_VERSION.V2,
      },
      select: {
        id: true,
      },
    });

    if (!existing) {
      return null;
    }

    const updated = await Webhook.updateUrl({
      id: existing.id,
      webhookUrl: data.webhookUrl,
    });

    return {
      id: updated.id,
      webhookUrl: updated.webhookUrl,
      events: updated.events,
    };
  });

export const deleteV2WebhookSubscriptionRoute = authenticatedProcedure
  .input(ZDeleteV2WebhookSubscriptionRequestSchema)
  .mutation(async ({ input, ctx }) => {
    const { id } = input;

    await assertTeamManager({
      teamId: ctx.teamId,
      userId: ctx.user.id,
    });

    const existing = await prisma.webhook.findFirst({
      where: {
        id,
        teamId: ctx.teamId,
        scope: WebhookScope.TEAM,
        version: WEBHOOK_VERSION.V2,
      },
      select: {
        id: true,
      },
    });

    if (!existing) {
      return {
        deleted: false,
      };
    }

    await Webhook.delete({
      id: existing.id,
    });

    return {
      deleted: true,
    };
  });

export const findOrganisationV2WebhookSubscriptionsRoute = authenticatedProcedure
  .input(ZFindOrganisationV2WebhookSubscriptionsRequestSchema)
  .query(async ({ input, ctx }) => {
    const { organisationId } = input;

    await assertCanManageOrganisationWebhooks({
      organisationId,
      userId: ctx.user.id,
    });

    return await prisma.webhook.findMany({
      where: {
        organisationId,
        scope: WebhookScope.ORGANISATION,
        version: WEBHOOK_VERSION.V2,
      },
      select: {
        id: true,
        webhookUrl: true,
        events: true,
        enabled: true,
        createdAt: true,
        updatedAt: true,
      },
      orderBy: {
        createdAt: 'asc',
      },
    });
  });

export const createOrganisationV2WebhookSubscriptionRoute = authenticatedProcedure
  .input(ZCreateOrganisationV2WebhookSubscriptionRequestSchema)
  .output(ZCreateV2WebhookSubscriptionResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { organisationId, webhookUrl, events } = input;

    await assertCanManageOrganisationWebhooks({
      organisationId,
      userId: ctx.user.id,
    });

    const webhook = await Webhook.create({
      scope: WebhookScope.ORGANISATION,
      organisationId,
      userId: ctx.user.id,
      webhookUrl,
      events,
    });

    return {
      id: webhook.id,
      webhookUrl: webhook.webhookUrl,
      events: webhook.events,
      secret: webhook.secret ?? '',
    };
  });

export const updateOrganisationV2WebhookSubscriptionRoute = authenticatedProcedure
  .input(ZUpdateOrganisationV2WebhookSubscriptionRequestSchema)
  .mutation(async ({ input, ctx }) => {
    const { organisationId, id, data } = input;

    await assertCanManageOrganisationWebhooks({
      organisationId,
      userId: ctx.user.id,
    });

    const existing = await prisma.webhook.findFirst({
      where: {
        id,
        organisationId,
        scope: WebhookScope.ORGANISATION,
        version: WEBHOOK_VERSION.V2,
      },
      select: {
        id: true,
      },
    });

    if (!existing) {
      return null;
    }

    const updated = await Webhook.updateUrl({
      id: existing.id,
      webhookUrl: data.webhookUrl,
    });

    return {
      id: updated.id,
      webhookUrl: updated.webhookUrl,
      events: updated.events,
    };
  });

export const deleteOrganisationV2WebhookSubscriptionRoute = authenticatedProcedure
  .input(ZDeleteOrganisationV2WebhookSubscriptionRequestSchema)
  .mutation(async ({ input, ctx }) => {
    const { organisationId, id } = input;

    await assertCanManageOrganisationWebhooks({
      organisationId,
      userId: ctx.user.id,
    });

    const existing = await prisma.webhook.findFirst({
      where: {
        id,
        organisationId,
        scope: WebhookScope.ORGANISATION,
        version: WEBHOOK_VERSION.V2,
      },
      select: {
        id: true,
      },
    });

    if (!existing) {
      return {
        deleted: false,
      };
    }

    await Webhook.delete({
      id: existing.id,
    });

    return {
      deleted: true,
    };
  });

export const findInstanceV2WebhookSubscriptionsRoute = adminProcedure.query(async () => {
  return await prisma.webhook.findMany({
    where: {
      scope: WebhookScope.INSTANCE,
      version: WEBHOOK_VERSION.V2,
    },
    select: {
      id: true,
      webhookUrl: true,
      events: true,
      enabled: true,
      createdAt: true,
      updatedAt: true,
    },
    orderBy: {
      createdAt: 'asc',
    },
  });
});

export const createInstanceV2WebhookSubscriptionRoute = adminProcedure
  .input(ZCreateInstanceV2WebhookSubscriptionRequestSchema)
  .output(ZCreateV2WebhookSubscriptionResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { webhookUrl, events } = input;

    const webhook = await Webhook.create({
      scope: WebhookScope.INSTANCE,
      userId: ctx.user.id,
      webhookUrl,
      events,
    });

    return {
      id: webhook.id,
      webhookUrl: webhook.webhookUrl,
      events: webhook.events,
      secret: webhook.secret ?? '',
    };
  });

export const updateInstanceV2WebhookSubscriptionRoute = adminProcedure
  .input(ZUpdateV2WebhookSubscriptionRequestSchema)
  .mutation(async ({ input }) => {
    const { id, data } = input;

    const existing = await prisma.webhook.findFirst({
      where: {
        id,
        scope: WebhookScope.INSTANCE,
        version: WEBHOOK_VERSION.V2,
      },
      select: {
        id: true,
      },
    });

    if (!existing) {
      return null;
    }

    const updated = await Webhook.updateUrl({
      id: existing.id,
      webhookUrl: data.webhookUrl,
    });

    return {
      id: updated.id,
      webhookUrl: updated.webhookUrl,
      events: updated.events,
    };
  });

export const deleteInstanceV2WebhookSubscriptionRoute = adminProcedure
  .input(ZDeleteV2WebhookSubscriptionRequestSchema)
  .mutation(async ({ input }) => {
    const { id } = input;

    const existing = await prisma.webhook.findFirst({
      where: {
        id,
        scope: WebhookScope.INSTANCE,
        version: WEBHOOK_VERSION.V2,
      },
      select: {
        id: true,
      },
    });

    if (!existing) {
      return {
        deleted: false,
      };
    }

    await Webhook.delete({
      id: existing.id,
    });

    return {
      deleted: true,
    };
  });
