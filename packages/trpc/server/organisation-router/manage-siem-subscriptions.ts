import { assertCanManageOrganisationWebhooks } from '@documenso/lib/server-only/webhooks/scoped/scoped-webhooks';
import { Webhook } from '@documenso/lib/server-only/webhooks/v2/webhook';
import { WEBHOOK_V2_EVENT_TYPE, WEBHOOK_VERSION } from '@documenso/lib/types/webhook-v2';
import { prisma } from '@documenso/prisma';
import { WebhookScope } from '@prisma/client';

import { authenticatedProcedure } from '../trpc';
import {
  createOrganisationSiemSubscriptionMeta,
  deleteOrganisationSiemSubscriptionMeta,
  findOrganisationSiemSubscriptionsMeta,
  ZCreateOrganisationSiemSubscriptionRequestSchema,
  ZCreateOrganisationSiemSubscriptionResponseSchema,
  ZDeleteOrganisationSiemSubscriptionRequestSchema,
  ZDeleteOrganisationSiemSubscriptionResponseSchema,
  ZFindOrganisationSiemSubscriptionsRequestSchema,
  ZFindOrganisationSiemSubscriptionsResponseSchema,
} from './manage-siem-subscriptions.types';

export const createOrganisationSiemSubscriptionRoute = authenticatedProcedure
  .meta(createOrganisationSiemSubscriptionMeta)
  .input(ZCreateOrganisationSiemSubscriptionRequestSchema)
  .output(ZCreateOrganisationSiemSubscriptionResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { organisationId, webhookUrl, categories } = input;

    await assertCanManageOrganisationWebhooks({
      organisationId,
      userId: ctx.user.id,
    });

    const created = await Webhook.create({
      scope: WebhookScope.ORGANISATION,
      organisationId,
      userId: ctx.user.id,
      webhookUrl,
      events: [WEBHOOK_V2_EVENT_TYPE.SIEM_AUDIT_EVENT],
    });

    const uniqueCategories = Array.from(new Set(categories));

    if (uniqueCategories.length > 0) {
      await prisma.webhook.update({
        where: {
          id: created.id,
        },
        data: {
          siemCategories: uniqueCategories,
        },
      });
    }

    return {
      id: created.id,
      organisationId,
      webhookUrl: created.webhookUrl,
      categories: uniqueCategories,
      secret: created.secret ?? '',
    };
  });

export const findOrganisationSiemSubscriptionsRoute = authenticatedProcedure
  .meta(findOrganisationSiemSubscriptionsMeta)
  .input(ZFindOrganisationSiemSubscriptionsRequestSchema)
  .output(ZFindOrganisationSiemSubscriptionsResponseSchema)
  .query(async ({ input, ctx }) => {
    const { organisationId } = input;

    await assertCanManageOrganisationWebhooks({
      organisationId,
      userId: ctx.user.id,
    });

    const rows = await prisma.webhook.findMany({
      where: {
        organisationId,
        scope: WebhookScope.ORGANISATION,
        version: WEBHOOK_VERSION.V2,
        events: {
          has: WEBHOOK_V2_EVENT_TYPE.SIEM_AUDIT_EVENT,
        },
      },
      select: {
        id: true,
        webhookUrl: true,
        siemCategories: true,
        enabled: true,
        createdAt: true,
      },
      orderBy: {
        createdAt: 'asc',
      },
    });

    return {
      subscriptions: rows.map((row) => ({
        id: row.id,
        webhookUrl: row.webhookUrl,
        categories: row.siemCategories,
        enabled: row.enabled,
        createdAt: row.createdAt.toISOString(),
      })),
    };
  });

export const deleteOrganisationSiemSubscriptionRoute = authenticatedProcedure
  .meta(deleteOrganisationSiemSubscriptionMeta)
  .input(ZDeleteOrganisationSiemSubscriptionRequestSchema)
  .output(ZDeleteOrganisationSiemSubscriptionResponseSchema)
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
        events: {
          has: WEBHOOK_V2_EVENT_TYPE.SIEM_AUDIT_EVENT,
        },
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
