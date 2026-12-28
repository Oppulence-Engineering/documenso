import { prisma } from '@documenso/prisma';
import type { WebhookTriggerEvents } from '@prisma/client';
import { WebhookScope } from '@prisma/client';
import { ORGANISATION_MEMBER_ROLE_PERMISSIONS_MAP } from '../../../constants/organisations';
import { AppError, AppErrorCode } from '../../../errors/app-error';
import { WEBHOOK_VERSION } from '../../../types/webhook-v2';
import { buildOrganisationWhereQuery } from '../../../utils/organisations';
import { assertSignedSubscriptionsOnly } from '../destination-policy';

export type ScopedWebhookData = {
  webhookUrl: string;
  eventTriggers: WebhookTriggerEvents[];
  secret: string | null;
  enabled: boolean;
};

type OrganisationActor = {
  userId: number;
  organisationId: string;
};

/**
 * Throws unless `userId` may manage the organisation. INSTANCE and ORGANISATION
 * tokens act as the organisation owner, so they pass this check naturally.
 */
export const assertCanManageOrganisationWebhooks = async ({ userId, organisationId }: OrganisationActor) => {
  const organisation = await prisma.organisation.findFirst({
    where: buildOrganisationWhereQuery({
      organisationId,
      userId,
      roles: ORGANISATION_MEMBER_ROLE_PERMISSIONS_MAP['MANAGE_ORGANISATION'],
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
};

/*
 * Organisation-scoped webhooks (V1 only; V2 subscriptions use dedicated V2 routes)
 */

export const createOrganisationWebhook = async ({
  userId,
  organisationId,
  ...data
}: ScopedWebhookData & OrganisationActor) => {
  await assertCanManageOrganisationWebhooks({ userId, organisationId });

  assertSignedSubscriptionsOnly();

  return await prisma.webhook.create({
    data: {
      ...data,
      version: WEBHOOK_VERSION.V1,
      scope: WebhookScope.ORGANISATION,
      userId,
      organisationId,
    },
  });
};

export const findOrganisationWebhooks = async ({ userId, organisationId }: OrganisationActor) => {
  await assertCanManageOrganisationWebhooks({ userId, organisationId });

  return await prisma.webhook.findMany({
    where: {
      version: WEBHOOK_VERSION.V1,
      scope: WebhookScope.ORGANISATION,
      organisationId,
    },
    orderBy: {
      createdAt: 'desc',
    },
  });
};

export const getOrganisationWebhookById = async ({
  id,
  userId,
  organisationId,
}: OrganisationActor & { id: string }) => {
  await assertCanManageOrganisationWebhooks({ userId, organisationId });

  return await prisma.webhook.findFirstOrThrow({
    where: {
      id,
      version: WEBHOOK_VERSION.V1,
      scope: WebhookScope.ORGANISATION,
      organisationId,
    },
  });
};

export const editOrganisationWebhook = async ({
  id,
  userId,
  organisationId,
  data,
}: OrganisationActor & { id: string; data: ScopedWebhookData }) => {
  await assertCanManageOrganisationWebhooks({ userId, organisationId });

  assertSignedSubscriptionsOnly();

  return await prisma.webhook.update({
    where: {
      id,
      version: WEBHOOK_VERSION.V1,
      scope: WebhookScope.ORGANISATION,
      organisationId,
    },
    data,
  });
};

export const deleteOrganisationWebhook = async ({ id, userId, organisationId }: OrganisationActor & { id: string }) => {
  await assertCanManageOrganisationWebhooks({ userId, organisationId });

  return await prisma.webhook.delete({
    where: {
      id,
      version: WEBHOOK_VERSION.V1,
      scope: WebhookScope.ORGANISATION,
      organisationId,
    },
  });
};

/*
 * Instance-scoped webhooks (V1 only). Authorization is the caller's job (adminProcedure).
 */

export const createInstanceWebhook = async ({ userId, ...data }: ScopedWebhookData & { userId: number }) => {
  assertSignedSubscriptionsOnly();

  return await prisma.webhook.create({
    data: {
      ...data,
      version: WEBHOOK_VERSION.V1,
      scope: WebhookScope.INSTANCE,
      userId,
    },
  });
};

export const findInstanceWebhooks = async () => {
  return await prisma.webhook.findMany({
    where: {
      version: WEBHOOK_VERSION.V1,
      scope: WebhookScope.INSTANCE,
    },
    orderBy: {
      createdAt: 'desc',
    },
  });
};

export const getInstanceWebhookById = async ({ id }: { id: string }) => {
  return await prisma.webhook.findFirstOrThrow({
    where: {
      id,
      version: WEBHOOK_VERSION.V1,
      scope: WebhookScope.INSTANCE,
    },
  });
};

export const editInstanceWebhook = async ({ id, data }: { id: string; data: ScopedWebhookData }) => {
  assertSignedSubscriptionsOnly();

  return await prisma.webhook.update({
    where: {
      id,
      version: WEBHOOK_VERSION.V1,
      scope: WebhookScope.INSTANCE,
    },
    data,
  });
};

export const deleteInstanceWebhook = async ({ id }: { id: string }) => {
  return await prisma.webhook.delete({
    where: {
      id,
      version: WEBHOOK_VERSION.V1,
      scope: WebhookScope.INSTANCE,
    },
  });
};
