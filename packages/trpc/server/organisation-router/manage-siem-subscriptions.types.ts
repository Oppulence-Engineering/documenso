import { ZSiemEventCategorySchema } from '@documenso/lib/server-only/siem/siem-event-stream';
import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc-instance';

export const createOrganisationSiemSubscriptionMeta: TrpcRouteMeta = {
  openapi: {
    method: 'POST',
    path: '/organisation/siem-subscription/create',
    summary: 'Create organisation real-time SIEM webhook subscription',
    description:
      'Creates a Standard Webhooks V2 subscription for siem.audit_event covering all DocumentAuditLog and UserSecurityAuditLog event types with optional category filtering.',
    tags: ['Organisation'],
  },
};

export const ZCreateOrganisationSiemSubscriptionRequestSchema = z.object({
  organisationId: z.string().min(1),
  webhookUrl: z.string().url(),
  categories: z.array(ZSiemEventCategorySchema).max(4).optional().default([]),
});

export const ZCreateOrganisationSiemSubscriptionResponseSchema = z.object({
  id: z.string(),
  organisationId: z.string(),
  webhookUrl: z.string(),
  categories: z.array(z.string()),
  secret: z.string(),
});

export const findOrganisationSiemSubscriptionsMeta: TrpcRouteMeta = {
  openapi: {
    method: 'GET',
    path: '/organisation/siem-subscription/find',
    summary: 'List organisation SIEM webhook subscriptions',
    description: 'Lists active Standard Webhooks V2 SIEM stream subscriptions for an organisation.',
    tags: ['Organisation'],
  },
};

export const ZFindOrganisationSiemSubscriptionsRequestSchema = z.object({
  organisationId: z.string().min(1),
});

export const ZFindOrganisationSiemSubscriptionsResponseSchema = z.object({
  subscriptions: z.array(
    z.object({
      id: z.string(),
      webhookUrl: z.string(),
      categories: z.array(z.string()),
      enabled: z.boolean(),
      createdAt: z.string(),
    }),
  ),
});

export const deleteOrganisationSiemSubscriptionMeta: TrpcRouteMeta = {
  openapi: {
    method: 'POST',
    path: '/organisation/siem-subscription/delete',
    summary: 'Delete organisation SIEM webhook subscription',
    description: 'Removes an organisation-level SIEM webhook subscription.',
    tags: ['Organisation'],
  },
};

export const ZDeleteOrganisationSiemSubscriptionRequestSchema = z.object({
  organisationId: z.string().min(1),
  id: z.string().min(1),
});

export const ZDeleteOrganisationSiemSubscriptionResponseSchema = z.object({
  deleted: z.boolean(),
});
