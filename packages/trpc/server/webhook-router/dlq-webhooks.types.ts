import { WebhookCallStatus, WebhookTriggerEvents } from '@prisma/client';
import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc-instance';

export const ZWebhookDlqCallSchema = z.object({
  id: z.string(),
  webhookId: z.string(),
  url: z.string(),
  status: z.nativeEnum(WebhookCallStatus),
  event: z.nativeEnum(WebhookTriggerEvents).nullable(),
  eventType: z.string().nullable(),
  eventId: z.string().nullable(),
  responseCode: z.number(),
  createdAt: z.date(),
});

export const findOrganisationWebhookDlqMeta: TrpcRouteMeta = {
  openapi: {
    method: 'GET',
    path: '/organisation/{organisationId}/webhook/dlq',
    summary: 'List dead-letter webhook calls for an organisation',
    description: 'Returns webhook calls in DEAD_LETTER status belonging to the organisation or its teams.',
    tags: ['Webhooks'],
  },
};

export const ZFindOrganisationWebhookDlqRequestSchema = z.object({
  organisationId: z.string(),
  webhookId: z.string().optional(),
  page: z.coerce.number().int().min(1).default(1),
  perPage: z.coerce.number().int().min(1).max(100).default(25),
});

export const ZFindOrganisationWebhookDlqResponseSchema = z.object({
  data: z.array(ZWebhookDlqCallSchema),
  count: z.number(),
  currentPage: z.number(),
  perPage: z.number(),
  totalPages: z.number(),
});

export const replayOrganisationWebhookDlqMeta: TrpcRouteMeta = {
  openapi: {
    method: 'POST',
    path: '/organisation/{organisationId}/webhook/dlq/{webhookCallId}/replay',
    summary: 'Replay a dead-letter webhook call for an organisation',
    description:
      'Re-enqueues a dead-letter webhook call while preserving its original webhook-id for receiver idempotency.',
    tags: ['Webhooks'],
  },
};

export const ZReplayOrganisationWebhookDlqRequestSchema = z.object({
  organisationId: z.string(),
  webhookCallId: z.string(),
});

export const ZReplayWebhookDlqResponseSchema = z.object({
  replayed: z.boolean(),
  webhookCallId: z.string(),
  webhookId: z.string(),
  eventId: z.string().nullable(),
});

export const findInstanceWebhookDlqMeta: TrpcRouteMeta = {
  openapi: {
    method: 'GET',
    path: '/admin/webhook/dlq',
    summary: 'List dead-letter webhook calls across the instance',
    description: 'Admin-only endpoint returning webhook calls in DEAD_LETTER status.',
    tags: ['Admin', 'Webhooks'],
  },
};

export const ZFindInstanceWebhookDlqRequestSchema = z.object({
  webhookId: z.string().optional(),
  page: z.coerce.number().int().min(1).default(1),
  perPage: z.coerce.number().int().min(1).max(100).default(25),
});

export const ZFindInstanceWebhookDlqResponseSchema = ZFindOrganisationWebhookDlqResponseSchema;

export const replayInstanceWebhookDlqMeta: TrpcRouteMeta = {
  openapi: {
    method: 'POST',
    path: '/admin/webhook/dlq/{webhookCallId}/replay',
    summary: 'Replay a dead-letter webhook call (instance admin)',
    description: 'Admin-only endpoint that re-enqueues a dead-letter webhook call preserving its exact webhook-id.',
    tags: ['Admin', 'Webhooks'],
  },
};

export const ZReplayInstanceWebhookDlqRequestSchema = z.object({
  webhookCallId: z.string(),
});

export const findTeamWebhookDlqMeta: TrpcRouteMeta = {
  openapi: {
    method: 'GET',
    path: '/webhook/dlq',
    summary: 'List dead-letter webhook calls for the active team',
    description: 'Returns paginated webhook calls in DEAD_LETTER status belonging to the caller team.',
    tags: ['Webhooks'],
  },
};

export const ZFindTeamWebhookDlqRequestSchema = z.object({
  webhookId: z.string().min(1).optional(),
  page: z.coerce.number().int().min(1).default(1),
  perPage: z.coerce.number().int().min(1).max(100).default(25),
});

export const ZFindTeamWebhookDlqResponseSchema = ZFindOrganisationWebhookDlqResponseSchema;

export const replayTeamWebhookDlqMeta: TrpcRouteMeta = {
  openapi: {
    method: 'POST',
    path: '/webhook/dlq/{webhookCallId}/replay',
    summary: 'Replay a dead-letter webhook call for the active team',
    description:
      'Re-enqueues a dead-lettered webhook call for the caller team while preserving its original Standard Webhooks webhook-id. Credential-bearing events (2FA/OTP/delivery.dispatch/field.validate) are rejected fail-closed.',
    tags: ['Webhooks'],
  },
};

export const ZReplayTeamWebhookDlqRequestSchema = z.object({
  webhookCallId: z.string().min(1),
});
