import { EXECUTE_WEBHOOK_JOB_DEFINITION } from '@documenso/lib/jobs/definitions/internal/execute-webhook';
import { run } from '@documenso/lib/jobs/definitions/internal/execute-webhook.handler';
import { getAllWebhooksByEventTrigger } from '@documenso/lib/server-only/webhooks/get-all-webhooks-by-event-trigger';
import { generateSampleWebhookPayload } from '@documenso/lib/server-only/webhooks/trigger/generate-sample-data';
import { triggerWebhook } from '@documenso/lib/server-only/webhooks/trigger/trigger-webhook';
import { Webhook } from '@documenso/lib/server-only/webhooks/v2/webhook';
import { parseQueuedWebhookCall } from '@documenso/lib/types/webhook-payload';
import { WEBHOOK_TRIGGER_EVENT_TO_V2_TYPE, WEBHOOK_VERSION } from '@documenso/lib/types/webhook-v2';
import { prisma } from '@documenso/prisma';
import { seedTeam } from '@documenso/prisma/seed/teams';
import { expect, test } from '@playwright/test';
import { WebhookTriggerEvents } from '@prisma/client';

import { createDocumensoWebhookConsumer } from '../../../../sdk/src/webhooks';
import {
  ZCreateInstanceV2WebhookSubscriptionRequestSchema,
  ZCreateOrganisationV2WebhookSubscriptionRequestSchema,
  ZCreateV2WebhookSubscriptionRequestSchema,
} from '../../../../trpc/server/webhook-router/v2-subscriptions';
import { expectValidWebhookSignature, startWebhookReceiver } from '../../fixtures/webhook-receiver';

const event = WebhookTriggerEvents.DOCUMENT_COMPLETED;

test('lifecycle subscriptions work at each scope and SIEM stays above team scope', () => {
  const input = {
    webhookUrl: 'https://example.com/events',
    events: Object.values(WEBHOOK_TRIGGER_EVENT_TO_V2_TYPE),
  };
  expect(ZCreateV2WebhookSubscriptionRequestSchema.parse(input).events).toContain('document.completed');
  const elevated = { ...input, events: [...input.events, 'siem.audit_event'] };
  expect(ZCreateV2WebhookSubscriptionRequestSchema.safeParse(elevated).success).toBe(false);
  expect(
    ZCreateOrganisationV2WebhookSubscriptionRequestSchema.parse({
      ...elevated,
      organisationId: 'org_123',
    }).events,
  ).toContain('document.completed');
  expect(ZCreateInstanceV2WebhookSubscriptionRequestSchema.parse(elevated).events).toContain('document.completed');
  expect(ZCreateV2WebhookSubscriptionRequestSchema.safeParse({ ...input, events: ['document.unknown'] }).success).toBe(
    false,
  );
});

test('the V2 background job contains only lifecycle metadata', async () => {
  const receiver = await startWebhookReceiver();
  try {
    const { owner, team } = await seedTeam();
    const hook = await Webhook.create({
      userId: owner.id,
      teamId: team.id,
      webhookUrl: receiver.url,
      events: ['document.completed'],
    });
    const sample = generateSampleWebhookPayload(event, receiver.url);
    await triggerWebhook({ event, teamId: team.id, data: { ...sample.payload, teamId: team.id } });
    const job = await prisma.backgroundJob.findFirstOrThrow({
      where: {
        jobId: EXECUTE_WEBHOOK_JOB_DEFINITION.id,
        payload: {
          path: ['webhookId'],
          equals: hook.id,
        },
      },
    });
    const queued = EXECUTE_WEBHOOK_JOB_DEFINITION.trigger.schema.parse(job.payload);
    expect(queued.eventTimestamp).toEqual(expect.any(String));
    expect(queued.data).toMatchObject({ envelopeId: sample.payload.envelopeId, teamId: team.id });
    expect(Object.keys(queued.data ?? {}).sort()).toEqual([
      'completedAt',
      'envelopeId',
      'externalId',
      'id',
      'status',
      'teamId',
    ]);
  } finally {
    await receiver.close();
  }
});

test('queued completion survives a retry and reaches the SDK without signing credentials', async () => {
  const receiver = await startWebhookReceiver();
  try {
    const { owner, team, organisation } = await seedTeam();
    const hook = await Webhook.create({
      userId: owner.id,
      teamId: team.id,
      webhookUrl: receiver.url,
      events: ['document.completed'],
    });
    const sample = generateSampleWebhookPayload(event, receiver.url);
    const subscribed = await getAllWebhooksByEventTrigger({ event, teamId: team.id });
    expect(subscribed.map(({ id }) => id)).toContain(hook.id);
    const payload = EXECUTE_WEBHOOK_JOB_DEFINITION.trigger.schema.parse({
      event,
      webhookId: hook.id,
      teamId: team.id,
      data: { ...sample.payload, teamId: team.id },
      eventId: 'msg_completion',
      eventTimestamp: '2026-12-31T23:59:59.000Z',
    });
    const foreign = await seedTeam();
    const foreignData = { ...sample.payload, teamId: foreign.team.id };
    const wrongTeam = { ...payload, teamId: foreign.team.id, data: foreignData };
    expect(await run({ payload: { ...payload, data: foreignData }, io: {} })).toMatchObject({ skipped: true });
    expect(await run({ payload: wrongTeam, io: {} })).toMatchObject({ skipped: true });
    expect(receiver.requests).toHaveLength(0);
    receiver.respondWith({ status: 503 });
    await expect(run({ payload, io: {} })).rejects.toThrow('503');
    receiver.respondWith({ status: 200 });
    await run({ payload, io: {} });
    expect(receiver.requests).toHaveLength(2);
    const [first, retry] = receiver.requests;
    expectValidWebhookSignature(retry, hook.secret ?? '');
    const completions: Record<string, unknown>[] = [];
    const consumer = createDocumensoWebhookConsumer({
      secret: hook.secret ?? '',
      handlers: {
        onEnvelopeCompleted: (data) => {
          completions.push(data);
        },
      },
    });
    expect((await consumer.handle({ rawBody: retry.body, headers: retry.headers })).status).toBe(200);
    expect(completions).toMatchObject([
      {
        envelopeId: sample.payload.envelopeId,
        teamId: team.id,
        organisationId: organisation.id,
      },
    ]);
    expect(retry.body).toBe(first.body);
    expect(retry.body).not.toContain('SIGNING_TOKEN');
    expect(retry.body).not.toContain(receiver.url);
    expect(JSON.parse(retry.body).id).toBe(retry.headers['webhook-id']);
    const call = await prisma.webhookCall.findFirstOrThrow({
      where: {
        webhookId: hook.id,
        status: 'SUCCESS',
      },
    });
    expect(call.requestBody).toEqual(JSON.parse(retry.body));
    const replay = parseQueuedWebhookCall(call, hook.version);
    expect(replay?.teamId).toBe(team.id);
    expect(replay?.eventTimestamp).toBe(JSON.parse(first.body).timestamp);
    expect(parseQueuedWebhookCall({ ...call, eventId: 'different' }, hook.version)).toBeNull();
    expect(parseQueuedWebhookCall({ ...call, event: WebhookTriggerEvents.DOCUMENT_SENT }, hook.version)).toBeNull();
    expect(parseQueuedWebhookCall({ ...call, requestBody: {} }, hook.version)).toBeNull();
    await run({ payload: { ...payload, ...replay }, io: {} });
    expect(receiver.requests[2].body).toBe(first.body);
  } finally {
    await receiver.close();
  }
});

test('a V1 subscription using Standard Webhooks signing keeps its legacy body', async () => {
  const receiver = await startWebhookReceiver();
  try {
    const { owner, team } = await seedTeam();
    const secret = `whsec_${Buffer.alloc(32, 42).toString('base64')}`;
    const hook = await prisma.webhook.create({
      data: {
        userId: owner.id,
        teamId: team.id,
        webhookUrl: receiver.url,
        eventTriggers: [event],
        secret,
        enabled: true,
      },
    });
    const sample = generateSampleWebhookPayload(event, receiver.url);
    await run({ payload: { event, webhookId: hook.id, teamId: team.id, data: sample.payload }, io: {} });
    const [request] = receiver.requests;
    expectValidWebhookSignature(request, secret);
    const call = await prisma.webhookCall.findFirstOrThrow({
      where: {
        webhookId: hook.id,
      },
    });
    expect(parseQueuedWebhookCall(call, hook.version)?.data).toMatchObject({ envelopeId: sample.payload.envelopeId });
    expect(parseQueuedWebhookCall(call, WEBHOOK_VERSION.V2)?.data).not.toHaveProperty('recipients');
    expect(parseQueuedWebhookCall(call, hook.version)?.data).toHaveProperty('recipients');
    expect(JSON.parse(request.body)).toMatchObject({
      event,
      webhookEndpoint: receiver.url,
      payload: { envelopeId: sample.payload.envelopeId },
    });
  } finally {
    await receiver.close();
  }
});
