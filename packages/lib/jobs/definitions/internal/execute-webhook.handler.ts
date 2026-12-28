import { randomUUID } from 'node:crypto';
import { redactWebhookPayload, restrictedWebhooks } from '@documenso/lib/server-only/webhooks/destination-policy';
import { executeWebhookCall } from '@documenso/lib/server-only/webhooks/execute-webhook-call';
import { WEBHOOK_V2_SECRET_PREFIX } from '@documenso/lib/server-only/webhooks/v2/sign-webhook-request';
import { mapWebhookTriggerEventToV2Type, WEBHOOK_VERSION } from '@documenso/lib/types/webhook-v2';
import { prisma } from '@documenso/prisma';
import type { Prisma } from '@prisma/client';
import { WebhookCallStatus } from '@prisma/client';

import type { JobRunIO } from '../../client/_internal/job';
import type { TExecuteWebhookJobDefinition } from './execute-webhook';

export const run = async ({ payload, io }: { payload: TExecuteWebhookJobDefinition; io: JobRunIO }) => {
  const { event, webhookId, data, teamId } = payload;

  const webhook = await prisma.webhook.findUnique({
    where: {
      id: webhookId,
    },
  });

  if (!webhook || !webhook.enabled) {
    return {
      success: true,
      skipped: true,
    };
  }

  const { webhookUrl: url, secret } = webhook;
  const isV2 = webhook.version === WEBHOOK_VERSION.V2 || Boolean(secret?.startsWith(WEBHOOK_V2_SECRET_PREFIX));
  const eventId = payload.eventId ?? `msg_${randomUUID().replace(/-/g, '')}`;
  const eventType = mapWebhookTriggerEventToV2Type(event);

  // Never persist a queued payload in a different tenant's call history, even on refusal.
  if (
    restrictedWebhooks &&
    (!teamId ||
      webhook.scope !== 'TEAM' ||
      webhook.teamId !== teamId ||
      webhook.version !== WEBHOOK_VERSION.V2 ||
      !webhook.events.includes(eventType) ||
      (data && typeof data === 'object' && 'teamId' in data && data.teamId !== null && data.teamId !== teamId))
  ) {
    return {
      success: true,
      skipped: true,
    };
  }

  // Organisation- and instance-level receivers need to know which tenant the event came from.
  const team = teamId
    ? await prisma.team.findUnique({
        where: {
          id: teamId,
        },
        select: {
          organisationId: true,
        },
      })
    : null;

  const payloadData = {
    event,
    payload: data,
    createdAt: new Date().toISOString(),
    webhookEndpoint: url,
    teamId: teamId ?? null,
    organisationId: team?.organisationId ?? null,
  };

  const result = await executeWebhookCall({
    team: teamId,
    url,
    body: payloadData,
    secret,
    version: isV2 ? WEBHOOK_VERSION.V2 : WEBHOOK_VERSION.V1,
    eventId,
  });

  const callStatus = result.success
    ? WebhookCallStatus.SUCCESS
    : io.attempt?.isFinalAttempt
      ? WebhookCallStatus.DEAD_LETTER
      : WebhookCallStatus.FAILED;

  await prisma.webhookCall.create({
    data: {
      url: restrictedWebhooks ? '[redacted]' : url,
      event,
      eventType: isV2 ? eventType : null,
      eventId: isV2 ? (result.eventId ?? eventId) : null,
      status: callStatus,
      // eslint-disable-next-line @typescript-eslint/consistent-type-assertions
      requestBody: restrictedWebhooks ? redactWebhookPayload(payloadData) : (payloadData as Prisma.InputJsonValue),
      responseCode: result.responseCode,
      responseBody: restrictedWebhooks ? '[redacted]' : result.responseBody,
      responseHeaders: result.responseHeaders,
      webhookId: webhook.id,
    },
  });

  if (!result.success) {
    throw new Error(`Webhook execution failed with status ${result.responseCode}`);
  }

  return {
    success: true,
    status: result.responseCode,
  };
};
