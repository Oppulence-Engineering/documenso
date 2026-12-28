import { prisma } from '@documenso/prisma';
import type { Prisma, Webhook as WebhookModel } from '@prisma/client';
import { WebhookCallStatus, WebhookScope } from '@prisma/client';

import { AppError, AppErrorCode } from '../../../errors/app-error';
import type { TWebhookV2Event, TWebhookV2EventData, TWebhookV2EventType } from '../../../types/webhook-v2';
import {
  WEBHOOK_V2_REDACTED_FIELDS,
  WEBHOOK_V2_SINGLE_SUBSCRIBER_EVENT_TYPES,
  WEBHOOK_VERSION,
} from '../../../types/webhook-v2';
import { prefixedId } from '../../../universal/id';
import { logger } from '../../../utils/logger';
import { assertNotPrivateUrl, isSSRFBypassedHost } from '../assert-webhook-url';
import {
  assertApprovedDestination,
  postWebhook,
  redactWebhookPayload,
  restrictedWebhookError,
  restrictedWebhooks,
} from '../destination-policy';
import { readWebhookResponseBody } from '../read-webhook-response-body';
import { generateWebhookSecret, signWebhookRequest } from './sign-webhook-request';

export type CreateWebhookOptions = {
  teamId?: number | null;
  organisationId?: string | null;
  scope?: WebhookScope;
  userId: number;
  webhookUrl: string;
  events: TWebhookV2EventType[];
  siemCategories?: string[];
};

export type UpdateWebhookUrlOptions = {
  id: string;
  webhookUrl: string;
};

export type FindWebhookSubscriberOptions = {
  teamId: number;
  type: TWebhookV2EventType;
  /**
   * Also find a webhook that is disabled and so receives nothing.
   */
  includeDisabled?: boolean;
};

export type SendWebhookSyncOptions<T extends TWebhookV2EventType> = {
  webhook: Pick<WebhookModel, 'id' | 'webhookUrl' | 'secret'>;
  type: T;
  data: TWebhookV2EventData[T];
  timeoutMs: number;
  eventId?: string;
};

export type SendWebhookSyncResult = {
  eventId: string;
  success: boolean;
  /**
   * The HTTP status of the response, or 0 when no response arrived.
   */
  responseCode: number;
  responseBody?: Prisma.InputJsonValue;
  error?: string;
};

/**
 * Version 2 webhooks only. Version 1 webhooks still go through the functions in `server-only/webhooks`.
 *
 * Nothing here checks who is calling. The caller checks that the user can manage the team.
 */
export class Webhook {
  /**
   * Create a webhook with a generated signing secret.
   */
  static async create({
    teamId = null,
    organisationId = null,
    scope = WebhookScope.TEAM,
    userId,
    webhookUrl,
    events,
    siemCategories,
  }: CreateWebhookOptions) {
    assertApprovedDestination(webhookUrl, scope === WebhookScope.TEAM ? teamId : null);
    assertSecureWebhookUrl(webhookUrl);
    await assertNotPrivateUrl(webhookUrl);

    await assertNoOtherSubscriber({
      scope,
      teamId,
      organisationId,
      events,
    });

    return await prisma.webhook.create({
      data: {
        webhookUrl,
        version: WEBHOOK_VERSION.V2,
        scope,
        events,
        ...(siemCategories !== undefined
          ? {
              siemCategories,
            }
          : {}),
        secret: generateWebhookSecret(),
        enabled: true,
        userId,
        teamId: scope === WebhookScope.TEAM ? teamId : null,
        organisationId: scope === WebhookScope.ORGANISATION ? organisationId : null,
      },
    });
  }

  /**
   * Point a webhook at another URL. The signing secret stays the same.
   */
  static async updateUrl({ id, webhookUrl }: UpdateWebhookUrlOptions) {
    if (restrictedWebhooks) {
      const existing = await prisma.webhook.findUnique({
        where: {
          id,
          version: WEBHOOK_VERSION.V2,
          scope: WebhookScope.TEAM,
        },
        select: {
          teamId: true,
        },
      });

      assertApprovedDestination(webhookUrl, existing?.teamId);
    }

    assertSecureWebhookUrl(webhookUrl);
    await assertNotPrivateUrl(webhookUrl);

    return await prisma.webhook.update({
      where: {
        id,
        version: WEBHOOK_VERSION.V2,
      },
      data: {
        webhookUrl,
      },
    });
  }

  static async delete({ id }: { id: string }) {
    await prisma.webhook.delete({
      where: {
        id,
        version: WEBHOOK_VERSION.V2,
      },
    });
  }

  /**
   * Find the webhook of a team that receives an event type.
   *
   * Only for event types that allow a single subscriber per team.
   */
  static async findSubscriber({ teamId, type, includeDisabled }: FindWebhookSubscriberOptions) {
    return await prisma.webhook.findFirst({
      where: {
        teamId,
        enabled: includeDisabled ? undefined : true,
        version: WEBHOOK_VERSION.V2,
        events: {
          has: type,
        },
      },
      orderBy: {
        createdAt: 'asc',
      },
    });
  }

  /**
   * Send one signed event and wait for the response, for a caller that cannot continue without it.
   *
   * Nothing is queued or retried. The call is stored in the webhook logs with the fields in
   * `WEBHOOK_V2_REDACTED_FIELDS` replaced, so the event data can hold a credential.
   * Only a 2xx response is a success. A redirect is not followed. `timeoutMs` covers the whole exchange.
   */
  static async sendSync<T extends TWebhookV2EventType>({
    webhook,
    type,
    data,
    timeoutMs,
    eventId,
  }: SendWebhookSyncOptions<T>): Promise<SendWebhookSyncResult> {
    const now = new Date();

    const event: TWebhookV2Event<T> = {
      id: eventId ?? prefixedId('evt', 24),
      type,
      timestamp: now.toISOString(),
      data,
    };

    let result: SendWebhookSyncResult;
    let responseHeaders: Record<string, string> = {};
    let responseBody: Prisma.InputJsonValue;

    try {
      if (!webhook.secret) {
        throw new Error('Webhook has no signing secret');
      }

      const body = JSON.stringify(event);

      assertSecureWebhookUrl(webhook.webhookUrl);
      const subscription = restrictedWebhooks
        ? await prisma.webhook.findUnique({
            where: {
              id: webhook.id,
              version: WEBHOOK_VERSION.V2,
              scope: WebhookScope.TEAM,
              enabled: true,
              webhookUrl: webhook.webhookUrl,
              secret: webhook.secret,
              events: {
                has: type,
              },
            },
            select: {
              teamId: true,
            },
          })
        : null;

      const response = await postWebhook(webhook.webhookUrl, {
        team: subscription?.teamId,
        body,
        timeoutMs: timeoutMs - (Date.now() - now.getTime()),
        headers: {
          'content-type': 'application/json',
          ...signWebhookRequest({
            secret: webhook.secret,
            id: event.id,
            timestamp: Math.floor(now.getTime() / 1000),
            body,
          }),
        },
      });

      responseHeaders = Object.fromEntries(response.headers.entries());
      responseBody = await readWebhookResponseBody(response, {
        timeoutMs: timeoutMs - (Date.now() - now.getTime()),
      });

      result = {
        eventId: event.id,
        success: response.ok,
        responseCode: response.status,
        responseBody,
      };
    } catch (err) {
      const error = restrictedWebhooks
        ? restrictedWebhookError(err)
        : err instanceof Error
          ? err.message
          : 'Unknown error';

      responseBody = error;

      result = {
        eventId: event.id,
        success: false,
        responseCode: 0,
        error,
      };
    }

    await storeWebhookCall({
      webhook,
      event,
      result,
      responseHeaders,
      responseBody,
    });

    return result;
  }
}

type StoreWebhookCallOptions = {
  webhook: Pick<WebhookModel, 'id' | 'webhookUrl'>;
  event: TWebhookV2Event;
  result: SendWebhookSyncResult;
  responseHeaders: Record<string, string>;
  responseBody: Prisma.InputJsonValue;
};

const storeWebhookCall = async ({ webhook, event, result, responseHeaders, responseBody }: StoreWebhookCallOptions) => {
  const data: Record<string, Prisma.InputJsonValue | null> = {
    ...event.data,
  };

  for (const field of WEBHOOK_V2_REDACTED_FIELDS[event.type]) {
    data[field] = '[redacted]';
  }

  try {
    await prisma.webhookCall.create({
      data: {
        webhookId: webhook.id,
        url: restrictedWebhooks ? '[redacted]' : webhook.webhookUrl,
        eventType: event.type,
        eventId: event.id,
        status: result.success ? WebhookCallStatus.SUCCESS : WebhookCallStatus.FAILED,
        requestBody: {
          ...event,
          data: restrictedWebhooks ? redactWebhookPayload(data) : data,
        },
        responseCode: result.responseCode,
        responseHeaders,
        responseBody: restrictedWebhooks ? '[redacted]' : responseBody,
      },
    });
  } catch (err) {
    // The receiver has already acted on the request, so a log that cannot be written must not fail the send.
    logger.error({
      msg: 'Failed to store webhook call',
      webhookId: webhook.id,
      eventId: event.id,
      error: restrictedWebhooks ? 'Webhook log unavailable' : err instanceof Error ? err.message : 'Unknown error',
    });
  }
};

/**
 * Version 2 payloads can hold a credential, so they only go over HTTPS.
 *
 * Hosts in NEXT_PRIVATE_WEBHOOK_SSRF_BYPASS_HOSTS are exempt, so self-hosters can reach a receiver inside their network.
 */
const assertSecureWebhookUrl = (url: string) => {
  if (new URL(url).protocol === 'https:' || isSSRFBypassedHost(url)) {
    return;
  }

  throw new AppError(AppErrorCode.WEBHOOK_HTTPS_REQUIRED, {
    message: 'Version 2 webhooks require an HTTPS URL',
  });
};

/**
 * Throws when another webhook of the team already subscribes to one of the single-subscriber events.
 *
 * Disabled webhooks count too, so enabling a webhook can never create a second subscriber.
 */
const assertNoOtherSubscriber = async ({
  scope = WebhookScope.TEAM,
  teamId,
  organisationId,
  events,
}: Pick<CreateWebhookOptions, 'scope' | 'teamId' | 'organisationId' | 'events'>) => {
  const singleSubscriberEvents = events.filter((event) => WEBHOOK_V2_SINGLE_SUBSCRIBER_EVENT_TYPES.includes(event));

  if (singleSubscriberEvents.length === 0) {
    return;
  }

  const scopeWhere =
    scope === WebhookScope.ORGANISATION
      ? {
          scope: WebhookScope.ORGANISATION,
          organisationId,
        }
      : scope === WebhookScope.INSTANCE
        ? {
            scope: WebhookScope.INSTANCE,
          }
        : {
            scope: WebhookScope.TEAM,
            teamId,
          };

  const conflictingWebhook = await prisma.webhook.findFirst({
    where: {
      ...scopeWhere,
      version: WEBHOOK_VERSION.V2,
      events: {
        hasSome: singleSubscriberEvents,
      },
    },
    select: {
      id: true,
    },
  });

  if (conflictingWebhook) {
    throw new AppError(AppErrorCode.WEBHOOK_EVENT_ALREADY_SUBSCRIBED, {
      message: `Webhook ${conflictingWebhook.id} already subscribes to ${singleSubscriberEvents.join(', ')}. Only one webhook per scope can subscribe to these events.`,
    });
  }
};
