import { randomUUID } from 'node:crypto';
import type { Prisma } from '@prisma/client';

import { WEBHOOK_VERSION } from '../../types/webhook-v2';
import { fetchWithTimeout } from '../../utils/timeout';
import { assertNotPrivateUrl } from './assert-webhook-url';
import { readWebhookResponseBody } from './read-webhook-response-body';
import { signWebhookRequest, WEBHOOK_V2_SECRET_PREFIX } from './v2/sign-webhook-request';

const WEBHOOK_TIMEOUT_MS = 10_000;

export type WebhookCallResult = {
  success: boolean;
  responseCode: number;
  responseBody: Prisma.InputJsonValue | Prisma.JsonNullValueInput;
  responseHeaders: Record<string, string>;
  eventId?: string;
};

export type BuildWebhookRequestHeadersOptions = {
  version?: number;
  secret: string | null;
  body: string;
  eventId?: string;
  timestamp?: number;
};

/**
 * Builds outbound webhook headers.
 *
 * V2 webhooks (and any webhook configured with a `whsec_` secret) use Standard
 * Webhooks HMAC-SHA256 signing (`webhook-id`, `webhook-timestamp`,
 * `webhook-signature`) and NEVER emit plaintext `X-Documenso-Secret`.
 */
export const buildWebhookRequestHeaders = ({
  version = WEBHOOK_VERSION.V1,
  secret,
  body,
  eventId,
  timestamp = Math.floor(Date.now() / 1000),
}: BuildWebhookRequestHeadersOptions): { headers: Record<string, string>; eventId?: string } => {
  const isV2 = version === WEBHOOK_VERSION.V2 || Boolean(secret?.startsWith(WEBHOOK_V2_SECRET_PREFIX));

  if (isV2) {
    if (!secret || !secret.startsWith(WEBHOOK_V2_SECRET_PREFIX)) {
      throw new Error('Version 2 webhooks require a whsec_ signing secret');
    }

    const resolvedEventId = eventId ?? `msg_${randomUUID().replace(/-/g, '')}`;
    const signatureHeaders = signWebhookRequest({
      secret,
      id: resolvedEventId,
      timestamp,
      body,
    });

    return {
      headers: {
        'Content-Type': 'application/json',
        ...signatureHeaders,
      },
      eventId: resolvedEventId,
    };
  }

  return {
    headers: {
      'Content-Type': 'application/json',
      'X-Documenso-Secret': secret ?? '',
    },
    eventId,
  };
};

export const executeWebhookCall = async (options: {
  url: string;
  body: unknown;
  secret: string | null;
  version?: number;
  eventId?: string;
}): Promise<WebhookCallResult> => {
  const { url, body, secret, version = WEBHOOK_VERSION.V1, eventId } = options;

  try {
    await assertNotPrivateUrl(url);

    const serializedBody = JSON.stringify(body);
    const { headers, eventId: resolvedEventId } = buildWebhookRequestHeaders({
      version,
      secret,
      body: serializedBody,
      eventId,
    });

    const response = await fetchWithTimeout(url, {
      method: 'POST',
      body: serializedBody,
      redirect: 'manual',
      timeoutMs: WEBHOOK_TIMEOUT_MS,
      headers,
    });

    return {
      success: response.ok,
      responseCode: response.status,
      responseBody: await readWebhookResponseBody(response, { timeoutMs: WEBHOOK_TIMEOUT_MS }),
      responseHeaders: Object.fromEntries(response.headers.entries()),
      eventId: resolvedEventId,
    };
  } catch (err) {
    return {
      success: false,
      responseCode: 0,
      responseBody: err instanceof Error ? err.message : 'Unknown error',
      responseHeaders: {},
      eventId,
    };
  }
};
