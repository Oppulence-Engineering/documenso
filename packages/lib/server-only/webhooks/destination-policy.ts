import { lookup } from 'node:dns/promises';
import { request } from 'node:https';
import { BlockList, isIP } from 'node:net';
import { Readable } from 'node:stream';
import type { Prisma } from '@prisma/client';
import { z } from 'zod';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { fetchWithTimeout, withTimeout } from '../../utils/timeout';
import { assertNotPrivateUrl } from './assert-webhook-url';

const denied = () =>
  new AppError(AppErrorCode.WEBHOOK_INVALID_REQUEST, {
    message: 'No approved webhook destination for this scope',
  });

export const restrictedWebhookError = (error: unknown) =>
  error instanceof AppError &&
  (error.code === AppErrorCode.WEBHOOK_INVALID_REQUEST || error.code === AppErrorCode.WEBHOOK_HTTPS_REQUIRED)
    ? 'Webhook destination blocked by security policy'
    : 'Delivery failed';

export const shouldReadWebhookBody = (status: number) =>
  (status >= 200 && status < 300 && status !== 204 && status !== 205) || status === 422;

const ZDestinations = z.record(z.string().regex(/^(?:[1-9][0-9]*|alerts)$/), z.array(z.string()));

export const readDestinations = (raw?: string) => {
  if (raw === undefined) {
    return null;
  }

  try {
    return ZDestinations.parse(JSON.parse(raw));
  } catch {
    throw denied();
  }
};

const destinations = readDestinations(process.env.NEXT_PRIVATE_WEBHOOK_TEAM_DESTINATIONS);

export const restrictedWebhooks = destinations !== null;

export const assertSignedSubscriptionsOnly = () => {
  if (restrictedWebhooks) {
    throw denied();
  }
};

export const assertWebhookReplayAllowed = (storedUrl: string) => {
  // Both delivery paths mark restricted history this way, even after the policy is removed.
  if (restrictedWebhooks || storedUrl === '[redacted]') {
    throw new AppError(AppErrorCode.INVALID_REQUEST, {
      message: 'Restricted webhook calls cannot be replayed or resent',
    });
  }
};

// Restricted history is diagnostic only. Preserve the event shape without persisting bearer credentials.
export const redactWebhookPayload = (payload: unknown): Prisma.InputJsonValue =>
  JSON.parse(
    JSON.stringify(payload, (key, value) =>
      /(?:token|secret|password|signature|signingUrl|signedUrl|authOptions|otpCode|webhookEndpoint|redirectUrl)$/i.test(
        key,
      )
        ? '[redacted]'
        : value,
    ),
  );

type Destination = number | 'alerts' | null | undefined;

export const assertApprovedDestination = (url: string, team: Destination, policy = destinations) => {
  if (!policy) {
    return;
  }

  const parsed = URL.parse(url);

  if (
    !team ||
    !policy[team]?.includes(url) ||
    !parsed ||
    parsed.protocol !== 'https:' ||
    parsed.port ||
    parsed.username ||
    parsed.password ||
    parsed.href !== parsed.origin + parsed.pathname ||
    parsed.href !== url ||
    !parsed.hostname.includes('.') ||
    parsed.hostname.endsWith('.') ||
    isIP(parsed.hostname)
  ) {
    throw denied();
  }
};

const reserved = new BlockList();

for (const cidr of [
  '0.0.0.0/8',
  '10.0.0.0/8',
  '100.64.0.0/10',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '172.16.0.0/12',
  '192.0.0.0/24',
  '192.0.2.0/24',
  '192.88.99.0/24',
  '192.168.0.0/16',
  '198.18.0.0/15',
  '198.51.100.0/24',
  '203.0.113.0/24',
  '224.0.0.0/3',
]) {
  const [network, prefix] = cidr.split('/');
  reserved.addSubnet(network, Number(prefix));
}

const globalV6 = new BlockList();
globalV6.addSubnet('2000::', 3, 'ipv6');
reserved.addSubnet('2001::', 23, 'ipv6');
reserved.addSubnet('2001:db8::', 32, 'ipv6');
reserved.addSubnet('2002::', 16, 'ipv6');
reserved.addSubnet('3fff::', 20, 'ipv6');

export const selectPublicAddress = (answers: { address: string }[] | null) => {
  if (!answers?.length) {
    throw denied();
  }

  for (const { address } of answers) {
    const family = isIP(address);

    if (
      !family ||
      address.includes('%') ||
      (family === 6 && !globalV6.check(address, 'ipv6')) ||
      reserved.check(address, family === 6 ? 'ipv6' : 'ipv4')
    ) {
      throw denied();
    }
  }

  return answers[0].address;
};

type PostWebhookOptions = {
  team: Destination;
  body: string;
  headers: Record<string, string>;
  timeoutMs: number;
};

export const postWebhook = async (url: string, { team, body, headers, timeoutMs }: PostWebhookOptions) => {
  if (!restrictedWebhooks) {
    await assertNotPrivateUrl(url);
    return fetchWithTimeout(url, {
      method: 'POST',
      redirect: 'manual',
      timeoutMs,
      body,
      headers,
    });
  }

  assertApprovedDestination(url, team);

  if (!headers['webhook-signature']) {
    throw denied();
  }

  if (timeoutMs <= 0) {
    throw new AppError(AppErrorCode.UNKNOWN_ERROR, { message: 'Delivery timed out' });
  }

  const { hostname, pathname } = new URL(url);
  const signal = AbortSignal.timeout(timeoutMs);
  const addresses = await withTimeout(lookup(hostname, { all: true }), Math.min(timeoutMs, 2000));
  const address = selectPublicAddress(addresses);

  // Dial only the validated address. TLS and the Host header still identify the registered receiver.
  return new Promise<Response>((resolve, reject) => {
    const req = request(
      {
        hostname: address,
        servername: hostname,
        path: pathname,
        method: 'POST',
        headers: { ...headers, host: hostname },
        signal,
        agent: false,
        rejectUnauthorized: true,
      },
      (res) => {
        const status = res.statusCode ?? 0;

        if (!shouldReadWebhookBody(status)) {
          res.destroy();
          resolve(new Response(null, { status: status >= 200 && status <= 599 ? status : 502 }));
          return;
        }

        resolve(new Response(Readable.toWeb(res) as ReadableStream<Uint8Array>, { status }));
      },
    );

    req.once('error', reject);
    req.end(body);
  });
};
