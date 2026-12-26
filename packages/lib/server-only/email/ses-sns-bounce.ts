import { createHash, createVerify, X509Certificate } from 'node:crypto';
import { prisma } from '@documenso/prisma';
import type { Webhook as WebhookModel } from '@prisma/client';
import { Prisma, WebhookScope } from '@prisma/client';
import { z } from 'zod';

import { type TWebhookV2EventData, WEBHOOK_V2_EVENT_TYPE, WEBHOOK_VERSION } from '../../types/webhook-v2';
import { env } from '../../utils/env';
import { logger } from '../../utils/logger';
import { fetchWithTimeout } from '../../utils/timeout';
import { type SendWebhookSyncResult, Webhook } from '../webhooks/v2/webhook';

const SNS_CERT_CACHE_MAX_SIZE = 32;
const SNS_CERT_CACHE_TTL_MS = 60 * 60 * 1000;
const SNS_CERT_MAX_BYTES = 64 * 1024;
const SNS_CERT_FETCH_TIMEOUT_MS = 5_000;
const SNS_MAX_MESSAGE_AGE_MS = 15 * 60 * 1000;
const SNS_MAX_FUTURE_SKEW_MS = 5 * 60 * 1000;
const BOUNCE_WEBHOOK_TIMEOUT_MS = 10_000;
const MAX_POSTGRES_INT4 = 2_147_483_647;

const SNS_TOPIC_ARN_REGEX =
  /^arn:(aws|aws-cn|aws-us-gov):sns:([a-z]{2}(?:-gov)?-[a-z]+-\d+):\d{12}:[A-Za-z0-9_-]{1,256}$/;

const snsCertCache = new Map<string, { pem: string; expiresAtMs: number }>();

const parseExpectedSnsHostFromTopicArn = (topicArn: string): string | null => {
  const match = SNS_TOPIC_ARN_REGEX.exec(topicArn);

  if (!match) {
    return null;
  }

  const [, partition, region] = match;
  const suffix = partition === 'aws-cn' ? 'amazonaws.com.cn' : 'amazonaws.com';

  return `sns.${region.toLowerCase()}.${suffix}`;
};

const buildSnsDedupDigest = (topicArn: string, messageId: string): string => {
  return createHash('sha256').update(`sns-msg-v1:${topicArn}:${messageId}`, 'utf8').digest('hex');
};

const claimSnsMessageId = async (topicArn: string, messageId: string, nowMs: number): Promise<boolean> => {
  const digest = buildSnsDedupDigest(topicArn, messageId);
  const expiresAt = new Date(nowMs + SNS_MAX_MESSAGE_AGE_MS + SNS_MAX_FUTURE_SKEW_MS);

  try {
    await prisma.consumedRecipientOtp.create({
      data: {
        digest,
        expiresAt,
      },
    });

    return true;
  } catch (error) {
    if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002') {
      return false;
    }

    throw error;
  }
};

const releaseSnsMessageIdClaim = async (topicArn: string, messageId: string): Promise<void> => {
  const digest = buildSnsDedupDigest(topicArn, messageId);

  await prisma.consumedRecipientOtp
    .deleteMany({
      where: {
        digest,
      },
    })
    .catch(() => null);
};

const ZSnsEnvelopeSchema = z.object({
  Type: z.enum(['Notification', 'SubscriptionConfirmation', 'UnsubscribeConfirmation']),
  MessageId: z.string().min(1),
  TopicArn: z.string().min(1),
  Subject: z.string().optional(),
  Message: z.string(),
  Timestamp: z.string().min(1),
  SignatureVersion: z.enum(['1', '2']),
  Signature: z.string().min(1),
  SigningCertURL: z.string().url(),
  SubscribeURL: z.string().url().optional(),
  Token: z.string().optional(),
});

export type SnsEnvelope = z.infer<typeof ZSnsEnvelopeSchema>;

const ZSesMailHeaderSchema = z.object({
  name: z.string(),
  value: z.string(),
});

const ZSesBounceRecipientSchema = z.object({
  emailAddress: z.string().min(1),
  action: z.string().optional(),
  status: z.string().optional(),
  diagnosticCode: z.string().optional(),
});

const ZSesComplaintRecipientSchema = z.object({
  emailAddress: z.string().min(1),
});

const ZSesNotificationPayloadSchema = z.object({
  notificationType: z.enum(['Bounce', 'Complaint', 'Delivery']).optional(),
  eventType: z.enum(['Bounce', 'Complaint', 'Delivery']).optional(),
  mail: z
    .object({
      timestamp: z.string().optional(),
      messageId: z.string().optional(),
      headers: z.array(ZSesMailHeaderSchema).optional(),
      tags: z.record(z.string(), z.array(z.string())).optional(),
    })
    .optional(),
  bounce: z
    .object({
      bounceType: z.string(),
      bounceSubType: z.string().optional(),
      bouncedRecipients: z.array(ZSesBounceRecipientSchema),
      timestamp: z.string().optional(),
      feedbackId: z.string().optional(),
    })
    .optional(),
  complaint: z
    .object({
      complainedRecipients: z.array(ZSesComplaintRecipientSchema),
      complaintFeedbackType: z.string().optional(),
      timestamp: z.string().optional(),
      feedbackId: z.string().optional(),
    })
    .optional(),
});

export type EnvelopeEmailBouncedEventData = TWebhookV2EventData[typeof WEBHOOK_V2_EVENT_TYPE.ENVELOPE_EMAIL_BOUNCED];

/**
 * Validates that an AWS SNS `SigningCertURL` or `SubscribeURL` points exclusively
 * to an official AWS SNS HTTPS endpoint, preventing SSRF and forged certificates.
 */
export const isValidAwsSnsUrl = (rawUrl: string, requirePemSuffix: boolean, expectedHost?: string): boolean => {
  let parsed: URL;

  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }

  if (parsed.protocol !== 'https:') {
    return false;
  }

  if (parsed.username || parsed.password || parsed.port) {
    return false;
  }

  const host = parsed.hostname.toLowerCase();

  // Strictly match official AWS SNS regional endpoints (never S3 bucket hosts like sns.s3.amazonaws.com).
  if (!/^sns\.[a-z]{2}(?:-gov)?-[a-z]+-\d+\.amazonaws\.com(?:\.cn)?$/i.test(host)) {
    return false;
  }

  if (expectedHost && host !== expectedHost.toLowerCase()) {
    return false;
  }

  if (requirePemSuffix) {
    if (!/^\/SimpleNotificationService-[a-z0-9-]+\.pem$/i.test(parsed.pathname) || parsed.search || parsed.hash) {
      return false;
    }
  }

  return true;
};

const isValidSnsSubscribeUrl = (envelope: SnsEnvelope, expectedHost: string): boolean => {
  if (!envelope.SubscribeURL || !envelope.Token) {
    return false;
  }

  if (!isValidAwsSnsUrl(envelope.SubscribeURL, false, expectedHost)) {
    return false;
  }

  const parsed = new URL(envelope.SubscribeURL);

  return (
    parsed.pathname === '/' &&
    parsed.searchParams.get('Action') === 'ConfirmSubscription' &&
    parsed.searchParams.get('TopicArn') === envelope.TopicArn &&
    parsed.searchParams.get('Token') === envelope.Token
  );
};

/**
 * Builds the canonical AWS SNS string-to-sign per AWS SNS signature verification spec.
 */
export const buildSnsCanonicalStringToSign = (envelope: SnsEnvelope): string => {
  const fields: Array<[string, string | undefined]> =
    envelope.Type === 'Notification'
      ? [
          ['Message', envelope.Message],
          ['MessageId', envelope.MessageId],
          ['Subject', envelope.Subject],
          ['Timestamp', envelope.Timestamp],
          ['TopicArn', envelope.TopicArn],
          ['Type', envelope.Type],
        ]
      : [
          ['Message', envelope.Message],
          ['MessageId', envelope.MessageId],
          ['SubscribeURL', envelope.SubscribeURL],
          ['Timestamp', envelope.Timestamp],
          ['Token', envelope.Token],
          ['TopicArn', envelope.TopicArn],
          ['Type', envelope.Type],
        ];

  let canonical = '';

  for (const [key, value] of fields) {
    if (value !== undefined) {
      canonical += `${key}\n${value}\n`;
    }
  }

  return canonical;
};

/**
 * Verifies an AWS SNS envelope signature against an X.509 PEM certificate or public key.
 */
export const verifySnsMessageSignature = (envelope: SnsEnvelope, pemCertificate: string): boolean => {
  const algorithm = envelope.SignatureVersion === '2' ? 'RSA-SHA256' : 'RSA-SHA1';
  const stringToSign = buildSnsCanonicalStringToSign(envelope);

  try {
    const verifier = createVerify(algorithm);
    verifier.update(stringToSign, 'utf8');
    verifier.end();

    return verifier.verify(pemCertificate, envelope.Signature, 'base64');
  } catch {
    return false;
  }
};

const extractHeaderValue = (
  headers: Array<{ name: string; value: string }> | undefined,
  headerName: string,
): string | null => {
  if (!headers) {
    return null;
  }

  const target = headerName.toLowerCase();

  for (const header of headers) {
    if (header.name.toLowerCase() === target && header.value.trim()) {
      return header.value.trim();
    }
  }

  return null;
};

const extractTagValue = (tags: Record<string, string[]> | undefined, tagName: string): string | null => {
  const values = tags?.[tagName];

  if (!values || values.length === 0) {
    return null;
  }

  const value = values[0]?.trim();
  return value || null;
};

/**
 * Parses an AWS SES SNS `Message` JSON string into normalized `envelope.email_bounced`
 * webhook event payloads. Only hard (`Permanent`) bounces and `Complaint` events are
 * forwarded; soft/transient bounces and delivery receipts are ignored.
 */
export const parseSesBounceNotification = (
  messageJson: string,
  fallbackTimestamp: string,
): EnvelopeEmailBouncedEventData[] => {
  let raw: unknown;

  try {
    raw = JSON.parse(messageJson);
  } catch {
    return [];
  }

  const parsed = ZSesNotificationPayloadSchema.safeParse(raw);

  if (!parsed.success) {
    return [];
  }

  const payload = parsed.data;
  const kind = payload.notificationType ?? payload.eventType;

  const envelopeId =
    extractHeaderValue(payload.mail?.headers, 'X-Documenso-Envelope-Id') ??
    extractTagValue(payload.mail?.tags, 'documenso_envelope_id');

  const rawTeamId =
    extractHeaderValue(payload.mail?.headers, 'X-Documenso-Team-Id') ??
    extractTagValue(payload.mail?.tags, 'documenso_team_id');

  const candidateTeamId = rawTeamId && /^\d+$/.test(rawTeamId) ? Number(rawTeamId) : null;
  const parsedTeamId =
    candidateTeamId !== null &&
    Number.isInteger(candidateTeamId) &&
    candidateTeamId > 0 &&
    candidateTeamId <= MAX_POSTGRES_INT4
      ? candidateTeamId
      : null;

  if (kind === 'Bounce' && payload.bounce) {
    if (payload.bounce.bounceType.toLowerCase() !== 'permanent') {
      return [];
    }

    const timestamp = payload.bounce.timestamp ?? payload.mail?.timestamp ?? fallbackTimestamp;

    return payload.bounce.bouncedRecipients.map((recipient) => ({
      envelopeId,
      teamId: parsedTeamId,
      organisationId: null,
      recipientEmail: recipient.emailAddress,
      bounceType: payload.bounce?.bounceType ?? 'Permanent',
      bounceSubType: payload.bounce?.bounceSubType ?? null,
      diagnosticCode: recipient.diagnosticCode ?? null,
      notificationType: 'Bounce' as const,
      feedbackId: payload.bounce?.feedbackId ?? null,
      timestamp,
    }));
  }

  if (kind === 'Complaint' && payload.complaint) {
    const timestamp = payload.complaint.timestamp ?? payload.mail?.timestamp ?? fallbackTimestamp;

    return payload.complaint.complainedRecipients.map((recipient) => ({
      envelopeId,
      teamId: parsedTeamId,
      organisationId: null,
      recipientEmail: recipient.emailAddress,
      bounceType: 'Complaint',
      bounceSubType: payload.complaint?.complaintFeedbackType ?? null,
      diagnosticCode: payload.complaint?.complaintFeedbackType ?? null,
      notificationType: 'Complaint' as const,
      feedbackId: payload.complaint?.feedbackId ?? null,
      timestamp,
    }));
  }

  return [];
};

const readBoundedText = async (response: Response, maxBytes: number): Promise<string> => {
  const contentLength = Number(response.headers.get('content-length'));
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    await response.body?.cancel();
    throw new Error('SNS signing certificate exceeds maximum allowed size');
  }

  if (!response.body) {
    return '';
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();

      if (done) {
        break;
      }

      totalBytes += value.byteLength;

      if (totalBytes > maxBytes) {
        await reader.cancel();
        throw new Error('SNS signing certificate exceeds maximum allowed size');
      }

      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  return Buffer.concat(chunks).toString('utf-8');
};

const assertValidX509Certificate = (pem: string, nowMs: number = Date.now()): number => {
  const cert = new X509Certificate(pem);
  const validFromMs = Date.parse(cert.validFrom);
  const validToMs = Date.parse(cert.validTo);

  if (Number.isNaN(validFromMs) || Number.isNaN(validToMs) || nowMs < validFromMs || nowMs > validToMs) {
    throw new Error('SNS signing certificate is expired or not yet valid');
  }

  if (!/(?:^|\n)CN=sns\.amazonaws\.com(?:\n|$)/.test(cert.subject)) {
    throw new Error('SNS signing certificate subject does not match CN=sns.amazonaws.com');
  }

  if (cert.issuer === cert.subject || cert.verify(cert.publicKey)) {
    throw new Error('Self-signed SNS signing certificates are not allowed');
  }

  if (cert.publicKey.asymmetricKeyType !== 'rsa') {
    throw new Error('SNS signing certificate must use an RSA public key');
  }

  return validToMs;
};

const fetchSnsSigningCertificate = async (certUrl: string, expectedHost?: string): Promise<string> => {
  const nowMs = Date.now();
  const cached = snsCertCache.get(certUrl);

  if (cached && cached.expiresAtMs > nowMs) {
    return cached.pem;
  }

  if (cached) {
    snsCertCache.delete(certUrl);
  }

  if (!isValidAwsSnsUrl(certUrl, true, expectedHost)) {
    throw new Error('Invalid AWS SNS SigningCertURL');
  }

  const controller = new AbortController();
  const timeoutHandle = setTimeout(() => controller.abort(), SNS_CERT_FETCH_TIMEOUT_MS);

  try {
    const response = await fetch(certUrl, {
      method: 'GET',
      redirect: 'error',
      signal: controller.signal,
    });

    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(`Failed to fetch SNS signing certificate (${response.status})`);
    }

    const pem = await readBoundedText(response, SNS_CERT_MAX_BYTES);
    const validToMs = assertValidX509Certificate(pem, nowMs);

    if (snsCertCache.size >= SNS_CERT_CACHE_MAX_SIZE) {
      const oldestKey = snsCertCache.keys().next().value;
      if (oldestKey) {
        snsCertCache.delete(oldestKey);
      }
    }

    snsCertCache.set(certUrl, {
      pem,
      expiresAtMs: Math.min(nowMs + SNS_CERT_CACHE_TTL_MS, validToMs),
    });

    return pem;
  } finally {
    clearTimeout(timeoutHandle);
  }
};

type BounceWebhookReceiver = Pick<WebhookModel, 'id' | 'webhookUrl' | 'secret'>;

const findBounceWebhookReceivers = async (
  teamId: number | null,
): Promise<{
  organisationId: string | null;
  receivers: BounceWebhookReceiver[];
}> => {
  let organisationId: string | null = null;

  if (teamId !== null) {
    const team = await prisma.team.findUnique({
      where: {
        id: teamId,
      },
      select: {
        organisationId: true,
      },
    });

    organisationId = team?.organisationId ?? null;
  }

  const scopeFilters: Array<Record<string, unknown>> = [
    {
      scope: WebhookScope.INSTANCE,
    },
  ];

  if (teamId !== null) {
    scopeFilters.push({
      scope: WebhookScope.TEAM,
      teamId,
    });
  }

  if (organisationId) {
    scopeFilters.push({
      scope: WebhookScope.ORGANISATION,
      organisationId,
    });
  }

  const receivers = await prisma.webhook.findMany({
    where: {
      enabled: true,
      version: WEBHOOK_VERSION.V2,
      events: {
        has: WEBHOOK_V2_EVENT_TYPE.ENVELOPE_EMAIL_BOUNCED,
      },
      OR: scopeFilters,
    },
    select: {
      id: true,
      webhookUrl: true,
      secret: true,
    },
  });

  return {
    organisationId,
    receivers,
  };
};

export type HandleSesSnsWebhookOptions = {
  allowedTopicArns?: string[];
  nowMs?: number;
  dedupMessageId?: (messageId: string, nowMs: number) => Promise<boolean> | boolean;
  releaseMessageId?: (messageId: string) => Promise<void> | void;
  fetchCertificate?: (certUrl: string) => Promise<string>;
  confirmSubscription?: (subscribeUrl: string) => Promise<void>;
  findReceivers?: (teamId: number | null) => Promise<{
    organisationId: string | null;
    receivers: BounceWebhookReceiver[];
  }>;
  sendBounceEvent?: (options: {
    webhook: BounceWebhookReceiver;
    data: EnvelopeEmailBouncedEventData;
    timeoutMs: number;
  }) => Promise<SendWebhookSyncResult>;
};

export type HandleSesSnsWebhookResult =
  | {
      ok: true;
      action: 'subscription_confirmed' | 'ignored' | 'dispatched';
      dispatchedCount: number;
      failedCount: number;
    }
  | {
      ok: false;
      status: 400 | 401 | 403 | 502;
      error: string;
    };

/**
 * Verifies an incoming AWS SNS webhook payload from SES and forwards hard-bounce /
 * complaint notifications as signed `envelope.email_bounced` Standard Webhooks V2 events.
 */
export const handleSesSnsWebhook = async (
  rawBody: string,
  options: HandleSesSnsWebhookOptions = {},
): Promise<HandleSesSnsWebhookResult> => {
  let parsedJson: unknown;

  try {
    parsedJson = JSON.parse(rawBody);
  } catch {
    return {
      ok: false,
      status: 400,
      error: 'Invalid JSON payload',
    };
  }

  const envelopeResult = ZSnsEnvelopeSchema.safeParse(parsedJson);

  if (!envelopeResult.success) {
    return {
      ok: false,
      status: 400,
      error: 'Invalid SNS envelope structure',
    };
  }

  const envelope = envelopeResult.data;

  const configuredAllowedTopics =
    options.allowedTopicArns ??
    env('NEXT_PRIVATE_AWS_SNS_ALLOWED_TOPIC_ARNS')
      ?.split(',')
      .map((item) => item.trim())
      .filter(Boolean) ??
    [];

  // Fail closed when NEXT_PRIVATE_AWS_SNS_ALLOWED_TOPIC_ARNS is unset so external AWS accounts
  // cannot auto-subscribe and forge tenant bounce events.
  if (configuredAllowedTopics.length === 0) {
    return {
      ok: false,
      status: 403,
      error: 'SNS webhook is not configured with allowed TopicArns',
    };
  }

  if (!configuredAllowedTopics.includes(envelope.TopicArn)) {
    return {
      ok: false,
      status: 403,
      error: 'SNS TopicArn is not allowed',
    };
  }

  const expectedSnsHost = parseExpectedSnsHostFromTopicArn(envelope.TopicArn);

  if (!expectedSnsHost) {
    return {
      ok: false,
      status: 403,
      error: 'Invalid SNS TopicArn format',
    };
  }

  const nowMs = options.nowMs ?? Date.now();
  const messageTimestampMs = Date.parse(envelope.Timestamp);

  if (
    Number.isNaN(messageTimestampMs) ||
    nowMs - messageTimestampMs > SNS_MAX_MESSAGE_AGE_MS ||
    messageTimestampMs - nowMs > SNS_MAX_FUTURE_SKEW_MS
  ) {
    return {
      ok: false,
      status: 401,
      error: 'SNS message timestamp is outside the allowed replay window',
    };
  }

  if (!isValidAwsSnsUrl(envelope.SigningCertURL, true, expectedSnsHost)) {
    return {
      ok: false,
      status: 401,
      error: 'Invalid SNS SigningCertURL',
    };
  }

  let pemCertificate: string;

  try {
    pemCertificate = options.fetchCertificate
      ? await options.fetchCertificate(envelope.SigningCertURL)
      : await fetchSnsSigningCertificate(envelope.SigningCertURL, expectedSnsHost);
  } catch {
    return {
      ok: false,
      status: 401,
      error: 'Unable to retrieve SNS signing certificate',
    };
  }

  if (!verifySnsMessageSignature(envelope, pemCertificate)) {
    return {
      ok: false,
      status: 401,
      error: 'Invalid SNS message signature',
    };
  }

  if (envelope.Type === 'SubscriptionConfirmation') {
    if (!isValidSnsSubscribeUrl(envelope, expectedSnsHost)) {
      return {
        ok: false,
        status: 400,
        error: 'Invalid SNS SubscribeURL',
      };
    }

    const confirm =
      options.confirmSubscription ??
      (async (subscribeUrl: string) => {
        const response = await fetchWithTimeout(subscribeUrl, {
          method: 'GET',
          redirect: 'error',
          timeoutMs: SNS_CERT_FETCH_TIMEOUT_MS,
        });

        await response.body?.cancel();

        if (!response.ok) {
          throw new Error(`SNS subscription confirmation failed (${response.status})`);
        }
      });

    const isFreshSubscription = options.dedupMessageId
      ? await options.dedupMessageId(envelope.MessageId, nowMs)
      : await claimSnsMessageId(envelope.TopicArn, envelope.MessageId, nowMs);

    if (!isFreshSubscription) {
      return {
        ok: true,
        action: 'ignored',
        dispatchedCount: 0,
        failedCount: 0,
      };
    }

    try {
      await confirm(envelope.SubscribeURL!);
    } catch (err) {
      if (options.releaseMessageId) {
        await options.releaseMessageId(envelope.MessageId);
      } else if (!options.dedupMessageId) {
        await releaseSnsMessageIdClaim(envelope.TopicArn, envelope.MessageId);
      }

      throw err;
    }

    return {
      ok: true,
      action: 'subscription_confirmed',
      dispatchedCount: 0,
      failedCount: 0,
    };
  }

  if (envelope.Type !== 'Notification') {
    return {
      ok: true,
      action: 'ignored',
      dispatchedCount: 0,
      failedCount: 0,
    };
  }

  const isFreshMessage = options.dedupMessageId
    ? await options.dedupMessageId(envelope.MessageId, nowMs)
    : await claimSnsMessageId(envelope.TopicArn, envelope.MessageId, nowMs);

  if (!isFreshMessage) {
    return {
      ok: true,
      action: 'ignored',
      dispatchedCount: 0,
      failedCount: 0,
    };
  }

  const events = parseSesBounceNotification(envelope.Message, envelope.Timestamp);

  if (events.length === 0) {
    return {
      ok: true,
      action: 'ignored',
      dispatchedCount: 0,
      failedCount: 0,
    };
  }

  const findReceivers = options.findReceivers ?? findBounceWebhookReceivers;
  const sendBounceEvent =
    options.sendBounceEvent ??
    (async ({ webhook, data, timeoutMs }) =>
      Webhook.sendSync({
        webhook,
        type: WEBHOOK_V2_EVENT_TYPE.ENVELOPE_EMAIL_BOUNCED,
        data,
        timeoutMs,
      }));

  let dispatchedCount = 0;
  let failedCount = 0;

  try {
    for (const event of events) {
      const { organisationId, receivers } = await findReceivers(event.teamId);

      const enrichedEvent: EnvelopeEmailBouncedEventData = {
        ...event,
        organisationId,
      };

      const settled = await Promise.allSettled(
        receivers.map(async (receiver) => ({
          receiver,
          result: await sendBounceEvent({
            webhook: receiver,
            data: enrichedEvent,
            timeoutMs: BOUNCE_WEBHOOK_TIMEOUT_MS,
          }),
        })),
      );

      for (const outcome of settled) {
        if (outcome.status === 'fulfilled' && outcome.value.result.success) {
          dispatchedCount += 1;
        } else {
          failedCount += 1;
          logger.warn({
            msg: 'Failed to forward SES bounce webhook',
            webhookId: outcome.status === 'fulfilled' ? outcome.value.receiver.id : 'unknown',
            envelopeId: enrichedEvent.envelopeId,
            responseCode: outcome.status === 'fulfilled' ? outcome.value.result.responseCode : null,
          });
        }
      }
    }
  } catch (err) {
    if (options.releaseMessageId) {
      await options.releaseMessageId(envelope.MessageId);
    } else if (!options.dedupMessageId) {
      await releaseSnsMessageIdClaim(envelope.TopicArn, envelope.MessageId);
    }

    throw err;
  }

  if (dispatchedCount === 0 && failedCount > 0) {
    if (options.releaseMessageId) {
      await options.releaseMessageId(envelope.MessageId);
    } else if (!options.dedupMessageId) {
      await releaseSnsMessageIdClaim(envelope.TopicArn, envelope.MessageId);
    }

    return {
      ok: false,
      status: 502,
      error: 'Failed to deliver bounce webhook',
    };
  }

  return {
    ok: true,
    action: 'dispatched',
    dispatchedCount,
    failedCount,
  };
};
