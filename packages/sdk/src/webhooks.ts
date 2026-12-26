import { createHmac, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';

export const STANDARD_WEBHOOK_SECRET_PREFIX = 'whsec_';
export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
const MIN_WEBHOOK_KEY_BYTES = 16;

export const isValidStandardWebhookSecret = (secret: string): boolean => {
  if (!secret.startsWith(STANDARD_WEBHOOK_SECRET_PREFIX)) {
    return false;
  }

  const rawKey = secret.slice(STANDARD_WEBHOOK_SECRET_PREFIX.length);

  if (rawKey.length === 0 || rawKey.length % 4 !== 0) {
    return false;
  }

  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(rawKey)) {
    return false;
  }

  const padding = rawKey.endsWith('==') ? 2 : rawKey.endsWith('=') ? 1 : 0;
  const decodedBytes = (rawKey.length / 4) * 3 - padding;

  return decodedBytes >= MIN_WEBHOOK_KEY_BYTES;
};

const decodeSecretKey = (secret: string): Buffer | null => {
  if (!isValidStandardWebhookSecret(secret)) {
    return null;
  }

  const key = Buffer.from(secret.slice(STANDARD_WEBHOOK_SECRET_PREFIX.length), 'base64');

  if (key.length < MIN_WEBHOOK_KEY_BYTES) {
    return null;
  }

  return key;
};

const getHeaderCaseInsensitive = (
  headers: Record<string, string | string[] | undefined> | Headers,
  name: string,
): string | undefined => {
  if (typeof Headers !== 'undefined' && headers instanceof Headers) {
    return headers.get(name) ?? undefined;
  }

  const lowerName = name.toLowerCase();

  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === lowerName) {
      if (Array.isArray(value)) {
        return value[0];
      }
      return value;
    }
  }

  return undefined;
};

export const signStandardWebhookPayload = ({
  secret,
  id,
  timestamp,
  rawBody,
}: {
  secret: string;
  id: string;
  timestamp: number;
  rawBody: string;
}): {
  'webhook-id': string;
  'webhook-timestamp': string;
  'webhook-signature': string;
} => {
  const key = decodeSecretKey(secret);

  if (!key) {
    throw new Error('Invalid Standard Webhooks secret (expected whsec_<base64 >=16 bytes>)');
  }

  const sig = createHmac('sha256', key).update(`${id}.${timestamp}.${rawBody}`, 'utf8').digest('base64');

  return {
    'webhook-id': id,
    'webhook-timestamp': String(timestamp),
    'webhook-signature': `v1,${sig}`,
  };
};

export type VerifyStandardWebhookResult =
  | { valid: true; id: string; timestamp: number }
  | {
      valid: false;
      reason:
        | 'invalid_secret'
        | 'missing_headers'
        | 'invalid_timestamp'
        | 'timestamp_out_of_tolerance'
        | 'signature_mismatch';
    };

export const verifyStandardWebhookSignature = ({
  secret,
  headers,
  rawBody,
  toleranceSeconds = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  nowSeconds = Math.floor(Date.now() / 1000),
}: {
  secret: string;
  headers: Record<string, string | string[] | undefined> | Headers;
  rawBody: string;
  toleranceSeconds?: number;
  nowSeconds?: number;
}): VerifyStandardWebhookResult => {
  const key = decodeSecretKey(secret);

  if (!key) {
    return { valid: false, reason: 'invalid_secret' };
  }

  const id = getHeaderCaseInsensitive(headers, 'webhook-id');
  const rawTimestamp = getHeaderCaseInsensitive(headers, 'webhook-timestamp');
  const rawSignature = getHeaderCaseInsensitive(headers, 'webhook-signature');

  if (!id || !rawTimestamp || !rawSignature) {
    return { valid: false, reason: 'missing_headers' };
  }

  if (!/^\d+$/.test(rawTimestamp)) {
    return { valid: false, reason: 'invalid_timestamp' };
  }

  const timestamp = Number(rawTimestamp);

  if (!Number.isSafeInteger(timestamp) || Math.abs(nowSeconds - timestamp) > toleranceSeconds) {
    return { valid: false, reason: 'timestamp_out_of_tolerance' };
  }

  const expected = Buffer.from(
    createHmac('sha256', key).update(`${id}.${timestamp}.${rawBody}`, 'utf8').digest('base64'),
    'utf8',
  );

  const candidates = rawSignature.split(/\s+/).filter(Boolean);

  for (const candidate of candidates) {
    const [version, providedSig] = candidate.split(',', 2);

    if (version !== 'v1' || !providedSig) {
      continue;
    }

    const providedBuf = Buffer.from(providedSig, 'utf8');

    if (providedBuf.length === expected.length && timingSafeEqual(providedBuf, expected)) {
      return { valid: true, id, timestamp };
    }
  }

  return { valid: false, reason: 'signature_mismatch' };
};

export const ZFieldValidationErrorSchema = z.object({
  fieldId: z.string().min(1).optional(),
  externalId: z.string().min(1).optional(),
  fieldExternalId: z.string().min(1).optional(),
  message: z.string().min(1).max(500),
});

export type FieldValidationError = z.infer<typeof ZFieldValidationErrorSchema>;

export type FieldValidateResponse =
  | {
      valid: true;
    }
  | {
      valid: false;
      fieldErrors: FieldValidationError[];
    };

export const ZWebhookV2EnvelopeSchema = z.object({
  id: z.string().min(1),
  type: z.string().min(1),
  timestamp: z.string().min(1),
  data: z.record(z.string(), z.unknown()),
});

export const ZEnvelopeRevisionRequestedDataSchema = z.object({
  envelopeId: z.string(),
  recipientId: z.number().int(),
  supersededByEnvelopeId: z.string().nullable(),
  comments: z.array(
    z.object({
      id: z.string(),
      envelopeItemId: z.string().nullable(),
      parentCommentId: z.string().nullable().optional(),
      status: z.enum(['OPEN', 'RESOLVED', 'REJECTED']).optional(),
      page: z.number().int(),
      bbox: z.object({
        x: z.number(),
        y: z.number(),
        w: z.number(),
        h: z.number(),
      }),
      text: z.string(),
    }),
  ),
});

export type EnvelopeRevisionRequestedData = z.infer<typeof ZEnvelopeRevisionRequestedDataSchema>;

export const ZFieldValidateDataSchema = z.object({
  envelopeId: z.string(),
  externalId: z.string().nullable(),
  recipientId: z.number().int(),
  recipientEmail: z.string(),
  fields: z.array(
    z.object({
      fieldId: z.string(),
      externalId: z.string().nullable(),
      groupId: z.string().nullable(),
      type: z.string(),
      value: z.string(),
      inserted: z.boolean(),
    }),
  ),
});

export type FieldValidateData = z.infer<typeof ZFieldValidateDataSchema>;

export const ZOtpDispatchDataSchema = z.object({
  envelopeId: z.string(),
  recipientId: z.number().int(),
  channel: z.literal('sms'),
  destinationMaskedOrRef: z.string(),
  code: z.string(),
  expiresAt: z.string(),
  locale: z.string(),
});

export type OtpDispatchData = z.infer<typeof ZOtpDispatchDataSchema>;

export const ZExternal2faRequestedDataSchema = z.object({
  envelopeId: z.string(),
  recipientId: z.number().int(),
  code: z.string(),
  expiresAt: z.string(),
});

export type External2faRequestedData = z.infer<typeof ZExternal2faRequestedDataSchema>;

export const ZSiemAuditEventDataSchema = z.object({
  schemaVersion: z.literal('1.0'),
  eventId: z.string(),
  organisationId: z.string().nullable(),
  teamId: z.number().int().nullable(),
  envelopeId: z.string().nullable(),
  category: z.enum(['auth', 'signing', 'admin', 'security']),
  eventType: z.string(),
  actorType: z.enum(['USER', 'RECIPIENT', 'SYSTEM']),
  actorIdHash: z.string().nullable(),
  occurredAt: z.string(),
  sanitizedMetadata: z.record(z.string(), z.unknown()),
});

export type SiemAuditEventData = z.infer<typeof ZSiemAuditEventDataSchema>;

export const ZEnvelopeActivityDataSchema = z.object({
  envelopeId: z.string(),
  recipientId: z.number().int().nullable(),
  eventType: z.enum(['OPENED', 'PAGE_VIEWED', 'DOWNLOADED', 'PRINTED']),
  page: z.number().int().nullable(),
  dwellMs: z.number().int().nullable(),
  deviceCategory: z.string().nullable(),
  sessionHash: z.string().nullable(),
  occurredAt: z.string(),
});

export type EnvelopeActivityData = z.infer<typeof ZEnvelopeActivityDataSchema>;

export const ZRecipientReassignedDataSchema = z.object({
  envelopeId: z.string(),
  recipientId: z.number().int(),
  previousEmail: z.string(),
  previousName: z.string(),
  newEmail: z.string(),
  newName: z.string(),
  reason: z.string().nullable(),
  policy: z.string(),
  initiatedBy: z.enum(['RECIPIENT', 'TEAM_MEMBER']),
  reassignedAt: z.string(),
});

export type RecipientReassignedData = z.infer<typeof ZRecipientReassignedDataSchema>;

export const ZEnvelopeExpiredDataSchema = z.object({
  envelopeId: z.string(),
  externalId: z.string().nullable(),
  title: z.string(),
  expiresAt: z.string(),
  expiredAt: z.string(),
});

export type EnvelopeExpiredData = z.infer<typeof ZEnvelopeExpiredDataSchema>;

export const ZDeliveryDispatchDataSchema = z.object({
  envelopeId: z.string(),
  externalId: z.string().nullable(),
  title: z.string(),
  recipientId: z.number().int(),
  recipientEmail: z.string(),
  recipientName: z.string(),
  recipientRole: z.string(),
  deliveryKind: z.enum(['INVITE', 'REMINDER', 'REASSIGNED']),
  signingUrl: z.string(),
  token: z.string(),
  expiresAt: z.string().nullable(),
  locale: z.string(),
  metadata: z.record(z.string(), z.unknown()).nullable(),
});

export type DeliveryDispatchData = z.infer<typeof ZDeliveryDispatchDataSchema>;

export type BiometricIdvStatus = 'PENDING' | 'VERIFIED' | 'FAILED';

export type BiometricIdvEvent = {
  eventId: string;
  provider: string;
  sessionId: string;
  status: BiometricIdvStatus;
  verifiedAt: string | null;
  envelopeId?: string;
  recipientId?: number;
};

const ZStripeIdentityPayloadSchema = z.object({
  id: z.string().min(1),
  type: z.string().min(1),
  created: z.number().int().optional(),
  data: z.object({
    object: z.object({
      id: z.string().min(1),
      status: z.string(),
      metadata: z
        .object({
          envelopeId: z.string().min(1).optional(),
          recipientId: z.string().min(1).optional(),
        })
        .optional(),
    }),
  }),
});

export const verifyStripeIdentityWebhookSignature = ({
  rawBody,
  signatureHeader,
  webhookSecret,
  toleranceSeconds = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  nowSeconds = Math.floor(Date.now() / 1000),
}: {
  rawBody: string;
  signatureHeader: string;
  webhookSecret: string;
  toleranceSeconds?: number;
  nowSeconds?: number;
}): boolean => {
  if (!signatureHeader || !webhookSecret) {
    return false;
  }

  let timestamp: number | null = null;
  const signatures: string[] = [];

  for (const part of signatureHeader.split(',')) {
    const eqIdx = part.indexOf('=');

    if (eqIdx === -1) {
      continue;
    }

    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();

    if (key === 't') {
      const parsed = Number.parseInt(val, 10);

      if (Number.isInteger(parsed)) {
        timestamp = parsed;
      }
    } else if (key === 'v1' && /^[a-f0-9]{64}$/i.test(val)) {
      signatures.push(val.toLowerCase());
    }
  }

  if (timestamp === null || signatures.length === 0) {
    return false;
  }

  if (Math.abs(nowSeconds - timestamp) > toleranceSeconds) {
    return false;
  }

  const expectedHex = createHmac('sha256', webhookSecret).update(`${timestamp}.${rawBody}`, 'utf8').digest('hex');
  const expectedBuf = Buffer.from(expectedHex, 'hex');

  for (const candidateHex of signatures) {
    const candidateBuf = Buffer.from(candidateHex, 'hex');

    if (candidateBuf.byteLength === expectedBuf.byteLength && timingSafeEqual(candidateBuf, expectedBuf)) {
      return true;
    }
  }

  return false;
};

export const parseStripeIdentityWebhookEvent = (rawBody: string): BiometricIdvEvent | null => {
  let rawJson: unknown;

  try {
    rawJson = JSON.parse(rawBody);
  } catch {
    return null;
  }

  const parsed = ZStripeIdentityPayloadSchema.safeParse(rawJson);

  if (!parsed.success) {
    return null;
  }

  const { id: eventId, type, created, data } = parsed.data;
  const recipientId = data.object.metadata?.recipientId
    ? Number.parseInt(data.object.metadata.recipientId, 10)
    : undefined;

  if (type === 'identity.verification_session.verified' && data.object.status === 'verified') {
    return {
      eventId,
      provider: 'stripe_identity',
      sessionId: data.object.id,
      status: 'VERIFIED',
      verifiedAt: new Date((created ?? Math.floor(Date.now() / 1000)) * 1000).toISOString(),
      envelopeId: data.object.metadata?.envelopeId,
      recipientId: Number.isInteger(recipientId) ? recipientId : undefined,
    };
  }

  if (type === 'identity.verification_session.requires_input' || type === 'identity.verification_session.canceled') {
    return {
      eventId,
      provider: 'stripe_identity',
      sessionId: data.object.id,
      status: 'FAILED',
      verifiedAt: null,
      envelopeId: data.object.metadata?.envelopeId,
      recipientId: Number.isInteger(recipientId) ? recipientId : undefined,
    };
  }

  return null;
};

export type WebhookDeliveryContext = {
  webhookId: string;
  eventId: string;
  eventType: string;
  timestamp: string;
  deliveryTimestampSeconds: number;
};

export type WebhookIdempotencyStore = {
  hasProcessed: (webhookId: string) => Promise<boolean> | boolean;
  markProcessed: (webhookId: string, eventType: string) => Promise<void> | void;
};

export type DocumensoWebhookHandlers = {
  /**
   * Handles both Documenso's canonical `document.completed` V2 event and forward-compatible
   * `envelope.completed` alias.
   */
  onEnvelopeCompleted?: (data: Record<string, unknown>, ctx: WebhookDeliveryContext) => Promise<void> | void;
  onEnvelopeRevisionRequested?: (
    data: EnvelopeRevisionRequestedData,
    ctx: WebhookDeliveryContext,
  ) => Promise<void> | void;
  onFieldValidate?: (
    data: FieldValidateData,
    ctx: WebhookDeliveryContext,
  ) => Promise<FieldValidateResponse> | FieldValidateResponse;
  onOtpDispatch?: (data: OtpDispatchData, ctx: WebhookDeliveryContext) => Promise<void> | void;
  onExternal2faRequested?: (data: External2faRequestedData, ctx: WebhookDeliveryContext) => Promise<void> | void;
  onSiemAuditEvent?: (data: SiemAuditEventData, ctx: WebhookDeliveryContext) => Promise<void> | void;
  onEnvelopeActivity?: (data: EnvelopeActivityData, ctx: WebhookDeliveryContext) => Promise<void> | void;
  onRecipientReassigned?: (data: RecipientReassignedData, ctx: WebhookDeliveryContext) => Promise<void> | void;
  onEnvelopeExpired?: (data: EnvelopeExpiredData, ctx: WebhookDeliveryContext) => Promise<void> | void;
  onDeliveryDispatch?: (data: DeliveryDispatchData, ctx: WebhookDeliveryContext) => Promise<void> | void;
  onBiometricIdvEvent?: (event: BiometricIdvEvent) => Promise<void> | void;
  onEvent?: (
    event: { id: string; type: string; timestamp: string; data: Record<string, unknown> },
    ctx: WebhookDeliveryContext,
  ) => Promise<void> | void;
};

export type WebhookConsumerResult = {
  status: number;
  body: Record<string, unknown>;
  headers: Record<string, string>;
};

export const createDocumensoWebhookConsumer = ({
  secret,
  stripeIdentityWebhookSecret,
  toleranceSeconds = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  idempotencyStore,
  handlers,
}: {
  secret: string;
  stripeIdentityWebhookSecret?: string;
  toleranceSeconds?: number;
  idempotencyStore?: WebhookIdempotencyStore;
  handlers: DocumensoWebhookHandlers;
}) => {
  const jsonResult = (status: number, body: Record<string, unknown>): WebhookConsumerResult => ({
    status,
    body,
    headers: {
      'content-type': 'application/json',
    },
  });

  const handle = async ({
    headers,
    rawBody,
    nowSeconds,
  }: {
    headers: Record<string, string | string[] | undefined> | Headers;
    rawBody: string;
    nowSeconds?: number;
  }): Promise<WebhookConsumerResult> => {
    const verification = verifyStandardWebhookSignature({
      secret,
      headers,
      rawBody,
      toleranceSeconds,
      nowSeconds,
    });

    if (!verification.valid) {
      return jsonResult(401, {
        error: 'Webhook signature verification failed',
        reason: verification.reason,
      });
    }

    let parsedJson: unknown;

    try {
      parsedJson = JSON.parse(rawBody);
    } catch {
      return jsonResult(400, {
        error: 'Invalid JSON webhook body',
      });
    }

    const parsedEnvelope = ZWebhookV2EnvelopeSchema.safeParse(parsedJson);

    if (!parsedEnvelope.success) {
      return jsonResult(400, {
        error: 'Malformed Standard Webhooks V2 payload',
      });
    }

    const event = parsedEnvelope.data;
    const ctx: WebhookDeliveryContext = {
      webhookId: verification.id,
      eventId: event.id,
      eventType: event.type,
      timestamp: event.timestamp,
      deliveryTimestampSeconds: verification.timestamp,
    };

    const isSyncEvent =
      event.type === 'field.validate' ||
      event.type === 'otp.dispatch' ||
      event.type === 'recipient.external_2fa_requested' ||
      event.type === 'delivery.dispatch';

    if (!isSyncEvent && idempotencyStore && (await idempotencyStore.hasProcessed(verification.id))) {
      return jsonResult(200, {
        received: true,
        duplicate: true,
        webhookId: verification.id,
      });
    }

    if (event.type === 'field.validate') {
      const parsedFieldValidate = ZFieldValidateDataSchema.safeParse(event.data);

      if (!parsedFieldValidate.success) {
        return jsonResult(400, {
          error: 'Malformed field.validate payload',
        });
      }

      if (!handlers.onFieldValidate) {
        return jsonResult(200, {
          valid: true,
        });
      }

      const outcome = await handlers.onFieldValidate(parsedFieldValidate.data, ctx);

      if (outcome.valid) {
        return jsonResult(200, {
          valid: true,
        });
      }

      const normalizedErrors = outcome.fieldErrors
        .map((err) => ({
          ...(err.fieldId ? { fieldId: err.fieldId } : {}),
          ...(err.externalId || err.fieldExternalId ? { externalId: err.externalId ?? err.fieldExternalId } : {}),
          message: err.message.trim().slice(0, 500),
        }))
        .filter((err) => err.message.length > 0);

      return jsonResult(422, {
        valid: false,
        fieldErrors:
          normalizedErrors.length > 0
            ? normalizedErrors
            : [
                {
                  message: 'Field validation failed',
                },
              ],
      });
    }

    if (event.type === 'otp.dispatch') {
      const parsedOtp = ZOtpDispatchDataSchema.safeParse(event.data);

      if (!parsedOtp.success) {
        return jsonResult(400, {
          error: 'Malformed otp.dispatch payload',
        });
      }

      if (handlers.onOtpDispatch) {
        await handlers.onOtpDispatch(parsedOtp.data, ctx);
      }

      return jsonResult(200, {
        received: true,
        eventType: event.type,
      });
    }

    if (event.type === 'recipient.external_2fa_requested') {
      const parsed2fa = ZExternal2faRequestedDataSchema.safeParse(event.data);

      if (!parsed2fa.success) {
        return jsonResult(400, {
          error: 'Malformed recipient.external_2fa_requested payload',
        });
      }

      if (handlers.onExternal2faRequested) {
        await handlers.onExternal2faRequested(parsed2fa.data, ctx);
      }

      return jsonResult(200, {
        received: true,
        eventType: event.type,
      });
    }

    if (event.type === 'delivery.dispatch') {
      const parsedDispatch = ZDeliveryDispatchDataSchema.safeParse(event.data);

      if (!parsedDispatch.success) {
        return jsonResult(400, {
          error: 'Malformed delivery.dispatch payload',
        });
      }

      if (handlers.onDeliveryDispatch) {
        await handlers.onDeliveryDispatch(parsedDispatch.data, ctx);
      }

      return jsonResult(200, {
        received: true,
        eventType: event.type,
      });
    }

    if (event.type === 'document.completed' || event.type === 'envelope.completed') {
      if (handlers.onEnvelopeCompleted) {
        await handlers.onEnvelopeCompleted(event.data, ctx);
      }
    } else if (event.type === 'envelope.revision_requested') {
      const parsedRevision = ZEnvelopeRevisionRequestedDataSchema.safeParse(event.data);

      if (!parsedRevision.success) {
        return jsonResult(400, {
          error: 'Malformed envelope.revision_requested payload',
        });
      }

      if (handlers.onEnvelopeRevisionRequested) {
        await handlers.onEnvelopeRevisionRequested(parsedRevision.data, ctx);
      }
    } else if (event.type === 'siem.audit_event') {
      const parsedSiem = ZSiemAuditEventDataSchema.safeParse(event.data);

      if (!parsedSiem.success) {
        return jsonResult(400, {
          error: 'Malformed siem.audit_event payload',
        });
      }

      if (handlers.onSiemAuditEvent) {
        await handlers.onSiemAuditEvent(parsedSiem.data, ctx);
      }
    } else if (event.type === 'envelope.activity') {
      const parsedActivity = ZEnvelopeActivityDataSchema.safeParse(event.data);

      if (!parsedActivity.success) {
        return jsonResult(400, {
          error: 'Malformed envelope.activity payload',
        });
      }

      if (handlers.onEnvelopeActivity) {
        await handlers.onEnvelopeActivity(parsedActivity.data, ctx);
      }
    } else if (event.type === 'recipient.reassigned') {
      const parsedReassigned = ZRecipientReassignedDataSchema.safeParse(event.data);

      if (!parsedReassigned.success) {
        return jsonResult(400, {
          error: 'Malformed recipient.reassigned payload',
        });
      }

      if (handlers.onRecipientReassigned) {
        await handlers.onRecipientReassigned(parsedReassigned.data, ctx);
      }
    } else if (event.type === 'envelope.expired') {
      const parsedExpired = ZEnvelopeExpiredDataSchema.safeParse(event.data);

      if (!parsedExpired.success) {
        return jsonResult(400, {
          error: 'Malformed envelope.expired payload',
        });
      }

      if (handlers.onEnvelopeExpired) {
        await handlers.onEnvelopeExpired(parsedExpired.data, ctx);
      }
    }

    if (handlers.onEvent) {
      await handlers.onEvent(event, ctx);
    }

    if (!isSyncEvent && idempotencyStore) {
      await idempotencyStore.markProcessed(verification.id, event.type);
    }

    return jsonResult(200, {
      received: true,
      eventType: event.type,
      webhookId: verification.id,
    });
  };

  const handleBiometricIdv = async ({
    headers,
    rawBody,
    nowSeconds,
  }: {
    headers: Record<string, string | string[] | undefined> | Headers;
    rawBody: string;
    nowSeconds?: number;
  }): Promise<WebhookConsumerResult> => {
    if (!stripeIdentityWebhookSecret) {
      return jsonResult(503, {
        error: 'Biometric IDV webhook secret is not configured',
      });
    }

    const signatureHeader = getHeaderCaseInsensitive(headers, 'stripe-signature') ?? '';

    const isValid = verifyStripeIdentityWebhookSignature({
      rawBody,
      signatureHeader,
      webhookSecret: stripeIdentityWebhookSecret,
      toleranceSeconds,
      nowSeconds,
    });

    if (!isValid) {
      return jsonResult(401, {
        error: 'Biometric IDV webhook signature verification failed',
      });
    }

    const parsed = parseStripeIdentityWebhookEvent(rawBody);

    if (!parsed) {
      return jsonResult(200, {
        received: true,
        ignored: true,
      });
    }

    if (idempotencyStore && (await idempotencyStore.hasProcessed(parsed.eventId))) {
      return jsonResult(200, {
        received: true,
        duplicate: true,
        eventId: parsed.eventId,
      });
    }

    if (handlers.onBiometricIdvEvent) {
      await handlers.onBiometricIdvEvent(parsed);
    }

    if (idempotencyStore) {
      await idempotencyStore.markProcessed(parsed.eventId, 'biometric.idv');
    }

    return jsonResult(200, {
      received: true,
      eventId: parsed.eventId,
      status: parsed.status,
    });
  };

  const handleRequest = async (req: Request): Promise<Response> => {
    const rawBody = await req.text();
    const isStripeIdv = Boolean(req.headers.get('stripe-signature')) && !req.headers.get('webhook-signature');

    const result = isStripeIdv
      ? await handleBiometricIdv({ headers: req.headers, rawBody })
      : await handle({ headers: req.headers, rawBody });

    return new Response(JSON.stringify(result.body), {
      status: result.status,
      headers: result.headers,
    });
  };

  return {
    handle,
    handleBiometricIdv,
    handleRequest,
  };
};
