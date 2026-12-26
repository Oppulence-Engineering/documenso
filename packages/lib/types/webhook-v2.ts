import type { Prisma } from '@prisma/client';
import { WebhookTriggerEvents } from '@prisma/client';

export const WEBHOOK_VERSION = {
  V1: 1,
  V2: 2,
} as const;

export const WEBHOOK_V2_SECRET_PREFIX = 'whsec_';
export const MIN_WEBHOOK_V2_KEY_BYTES = 16;

/**
 * Browser- and Node-safe strict RFC 4648 validation for Standard Webhooks (`whsec_`) secrets.
 * Rejects non-canonical lengths (`length % 4 !== 0`), invalid padding, non-base64 characters,
 * and decoded keys shorter than 16 bytes (128 bits).
 */
export const isValidWebhookV2Secret = (secret: string): boolean => {
  if (!secret.startsWith(WEBHOOK_V2_SECRET_PREFIX)) {
    return false;
  }

  const rawKey = secret.slice(WEBHOOK_V2_SECRET_PREFIX.length);

  if (rawKey.length === 0 || rawKey.length % 4 !== 0) {
    return false;
  }

  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(rawKey)) {
    return false;
  }

  const padding = rawKey.endsWith('==') ? 2 : rawKey.endsWith('=') ? 1 : 0;
  const decodedBytes = (rawKey.length / 4) * 3 - padding;

  return decodedBytes >= MIN_WEBHOOK_V2_KEY_BYTES;
};

/**
 * Version 2 event types are stored as strings so a new event needs no database migration.
 *
 * A type is never changed in a breaking way once released. Publish a new type instead.
 */
export const WEBHOOK_V2_EVENT_TYPE = {
  RECIPIENT_EXTERNAL_2FA_REQUESTED: 'recipient.external_2fa_requested',
  DOCUMENT_CREATED: 'document.created',
  DOCUMENT_SENT: 'document.sent',
  DOCUMENT_OPENED: 'document.opened',
  DOCUMENT_SIGNED: 'document.signed',
  DOCUMENT_COMPLETED: 'document.completed',
  DOCUMENT_REJECTED: 'document.rejected',
  DOCUMENT_CANCELLED: 'document.cancelled',
  RECIPIENT_EXPIRED: 'recipient.expired',
  DOCUMENT_RECIPIENT_COMPLETED: 'document.recipient_completed',
  DOCUMENT_REMINDER_SENT: 'document.reminder_sent',
  TEMPLATE_CREATED: 'template.created',
  TEMPLATE_UPDATED: 'template.updated',
  TEMPLATE_DELETED: 'template.deleted',
  TEMPLATE_USED: 'template.used',
  ENVELOPE_EMAIL_BOUNCED: 'envelope.email_bounced',
  ENVELOPE_REVISION_REQUESTED: 'envelope.revision_requested',
  ENVELOPE_BATCH_COMPLETED: 'envelope.batch.completed',
  FIELD_VALIDATE: 'field.validate',
  OTP_DISPATCH: 'otp.dispatch',
  SIEM_AUDIT_EVENT: 'siem.audit_event',
  ENVELOPE_ACTIVITY: 'envelope.activity',
  RECIPIENT_REASSIGNED: 'recipient.reassigned',
  ENVELOPE_EXPIRED: 'envelope.expired',
  DELIVERY_DISPATCH: 'delivery.dispatch',
} as const;

export type TWebhookV2EventType = (typeof WEBHOOK_V2_EVENT_TYPE)[keyof typeof WEBHOOK_V2_EVENT_TYPE];

export const WEBHOOK_TRIGGER_EVENT_TO_V2_TYPE: Record<WebhookTriggerEvents, TWebhookV2EventType> = {
  [WebhookTriggerEvents.DOCUMENT_CREATED]: WEBHOOK_V2_EVENT_TYPE.DOCUMENT_CREATED,
  [WebhookTriggerEvents.DOCUMENT_SENT]: WEBHOOK_V2_EVENT_TYPE.DOCUMENT_SENT,
  [WebhookTriggerEvents.DOCUMENT_OPENED]: WEBHOOK_V2_EVENT_TYPE.DOCUMENT_OPENED,
  [WebhookTriggerEvents.DOCUMENT_SIGNED]: WEBHOOK_V2_EVENT_TYPE.DOCUMENT_SIGNED,
  [WebhookTriggerEvents.DOCUMENT_COMPLETED]: WEBHOOK_V2_EVENT_TYPE.DOCUMENT_COMPLETED,
  [WebhookTriggerEvents.DOCUMENT_REJECTED]: WEBHOOK_V2_EVENT_TYPE.DOCUMENT_REJECTED,
  [WebhookTriggerEvents.DOCUMENT_CANCELLED]: WEBHOOK_V2_EVENT_TYPE.DOCUMENT_CANCELLED,
  [WebhookTriggerEvents.RECIPIENT_EXPIRED]: WEBHOOK_V2_EVENT_TYPE.RECIPIENT_EXPIRED,
  [WebhookTriggerEvents.DOCUMENT_RECIPIENT_COMPLETED]: WEBHOOK_V2_EVENT_TYPE.DOCUMENT_RECIPIENT_COMPLETED,
  [WebhookTriggerEvents.DOCUMENT_REMINDER_SENT]: WEBHOOK_V2_EVENT_TYPE.DOCUMENT_REMINDER_SENT,
  [WebhookTriggerEvents.TEMPLATE_CREATED]: WEBHOOK_V2_EVENT_TYPE.TEMPLATE_CREATED,
  [WebhookTriggerEvents.TEMPLATE_UPDATED]: WEBHOOK_V2_EVENT_TYPE.TEMPLATE_UPDATED,
  [WebhookTriggerEvents.TEMPLATE_DELETED]: WEBHOOK_V2_EVENT_TYPE.TEMPLATE_DELETED,
  [WebhookTriggerEvents.TEMPLATE_USED]: WEBHOOK_V2_EVENT_TYPE.TEMPLATE_USED,
};

export const mapWebhookTriggerEventToV2Type = (event: WebhookTriggerEvents): TWebhookV2EventType => {
  return WEBHOOK_TRIGGER_EVENT_TO_V2_TYPE[event];
};

/**
 * Event types that only one webhook per team can subscribe to.
 *
 * Each delivery makes the receiver act for a waiting person, so a second subscriber would act twice.
 */
export const WEBHOOK_V2_SINGLE_SUBSCRIBER_EVENT_TYPES: TWebhookV2EventType[] = [
  WEBHOOK_V2_EVENT_TYPE.RECIPIENT_EXTERNAL_2FA_REQUESTED,
  WEBHOOK_V2_EVENT_TYPE.OTP_DISPATCH,
  WEBHOOK_V2_EVENT_TYPE.DELIVERY_DISPATCH,
];

export type TWebhookV2EventData = {
  [WEBHOOK_V2_EVENT_TYPE.RECIPIENT_EXTERNAL_2FA_REQUESTED]: {
    envelopeId: string;
    recipientId: number;
    code: string;
    expiresAt: string;
  };
  [WEBHOOK_V2_EVENT_TYPE.DOCUMENT_CREATED]: Record<string, Prisma.InputJsonValue>;
  [WEBHOOK_V2_EVENT_TYPE.DOCUMENT_SENT]: Record<string, Prisma.InputJsonValue>;
  [WEBHOOK_V2_EVENT_TYPE.DOCUMENT_OPENED]: Record<string, Prisma.InputJsonValue>;
  [WEBHOOK_V2_EVENT_TYPE.DOCUMENT_SIGNED]: Record<string, Prisma.InputJsonValue>;
  [WEBHOOK_V2_EVENT_TYPE.DOCUMENT_COMPLETED]: Record<string, Prisma.InputJsonValue>;
  [WEBHOOK_V2_EVENT_TYPE.DOCUMENT_REJECTED]: Record<string, Prisma.InputJsonValue>;
  [WEBHOOK_V2_EVENT_TYPE.DOCUMENT_CANCELLED]: Record<string, Prisma.InputJsonValue>;
  [WEBHOOK_V2_EVENT_TYPE.RECIPIENT_EXPIRED]: Record<string, Prisma.InputJsonValue>;
  [WEBHOOK_V2_EVENT_TYPE.DOCUMENT_RECIPIENT_COMPLETED]: Record<string, Prisma.InputJsonValue>;
  [WEBHOOK_V2_EVENT_TYPE.DOCUMENT_REMINDER_SENT]: Record<string, Prisma.InputJsonValue>;
  [WEBHOOK_V2_EVENT_TYPE.TEMPLATE_CREATED]: Record<string, Prisma.InputJsonValue>;
  [WEBHOOK_V2_EVENT_TYPE.TEMPLATE_UPDATED]: Record<string, Prisma.InputJsonValue>;
  [WEBHOOK_V2_EVENT_TYPE.TEMPLATE_DELETED]: Record<string, Prisma.InputJsonValue>;
  [WEBHOOK_V2_EVENT_TYPE.TEMPLATE_USED]: Record<string, Prisma.InputJsonValue>;
  [WEBHOOK_V2_EVENT_TYPE.ENVELOPE_EMAIL_BOUNCED]: {
    envelopeId: string | null;
    teamId: number | null;
    organisationId: string | null;
    recipientEmail: string;
    bounceType: string;
    bounceSubType: string | null;
    diagnosticCode: string | null;
    notificationType: 'Bounce' | 'Complaint';
    feedbackId: string | null;
    timestamp: string;
  };
  [WEBHOOK_V2_EVENT_TYPE.ENVELOPE_REVISION_REQUESTED]: {
    envelopeId: string;
    recipientId: number;
    supersededByEnvelopeId: string | null;
    comments: Array<{
      id: string;
      envelopeItemId: string | null;
      parentCommentId: string | null;
      status: 'OPEN' | 'RESOLVED' | 'REJECTED';
      page: number;
      bbox: {
        x: number;
        y: number;
        w: number;
        h: number;
      };
      text: string;
    }>;
  };
  [WEBHOOK_V2_EVENT_TYPE.ENVELOPE_BATCH_COMPLETED]: {
    batchId: string;
    templateEnvelopeId: string;
    status: string;
    totalItems: number;
    succeededItems: number;
    failedItems: number;
    items: Array<{
      externalId: string | null;
      itemIdempotencyKey: string | null;
      envelopeId: string | null;
      status: string;
      error?: string;
    }>;
  };
  [WEBHOOK_V2_EVENT_TYPE.FIELD_VALIDATE]: {
    envelopeId: string;
    externalId: string | null;
    recipientId: number;
    recipientEmail: string;
    fields: Array<{
      fieldId: string;
      externalId: string | null;
      groupId: string | null;
      type: string;
      value: string;
      inserted: boolean;
    }>;
  };
  [WEBHOOK_V2_EVENT_TYPE.OTP_DISPATCH]: {
    envelopeId: string;
    recipientId: number;
    channel: 'sms';
    destinationMaskedOrRef: string;
    code: string;
    expiresAt: string;
    locale: string;
  };
  [WEBHOOK_V2_EVENT_TYPE.SIEM_AUDIT_EVENT]: {
    schemaVersion: '1.0';
    eventId: string;
    organisationId: string | null;
    teamId: number | null;
    envelopeId: string | null;
    category: 'auth' | 'signing' | 'admin' | 'security';
    eventType: string;
    actorType: 'USER' | 'RECIPIENT' | 'SYSTEM';
    actorIdHash: string | null;
    occurredAt: string;
    sanitizedMetadata: Record<string, Prisma.InputJsonValue>;
  };
  [WEBHOOK_V2_EVENT_TYPE.ENVELOPE_ACTIVITY]: {
    envelopeId: string;
    recipientId: number | null;
    eventType: 'OPENED' | 'PAGE_VIEWED' | 'DOWNLOADED' | 'PRINTED';
    page: number | null;
    dwellMs: number | null;
    deviceCategory: string | null;
    sessionHash: string | null;
    occurredAt: string;
  };
  [WEBHOOK_V2_EVENT_TYPE.RECIPIENT_REASSIGNED]: {
    envelopeId: string;
    recipientId: number;
    previousEmail: string;
    previousName: string;
    newEmail: string;
    newName: string;
    reason: string | null;
    policy: string;
    initiatedBy: 'RECIPIENT' | 'TEAM_MEMBER';
    reassignedAt: string;
  };
  [WEBHOOK_V2_EVENT_TYPE.ENVELOPE_EXPIRED]: {
    envelopeId: string;
    externalId: string | null;
    title: string;
    expiresAt: string;
    expiredAt: string;
  };
  [WEBHOOK_V2_EVENT_TYPE.DELIVERY_DISPATCH]: {
    envelopeId: string;
    externalId: string | null;
    title: string;
    recipientId: number;
    recipientEmail: string;
    recipientName: string;
    recipientRole: string;
    deliveryKind: 'INVITE' | 'REMINDER' | 'REASSIGNED';
    signingUrl: string;
    token: string;
    expiresAt: string | null;
    locale: string;
    metadata: Record<string, Prisma.InputJsonValue> | null;
  };
};

/**
 * Fields that hold a credential. The webhook logs store the request with these values replaced.
 */
export const WEBHOOK_V2_REDACTED_FIELDS: Record<TWebhookV2EventType, string[]> = {
  [WEBHOOK_V2_EVENT_TYPE.RECIPIENT_EXTERNAL_2FA_REQUESTED]: ['code'],
  [WEBHOOK_V2_EVENT_TYPE.DOCUMENT_CREATED]: [],
  [WEBHOOK_V2_EVENT_TYPE.DOCUMENT_SENT]: [],
  [WEBHOOK_V2_EVENT_TYPE.DOCUMENT_OPENED]: [],
  [WEBHOOK_V2_EVENT_TYPE.DOCUMENT_SIGNED]: [],
  [WEBHOOK_V2_EVENT_TYPE.DOCUMENT_COMPLETED]: [],
  [WEBHOOK_V2_EVENT_TYPE.DOCUMENT_REJECTED]: [],
  [WEBHOOK_V2_EVENT_TYPE.DOCUMENT_CANCELLED]: [],
  [WEBHOOK_V2_EVENT_TYPE.RECIPIENT_EXPIRED]: [],
  [WEBHOOK_V2_EVENT_TYPE.DOCUMENT_RECIPIENT_COMPLETED]: [],
  [WEBHOOK_V2_EVENT_TYPE.DOCUMENT_REMINDER_SENT]: [],
  [WEBHOOK_V2_EVENT_TYPE.TEMPLATE_CREATED]: [],
  [WEBHOOK_V2_EVENT_TYPE.TEMPLATE_UPDATED]: [],
  [WEBHOOK_V2_EVENT_TYPE.TEMPLATE_DELETED]: [],
  [WEBHOOK_V2_EVENT_TYPE.TEMPLATE_USED]: [],
  [WEBHOOK_V2_EVENT_TYPE.ENVELOPE_EMAIL_BOUNCED]: [],
  [WEBHOOK_V2_EVENT_TYPE.ENVELOPE_REVISION_REQUESTED]: [],
  [WEBHOOK_V2_EVENT_TYPE.ENVELOPE_BATCH_COMPLETED]: [],
  [WEBHOOK_V2_EVENT_TYPE.FIELD_VALIDATE]: ['fields'],
  [WEBHOOK_V2_EVENT_TYPE.OTP_DISPATCH]: ['code', 'destinationMaskedOrRef'],
  [WEBHOOK_V2_EVENT_TYPE.SIEM_AUDIT_EVENT]: [],
  [WEBHOOK_V2_EVENT_TYPE.ENVELOPE_ACTIVITY]: [],
  [WEBHOOK_V2_EVENT_TYPE.RECIPIENT_REASSIGNED]: [],
  [WEBHOOK_V2_EVENT_TYPE.ENVELOPE_EXPIRED]: [],
  [WEBHOOK_V2_EVENT_TYPE.DELIVERY_DISPATCH]: ['signingUrl', 'token'],
};

export const isWebhookV2ReplayableEventType = (eventType: string | null | undefined): boolean => {
  if (!eventType) {
    return true;
  }

  if (!(eventType in WEBHOOK_V2_REDACTED_FIELDS)) {
    // Fail closed for unmapped event types so future credential-bearing events are never replayed accidentally.
    return false;
  }

  const redactedFields = WEBHOOK_V2_REDACTED_FIELDS[eventType as TWebhookV2EventType];
  return redactedFields.length === 0;
};

export type TWebhookV2Event<T extends TWebhookV2EventType = TWebhookV2EventType> = {
  /**
   * Identifies the event. Stays the same when the event is delivered more than once.
   */
  id: string;
  type: T;
  /**
   * When the event happened, as an ISO 8601 string. The `webhook-timestamp` header holds the time of the delivery attempt.
   */
  timestamp: string;
  data: TWebhookV2EventData[T];
};
