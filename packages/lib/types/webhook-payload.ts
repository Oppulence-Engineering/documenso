import type { DocumentMeta, Envelope, Recipient, WebhookCall } from '@prisma/client';
import {
  DocumentDistributionMethod,
  DocumentSigningOrder,
  DocumentSource,
  DocumentStatus,
  DocumentVisibility,
  EnvelopeType,
  ReadStatus,
  RecipientRole,
  SendStatus,
  SigningStatus,
  WebhookTriggerEvents,
} from '@prisma/client';
import { z } from 'zod';
import { ZComputedLineItemTableSchema } from '../universal/line-item-table';
import { mapSecondaryIdToDocumentId, mapSecondaryIdToTemplateId } from '../utils/envelope';
import { ZEnvelopeSealProofSchema } from './seal-proof';
import { mapWebhookTriggerEventToV2Type, WEBHOOK_VERSION } from './webhook-v2';

/**
 * Schema for recipient data in webhook payloads.
 */
export const ZWebhookRecipientSchema = z.object({
  id: z.number(),
  envelopeId: z.string(),
  documentId: z.number().nullable(),
  templateId: z.number().nullable(),
  email: z.string(),
  name: z.string(),
  token: z.string(),
  documentDeletedAt: z.coerce.date().nullable(),
  expiresAt: z.coerce.date().nullable(),
  expirationNotifiedAt: z.coerce.date().nullable(),
  signedAt: z.coerce.date().nullable(),
  authOptions: z.any().nullable(),
  signingOrder: z.number().nullable(),
  rejectionReason: z.string().nullable(),
  role: z.nativeEnum(RecipientRole),
  readStatus: z.nativeEnum(ReadStatus),
  signingStatus: z.nativeEnum(SigningStatus),
  sendStatus: z.nativeEnum(SendStatus),
});

/**
 * Schema for document meta in webhook payloads.
 */
export const ZWebhookDocumentMetaSchema = z.object({
  id: z.string(),
  subject: z.string().nullable(),
  message: z.string().nullable(),
  timezone: z.string(),
  dateFormat: z.string(),
  redirectUrl: z.string().nullable(),
  signingOrder: z.nativeEnum(DocumentSigningOrder),
  allowDictateNextSigner: z.boolean(),
  typedSignatureEnabled: z.boolean(),
  uploadSignatureEnabled: z.boolean(),
  drawSignatureEnabled: z.boolean(),
  language: z.string(),
  distributionMethod: z.nativeEnum(DocumentDistributionMethod),
  emailSettings: z.any().nullable(),
});

/**
 * Schema for document data in webhook payloads.
 */
export const ZWebhookDocumentSchema = z.object({
  id: z.number(),
  envelopeId: z.string(),
  externalId: z.string().nullable(),
  userId: z.number(),
  authOptions: z.any().nullable(),
  formValues: z.any().nullable(),
  visibility: z.nativeEnum(DocumentVisibility),
  title: z.string(),
  status: z.nativeEnum(DocumentStatus),
  createdAt: z.coerce.date(),
  updatedAt: z.coerce.date(),
  completedAt: z.coerce.date().nullable(),
  deletedAt: z.coerce.date().nullable(),
  teamId: z.number().nullable(),
  templateId: z.number().nullable(),
  source: z.nativeEnum(DocumentSource),
  documentMeta: ZWebhookDocumentMetaSchema.nullable(),
  recipients: z.array(ZWebhookRecipientSchema),

  /**
   * Legacy field for backwards compatibility.
   */
  Recipient: z.array(ZWebhookRecipientSchema),
  sealProof: ZEnvelopeSealProofSchema.optional(),
  signerAttachments: z
    .array(
      z.object({
        id: z.string(),
        recipientId: z.number(),
        label: z.string(),
        fileName: z.string(),
        mimeType: z.string(),
        byteLength: z.number().int().min(0),
        sha256: z.string(),
        storageType: z.string(),
        storageKey: z.string().nullable(),
        mergeIntoSealedPdf: z.boolean(),
        createdAt: z.string(),
      }),
    )
    .optional(),
  lineItemTables: z
    .array(
      ZComputedLineItemTableSchema.extend({
        fieldId: z.string(),
        externalId: z.string().nullable(),
      }),
    )
    .optional(),
});

/**
 * Schema for the legacy webhook delivery envelope (what receivers see on the wire
 * and what is persisted to `WebhookCall.requestBody`).
 */
export const ZWebhookPayloadSchema = z.object({
  event: z.nativeEnum(WebhookTriggerEvents),
  payload: ZWebhookDocumentSchema,
  createdAt: z.string(),
  webhookEndpoint: z.string(),
});

// Lifecycle notifications identify the resource. Recipient credentials and form values stay out of V2.
export const ZLifecycleDocumentSchema = ZWebhookDocumentSchema.pick({
  id: true,
  envelopeId: true,
  externalId: true,
  status: true,
  completedAt: true,
  teamId: true,
});

const ZStoredLifecycleSchema = z.object({
  id: z.string().min(1),
  type: z.string().min(1),
  timestamp: z.string().datetime(),
  data: ZLifecycleDocumentSchema.extend({
    organisationId: z.string().nullable(),
  }),
});

const ZStoredLegacySchema = ZWebhookPayloadSchema.extend({
  teamId: z.number().int().nullish(),
  createdAt: z.string().datetime(),
});

export const parseQueuedWebhookCall = (
  call: Pick<WebhookCall, 'event' | 'eventType' | 'eventId' | 'requestBody'>,
  version: number,
) => {
  const legacy = ZStoredLegacySchema.safeParse(call.requestBody);
  if (legacy.success && legacy.data.event === call.event) {
    return {
      data: version === WEBHOOK_VERSION.V2 ? ZLifecycleDocumentSchema.parse(legacy.data.payload) : legacy.data.payload,
      teamId: legacy.data.teamId ?? undefined,
      eventTimestamp: legacy.data.createdAt,
    };
  }

  const parsed = ZStoredLifecycleSchema.safeParse(call.requestBody);
  if (
    version !== WEBHOOK_VERSION.V2 ||
    !parsed.success ||
    !call.event ||
    parsed.data.id !== call.eventId ||
    parsed.data.type !== call.eventType ||
    parsed.data.type !== mapWebhookTriggerEventToV2Type(call.event)
  ) {
    return null;
  }

  return {
    data: parsed.data.data,
    teamId: parsed.data.data.teamId ?? undefined,
    eventTimestamp: parsed.data.timestamp,
  };
};

export type TWebhookRecipient = z.infer<typeof ZWebhookRecipientSchema>;
export type TWebhookDocument = z.infer<typeof ZWebhookDocumentSchema>;
export type WebhookPayload = z.infer<typeof ZWebhookPayloadSchema>;

export const mapEnvelopeToWebhookDocumentPayload = (
  envelope: Envelope & {
    recipients: Recipient[];
    documentMeta: DocumentMeta | null;
  },
): TWebhookDocument => {
  const { recipients: rawRecipients, documentMeta } = envelope;

  const legacyId =
    envelope.type === EnvelopeType.DOCUMENT
      ? mapSecondaryIdToDocumentId(envelope.secondaryId)
      : mapSecondaryIdToTemplateId(envelope.secondaryId);

  const mappedRecipients = rawRecipients.map((recipient) => ({
    id: recipient.id,
    envelopeId: envelope.id,
    documentId: envelope.type === EnvelopeType.DOCUMENT ? legacyId : null,
    templateId: envelope.type === EnvelopeType.TEMPLATE ? legacyId : null,
    email: recipient.email,
    name: recipient.name,
    token: recipient.token,
    documentDeletedAt: recipient.documentDeletedAt,
    expiresAt: recipient.expiresAt,
    expirationNotifiedAt: recipient.expirationNotifiedAt,
    signedAt: recipient.signedAt,
    authOptions: recipient.authOptions,
    signingOrder: recipient.signingOrder,
    rejectionReason: recipient.rejectionReason,
    role: recipient.role,
    readStatus: recipient.readStatus,
    signingStatus: recipient.signingStatus,
    sendStatus: recipient.sendStatus,
  }));

  return {
    id: legacyId,
    envelopeId: envelope.id,
    externalId: envelope.externalId,
    userId: envelope.userId,
    authOptions: envelope.authOptions,
    formValues: envelope.formValues,
    visibility: envelope.visibility,
    title: envelope.title,
    status: envelope.status,
    createdAt: envelope.createdAt,
    updatedAt: envelope.updatedAt,
    completedAt: envelope.completedAt,
    deletedAt: envelope.deletedAt,
    teamId: envelope.teamId,
    templateId: envelope.templateId,
    source: envelope.source,
    documentMeta: documentMeta
      ? {
          ...documentMeta,
          // Not sure why is optional in the prisma schema.
          timezone: 'Etc/UTC',
          dateFormat: 'yyyy-MM-dd hh:mm a',
        }
      : null,
    Recipient: mappedRecipients,
    recipients: mappedRecipients,
  };
};
