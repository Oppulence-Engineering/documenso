import { ZReminderScheduleSchema } from '@documenso/lib/server-only/envelope/scheduling-policy';
import { ZWatermarkConfigSchema } from '@documenso/lib/server-only/pdf/apply-presign-watermark';
import { ZDistributionChannelsSchema } from '@documenso/lib/server-only/webhooks/v2/dispatch-multi-channel-delivery';
import { ZDocumentAccessAuthTypesSchema, ZDocumentActionAuthTypesSchema } from '@documenso/lib/types/document-auth';
import { ZDocumentMetaUpdateSchema } from '@documenso/lib/types/document-meta';
import { ZEnvelopeLiteSchema } from '@documenso/lib/types/envelope';
import { ZEnvelopeManifestSha256Schema, ZEnvelopeMetadataSchema } from '@documenso/lib/types/envelope-metadata';
import { ZEnvelopeAccessPolicySchema } from '@documenso/lib/utils/access-policy';
import { ReassignmentPolicy, TemplateType, ValidationFailMode } from '@prisma/client';
import { z } from 'zod';

import { ZDocumentExternalIdSchema, ZDocumentTitleSchema, ZDocumentVisibilitySchema } from '../document-router/schema';
import type { TrpcRouteMeta } from '../trpc';

export const updateEnvelopeMeta: TrpcRouteMeta = {
  openapi: {
    method: 'POST',
    path: '/envelope/update',
    summary: 'Update envelope',
    description: 'Update envelope properties and settings',
    tags: ['Envelope'],
  },
};

export const ZUpdateEnvelopeRequestSchema = z.object({
  envelopeId: z.string().describe('The ID of the envelope to update.'),
  data: z
    .object({
      title: ZDocumentTitleSchema.optional(),
      externalId: ZDocumentExternalIdSchema.nullish(),
      visibility: ZDocumentVisibilitySchema.optional(),
      globalAccessAuth: z
        .array(ZDocumentAccessAuthTypesSchema)
        .describe('The authentication methods required to access the envelope.')
        .optional(),
      globalActionAuth: z
        .array(ZDocumentActionAuthTypesSchema)
        .describe('The authentication methods required to sign the envelope.')
        .optional(),
      folderId: z.string().describe('The ID of the folder containing the envelope.').nullish(),
      templateType: z.nativeEnum(TemplateType).describe('The template type.').optional(),
      metadata: ZEnvelopeMetadataSchema.nullish(),
      manifestSha256: ZEnvelopeManifestSha256Schema.nullish(),
      allowNegotiation: z.boolean().optional(),
      supersededByEnvelopeId: z.string().min(1).nullish(),
      validationWebhookId: z.string().min(1).nullish(),
      validationFailMode: z.nativeEnum(ValidationFailMode).optional(),
      requireFreshStepUp: z.boolean().optional(),
      accessPin: z.string().min(4).max(64).nullish(),
      requireIdv: z.boolean().optional(),
      accessPolicyJson: ZEnvelopeAccessPolicySchema.nullish(),
      retentionExpiresAt: z.string().datetime().nullish(),
      reassignmentPolicy: z.nativeEnum(ReassignmentPolicy).optional(),
      scheduledSendAt: z.string().datetime().nullish(),
      expiresAt: z.string().datetime().nullish(),
      reminderScheduleJson: ZReminderScheduleSchema.nullish(),
      watermarkConfigJson: ZWatermarkConfigSchema.nullish(),
      distributionChannels: ZDistributionChannelsSchema.optional(),
    })
    .describe('The envelope properties to update.')
    .optional(),
  meta: ZDocumentMetaUpdateSchema.describe('The email and signing settings to update.').optional(),
});

export const ZUpdateEnvelopeResponseSchema = ZEnvelopeLiteSchema;

export type TUpdateEnvelopeRequest = z.infer<typeof ZUpdateEnvelopeRequestSchema>;
export type TUpdateEnvelopeResponse = z.infer<typeof ZUpdateEnvelopeResponseSchema>;
