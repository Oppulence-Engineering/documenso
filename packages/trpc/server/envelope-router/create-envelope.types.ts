import { ZReminderScheduleSchema } from '@documenso/lib/server-only/envelope/scheduling-policy';
import { ZWatermarkConfigSchema } from '@documenso/lib/server-only/pdf/apply-presign-watermark';
import { ZDistributionChannelsSchema } from '@documenso/lib/server-only/webhooks/v2/dispatch-multi-channel-delivery';
import { ZDocumentAccessAuthTypesSchema, ZDocumentActionAuthTypesSchema } from '@documenso/lib/types/document-auth';
import { ZDocumentFormValuesSchema } from '@documenso/lib/types/document-form-values';
import { ZDocumentMetaCreateSchema } from '@documenso/lib/types/document-meta';
import { ZEnvelopeAttachmentTypeSchema } from '@documenso/lib/types/envelope-attachment';
import { ZEnvelopeManifestSha256Schema, ZEnvelopeMetadataSchema } from '@documenso/lib/types/envelope-metadata';
import {
  refineFieldGroupIdAllowedForType,
  ZClampedFieldHeightSchema,
  ZClampedFieldPositionXSchema,
  ZClampedFieldPositionYSchema,
  ZClampedFieldWidthSchema,
  ZFieldExternalIdSchema,
  ZFieldGroupIdSchema,
  ZFieldPageNumberSchema,
} from '@documenso/lib/types/field';
import { ZEnvelopeFieldAndMetaSchema } from '@documenso/lib/types/field-meta';
import { ZEnvelopeAccessPolicySchema } from '@documenso/lib/utils/access-policy';
import { zEmail } from '@documenso/lib/utils/zod';
import { EnvelopeType, ReassignmentPolicy, ValidationFailMode } from '@prisma/client';
import { z } from 'zod';
import { zfd } from 'zod-form-data';

import { zfdFile, zodFormData } from '../../utils/zod-form-data';
import { ZDocumentExternalIdSchema, ZDocumentTitleSchema, ZDocumentVisibilitySchema } from '../document-router/schema';
import type { TrpcRouteMeta } from '../trpc';
import { ZCreateEnvelopeRecipientSchema } from './envelope-recipients/create-envelope-recipients.types';

export const createEnvelopeMeta: TrpcRouteMeta = {
  openapi: {
    method: 'POST',
    path: '/envelope/create',
    contentTypes: ['multipart/form-data'],
    summary: 'Create envelope',
    description: 'Create an envelope using form data.',
    tags: ['Envelope'],
  },
};

/**
 * Note: This is reused in the embedding routes.
 */
export const ZCreateEnvelopePayloadSchema = z.object({
  title: ZDocumentTitleSchema,
  type: z.nativeEnum(EnvelopeType),
  delegatedDocumentOwner: zEmail().describe('The email of the user who will own the document.').optional(),
  externalId: ZDocumentExternalIdSchema.optional(),
  visibility: ZDocumentVisibilitySchema.optional(),
  globalAccessAuth: z.array(ZDocumentAccessAuthTypesSchema).optional(),
  globalActionAuth: z.array(ZDocumentActionAuthTypesSchema).optional(),
  formValues: ZDocumentFormValuesSchema.optional(),
  metadata: ZEnvelopeMetadataSchema.optional(),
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
  folderId: z
    .string()
    .describe(
      'The ID of the folder to create the document in. If not provided, the document will be created in the root folder.',
    )
    .optional(),
  recipients: z
    .array(
      ZCreateEnvelopeRecipientSchema.extend({
        fields: ZEnvelopeFieldAndMetaSchema.and(
          z.object({
            identifier: z
              .union([z.string(), z.number().int().min(0)])
              .describe(
                'Either the filename or the zero-based index of the file that was uploaded to attach the field to.',
              )
              .optional(),
            page: ZFieldPageNumberSchema,
            positionX: ZClampedFieldPositionXSchema,
            positionY: ZClampedFieldPositionYSchema,
            width: ZClampedFieldWidthSchema,
            height: ZClampedFieldHeightSchema,
            groupId: ZFieldGroupIdSchema,
            externalId: ZFieldExternalIdSchema,
          }),
        )
          .superRefine(refineFieldGroupIdAllowedForType)
          .array()
          .optional(),
      }),
    )
    .optional(),
  meta: ZDocumentMetaCreateSchema.optional(),
  attachments: z
    .array(
      z.object({
        label: z.string().min(1, 'Label is required'),
        data: z.string().url('Must be a valid URL'),
        type: ZEnvelopeAttachmentTypeSchema.optional().default('link'),
      }),
    )
    .optional(),
});

export const ZCreateEnvelopeRequestSchema = zodFormData({
  payload: zfd.json(ZCreateEnvelopePayloadSchema),
  files: zfd.repeatableOfType(zfdFile()),
});

export const ZCreateEnvelopeResponseSchema = z.object({
  id: z.string(),
});

export type TCreateEnvelopePayload = z.infer<typeof ZCreateEnvelopePayloadSchema>;
export type TCreateEnvelopeRequest = z.infer<typeof ZCreateEnvelopeRequestSchema>;
export type TCreateEnvelopeResponse = z.infer<typeof ZCreateEnvelopeResponseSchema>;
