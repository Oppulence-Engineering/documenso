import {
  refineFieldGroupIdAllowedForType,
  ZClampedFieldHeightSchema,
  ZClampedFieldPositionXSchema,
  ZClampedFieldPositionYSchema,
  ZClampedFieldWidthSchema,
  ZFieldExternalIdSchema,
  ZFieldGroupIdSchema,
  ZFieldPageNumberSchema,
  ZFieldSchema,
} from '@documenso/lib/types/field';
import { ZEnvelopeFieldAndMetaSchema } from '@documenso/lib/types/field-meta';
import { normalizeFieldCoordinates, ZFieldCoordinateSpaceSchema } from '@documenso/lib/utils/field-coordinates';
import { z } from 'zod';

import type { TrpcRouteMeta } from '../../trpc';

export const createEnvelopeFieldsMeta: TrpcRouteMeta = {
  openapi: {
    method: 'POST',
    path: '/envelope/field/create-many',
    summary: 'Create envelope fields',
    description: 'Create multiple fields for an envelope',
    tags: ['Envelope Fields'],
  },
};

const ZCreateFieldBaseSchema = ZEnvelopeFieldAndMetaSchema.and(
  z.object({
    recipientId: z.number().describe('The ID of the recipient to create the field for'),
    envelopeItemId: z
      .string()
      .optional()
      .describe(
        'The ID of the envelope item to put the field on. If not provided, field will be placed on the first item.',
      ),
    groupId: ZFieldGroupIdSchema,
    externalId: ZFieldExternalIdSchema,
  }),
);

/**
 * Position a field using explicit percentage (`[0..100]`) or normalized (`[0..1]`) coordinates.
 */
export const ZCoordinatePositionSchema = z.object({
  page: ZFieldPageNumberSchema,
  positionX: ZClampedFieldPositionXSchema,
  positionY: ZClampedFieldPositionYSchema,
  width: ZClampedFieldWidthSchema,
  height: ZClampedFieldHeightSchema,
  coordinateSpace: ZFieldCoordinateSpaceSchema.optional().describe(
    'Coordinate space for positionX, positionY, width, and height. Defaults to "percent" ([0..100]); use "normalized_0_1" for [0..1] bounding boxes.',
  ),
});

/**
 * Position a field using a PDF text placeholder (e.g. "{{name}}").
 *
 * The placeholder text is matched in the envelope item's PDF and the field is
 * placed at the bounding box of that match. Width and height can optionally be
 * overridden; when omitted the dimensions of the placeholder text are used.
 */
export const ZPlaceholderPositionSchema = z.object({
  placeholder: z
    .string()
    .describe(
      'Text to search for in the PDF (e.g. "{{name}}"). The field will be placed at the location of this text.',
    ),
  width: ZClampedFieldWidthSchema.optional().describe(
    'Override the width of the field. When omitted, the width of the placeholder text is used.',
  ),
  height: ZClampedFieldHeightSchema.optional().describe(
    'Override the height of the field. When omitted, the height of the placeholder text is used.',
  ),
  matchAll: z
    .boolean()
    .optional()
    .describe(
      'When true, creates a field at every occurrence of the placeholder in the PDF. When false or omitted, only the first occurrence is used.',
    ),
});

const ZCreateFieldSchema = z
  .union([
    ZCreateFieldBaseSchema.and(ZCoordinatePositionSchema),
    ZCreateFieldBaseSchema.and(ZPlaceholderPositionSchema),
  ])
  .superRefine(refineFieldGroupIdAllowedForType);

export const ZCreateEnvelopeFieldsRequestSchema = z
  .object({
    envelopeId: z.string(),
    coordinateSpace: ZFieldCoordinateSpaceSchema.optional().describe(
      'Default coordinate space for coordinate-positioned fields in this batch ("percent" [0..100] or "normalized_0_1" [0..1]).',
    ),
    data: ZCreateFieldSchema.array(),
  })
  .superRefine((value, ctx) => {
    for (let index = 0; index < value.data.length; index += 1) {
      const field = value.data[index];

      if ('placeholder' in field) {
        continue;
      }

      const space = field.coordinateSpace ?? value.coordinateSpace ?? 'percent';

      // Preserve legacy percent-space behaviour; strictly validate normalized [0..1] bounding boxes.
      if (space !== 'normalized_0_1') {
        continue;
      }

      try {
        normalizeFieldCoordinates({
          page: field.page,
          positionX: field.positionX,
          positionY: field.positionY,
          width: field.width,
          height: field.height,
          coordinateSpace: space,
        });
      } catch (err) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['data', index],
          message: err instanceof Error ? err.message : 'Invalid field coordinates',
        });
      }
    }
  });

export const ZCreateEnvelopeFieldsResponseSchema = z.object({
  data: z.array(ZFieldSchema),
});

export type TCreateEnvelopeFieldsRequest = z.infer<typeof ZCreateEnvelopeFieldsRequestSchema>;
export type TCreateEnvelopeFieldsResponse = z.infer<typeof ZCreateEnvelopeFieldsResponseSchema>;
