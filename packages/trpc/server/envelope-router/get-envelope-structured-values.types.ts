import { DocumentStatus, FieldType } from '@prisma/client';
import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc-instance';

export const getEnvelopeStructuredValuesMeta: TrpcRouteMeta = {
  openapi: {
    method: 'GET',
    path: '/envelope/{envelopeId}/structured-values',
    summary: 'Get normalized structured field values for an envelope',
    description:
      'Returns normalized field values with externalId, groupId, type, recipientId, and signedAt while respecting PII redaction flags.',
    tags: ['Envelope'],
  },
};

export const ZGetEnvelopeStructuredValuesRequestSchema = z.object({
  envelopeId: z.string().min(1),
  redactPii: z.boolean().optional().default(false),
});

export const ZStructuredFieldValueSchema = z.object({
  fieldId: z.string(),
  externalId: z.string().nullable(),
  groupId: z.string().nullable(),
  type: z.nativeEnum(FieldType),
  value: z.union([z.string(), z.boolean(), z.array(z.string()), z.null()]),
  redacted: z.boolean(),
  valueSha256: z.string().nullable(),
  recipientId: z.number().int(),
  signedAt: z.string().nullable(),
});

export const ZGetEnvelopeStructuredValuesResponseSchema = z.object({
  envelopeId: z.string(),
  externalId: z.string().nullable(),
  status: z.nativeEnum(DocumentStatus),
  manifestSha256: z.string().nullable(),
  metadata: z.record(z.string(), z.unknown()).nullable(),
  values: z.array(ZStructuredFieldValueSchema),
});
