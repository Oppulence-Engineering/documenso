import { ZFieldValidationErrorItemSchema } from '@documenso/lib/utils/field-validation-errors';
import { ValidationFailMode } from '@prisma/client';
import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc-instance';

export const dryRunFieldValidateMeta: TrpcRouteMeta = {
  openapi: {
    method: 'POST',
    path: '/webhook/field-validate/dry-run',
    summary: 'Dry-run a field.validate deal-desk webhook',
    description:
      'Sends a signed synthetic field.validate Standard Webhooks V2 request to a tenant-accessible validation webhook and evaluates its response under the chosen failMode without mutating any envelope.',
    tags: ['Webhooks'],
  },
};

export const ZDryRunFieldValidateRequestSchema = z.object({
  webhookId: z.string().min(1),
  envelopeId: z.string().min(1).optional().default('env_dry_run'),
  externalId: z.string().nullable().optional().default(null),
  recipientId: z.number().int().positive().optional().default(1),
  recipientEmail: z.string().email().optional().default('dry-run@example.com'),
  failMode: z.nativeEnum(ValidationFailMode).optional().default(ValidationFailMode.FAIL_CLOSED),
  fields: z
    .array(
      z.object({
        fieldId: z.string().min(1),
        externalId: z.string().nullable().optional().default(null),
        groupId: z.string().nullable().optional().default(null),
        type: z.string().min(1).max(64),
        value: z.string().max(10_000),
        inserted: z.boolean().optional().default(true),
      }),
    )
    .min(1)
    .max(200),
});

export const ZDryRunFieldValidateResponseSchema = z.object({
  ok: z.boolean(),
  webhookId: z.string(),
  eventId: z.string(),
  httpStatusCode: z.number().int().nonnegative(),
  latencyMs: z.number().int().nonnegative(),
  bypassedFailOpen: z.boolean(),
  code: z.string().nullable(),
  message: z.string().nullable(),
  fieldErrors: z.array(ZFieldValidationErrorItemSchema),
});
