import { prisma } from '@documenso/prisma';
import { type Field, ValidationFailMode, WebhookScope } from '@prisma/client';
import { z } from 'zod';

import { AppError, AppErrorCode } from '../../../errors/app-error';
import { WEBHOOK_V2_EVENT_TYPE, WEBHOOK_VERSION } from '../../../types/webhook-v2';
import {
  FIELD_VALIDATION_FAILED_CODE,
  FIELD_VALIDATION_UNAVAILABLE_CODE,
  type FieldValidationErrorItem,
  formatFieldValidationUserMessage,
  parseFieldValidationUserMessage,
  ZFieldValidationErrorItemSchema,
} from '../../../utils/field-validation-errors';
import { logger } from '../../../utils/logger';
import { type SendWebhookSyncResult, Webhook } from './webhook';

export const FIELD_VALIDATE_TIMEOUT_MS = 5000;
export {
  FIELD_VALIDATION_FAILED_CODE,
  FIELD_VALIDATION_UNAVAILABLE_CODE,
  type FieldValidationErrorItem,
  formatFieldValidationUserMessage,
  parseFieldValidationUserMessage,
  ZFieldValidationErrorItemSchema,
};

export const ZFieldValidateResponseSchema = z.discriminatedUnion('valid', [
  z.object({
    valid: z.literal(true),
  }),
  z.object({
    valid: z.literal(false),
    fieldErrors: z.array(ZFieldValidationErrorItemSchema).min(1),
  }),
]);

export type EvaluateFieldValidationOutcome =
  | { ok: true; bypassedFailOpen?: boolean }
  | {
      ok: false;
      statusCode: 422 | 502 | 503;
      code: string;
      message: string;
      fieldErrors?: FieldValidationErrorItem[];
    };

const isSsrfOrSchemeError = (error?: string): boolean => {
  if (!error) {
    return false;
  }

  return /private|loopback|https|ssrf|internal|blocked|reserved/i.test(error);
};

/**
 * Pure decision function for evaluating a synchronous `field.validate` webhook response.
 */
export const evaluateFieldValidationResponse = ({
  result,
  failMode,
}: {
  result: SendWebhookSyncResult;
  failMode: ValidationFailMode;
}): EvaluateFieldValidationOutcome => {
  if (isSsrfOrSchemeError(result.error)) {
    return {
      ok: false,
      statusCode: 502,
      code: FIELD_VALIDATION_UNAVAILABLE_CODE,
      message: 'Validation webhook target was blocked by security policy.',
    };
  }

  // Parse structured validation body for 2xx or 422 responses.
  if ((result.success || result.responseCode === 422) && result.responseBody !== undefined) {
    const parsed = ZFieldValidateResponseSchema.safeParse(result.responseBody);

    if (parsed.success) {
      if (parsed.data.valid) {
        return { ok: true };
      }

      return {
        ok: false,
        statusCode: 422,
        code: FIELD_VALIDATION_FAILED_CODE,
        message: parsed.data.fieldErrors.map((item) => item.message).join('; '),
        fieldErrors: parsed.data.fieldErrors,
      };
    }
  }

  if (failMode === ValidationFailMode.FAIL_OPEN) {
    return {
      ok: true,
      bypassedFailOpen: true,
    };
  }

  const isTimeout = result.responseCode === 0 && Boolean(result.error && /abort|timeout/i.test(result.error));

  return {
    ok: false,
    statusCode: 503,
    code: FIELD_VALIDATION_UNAVAILABLE_CODE,
    message: isTimeout
      ? 'External field validation timed out. Please retry signing.'
      : 'External field validation failed. Please retry signing.',
  };
};

export type RunFieldValidationHookOptions = {
  envelope: {
    id: string;
    externalId: string | null;
    teamId: number;
    validationWebhookId: string | null;
    validationFailMode: ValidationFailMode;
  };
  recipient: {
    id: number;
    email: string;
  };
  fields: ReadonlyArray<Pick<Field, 'secondaryId' | 'externalId' | 'groupId' | 'type' | 'customText' | 'inserted'>>;
  sendSync?: typeof Webhook.sendSync;
};

/**
 * Executes the synchronous pre-seal `field.validate` webhook hook (5s strict timeout,
 * HTTPS-only, SSRF-guarded) prior to marking a recipient completed or enqueueing sealing.
 */
export const runFieldValidationWebhookHook = async ({
  envelope,
  recipient,
  fields,
  sendSync = Webhook.sendSync,
}: RunFieldValidationHookOptions): Promise<void> => {
  if (!envelope.validationWebhookId) {
    return;
  }

  const team = await prisma.team.findFirst({
    where: {
      id: envelope.teamId,
    },
    select: {
      organisationId: true,
    },
  });

  const webhook = await prisma.webhook.findFirst({
    where: {
      id: envelope.validationWebhookId,
      enabled: true,
      version: WEBHOOK_VERSION.V2,
      events: {
        has: WEBHOOK_V2_EVENT_TYPE.FIELD_VALIDATE,
      },
      OR: [
        {
          scope: WebhookScope.TEAM,
          teamId: envelope.teamId,
        },
        ...(team
          ? [
              {
                scope: WebhookScope.ORGANISATION,
                organisationId: team.organisationId,
              },
            ]
          : []),
        {
          scope: WebhookScope.INSTANCE,
        },
      ],
    },
    select: {
      id: true,
      webhookUrl: true,
      secret: true,
    },
  });

  if (!webhook) {
    if (envelope.validationFailMode === ValidationFailMode.FAIL_OPEN) {
      logger.warn({
        msg: 'Configured validationWebhookId not found or disabled; proceeding under FAIL_OPEN policy',
        envelopeId: envelope.id,
        validationWebhookId: envelope.validationWebhookId,
      });
      return;
    }

    throw new AppError(FIELD_VALIDATION_UNAVAILABLE_CODE, {
      message: 'Configured validation webhook is unavailable. Please retry or contact the sender.',
      statusCode: 503,
    });
  }

  const result = await sendSync({
    webhook,
    type: WEBHOOK_V2_EVENT_TYPE.FIELD_VALIDATE,
    timeoutMs: FIELD_VALIDATE_TIMEOUT_MS,
    data: {
      envelopeId: envelope.id,
      externalId: envelope.externalId,
      recipientId: recipient.id,
      recipientEmail: recipient.email,
      fields: fields.map((field) => ({
        fieldId: field.secondaryId,
        externalId: field.externalId,
        groupId: field.groupId,
        type: field.type,
        value: field.customText,
        inserted: field.inserted,
      })),
    },
  });

  const outcome = evaluateFieldValidationResponse({
    result,
    failMode: envelope.validationFailMode,
  });

  if (!outcome.ok) {
    throw new AppError(outcome.code, {
      message: outcome.message,
      userMessage: outcome.fieldErrors ? formatFieldValidationUserMessage(outcome.fieldErrors) : outcome.message,
      statusCode: outcome.statusCode,
    });
  }

  if (outcome.bypassedFailOpen) {
    logger.warn({
      msg: 'field.validate webhook failed or timed out; proceeding under FAIL_OPEN policy',
      envelopeId: envelope.id,
      webhookId: webhook.id,
      responseCode: result.responseCode,
      error: result.error,
    });
  }
};

export const assertValidationWebhookAccessible = async ({
  validationWebhookId,
  teamId,
  organisationId,
}: {
  validationWebhookId: string;
  teamId: number;
  organisationId: string;
}): Promise<void> => {
  const webhook = await prisma.webhook.findFirst({
    where: {
      id: validationWebhookId,
      version: WEBHOOK_VERSION.V2,
      events: {
        has: WEBHOOK_V2_EVENT_TYPE.FIELD_VALIDATE,
      },
      OR: [
        {
          scope: WebhookScope.TEAM,
          teamId,
        },
        {
          scope: WebhookScope.ORGANISATION,
          organisationId,
        },
        {
          scope: WebhookScope.INSTANCE,
        },
      ],
    },
    select: {
      id: true,
    },
  });

  if (!webhook) {
    throw new AppError(AppErrorCode.NOT_FOUND, {
      message: 'Validation webhook not found in this tenant scope',
      statusCode: 404,
    });
  }
};
