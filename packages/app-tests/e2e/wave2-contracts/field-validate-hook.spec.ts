import { completeDocumentWithToken } from '@documenso/lib/server-only/document/complete-document-with-token';
import {
  evaluateFieldValidationResponse,
  FIELD_VALIDATE_TIMEOUT_MS,
  FIELD_VALIDATION_FAILED_CODE,
  FIELD_VALIDATION_UNAVAILABLE_CODE,
} from '@documenso/lib/server-only/webhooks/v2/run-field-validation-hook';
import { generateWebhookSecret } from '@documenso/lib/server-only/webhooks/v2/sign-webhook-request';
import { Webhook } from '@documenso/lib/server-only/webhooks/v2/webhook';
import { WEBHOOK_V2_EVENT_TYPE } from '@documenso/lib/types/webhook-v2';
import { parseFieldValidationUserMessage } from '@documenso/lib/utils/field-validation-errors';
import { prisma } from '@documenso/prisma';
import { seedPendingDocument } from '@documenso/prisma/seed/documents';
import { seedTeam } from '@documenso/prisma/seed/teams';
import { expect, test } from '@playwright/test';
import { FieldType, SigningStatus, ValidationFailMode } from '@prisma/client';

import {
  canDeliverToWebhookReceiver,
  expectValidWebhookSignature,
  seedWebhookV2,
  startWebhookReceiver,
} from '../fixtures/webhook-receiver';

test.describe('Wave 2 Contract — Synchronous field.validate Hook (#19)', () => {
  test('blocks completion with 422 fieldErrors and signed request when validator returns valid: false', async () => {
    test.skip(
      !canDeliverToWebhookReceiver,
      'Set NEXT_PRIVATE_WEBHOOK_SSRF_BYPASS_HOSTS=127.0.0.1 to deliver webhooks to local receiver',
    );

    const { owner, team } = await seedTeam();
    const envelope = await seedPendingDocument(owner, team.id, ['signer-validate@test.documenso.com']);

    const recipient = await prisma.recipient.findFirstOrThrow({
      where: {
        envelopeId: envelope.id,
      },
    });

    const envelopeItem = await prisma.envelopeItem.findFirstOrThrow({
      where: {
        envelopeId: envelope.id,
      },
    });

    const field = await prisma.field.create({
      data: {
        envelopeId: envelope.id,
        envelopeItemId: envelopeItem.id,
        recipientId: recipient.id,
        type: FieldType.TEXT,
        page: 1,
        positionX: 10,
        positionY: 10,
        width: 20,
        height: 5,
        customText: 'BAD-EIN-00',
        inserted: true,
        externalId: 'tax_id',
      },
    });

    const receiver = await startWebhookReceiver();
    receiver.respondWith({
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        valid: false,
        fieldErrors: [{ fieldId: field.secondaryId, externalId: 'tax_id', message: 'Invalid EIN format' }],
      }),
    });

    try {
      const webhook = await seedWebhookV2({
        webhookUrl: receiver.url,
        events: [WEBHOOK_V2_EVENT_TYPE.FIELD_VALIDATE],
        userId: owner.id,
        teamId: team.id,
      });

      await prisma.envelope.update({
        where: {
          id: envelope.id,
        },
        data: {
          validationWebhookId: webhook.id,
          validationFailMode: ValidationFailMode.FAIL_CLOSED,
        },
      });

      let caught: { code?: string; statusCode?: number; userMessage?: string } | null = null;
      try {
        await completeDocumentWithToken({
          token: recipient.token,
          id: { type: 'envelopeId', id: envelope.id },
        });
      } catch (err) {
        caught = err as { code?: string; statusCode?: number; userMessage?: string };
      }

      expect(caught).toMatchObject({
        code: FIELD_VALIDATION_FAILED_CODE,
        statusCode: 422,
      });
      const parsedErrors = parseFieldValidationUserMessage(caught?.userMessage);
      expect(parsedErrors).toEqual([
        { fieldId: field.secondaryId, externalId: 'tax_id', message: 'Invalid EIN format' },
      ]);

      expect(receiver.requests).toHaveLength(1);
      expectValidWebhookSignature(receiver.requests[0], webhook.secret!);

      const refreshedRecipient = await prisma.recipient.findUniqueOrThrow({
        where: {
          id: recipient.id,
        },
      });
      expect(refreshedRecipient.signingStatus).toBe(SigningStatus.NOT_SIGNED);
    } finally {
      await receiver.close();
    }
  });

  test('fails closed on 5xx upstream errors and blocks private IP SSRF targets', async () => {
    const { owner, team } = await seedTeam();
    const envelope = await seedPendingDocument(owner, team.id, ['signer-5xx@test.documenso.com']);
    const recipient = await prisma.recipient.findFirstOrThrow({
      where: {
        envelopeId: envelope.id,
      },
    });

    if (canDeliverToWebhookReceiver) {
      const receiver = await startWebhookReceiver();
      receiver.respondWith({
        status: 502,
        headers: { 'content-type': 'text/plain' },
        body: 'Bad Gateway',
      });

      try {
        const webhook = await seedWebhookV2({
          webhookUrl: receiver.url,
          events: [WEBHOOK_V2_EVENT_TYPE.FIELD_VALIDATE],
          userId: owner.id,
          teamId: team.id,
        });

        await prisma.envelope.update({
          where: {
            id: envelope.id,
          },
          data: {
            validationWebhookId: webhook.id,
            validationFailMode: ValidationFailMode.FAIL_CLOSED,
          },
        });

        const startedAt = Date.now();
        await expect(
          completeDocumentWithToken({
            token: recipient.token,
            id: { type: 'envelopeId', id: envelope.id },
          }),
        ).rejects.toMatchObject({
          code: FIELD_VALIDATION_UNAVAILABLE_CODE,
          statusCode: 503,
        });
        expect(Date.now() - startedAt).toBeLessThan(FIELD_VALIDATE_TIMEOUT_MS + 1500);

        const refreshedRecipient = await prisma.recipient.findUniqueOrThrow({
          where: {
            id: recipient.id,
          },
        });
        expect(refreshedRecipient.signingStatus).toBe(SigningStatus.NOT_SIGNED);
      } finally {
        await receiver.close();
      }
    }

    // SSRF guard blocks private/link-local targets regardless of failMode.
    const ssrfResult = await Webhook.sendSync({
      webhook: {
        id: 'wh_ssrf_probe',
        webhookUrl: 'https://169.254.169.254/latest/meta-data/',
        secret: generateWebhookSecret(),
      },
      type: WEBHOOK_V2_EVENT_TYPE.FIELD_VALIDATE,
      timeoutMs: 2000,
      data: {
        envelopeId: envelope.id,
        externalId: null,
        recipientId: recipient.id,
        recipientEmail: recipient.email,
        fields: [],
      },
    });

    expect(ssrfResult.success).toBe(false);
    const outcome = evaluateFieldValidationResponse({
      result: ssrfResult,
      failMode: ValidationFailMode.FAIL_OPEN,
    });
    expect(outcome.ok).toBe(false);
  });
});
