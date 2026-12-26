import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { completeDocumentWithToken } from '@documenso/lib/server-only/document/complete-document-with-token';
import {
  evaluateFieldValidationResponse,
  FIELD_VALIDATE_TIMEOUT_MS,
  FIELD_VALIDATION_FAILED_CODE,
  runFieldValidationWebhookHook,
} from '@documenso/lib/server-only/webhooks/v2/run-field-validation-hook';
import { generateWebhookSecret } from '@documenso/lib/server-only/webhooks/v2/sign-webhook-request';
import { Webhook } from '@documenso/lib/server-only/webhooks/v2/webhook';
import { WEBHOOK_V2_EVENT_TYPE, WEBHOOK_VERSION } from '@documenso/lib/types/webhook-v2';
import { prisma } from '@documenso/prisma';
import { seedPendingDocument } from '@documenso/prisma/seed/documents';
import { seedTeam } from '@documenso/prisma/seed/teams';
import { expect, test } from '@playwright/test';
import { FieldType, SigningStatus, ValidationFailMode, WebhookScope } from '@prisma/client';

const startLocalValidatorServer = async (
  handler: (req: http.IncomingMessage, res: http.ServerResponse, body: string) => void | Promise<void>,
) => {
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      void handler(req, res, Buffer.concat(chunks).toString('utf8'));
    });
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });

  const { port } = server.address() as AddressInfo;

  return {
    url: `http://127.0.0.1:${port}/validate`,
    close: async () =>
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
};

test.describe('Wave 2 Contract — Synchronous field.validate Hook (#19)', () => {
  test('blocks completion with 422 fieldErrors when validator returns valid: false', async () => {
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

    const server = await startLocalValidatorServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          valid: false,
          fieldErrors: [{ fieldId: field.secondaryId, externalId: 'tax_id', message: 'Invalid EIN format' }],
        }),
      );
    });

    const prevBypass = process.env.NEXT_PRIVATE_WEBHOOK_SSRF_BYPASS_HOSTS;
    process.env.NEXT_PRIVATE_WEBHOOK_SSRF_BYPASS_HOSTS = '127.0.0.1';

    try {
      const webhook = await prisma.webhook.create({
        data: {
          webhookUrl: server.url,
          version: WEBHOOK_VERSION.V2,
          scope: WebhookScope.TEAM,
          teamId: team.id,
          userId: owner.id,
          secret: generateWebhookSecret(),
          enabled: true,
          events: [WEBHOOK_V2_EVENT_TYPE.FIELD_VALIDATE],
        },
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

      await expect(
        completeDocumentWithToken({
          token: recipient.token,
          id: { type: 'envelopeId', id: envelope.id },
        }),
      ).rejects.toMatchObject({
        code: FIELD_VALIDATION_FAILED_CODE,
        statusCode: 422,
      });

      const refreshedRecipient = await prisma.recipient.findUniqueOrThrow({
        where: {
          id: recipient.id,
        },
      });
      expect(refreshedRecipient.signingStatus).toBe(SigningStatus.NOT_SIGNED);
    } finally {
      process.env.NEXT_PRIVATE_WEBHOOK_SSRF_BYPASS_HOSTS = prevBypass;
      await server.close();
    }
  });

  test('enforces <= 5s timeout fail-closed and blocks private IP SSRF targets', async () => {
    const { owner, team } = await seedTeam();
    const envelope = await seedPendingDocument(owner, team.id, ['signer-timeout@test.documenso.com']);
    const recipient = await prisma.recipient.findFirstOrThrow({
      where: {
        envelopeId: envelope.id,
      },
    });

    const slowServer = await startLocalValidatorServer(async (_req, res) => {
      await new Promise((resolve) => setTimeout(resolve, FIELD_VALIDATE_TIMEOUT_MS + 1500));
      if (!res.writableEnded) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ valid: true }));
      }
    });

    const prevBypass = process.env.NEXT_PRIVATE_WEBHOOK_SSRF_BYPASS_HOSTS;
    process.env.NEXT_PRIVATE_WEBHOOK_SSRF_BYPASS_HOSTS = '127.0.0.1';

    try {
      const slowWebhook = await prisma.webhook.create({
        data: {
          webhookUrl: slowServer.url,
          version: WEBHOOK_VERSION.V2,
          scope: WebhookScope.TEAM,
          teamId: team.id,
          userId: owner.id,
          secret: generateWebhookSecret(),
          enabled: true,
          events: [WEBHOOK_V2_EVENT_TYPE.FIELD_VALIDATE],
        },
      });

      const startedAt = Date.now();

      await expect(
        runFieldValidationWebhookHook({
          envelope: {
            id: envelope.id,
            externalId: null,
            teamId: team.id,
            validationWebhookId: slowWebhook.id,
            validationFailMode: ValidationFailMode.FAIL_CLOSED,
          },
          recipient: {
            id: recipient.id,
            email: recipient.email,
          },
          fields: [],
        }),
      ).rejects.toMatchObject({
        statusCode: 503,
      });

      const elapsedMs = Date.now() - startedAt;
      expect(elapsedMs).toBeLessThan(FIELD_VALIDATE_TIMEOUT_MS + 1500);
    } finally {
      process.env.NEXT_PRIVATE_WEBHOOK_SSRF_BYPASS_HOSTS = prevBypass;
      await slowServer.close();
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
