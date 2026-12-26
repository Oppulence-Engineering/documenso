import { createStripeIdentityProvider } from '@documenso/lib/server-only/idv/stripe-identity-adapter';
import { DOCUMENT_AUDIT_LOG_TYPE } from '@documenso/lib/types/document-audit-logs';
import { createDocumentAuditLogData } from '@documenso/lib/utils/document-audit-logs';
import { env } from '@documenso/lib/utils/env';
import { prisma } from '@documenso/prisma';
import { IdvVerificationStatus } from '@prisma/client';
import { Hono } from 'hono';

import type { HonoEnv } from '../../router';

export const idvWebhooksRoute = new Hono<HonoEnv>().post('/stripe', async (c) => {
  const webhookSecret = env('NEXT_PRIVATE_STRIPE_IDENTITY_WEBHOOK_SECRET');

  if (!webhookSecret) {
    return c.json({ error: 'IDV webhook secret not configured' }, 503);
  }

  const signatureHeader = c.req.header('stripe-signature') ?? '';
  const rawBody = await c.req.text();
  const provider = createStripeIdentityProvider();

  if (
    !provider.verifyWebhookSignature({
      rawBody,
      signatureHeader,
      webhookSecret,
    })
  ) {
    return c.json({ error: 'Invalid webhook signature' }, 401);
  }

  const parsed = provider.parseWebhookEvent(rawBody);

  if (!parsed) {
    return c.json({ received: true, ignored: true }, 200);
  }

  const recipient = await prisma.recipient.findFirst({
    where: {
      idvSessionId: parsed.sessionId,
    },
    select: {
      id: true,
      email: true,
      name: true,
      envelopeId: true,
      idvStatus: true,
    },
  });

  if (!recipient) {
    return c.json({ received: true, matched: false }, 200);
  }

  // Idempotent guard: once verified, never downgrade to FAILED from out-of-order events.
  if (recipient.idvStatus === IdvVerificationStatus.VERIFIED) {
    return c.json({ received: true, alreadyVerified: true }, 200);
  }

  await prisma.$transaction(async (tx) => {
    await tx.recipient.update({
      where: {
        id: recipient.id,
      },
      data: {
        idvProvider: parsed.provider,
        idvStatus: parsed.status,
        idvVerifiedAt: parsed.verifiedAt,
      },
    });

    await tx.documentAuditLog.create({
      data: createDocumentAuditLogData({
        type:
          parsed.status === IdvVerificationStatus.VERIFIED
            ? DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_IDV_VERIFIED
            : DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_IDV_FAILED,
        envelopeId: recipient.envelopeId,
        user: {
          email: recipient.email,
          name: recipient.name,
        },
        data: {
          recipientId: recipient.id,
          recipientEmail: recipient.email,
          recipientName: recipient.name,
          provider: parsed.provider,
          sessionId: parsed.sessionId,
        },
      }),
    });
  });

  return c.json({ received: true, status: parsed.status }, 200);
});
