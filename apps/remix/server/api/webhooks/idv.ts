import { createHash } from 'node:crypto';
import { lockEnvelope } from '@documenso/lib/server-only/envelope/lock-envelope';
import { createStripeIdentityProvider } from '@documenso/lib/server-only/idv/stripe-identity-adapter';
import {
  DEFAULT_IDV_ATTESTATION_TTL_DAYS,
  recordRecipientAttestation,
} from '@documenso/lib/server-only/organisation/recipient-attestations';
import { DOCUMENT_AUDIT_LOG_TYPE } from '@documenso/lib/types/document-audit-logs';
import { createDocumentAuditLogData } from '@documenso/lib/utils/document-audit-logs';
import { env } from '@documenso/lib/utils/env';
import { prisma } from '@documenso/prisma';
import { IdvVerificationStatus, Prisma, RecipientAttestationType } from '@prisma/client';
import { Hono } from 'hono';

import type { HonoEnv } from '../../router';

const IDV_EVENT_REPLAY_WINDOW_MS = 30 * 24 * 60 * 60 * 1000;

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
      envelope: {
        select: {
          team: {
            select: {
              organisationId: true,
            },
          },
        },
      },
    },
  });

  if (!recipient) {
    return c.json({ received: true, matched: false }, 200);
  }

  if (
    (parsed.metadata?.envelopeId && parsed.metadata.envelopeId !== recipient.envelopeId) ||
    (parsed.metadata?.recipientId !== undefined && parsed.metadata.recipientId !== recipient.id)
  ) {
    return c.json({ error: 'Webhook metadata does not match target recipient' }, 400);
  }

  const eventTokenHash = createHash('sha256').update(`idv_evt:${parsed.eventId}`, 'utf8').digest('hex');

  const outcome = await prisma.$transaction(async (tx) => {
    await lockEnvelope(tx, recipient.envelopeId);

    try {
      await tx.consumedRecipientOtp.create({
        data: {
          digest: eventTokenHash,
          expiresAt: new Date(Date.now() + IDV_EVENT_REPLAY_WINDOW_MS),
        },
      });
    } catch (error) {
      if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002') {
        return { duplicate: true as const };
      }

      throw error;
    }

    // Atomic status transition under lock: once VERIFIED, never downgrade from out-of-order events.
    const updated = await tx.recipient.updateMany({
      where: {
        id: recipient.id,
        idvSessionId: parsed.sessionId,
        idvStatus: {
          not: IdvVerificationStatus.VERIFIED,
        },
      },
      data: {
        idvProvider: parsed.provider,
        idvStatus: parsed.status,
        idvVerifiedAt: parsed.verifiedAt,
      },
    });

    if (updated.count === 1) {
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

      if (parsed.status === IdvVerificationStatus.VERIFIED) {
        await recordRecipientAttestation({
          tx,
          organisationId: recipient.envelope.team.organisationId,
          envelopeId: recipient.envelopeId,
          recipientEmail: recipient.email,
          attestationType: RecipientAttestationType.BIOMETRIC_IDV,
          provider: parsed.provider,
          providerSessionRef: parsed.sessionId,
          verifiedAt: parsed.verifiedAt ?? new Date(),
          ttlDays: DEFAULT_IDV_ATTESTATION_TTL_DAYS,
        });
      }

      return { duplicate: false as const, updated: true as const };
    }

    return { duplicate: false as const, updated: false as const };
  });

  if (outcome.duplicate) {
    return c.json({ received: true, duplicate: true }, 200);
  }

  if (!outcome.updated) {
    return c.json({ received: true, alreadyVerified: true }, 200);
  }

  return c.json({ received: true, status: parsed.status }, 200);
});
