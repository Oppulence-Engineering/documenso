import { createHmac, timingSafeEqual } from 'node:crypto';
import { IdvVerificationStatus } from '@prisma/client';
import { z } from 'zod';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { env } from '../../utils/env';
import type {
  CreatedIdvSession,
  CreateIdvSessionInput,
  IdentityVerificationProvider,
  ParsedIdvWebhookEvent,
} from './identity-verification-provider';

const STRIPE_API_BASE = 'https://api.stripe.com/v1/identity/verification_sessions';
const STRIPE_SIGNATURE_TOLERANCE_SECONDS = 300;

const ZStripeVerificationSessionResponseSchema = z.object({
  id: z.string().min(1),
  url: z.string().url(),
  status: z.string(),
});

const ZStripeIdvWebhookEventSchema = z.object({
  id: z.string().min(1),
  type: z.string(),
  created: z.number().int().optional(),
  data: z.object({
    object: z.object({
      id: z.string().min(1),
      status: z.string(),
      metadata: z
        .object({
          envelopeId: z.string().min(1).optional(),
          recipientId: z.string().min(1).optional(),
        })
        .optional(),
    }),
  }),
});

export const verifyStripeWebhookSignature = ({
  rawBody,
  signatureHeader,
  webhookSecret,
  nowSeconds = Math.floor(Date.now() / 1000),
}: {
  rawBody: string;
  signatureHeader: string;
  webhookSecret: string;
  nowSeconds?: number;
}): boolean => {
  if (!signatureHeader || !webhookSecret) {
    return false;
  }

  let timestamp: number | null = null;
  const signatures: string[] = [];

  for (const part of signatureHeader.split(',')) {
    const eqIdx = part.indexOf('=');

    if (eqIdx === -1) {
      continue;
    }

    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();

    if (key === 't') {
      const parsed = Number.parseInt(val, 10);

      if (Number.isInteger(parsed)) {
        timestamp = parsed;
      }
    } else if (key === 'v1' && /^[a-f0-9]{64}$/i.test(val)) {
      signatures.push(val.toLowerCase());
    }
  }

  if (timestamp === null || signatures.length === 0) {
    return false;
  }

  if (Math.abs(nowSeconds - timestamp) > STRIPE_SIGNATURE_TOLERANCE_SECONDS) {
    return false;
  }

  const expectedHex = createHmac('sha256', webhookSecret).update(`${timestamp}.${rawBody}`, 'utf8').digest('hex');
  const expectedBuf = Buffer.from(expectedHex, 'hex');

  for (const candidateHex of signatures) {
    const candidateBuf = Buffer.from(candidateHex, 'hex');

    if (candidateBuf.byteLength === expectedBuf.byteLength && timingSafeEqual(candidateBuf, expectedBuf)) {
      return true;
    }
  }

  return false;
};

export const parseStripeIdvWebhookEvent = (rawBody: string): ParsedIdvWebhookEvent | null => {
  let rawJson: unknown;

  try {
    rawJson = JSON.parse(rawBody);
  } catch {
    return null;
  }

  const parsed = ZStripeIdvWebhookEventSchema.safeParse(rawJson);

  if (!parsed.success) {
    return null;
  }

  const { id: eventId, type, created, data } = parsed.data;
  const sessionId = data.object.id;

  const parsedRecipientId = data.object.metadata?.recipientId
    ? Number.parseInt(data.object.metadata.recipientId, 10)
    : undefined;

  const metadata = data.object.metadata
    ? {
        envelopeId: data.object.metadata.envelopeId,
        recipientId: Number.isInteger(parsedRecipientId) ? parsedRecipientId : undefined,
      }
    : undefined;

  if (type === 'identity.verification_session.verified') {
    if (data.object.status !== 'verified') {
      return null;
    }

    return {
      eventId,
      provider: 'stripe_identity',
      sessionId,
      status: IdvVerificationStatus.VERIFIED,
      verifiedAt: created ? new Date(created * 1000) : new Date(),
      metadata,
    };
  }

  if (type === 'identity.verification_session.requires_input' || type === 'identity.verification_session.canceled') {
    return {
      eventId,
      provider: 'stripe_identity',
      sessionId,
      status: IdvVerificationStatus.FAILED,
      verifiedAt: null,
      metadata,
    };
  }

  return null;
};

export const createStripeIdentityProvider = ({
  apiKey = env('NEXT_PRIVATE_STRIPE_IDENTITY_SECRET_KEY') ?? '',
  fetchImpl = fetch,
}: {
  apiKey?: string;
  fetchImpl?: typeof fetch;
} = {}): IdentityVerificationProvider => {
  return {
    providerName: 'stripe_identity',

    createVerificationSession: async ({
      envelopeId,
      recipientId,
      recipientEmail,
      returnUrl,
    }: CreateIdvSessionInput): Promise<CreatedIdvSession> => {
      if (!apiKey) {
        throw new AppError(AppErrorCode.NOT_SETUP, {
          message: 'Stripe Identity provider is not configured',
          statusCode: 503,
        });
      }

      const body = new URLSearchParams({
        type: 'document',
        return_url: returnUrl,
        'options[document][require_live_capture]': 'true',
        'options[document][require_matching_selfie]': 'true',
        'metadata[envelopeId]': envelopeId,
        'metadata[recipientId]': String(recipientId),
        'metadata[recipientEmail]': recipientEmail,
      });

      const response = await fetchImpl(STRIPE_API_BASE, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${apiKey}`,
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: body.toString(),
        signal: AbortSignal.timeout(10_000),
      });

      if (!response.ok) {
        await response.text().catch(() => '');

        throw new AppError(AppErrorCode.UNKNOWN_ERROR, {
          message: `Failed to initialize identity verification session (${response.status})`,
          statusCode: 502,
        });
      }

      const parsed = ZStripeVerificationSessionResponseSchema.safeParse(await response.json());

      if (!parsed.success) {
        throw new AppError(AppErrorCode.UNKNOWN_ERROR, {
          message: 'Invalid response from identity verification provider',
          statusCode: 502,
        });
      }

      return {
        provider: 'stripe_identity',
        sessionId: parsed.data.id,
        redirectUrl: parsed.data.url,
        status: IdvVerificationStatus.PENDING,
      };
    },

    verifyWebhookSignature: verifyStripeWebhookSignature,
    parseWebhookEvent: parseStripeIdvWebhookEvent,
  };
};
