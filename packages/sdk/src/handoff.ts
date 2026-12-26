import { createHmac, hkdfSync, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';

const HANDOFF_VERSION = 'v1';
const HKDF_INFO = 'documenso:completion-handoff:v1';
const HKDF_SALT = 'documenso-completion-handoff-salt-v1';

export const ZCompletionHandoffPayloadSchema = z.object({
  envelopeId: z.string().min(1),
  recipientId: z.number().int(),
  externalId: z.string().nullable(),
  netTotalMinor: z.number().int().nullable(),
  depositMinor: z.number().int().nullable(),
  currency: z
    .string()
    .regex(/^[A-Z]{3}$/)
    .nullable(),
  structuredValuesSha256: z.string().regex(/^[a-f0-9]{64}$/),
  issuedAt: z.number().int(),
  expiresAt: z.number().int(),
});

export type CompletionHandoffPayload = z.infer<typeof ZCompletionHandoffPayloadSchema>;

export type VerifyCompletionHandoffResult =
  | { valid: true; payload: CompletionHandoffPayload }
  | { valid: false; reason: 'malformed' | 'signature_mismatch' | 'expired' | 'invalid_payload' };

const deriveHandoffKey = (secret: string): Buffer => {
  return Buffer.from(hkdfSync('sha256', Buffer.from(secret, 'utf8'), HKDF_SALT, HKDF_INFO, 32));
};

/**
 * Verifies a Documenso signed post-completion handoff token (`v1.<payload>.<sig>`)
 * emitted via embed `document-completed` postMessage or `?handoff=` redirect param.
 */
export const verifyCompletionHandoffToken = ({
  token,
  secret,
  nowSeconds = Math.floor(Date.now() / 1000),
}: {
  token: string;
  secret: string;
  nowSeconds?: number;
}): VerifyCompletionHandoffResult => {
  const trimmedSecret = secret.trim();

  if (!trimmedSecret) {
    return { valid: false, reason: 'signature_mismatch' };
  }

  const parts = token.split('.');

  if (parts.length !== 3 || parts[0] !== HANDOFF_VERSION || !parts[1] || !parts[2]) {
    return { valid: false, reason: 'malformed' };
  }

  const signingInput = `${parts[0]}.${parts[1]}`;
  const key = deriveHandoffKey(trimmedSecret);
  const expectedSig = Buffer.from(createHmac('sha256', key).update(signingInput, 'utf8').digest('base64url'), 'utf8');
  const providedSig = Buffer.from(parts[2], 'utf8');

  if (providedSig.length !== expectedSig.length || !timingSafeEqual(providedSig, expectedSig)) {
    return { valid: false, reason: 'signature_mismatch' };
  }

  let parsedJson: unknown;

  try {
    parsedJson = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch {
    return { valid: false, reason: 'invalid_payload' };
  }

  const parsed = ZCompletionHandoffPayloadSchema.safeParse(parsedJson);

  if (!parsed.success) {
    return { valid: false, reason: 'invalid_payload' };
  }

  if (nowSeconds > parsed.data.expiresAt) {
    return { valid: false, reason: 'expired' };
  }

  return {
    valid: true,
    payload: parsed.data,
  };
};
