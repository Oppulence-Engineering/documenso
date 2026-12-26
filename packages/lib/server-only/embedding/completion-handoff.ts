import { createHash, createHmac, hkdfSync, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';

import { env } from '../../utils/env';

const HANDOFF_VERSION = 'v1';
const DEFAULT_HANDOFF_TTL_SECONDS = 900;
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

const deriveHandoffKey = (secretOverride?: string): Buffer => {
  const rawSecret =
    secretOverride ?? env('NEXT_PRIVATE_ENCRYPTION_SECONDARY_KEY') ?? env('NEXT_PRIVATE_ENCRYPTION_KEY');

  if (!rawSecret) {
    throw new Error('Missing encryption key for signing completion handoff tokens');
  }

  return Buffer.from(hkdfSync('sha256', Buffer.from(rawSecret, 'utf8'), HKDF_SALT, HKDF_INFO, 32));
};

export type FieldSummaryInput = {
  externalId: string | null;
  type: string;
  customText: string;
  inserted: boolean;
  fieldMeta: unknown;
};

/**
 * Extracts deterministic commercial totals and a SHA-256 digest of completed structured field
 * values so post-sign checkout handoffs never trust unsigned client-side amounts.
 */
export const extractCompletionFinancialSummary = (
  fields: readonly FieldSummaryInput[],
): {
  netTotalMinor: number | null;
  depositMinor: number | null;
  currency: string | null;
  structuredValuesSha256: string;
} => {
  let netTotalMinor: number | null = null;
  let depositMinor: number | null = null;
  let currency: string | null = null;

  const canonicalEntries = [...fields]
    .filter((f) => f.inserted)
    .sort((a, b) => (a.externalId ?? '').localeCompare(b.externalId ?? '') || a.type.localeCompare(b.type))
    .map((f) => ({
      externalId: f.externalId,
      type: f.type,
      value: f.customText,
    }));

  const structuredValuesSha256 = createHash('sha256').update(JSON.stringify(canonicalEntries), 'utf8').digest('hex');

  for (const field of fields) {
    if (!field.inserted || !field.customText.trim()) {
      continue;
    }

    const meta =
      field.fieldMeta && typeof field.fieldMeta === 'object' ? (field.fieldMeta as Record<string, unknown>) : null;

    if (meta?.lineItemTable && field.customText.trim().startsWith('{')) {
      try {
        const parsed = JSON.parse(field.customText) as {
          kind?: unknown;
          currency?: unknown;
          grandTotalMinor?: unknown;
        };

        if (
          parsed.kind === 'line_item_table' &&
          typeof parsed.grandTotalMinor === 'number' &&
          Number.isSafeInteger(parsed.grandTotalMinor)
        ) {
          if (netTotalMinor === null) {
            netTotalMinor = parsed.grandTotalMinor;
          }

          if (typeof parsed.currency === 'string' && /^[A-Z]{3}$/.test(parsed.currency)) {
            currency = parsed.currency;
          }
        }
      } catch {
        // Ignore malformed non-JSON text
      }
    }

    const ext = (field.externalId ?? '').toLowerCase();

    if (/^-?\d+$/.test(field.customText.trim())) {
      const parsedInt = Number(field.customText.trim());

      if (Number.isSafeInteger(parsedInt)) {
        if (ext.includes('net_total_minor') || ext.includes('grand_total_minor')) {
          netTotalMinor = parsedInt;
        } else if (ext.includes('deposit_minor')) {
          depositMinor = parsedInt;
        }
      }
    }

    const formulaMeta = meta?.formula as { currency?: unknown } | undefined;
    const typedMeta = meta?.typedField as { currency?: unknown } | undefined;
    const candidateCurrency = formulaMeta?.currency ?? typedMeta?.currency;

    if (!currency && typeof candidateCurrency === 'string' && /^[A-Z]{3}$/.test(candidateCurrency)) {
      currency = candidateCurrency;
    }
  }

  return {
    netTotalMinor,
    depositMinor,
    currency,
    structuredValuesSha256,
  };
};

export const signCompletionHandoffToken = (
  input: Omit<CompletionHandoffPayload, 'issuedAt' | 'expiresAt'>,
  options: {
    secret?: string;
    ttlSeconds?: number;
    nowSeconds?: number;
  } = {},
): string => {
  const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const ttlSeconds = Math.max(30, Math.min(options.ttlSeconds ?? DEFAULT_HANDOFF_TTL_SECONDS, 3600));

  const payload = ZCompletionHandoffPayloadSchema.parse({
    ...input,
    issuedAt: nowSeconds,
    expiresAt: nowSeconds + ttlSeconds,
  });

  const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const signingInput = `${HANDOFF_VERSION}.${payloadB64}`;
  const key = deriveHandoffKey(options.secret);
  const sigB64 = createHmac('sha256', key).update(signingInput, 'utf8').digest('base64url');

  return `${signingInput}.${sigB64}`;
};

export type VerifyCompletionHandoffResult =
  | { valid: true; payload: CompletionHandoffPayload }
  | { valid: false; reason: 'malformed' | 'signature_mismatch' | 'expired' | 'invalid_payload' };

export const verifyCompletionHandoffToken = (
  token: string,
  options: {
    secret?: string;
    nowSeconds?: number;
  } = {},
): VerifyCompletionHandoffResult => {
  const parts = token.split('.');

  if (parts.length !== 3 || parts[0] !== HANDOFF_VERSION || !parts[1] || !parts[2]) {
    return { valid: false, reason: 'malformed' };
  }

  const signingInput = `${parts[0]}.${parts[1]}`;
  const key = deriveHandoffKey(options.secret);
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

  const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);

  if (nowSeconds > parsed.data.expiresAt) {
    return { valid: false, reason: 'expired' };
  }

  return {
    valid: true,
    payload: parsed.data,
  };
};

export const appendHandoffTokenToRedirectUrl = (redirectUrl: string, handoffToken: string): string => {
  const parsed = new URL(redirectUrl);

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('Redirect URL must use http(s) protocol');
  }

  parsed.searchParams.set('handoff', handoffToken);

  return parsed.toString();
};
