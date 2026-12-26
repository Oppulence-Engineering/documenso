import { createHash, createHmac, hkdfSync, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';

import { parseAndRecomputeLineItemTableValue, ZLineItemTableConfigSchema } from '../../universal/line-item-table';
import { buildSafeCompletionRedirectUrl } from '../../utils/completion-redirect-url';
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

const resolveRawHandoffSecret = (secretOverride?: string): string => {
  const candidate =
    secretOverride?.trim() ||
    env('NEXT_PRIVATE_COMPLETION_HANDOFF_SECRET')?.trim() ||
    env('NEXT_PRIVATE_ENCRYPTION_SECONDARY_KEY')?.trim() ||
    env('NEXT_PRIVATE_ENCRYPTION_KEY')?.trim() ||
    '';

  return candidate;
};

const deriveHandoffKey = (secretOverride?: string): Buffer => {
  const rawSecret = resolveRawHandoffSecret(secretOverride);

  if (!rawSecret) {
    throw new Error('Missing secret for signing completion handoff tokens');
  }

  return Buffer.from(hkdfSync('sha256', Buffer.from(rawSecret, 'utf8'), HKDF_SALT, HKDF_INFO, 32));
};

export type FieldSummaryInput = {
  id?: number | string;
  externalId: string | null;
  type: string;
  customText: string;
  inserted: boolean;
  fieldMeta: unknown;
};

const compareUtf8 = (a: string, b: string): number => {
  return Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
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
  const sortedInserted = [...fields]
    .filter((f) => f.inserted)
    .sort(
      (a, b) =>
        compareUtf8(a.externalId ?? '', b.externalId ?? '') ||
        compareUtf8(a.type, b.type) ||
        compareUtf8(String(a.id ?? ''), String(b.id ?? '')) ||
        compareUtf8(a.customText, b.customText),
    );

  const canonicalEntries = sortedInserted.map((f) => ({
    externalId: f.externalId,
    type: f.type,
    value: f.customText,
  }));

  const structuredValuesSha256 = createHash('sha256').update(JSON.stringify(canonicalEntries), 'utf8').digest('hex');

  let lineItemGrandTotalMinor: number | null = null;
  let lineItemCurrency: string | null = null;
  let lineItemInvalidated = false;
  let explicitNetTotalMinor: number | null = null;
  let explicitNetTotalCurrency: string | null = null;
  let depositMinor: number | null = null;
  let depositCurrency: string | null = null;

  for (const field of sortedInserted) {
    const trimmed = field.customText.trim();

    if (!trimmed) {
      continue;
    }

    const meta =
      field.fieldMeta && typeof field.fieldMeta === 'object' ? (field.fieldMeta as Record<string, unknown>) : null;

    if (meta?.lineItemTable) {
      const parsedConfig = ZLineItemTableConfigSchema.safeParse(meta.lineItemTable);

      if (parsedConfig.success) {
        try {
          const recomputed = parseAndRecomputeLineItemTableValue(parsedConfig.data, trimmed, {
            allowExistingComputed: true,
          });
          const tableCurrency = /^[A-Z]{3}$/.test(recomputed.currency) ? recomputed.currency : null;

          if (!lineItemInvalidated) {
            if (lineItemCurrency !== null && tableCurrency !== null && lineItemCurrency !== tableCurrency) {
              // Never sum minor units across mismatched currencies.
              lineItemInvalidated = true;
              lineItemGrandTotalMinor = null;
              lineItemCurrency = null;
            } else if (lineItemGrandTotalMinor === null) {
              lineItemGrandTotalMinor = recomputed.grandTotalMinor;
              lineItemCurrency = tableCurrency;
            } else {
              const sum: number = lineItemGrandTotalMinor + recomputed.grandTotalMinor;

              if (Number.isSafeInteger(sum)) {
                lineItemGrandTotalMinor = sum;
                if (!lineItemCurrency && tableCurrency) {
                  lineItemCurrency = tableCurrency;
                }
              } else {
                // Fail closed to null rather than emitting a truncated partial total on integer overflow.
                lineItemInvalidated = true;
                lineItemGrandTotalMinor = null;
                lineItemCurrency = null;
              }
            }
          }
        } catch {
          // Ignore malformed or non-recomputable line-item payloads; never trust unverified client JSON.
        }
      }
    }

    const ext = (field.externalId ?? '').toLowerCase();
    const typedFormat = meta?.typedFormat as { kind?: unknown; currency?: unknown } | undefined;
    const fieldTypedCurrency =
      typedFormat?.kind === 'currency_minor' &&
      typeof typedFormat.currency === 'string' &&
      /^[A-Z]{3}$/.test(typedFormat.currency)
        ? typedFormat.currency
        : null;

    if (/^-?\d+$/.test(trimmed)) {
      const parsedInt = Number(trimmed);

      if (Number.isSafeInteger(parsedInt)) {
        if (ext.includes('net_total_minor') || ext.includes('grand_total_minor')) {
          explicitNetTotalMinor = parsedInt;
          explicitNetTotalCurrency = fieldTypedCurrency;
        } else if (ext.includes('deposit_minor')) {
          depositMinor = parsedInt;
          depositCurrency = fieldTypedCurrency;
        }
      }
    }
  }

  const netTotalMinor = explicitNetTotalMinor ?? lineItemGrandTotalMinor;
  const currency =
    explicitNetTotalMinor !== null
      ? (explicitNetTotalCurrency ?? lineItemCurrency ?? depositCurrency)
      : (lineItemCurrency ?? depositCurrency);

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
  const rawSecret = resolveRawHandoffSecret(options.secret);

  if (!rawSecret) {
    return { valid: false, reason: 'signature_mismatch' };
  }

  const parts = token.split('.');

  if (parts.length !== 3 || parts[0] !== HANDOFF_VERSION || !parts[1] || !parts[2]) {
    return { valid: false, reason: 'malformed' };
  }

  const signingInput = `${parts[0]}.${parts[1]}`;
  const key = Buffer.from(hkdfSync('sha256', Buffer.from(rawSecret, 'utf8'), HKDF_SALT, HKDF_INFO, 32));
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
  const safeUrl = buildSafeCompletionRedirectUrl(redirectUrl, handoffToken);

  if (!safeUrl) {
    throw new Error('Redirect URL must use http(s) protocol');
  }

  return safeUrl;
};
