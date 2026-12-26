import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export const WEBHOOK_V2_SECRET_PREFIX = 'whsec_';
export const DEFAULT_WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS = 300;

export type SignWebhookRequestOptions = {
  secret: string;
  id: string;
  /**
   * The time of this delivery attempt, in seconds since the Unix epoch.
   */
  timestamp: number;
  /**
   * The exact bytes that are sent as the request body.
   */
  body: string;
};

const MIN_WEBHOOK_V2_KEY_BYTES = 16;

const decodeWebhookV2Key = (secret: string): Buffer | null => {
  if (!secret.startsWith(WEBHOOK_V2_SECRET_PREFIX)) {
    return null;
  }

  const rawKey = secret.slice(WEBHOOK_V2_SECRET_PREFIX.length);
  if (!rawKey || !/^[A-Za-z0-9+/]+={0,2}$/.test(rawKey)) {
    return null;
  }

  const key = Buffer.from(rawKey, 'base64');
  if (key.length < MIN_WEBHOOK_V2_KEY_BYTES) {
    return null;
  }

  return key;
};

export const isValidWebhookV2Secret = (secret: string): boolean => {
  return decodeWebhookV2Key(secret) !== null;
};

/**
 * Build the Standard Webhooks headers for a request, so receivers can verify it with an existing library.
 *
 * @see https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md
 */
export const signWebhookRequest = ({ secret, id, timestamp, body }: SignWebhookRequestOptions) => {
  const key = decodeWebhookV2Key(secret);

  if (!key) {
    throw new Error('Webhook secret is not a valid version 2 signing secret');
  }

  const signature = createHmac('sha256', key).update(`${id}.${timestamp}.${body}`).digest('base64');

  return {
    'webhook-id': id,
    'webhook-timestamp': String(timestamp),
    // The value is a space-delimited list, so a second signature can be added during a secret rotation.
    'webhook-signature': `v1,${signature}`,
  };
};

export type VerifyWebhookRequestOptions = {
  secret: string;
  headers: Record<string, string | undefined>;
  body: string;
  /**
   * Maximum allowed timestamp skew in seconds (default 300s / 5 minutes).
   */
  toleranceSeconds?: number;
  /**
   * Reference Unix timestamp in seconds (defaults to current time).
   */
  nowSeconds?: number;
};

export type VerifyWebhookRequestResult =
  | { valid: true; id: string; timestamp: number }
  | {
      valid: false;
      reason:
        | 'invalid_secret'
        | 'missing_headers'
        | 'invalid_timestamp'
        | 'timestamp_out_of_tolerance'
        | 'signature_mismatch';
    };

const getHeaderCaseInsensitive = (headers: Record<string, string | undefined>, name: string): string | undefined => {
  const lowerName = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === lowerName) {
      return value;
    }
  }
  return undefined;
};

/**
 * Verifies a Standard Webhooks V2 HMAC-SHA256 request signature and replay window.
 */
export const verifyWebhookRequest = ({
  secret,
  headers,
  body,
  toleranceSeconds = DEFAULT_WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS,
  nowSeconds = Math.floor(Date.now() / 1000),
}: VerifyWebhookRequestOptions): VerifyWebhookRequestResult => {
  const key = decodeWebhookV2Key(secret);

  if (!key) {
    return { valid: false, reason: 'invalid_secret' };
  }

  const id = getHeaderCaseInsensitive(headers, 'webhook-id');
  const rawTimestamp = getHeaderCaseInsensitive(headers, 'webhook-timestamp');
  const rawSignature = getHeaderCaseInsensitive(headers, 'webhook-signature');

  if (!id || !rawTimestamp || !rawSignature) {
    return { valid: false, reason: 'missing_headers' };
  }

  if (!/^\d+$/.test(rawTimestamp)) {
    return { valid: false, reason: 'invalid_timestamp' };
  }

  const timestamp = Number(rawTimestamp);

  if (!Number.isSafeInteger(timestamp) || Math.abs(nowSeconds - timestamp) > toleranceSeconds) {
    return { valid: false, reason: 'timestamp_out_of_tolerance' };
  }

  const expected = Buffer.from(createHmac('sha256', key).update(`${id}.${timestamp}.${body}`).digest('base64'), 'utf8');

  const candidates = rawSignature.split(/\s+/).filter(Boolean);

  for (const candidate of candidates) {
    const [version, providedSig] = candidate.split(',', 2);
    if (version !== 'v1' || !providedSig) {
      continue;
    }

    const providedBuf = Buffer.from(providedSig, 'utf8');
    if (providedBuf.length === expected.length && timingSafeEqual(providedBuf, expected)) {
      return { valid: true, id, timestamp };
    }
  }

  return { valid: false, reason: 'signature_mismatch' };
};

export const generateWebhookSecret = () => `${WEBHOOK_V2_SECRET_PREFIX}${randomBytes(32).toString('base64')}`;
