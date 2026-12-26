import { createRateLimit } from './rate-limit';

// ---- Auth (Tier 1 - Critical, sends emails) ----

export const signupRateLimit = createRateLimit({
  action: 'auth.signup',
  max: 3,
  window: '3h',
});

export const forgotPasswordRateLimit = createRateLimit({
  action: 'auth.forgot-password',
  max: 3,
  globalMax: 20,
  window: '1h',
});

export const resendVerifyEmailRateLimit = createRateLimit({
  action: 'auth.resend-verify-email',
  max: 3,
  globalMax: 20,
  window: '1h',
});

export const request2FAEmailRateLimit = createRateLimit({
  action: 'auth.request-2fa-email',
  max: 5,
  globalMax: 20,
  window: '15m',
});

// Each request makes the sender's webhook deliver a code, which usually costs them an SMS.
export const requestExternal2FACodeRateLimit = createRateLimit({
  action: 'auth.request-external-2fa-code',
  max: 5,
  globalMax: 20,
  window: '15m',
});

export const requestSmsOtpRateLimit = createRateLimit({
  action: 'auth.request-sms-otp',
  failClosed: true,
  max: 3,
  globalMax: 20,
  window: '15m',
});

export const verifySmsOtpRateLimit = createRateLimit({
  action: 'recipient.verify-sms-otp',
  failClosed: true,
  max: 5,
  globalMax: 50,
  window: '15m',
});

export const verifyAccessPinRateLimit = createRateLimit({
  action: 'recipient.verify-access-pin',
  failClosed: true,
  max: 5,
  globalMax: 50,
  window: '15m',
});

export const startRecipientIdvRateLimit = createRateLimit({
  action: 'recipient.start-idv',
  failClosed: true,
  max: 5,
  globalMax: 50,
  window: '15m',
});

export const issueStepUpReceiptRateLimit = createRateLimit({
  action: 'envelope.step-up-issue',
  failClosed: true,
  max: 5,
  globalMax: 50,
  window: '15m',
});

// ---- Auth (Tier 2 - Unauthenticated) ----

export const loginRateLimit = createRateLimit({
  action: 'auth.login',
  max: 10,
  globalMax: 50,
  window: '15m',
});

export const resetPasswordRateLimit = createRateLimit({
  action: 'auth.reset-password',
  max: 5,
  globalMax: 20,
  window: '1h',
});

export const verifyEmailRateLimit = createRateLimit({
  action: 'auth.verify-email',
  max: 5,
  globalMax: 20,
  window: '15m',
});

export const passkeyRateLimit = createRateLimit({
  action: 'auth.passkey',
  max: 10,
  globalMax: 50,
  window: '15m',
});

export const linkOrgAccountRateLimit = createRateLimit({
  action: 'auth.link-org-account',
  max: 5,
  globalMax: 20,
  window: '1h',
});

export const embedAuthStartRateLimit = createRateLimit({
  action: 'auth.embed-start',
  max: 100,
  window: '15m',
});

// IP only: the nonce must never be a rate limit key (it would be persisted in plaintext).
// The client polls every 2s, so this allows ~40 concurrent flows behind one IP.
export const embedAuthRedeemRateLimit = createRateLimit({
  action: 'auth.embed-redeem',
  max: 1200,
  window: '1m',
});

// ---- Auth (Tier 3 - Authenticated, verifies secrets) ----

/**
 * Bounds guessing of the current password and 2FA code via the update password endpoint.
 */
export const updatePasswordRateLimit = createRateLimit({
  action: 'auth.update-password',
  max: 5,
  globalMax: 20,
  window: '15m',
});

/**
 * Bounds guessing of the 2FA code that a recipient enters to complete a document.
 */
export const verifyAccess2FACodeRateLimit = createRateLimit({
  action: 'recipient.verify-access-2fa-code',
  failClosed: true,
  max: 5,
  globalMax: 50,
  window: '15m',
});

// Each test makes the server call the sender's endpoint, so keep it to a manual pace.
export const testExternal2FAEndpointRateLimit = createRateLimit({
  action: 'webhook.test-external-2fa-endpoint',
  max: 10,
  window: '15m',
});

export const reportSenderRateLimit = createRateLimit({
  action: 'recipient.report-sender',
  max: 1,
  window: '7d',
});

// ---- Embedding ----

export const persistEmbedSignatureRateLimit = createRateLimit({
  action: 'embed.persist-signature',
  max: 10,
  globalMax: 30,
  window: '1m',
});

// ---- Billing ----

export const syncSubscriptionRateLimit = createRateLimit({
  action: 'billing.sync-subscription',
  max: 10,
  window: '15m',
});

// ---- API (Tier 4 - Standard) ----

export const apiV1RateLimit = createRateLimit({
  action: 'api.v1',
  max: 1000,
  window: '1m',
});

export const apiV2RateLimit = createRateLimit({
  action: 'api.v2',
  max: 1000,
  window: '1m',
});

export const apiTrpcRateLimit = createRateLimit({
  action: 'api.trpc',
  max: 100,
  window: '1m',
});

export const aiRateLimit = createRateLimit({
  action: 'api.ai',
  max: 3,
  window: '1m',
});

export const fileUploadRateLimit = createRateLimit({
  action: 'api.file-upload',
  max: 20,
  window: '1m',
});

/**
 * Envelope content image uploads, kept separate from the document (PDF)
 * upload budget so placing several images does not block uploading a PDF.
 */
export const envelopeContentRateLimit = createRateLimit({
  action: 'api.envelope-content',
  max: 20,
  window: '1m',
});

export const publicVerifyRateLimit = createRateLimit({
  action: 'api.public-verify',
  max: 60,
  window: '1m',
});

export const sesSnsWebhookRateLimit = createRateLimit({
  action: 'webhook.ses-sns',
  max: 120,
  window: '1m',
});

// Dry-run executes a synchronous outbound signed HTTP POST to a configured webhook.
export const dryRunFieldValidateRateLimit = createRateLimit({
  action: 'webhook.dry-run-field-validate',
  max: 10,
  globalMax: 50,
  window: '15m',
});

// Bounds synchronous V2 DLQ replay bursts and outbound HTTP amplification.
export const replayWebhookDlqRateLimit = createRateLimit({
  action: 'webhook.dlq-replay',
  max: 30,
  globalMax: 150,
  window: '15m',
});

// Bounds anonymous signing-token engagement telemetry bursts per IP/token.
export const recordEnvelopeEngagementRateLimit = createRateLimit({
  action: 'envelope.record-engagement',
  max: 120,
  window: '1m',
});
