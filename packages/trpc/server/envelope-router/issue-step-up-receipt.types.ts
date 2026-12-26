import { ZAuthenticationResponseJSONSchema } from '@documenso/lib/types/webauthn';
import { z } from 'zod';

export const ZIssueStepUpReceiptRequestSchema = z.object({
  token: z.string().min(1),
  method: z.enum(['MFA_TOTP', 'WEBAUTHN_PASSKEY']),
  totpCode: z.string().min(6).max(16).optional(),
  tokenReference: z.string().min(1).optional(),
  authenticationResponse: ZAuthenticationResponseJSONSchema.optional(),
});

export const ZIssueStepUpReceiptResponseSchema = z.object({
  method: z.enum(['MFA_TOTP', 'WEBAUTHN_PASSKEY']),
  assertion: z.string().min(1),
  expiresInSeconds: z.number().int().positive(),
});

export type TIssueStepUpReceiptRequest = z.infer<typeof ZIssueStepUpReceiptRequestSchema>;
export type TIssueStepUpReceiptResponse = z.infer<typeof ZIssueStepUpReceiptResponseSchema>;
