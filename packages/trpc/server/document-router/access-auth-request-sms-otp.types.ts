import { z } from 'zod';

export const ZAccessAuthRequestSmsOtpRequestSchema = z.object({
  token: z.string().min(1),
  destinationRef: z.string().max(128).optional(),
});

export const ZAccessAuthRequestSmsOtpResponseSchema = z.object({
  expiresAt: z.date(),
  channel: z.enum(['sms', 'email_fallback']),
  destinationMasked: z.string(),
});

export type TAccessAuthRequestSmsOtpRequest = z.infer<typeof ZAccessAuthRequestSmsOtpRequestSchema>;
export type TAccessAuthRequestSmsOtpResponse = z.infer<typeof ZAccessAuthRequestSmsOtpResponseSchema>;
