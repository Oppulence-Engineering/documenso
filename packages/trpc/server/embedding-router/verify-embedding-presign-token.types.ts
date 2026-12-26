import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc';

export const verifyEmbeddingPresignTokenMeta: TrpcRouteMeta = {
  openapi: {
    method: 'POST',
    path: '/embedding/verify-presign-token',
    summary: 'Verify embedding presign token',
    description: 'Verifies a presign token for embedding operations and validates optional scope and origin binding',
    tags: ['Embedding'],
  },
};

export const ZVerifyEmbeddingPresignTokenRequestSchema = z.object({
  token: z.string().min(1, { message: 'Token is required' }).describe('The presign token to verify'),
  scope: z.string().optional().describe('The scope to verify'),
  origin: z
    .string()
    .optional()
    .describe('Optional parent origin to verify against the token binding and organisation allowlist'),
});

export const ZVerifyEmbeddingPresignTokenResponseSchema = z.object({
  success: z.boolean(),
});

export type TVerifyEmbeddingPresignTokenRequestSchema = z.infer<typeof ZVerifyEmbeddingPresignTokenRequestSchema>;

export type TVerifyEmbeddingPresignTokenResponseSchema = z.infer<typeof ZVerifyEmbeddingPresignTokenResponseSchema>;
