import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc';

export const createEmbeddingPresignTokenMeta: TrpcRouteMeta = {
  openapi: {
    method: 'POST',
    path: '/embedding/create-presign-token',
    summary: 'Create embedding presign token',
    description:
      'Creates a presign or origin-bound embed session token with configurable expiration time. Supports TEAM, ORGANISATION, and INSTANCE scoped API tokens.',
    tags: ['Embedding'],
  },
};

export const ZCreateEmbeddingPresignTokenRequestSchema = z.object({
  expiresIn: z
    .number()
    .min(0)
    .max(10080)
    .optional()
    .describe('Expiration time in minutes (default: 60, or 15 capped at 60 when allowedOrigin is set)'),
  scope: z
    .string()
    .optional()
    .describe(
      'Resource restriction. V1 embeds only support documentId:1, templateId:2. V2 embeds only support envelopeId:envelope_123',
    ),
  teamId: z
    .number()
    .int()
    .positive()
    .optional()
    .describe(
      'Target team ID (required when minting with ORGANISATION or INSTANCE scoped API tokens unless x-team-id header is provided)',
    ),
  allowedOrigin: z
    .string()
    .min(1)
    .max(255)
    .optional()
    .describe('Optional strict parent origin (https://...) to bind into the short-lived embed JWT session'),
});

export const ZCreateEmbeddingPresignTokenResponseSchema = z.object({
  token: z.string(),
  expiresAt: z.date(),
  expiresIn: z.number().describe('Expiration time in seconds'),
  allowedOrigin: z.string().nullable().optional(),
});

export type TCreateEmbeddingPresignTokenRequestSchema = z.infer<typeof ZCreateEmbeddingPresignTokenRequestSchema>;

export type TCreateEmbeddingPresignTokenResponseSchema = z.infer<typeof ZCreateEmbeddingPresignTokenResponseSchema>;
