import { EncryptionKeyStatus } from '@prisma/client';
import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc-instance';

export const setOrganisationEncryptionKeyMeta: TrpcRouteMeta = {
  openapi: {
    method: 'POST',
    path: '/organisation/encryption-key/set',
    summary: 'Configure organisation AWS KMS CMEK key ARN',
    description: 'Configures or rotates the AWS KMS CMK ARN used for AES-256-GCM envelope encryption.',
    tags: ['Organisation'],
  },
};

export const ZSetOrganisationEncryptionKeyRequestSchema = z.object({
  organisationId: z.string().min(1),
  kmsKeyArn: z
    .string()
    .min(10)
    .max(512)
    .refine(
      (val) => /^arn:(?:aws|aws-us-gov|aws-cn):kms:/.test(val) || val.startsWith('local-kms://'),
      'kmsKeyArn must be a valid AWS KMS ARN (arn:aws|aws-us-gov|aws-cn:kms:...) or local-kms:// URI',
    ),
  kmsRegion: z
    .string()
    .min(2)
    .max(64)
    .regex(/^[a-z0-9-]+$/, 'Invalid AWS region'),
});

export const ZSetOrganisationEncryptionKeyResponseSchema = z.object({
  id: z.string(),
  organisationId: z.string(),
  kmsKeyArn: z.string(),
  kmsRegion: z.string(),
  status: z.nativeEnum(EncryptionKeyStatus),
});

export const revokeOrganisationEncryptionKeyMeta: TrpcRouteMeta = {
  openapi: {
    method: 'POST',
    path: '/organisation/encryption-key/revoke',
    summary: 'Revoke organisation KMS CMEK key',
    description:
      'Immediately marks the organisation encryption key REVOKED, preventing PDF decryption without rewriting storage paths.',
    tags: ['Organisation'],
  },
};

export const ZRevokeOrganisationEncryptionKeyRequestSchema = z.object({
  organisationId: z.string().min(1),
});

export const ZRevokeOrganisationEncryptionKeyResponseSchema = z.object({
  organisationId: z.string(),
  status: z.nativeEnum(EncryptionKeyStatus),
  revokedAt: z.string(),
});
