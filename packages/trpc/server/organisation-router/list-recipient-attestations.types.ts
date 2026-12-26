import { RecipientAttestationType } from '@prisma/client';
import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc';

export const listOrganisationRecipientAttestationsMeta: TrpcRouteMeta = {
  openapi: {
    method: 'GET',
    path: '/organisation/{organisationId}/verifications',
    summary: 'List org-scoped reusable recipient verification attestations',
    description:
      'Returns active (or optionally expired) biometric IDV, step-up authentication, and verified exhibit attestations scoped to the organisation.',
    tags: ['Organisations'],
  },
};

export const ZListOrganisationRecipientAttestationsRequestSchema = z.object({
  organisationId: z.string().min(1),
  recipientEmail: z.string().email().optional(),
  envelopeId: z.string().min(1).optional(),
  attestationType: z.nativeEnum(RecipientAttestationType).optional(),
  includeExpired: z.preprocess((val) => {
    if (typeof val === 'boolean') {
      return val;
    }

    if (typeof val === 'string') {
      return val.toLowerCase() === 'true' || val === '1';
    }

    return false;
  }, z.boolean().optional().default(false)),
  limit: z.coerce.number().int().min(1).max(200).optional().default(100),
});

export const ZListOrganisationRecipientAttestationsResponseSchema = z.object({
  organisationId: z.string(),
  verifications: z.array(
    z.object({
      id: z.string(),
      organisationId: z.string(),
      envelopeId: z.string().nullable(),
      recipientEmailHash: z.string(),
      attestationType: z.nativeEnum(RecipientAttestationType),
      provider: z.string(),
      providerSessionRef: z.string().nullable(),
      artifactSha256: z.string().nullable(),
      verifiedAt: z.string(),
      expiresAt: z.string().nullable(),
      active: z.boolean(),
    }),
  ),
});
