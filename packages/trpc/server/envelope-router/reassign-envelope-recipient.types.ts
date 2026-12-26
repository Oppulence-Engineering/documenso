import { zEmail } from '@documenso/lib/utils/zod';
import { ReassignmentPolicy } from '@prisma/client';
import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc';

export const reassignEnvelopeRecipientMeta: TrpcRouteMeta = {
  allowEmbedSession: true,
  openapi: {
    method: 'POST',
    path: '/envelope/recipient/reassign',
    summary: 'Reassign an unsigned recipient under envelope delegation policy',
    description:
      'Transfers signing authority to a new delegate under the envelope reassignment policy (SAME_EMAIL_DOMAIN or ANY_EMAIL), rotating the recipient token, resetting IDV/read state, recording an audit chain event, and emailing the new signer.',
    tags: ['Envelope Recipients'],
  },
};

export const ZReassignEnvelopeRecipientRequestSchema = z.object({
  envelopeId: z.string().min(1).optional(),
  recipientId: z.number().int().positive().optional(),
  recipientToken: z.string().min(1).optional(),
  newEmail: zEmail(),
  newName: z.string().trim().min(1).max(255),
  reason: z.string().max(500).optional(),
  sendEmail: z.boolean().optional().default(true),
});

export const ZReassignEnvelopeRecipientResponseSchema = z.object({
  envelopeId: z.string(),
  recipientId: z.number().int(),
  previousEmail: z.string(),
  newEmail: z.string(),
  newName: z.string(),
  policy: z.nativeEnum(ReassignmentPolicy),
  tokenRotated: z.boolean(),
  emailDispatched: z.boolean(),
  webhooksDelivered: z.number().int().nonnegative(),
});
