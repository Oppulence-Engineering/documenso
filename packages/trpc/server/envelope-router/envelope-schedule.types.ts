import { ZReminderScheduleSchema } from '@documenso/lib/server-only/envelope/scheduling-policy';
import { z } from 'zod';

import type { TrpcRouteMeta } from '../trpc';

export const setEnvelopeScheduleMeta: TrpcRouteMeta = {
  openapi: {
    method: 'POST',
    path: '/envelope/{envelopeId}/schedule',
    summary: 'Configure scheduled send time, hard expiration, and reminder ladder',
    description:
      'Sets or clears scheduledSendAt, hard expiresAt, and revision-aware reminder ladder configuration on an envelope.',
    tags: ['Envelope'],
  },
};

export const ZSetEnvelopeScheduleRequestSchema = z.object({
  envelopeId: z.string().min(1),
  scheduledSendAt: z.string().datetime().nullable().optional(),
  expiresAt: z.string().datetime().nullable().optional(),
  reminderSchedule: ZReminderScheduleSchema.nullable().optional(),
});

export const ZSetEnvelopeScheduleResponseSchema = z.object({
  envelopeId: z.string(),
  scheduledSendAt: z.string().nullable(),
  expiresAt: z.string().nullable(),
  reminderSchedule: ZReminderScheduleSchema.nullable(),
});
