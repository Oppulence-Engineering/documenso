import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { getEnvelopeWhereInput } from '@documenso/lib/server-only/envelope/get-envelope-by-id';
import {
  assertValidScheduleWindow,
  parseReminderSchedule,
} from '@documenso/lib/server-only/envelope/scheduling-policy';
import { prisma } from '@documenso/prisma';
import { DocumentStatus, Prisma } from '@prisma/client';

import { authenticatedProcedure } from '../trpc';
import {
  setEnvelopeScheduleMeta,
  ZSetEnvelopeScheduleRequestSchema,
  ZSetEnvelopeScheduleResponseSchema,
} from './envelope-schedule.types';

export const setEnvelopeScheduleRoute = authenticatedProcedure
  .meta(setEnvelopeScheduleMeta)
  .input(ZSetEnvelopeScheduleRequestSchema)
  .output(ZSetEnvelopeScheduleResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { envelopeId, scheduledSendAt, expiresAt, reminderSchedule } = input;
    const { teamId, user } = ctx;

    const { envelopeWhereInput } = await getEnvelopeWhereInput({
      id: {
        type: 'envelopeId',
        id: envelopeId,
      },
      type: null,
      userId: user.id,
      teamId,
    });

    const envelope = await prisma.envelope.findFirst({
      where: envelopeWhereInput,
      select: {
        id: true,
        status: true,
        shreddedAt: true,
        scheduledSendAt: true,
        expiresAt: true,
        reminderScheduleJson: true,
      },
    });

    if (!envelope) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Envelope not found',
        statusCode: 404,
      });
    }

    if (envelope.shreddedAt || envelope.status === DocumentStatus.COMPLETED) {
      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'Completed or shredded envelopes cannot update scheduling policies',
        statusCode: 403,
      });
    }

    if (scheduledSendAt !== undefined && envelope.status !== DocumentStatus.DRAFT) {
      throw new AppError(AppErrorCode.INVALID_REQUEST, {
        message: 'scheduledSendAt can only be modified while the envelope is in DRAFT status',
        statusCode: 400,
      });
    }

    const nextScheduledSendAt =
      scheduledSendAt === undefined
        ? envelope.scheduledSendAt
        : scheduledSendAt === null
          ? null
          : new Date(scheduledSendAt);

    const nextExpiresAt =
      expiresAt === undefined ? envelope.expiresAt : expiresAt === null ? null : new Date(expiresAt);

    assertValidScheduleWindow({
      scheduledSendAt: nextScheduledSendAt,
      expiresAt: nextExpiresAt,
    });

    const updated = await prisma.envelope.update({
      where: {
        id: envelope.id,
      },
      data: {
        ...(scheduledSendAt !== undefined
          ? {
              scheduledSendAt: nextScheduledSendAt,
            }
          : {}),
        ...(expiresAt !== undefined
          ? {
              expiresAt: nextExpiresAt,
            }
          : {}),
        ...(reminderSchedule !== undefined
          ? {
              reminderScheduleJson: reminderSchedule === null ? Prisma.DbNull : reminderSchedule,
            }
          : {}),
      },
      select: {
        id: true,
        scheduledSendAt: true,
        expiresAt: true,
        reminderScheduleJson: true,
      },
    });

    return {
      envelopeId: updated.id,
      scheduledSendAt: updated.scheduledSendAt ? updated.scheduledSendAt.toISOString() : null,
      expiresAt: updated.expiresAt ? updated.expiresAt.toISOString() : null,
      reminderSchedule: parseReminderSchedule(updated.reminderScheduleJson),
    };
  });
