import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { getEnvelopeWhereInput } from '@documenso/lib/server-only/envelope/get-envelope-by-id';
import { lockEnvelope } from '@documenso/lib/server-only/envelope/lock-envelope';
import {
  assertValidScheduleWindow,
  parseReminderSchedule,
} from '@documenso/lib/server-only/envelope/scheduling-policy';
import { recomputeNextReminderForEnvelope } from '@documenso/lib/server-only/recipient/update-recipient-next-reminder';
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

    const authorizedEnvelope = await prisma.envelope.findFirst({
      where: envelopeWhereInput,
      select: {
        id: true,
      },
    });

    if (!authorizedEnvelope) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Envelope not found',
        statusCode: 404,
      });
    }

    const updated = await prisma.$transaction(async (tx) => {
      const locked = await lockEnvelope(tx, authorizedEnvelope.id);

      if (locked.deletedAt !== null) {
        throw new AppError(AppErrorCode.NOT_FOUND, {
          message: 'Envelope not found',
          statusCode: 404,
        });
      }

      if (locked.shreddedAt !== null || locked.status === DocumentStatus.COMPLETED) {
        throw new AppError(AppErrorCode.FORBIDDEN, {
          message: 'Completed or shredded envelopes cannot update scheduling policies',
          statusCode: 403,
        });
      }

      if (scheduledSendAt !== undefined && locked.status !== DocumentStatus.DRAFT) {
        throw new AppError(AppErrorCode.INVALID_REQUEST, {
          message: 'scheduledSendAt can only be modified while the envelope is in DRAFT status',
          statusCode: 400,
        });
      }

      const current = await tx.envelope.findUnique({
        where: {
          id: locked.id,
        },
        select: {
          scheduledSendAt: true,
          expiresAt: true,
        },
      });

      const nextScheduledSendAt =
        scheduledSendAt === undefined
          ? (current?.scheduledSendAt ?? null)
          : scheduledSendAt === null
            ? null
            : new Date(scheduledSendAt);

      const nextExpiresAt =
        expiresAt === undefined ? (current?.expiresAt ?? null) : expiresAt === null ? null : new Date(expiresAt);

      assertValidScheduleWindow({
        scheduledSendAt: nextScheduledSendAt,
        expiresAt: nextExpiresAt,
      });

      const result = await tx.envelope.update({
        where: {
          id: locked.id,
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
                expirationNotifiedAt: null,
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

      if (reminderSchedule !== undefined || expiresAt !== undefined) {
        await recomputeNextReminderForEnvelope(result.id, tx);
      }

      return result;
    });

    return {
      envelopeId: updated.id,
      scheduledSendAt: updated.scheduledSendAt ? updated.scheduledSendAt.toISOString() : null,
      expiresAt: updated.expiresAt ? updated.expiresAt.toISOString() : null,
      reminderSchedule: parseReminderSchedule(updated.reminderScheduleJson),
    };
  });
