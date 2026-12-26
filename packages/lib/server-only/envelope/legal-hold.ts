import { prisma } from '@documenso/prisma';
import type { Prisma } from '@prisma/client';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { DOCUMENT_AUDIT_LOG_TYPE } from '../../types/document-audit-logs';
import type { ApiRequestMetadata, RequestMetadata } from '../../universal/extract-request-metadata';
import { createDocumentAuditLogData } from '../../utils/document-audit-logs';
import { lockEnvelope } from './lock-envelope';

export const LEGAL_HOLD_CONFLICT_CODE = AppErrorCode.ENVELOPE_LEGAL_HOLD_ACTIVE;

export type LegalHoldAttemptedAction =
  | 'DELETE'
  | 'ADMIN_DELETE'
  | 'CANCEL'
  | 'SHRED'
  | 'TEMPLATE_DELETE'
  | 'ITEM_DELETE'
  | 'ITEM_REPLACE'
  | 'ATTACHMENT_DELETE'
  | 'RECIPIENT_DELETE'
  | 'TEAM_DELETE'
  | 'ORG_DELETE'
  | 'USER_DELETE';

/**
 * Fails closed with HTTP 409 Conflict and records an immutable audited security event
 * whenever any destructive action targets an envelope under active legal hold.
 */
export const assertEnvelopeNotUnderLegalHold = async ({
  envelope,
  attemptedAction,
  actorUser,
  metadata,
  requestMetadata,
}: {
  envelope: {
    id: string;
    legalHold: boolean;
    legalHoldReason: string | null;
  };
  attemptedAction: LegalHoldAttemptedAction;
  actorUser?: { id?: number | null; email?: string | null; name?: string | null };
  metadata?: ApiRequestMetadata;
  requestMetadata?: RequestMetadata;
}): Promise<void> => {
  if (!envelope.legalHold) {
    return;
  }

  await prisma.documentAuditLog.create({
    data: createDocumentAuditLogData({
      envelopeId: envelope.id,
      type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_LEGAL_HOLD_BLOCKED,
      ...(metadata ? { metadata } : { user: actorUser, requestMetadata }),
      data: {
        attemptedAction,
        legalHoldReason: envelope.legalHoldReason,
      },
    }),
  });

  throw new AppError(LEGAL_HOLD_CONFLICT_CODE, {
    message: 'Envelope is under legal hold and cannot be deleted, cancelled, or shredded',
    statusCode: 409,
  });
};

export const assertNoLegalHoldInScope = async ({
  where,
  attemptedAction,
  actorUser,
  metadata,
  requestMetadata,
}: {
  where: Prisma.EnvelopeWhereInput;
  attemptedAction: LegalHoldAttemptedAction;
  actorUser?: { id?: number | null; email?: string | null; name?: string | null };
  metadata?: ApiRequestMetadata;
  requestMetadata?: RequestMetadata;
}): Promise<void> => {
  const heldEnvelope = await prisma.envelope.findFirst({
    where: {
      AND: [
        where,
        {
          legalHold: true,
        },
      ],
    },
    select: {
      id: true,
      legalHold: true,
      legalHoldReason: true,
    },
  });

  if (heldEnvelope) {
    await assertEnvelopeNotUnderLegalHold({
      envelope: heldEnvelope,
      attemptedAction,
      actorUser,
      metadata,
      requestMetadata,
    });
  }
};

export const setEnvelopeLegalHold = async ({
  envelopeId,
  teamId,
  userId,
  enabled,
  reason,
  metadata,
}: {
  envelopeId: string;
  teamId: number;
  userId: number;
  enabled: boolean;
  reason?: string | null;
  metadata: ApiRequestMetadata;
}) => {
  const normalizedReason = reason?.trim() || null;

  return await prisma.$transaction(async (tx) => {
    await lockEnvelope(tx, envelopeId);

    const envelope = await tx.envelope.findFirst({
      where: {
        id: envelopeId,
        teamId,
      },
      select: {
        id: true,
        shreddedAt: true,
      },
    });

    if (!envelope) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Envelope not found',
        statusCode: 404,
      });
    }

    if (enabled && envelope.shreddedAt !== null) {
      throw new AppError(AppErrorCode.INVALID_REQUEST, {
        message: 'Cannot place legal hold on an already crypto-shredded envelope',
        statusCode: 409,
      });
    }

    const updated = await tx.envelope.update({
      where: {
        id: envelope.id,
      },
      data: enabled
        ? {
            legalHold: true,
            legalHoldReason: normalizedReason,
            legalHoldSetByUserId: userId,
            legalHoldSetAt: new Date(),
          }
        : {
            legalHold: false,
            legalHoldReason: normalizedReason,
          },
      select: {
        id: true,
        legalHold: true,
        legalHoldReason: true,
        legalHoldSetByUserId: true,
        legalHoldSetAt: true,
      },
    });

    await tx.documentAuditLog.create({
      data: createDocumentAuditLogData({
        envelopeId: envelope.id,
        type: enabled
          ? DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_LEGAL_HOLD_ENABLED
          : DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_LEGAL_HOLD_RELEASED,
        metadata,
        data: enabled
          ? {
              reason: normalizedReason,
              setByUserId: userId,
            }
          : {
              reason: normalizedReason,
              releasedByUserId: userId,
            },
      }),
    });

    return updated;
  });
};
