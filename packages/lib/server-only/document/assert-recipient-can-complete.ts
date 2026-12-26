import type { Envelope, Recipient } from '@prisma/client';
import { DocumentStatus, SigningStatus } from '@prisma/client';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { assertRecipientNotExpired } from '../../utils/recipients';
import { assertEnvelopeNotExpired } from '../envelope/scheduling-policy';

/**
 * Throws unless the recipient can complete the document right now.
 */
export const assertRecipientCanComplete = (
  envelope: Pick<Envelope, 'id' | 'status'> & {
    shreddedAt?: Date | null;
    expiresAt?: Date | null;
  },
  recipient: Pick<Recipient, 'id' | 'signingStatus' | 'expiresAt'>,
) => {
  if (envelope.shreddedAt) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, {
      message: `Document ${envelope.id} has been shredded`,
      statusCode: 400,
    });
  }

  // A retried or duplicate completion request for an already signed
  // recipient throws a code the router resolves idempotently. This must be
  // checked before the envelope status guard since the envelope may have
  // been completed and sealed by the recipient's original request.
  if (recipient.signingStatus === SigningStatus.SIGNED) {
    throw new AppError(AppErrorCode.RECIPIENT_ALREADY_SIGNED, {
      message: `Recipient ${recipient.id} has already signed`,
      statusCode: 400,
    });
  }

  if (envelope.status !== DocumentStatus.PENDING) {
    const envelopeStatusErrorCode: Record<DocumentStatus, AppErrorCode> = {
      [DocumentStatus.DRAFT]: AppErrorCode.ENVELOPE_DRAFT,
      [DocumentStatus.COMPLETED]: AppErrorCode.ENVELOPE_COMPLETED,
      [DocumentStatus.REJECTED]: AppErrorCode.ENVELOPE_REJECTED,
      [DocumentStatus.CANCELLED]: AppErrorCode.ENVELOPE_CANCELLED,
      // Unreachable: guarded by the status check above.
      [DocumentStatus.PENDING]: AppErrorCode.INVALID_REQUEST,
    };

    throw new AppError(envelopeStatusErrorCode[envelope.status], {
      message: `Document ${envelope.id} must be pending to be completed, found ${envelope.status}`,
      statusCode: 400,
    });
  }

  assertEnvelopeNotExpired(envelope);

  assertRecipientNotExpired(recipient);

  if (recipient.signingStatus === SigningStatus.SKIPPED_BY_CONDITION) {
    throw new AppError(AppErrorCode.FORBIDDEN, {
      message: 'Recipient was skipped because their routing condition was not met',
      statusCode: 403,
    });
  }

  if (recipient.signingStatus === SigningStatus.REJECTED) {
    throw new AppError(AppErrorCode.UNKNOWN_ERROR, {
      message: 'Recipient has already rejected the document',
      statusCode: 400,
    });
  }
};
