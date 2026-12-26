import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { prisma } from '@documenso/prisma';
import { DocumentStatus, EnvelopeType, SigningStatus } from '@prisma/client';

import { isRecipientExpired } from '../../utils/recipients';
import { isEnvelopeExpired } from '../envelope/scheduling-policy';
import { assertSenderNotDisabled } from '../user/assert-user-not-disabled';

export type FindAttachmentsByTokenOptions = {
  envelopeId: string;
  token: string;
};

export const findAttachmentsByToken = async ({ envelopeId, token }: FindAttachmentsByTokenOptions) => {
  const envelope = await prisma.envelope.findFirst({
    where: {
      id: envelopeId,
      deletedAt: null,
      shreddedAt: null,
      NOT: {
        type: EnvelopeType.DOCUMENT,
        status: DocumentStatus.DRAFT,
      },
      recipients: {
        some: {
          token,
        },
      },
    },
    select: {
      id: true,
      userId: true,
      status: true,
      expiresAt: true,
      recipients: {
        where: {
          token,
        },
        select: {
          signingStatus: true,
          expiresAt: true,
        },
        take: 1,
      },
    },
  });

  if (!envelope) {
    throw new AppError(AppErrorCode.NOT_FOUND, {
      message: 'Envelope not found',
    });
  }

  await assertSenderNotDisabled({ userId: envelope.userId });

  const recipient = envelope.recipients[0];
  const isActioned =
    envelope.status === DocumentStatus.COMPLETED ||
    recipient?.signingStatus === SigningStatus.SIGNED ||
    recipient?.signingStatus === SigningStatus.REJECTED;

  if (!isActioned && (isEnvelopeExpired(envelope) || (recipient && isRecipientExpired(recipient)))) {
    throw new AppError(AppErrorCode.RECIPIENT_EXPIRED, {
      message: 'Envelope has expired',
      statusCode: 410,
    });
  }

  return await prisma.envelopeAttachment.findMany({
    where: {
      envelopeId,
    },
    orderBy: {
      createdAt: 'asc',
    },
  });
};
