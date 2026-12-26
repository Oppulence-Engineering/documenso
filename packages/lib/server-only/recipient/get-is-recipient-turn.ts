import { prisma } from '@documenso/prisma';
import { DocumentSigningOrder, EnvelopeType, SigningStatus } from '@prisma/client';

import { isTspEnvelope } from '../../types/signature-level';
import { isRecipientTurnBySigningOrder } from '../../utils/recipient-groups';

export type GetIsRecipientTurnOptions = {
  token: string;
};

export async function getIsRecipientsTurnToSign({ token }: GetIsRecipientTurnOptions) {
  const envelope = await prisma.envelope.findFirstOrThrow({
    where: {
      type: EnvelopeType.DOCUMENT,
      recipients: {
        some: {
          token,
        },
      },
    },
    include: {
      documentMeta: true,
      recipients: true,
    },
  });

  const currentRecipient = envelope.recipients.find((recipient) => recipient.token === token);

  if (!currentRecipient || currentRecipient.signingStatus === SigningStatus.SKIPPED_BY_CONDITION) {
    return false;
  }

  if (envelope.documentMeta?.signingOrder !== DocumentSigningOrder.SEQUENTIAL) {
    return true;
  }

  return isRecipientTurnBySigningOrder(envelope.recipients, currentRecipient, {
    strictlySequential: isTspEnvelope(envelope),
  });
}
