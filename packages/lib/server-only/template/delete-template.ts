import { prisma } from '@documenso/prisma';
import { EnvelopeType, WebhookTriggerEvents } from '@prisma/client';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { mapEnvelopeToWebhookDocumentPayload, ZWebhookDocumentSchema } from '../../types/webhook-payload';
import type { EnvelopeIdOptions } from '../../utils/envelope';
import { getEnvelopeWhereInput } from '../envelope/get-envelope-by-id';
import { assertEnvelopeNotUnderLegalHold } from '../envelope/legal-hold';
import { lockEnvelope } from '../envelope/lock-envelope';
import { triggerWebhook } from '../webhooks/trigger/trigger-webhook';

export type DeleteTemplateOptions = {
  id: EnvelopeIdOptions;
  userId: number;
  teamId: number;
};

export const deleteTemplate = async ({ id, userId, teamId }: DeleteTemplateOptions) => {
  const { envelopeWhereInput } = await getEnvelopeWhereInput({
    id,
    type: EnvelopeType.TEMPLATE,
    userId,
    teamId,
  });

  const templateToDelete = await prisma.envelope.findUniqueOrThrow({
    where: envelopeWhereInput,
    include: { documentMeta: true, recipients: true },
  });

  await assertEnvelopeNotUnderLegalHold({
    envelope: {
      id: templateToDelete.id,
      legalHold: templateToDelete.legalHold,
      legalHoldReason: templateToDelete.legalHoldReason,
    },
    attemptedAction: 'TEMPLATE_DELETE',
    actorUser: { id: userId },
  });

  const deleteOutcome = await prisma.$transaction(async (tx) => {
    const locked = await lockEnvelope(tx, templateToDelete.id);

    if (locked.legalHold) {
      return {
        legalHoldBlocked: true as const,
        legalHoldReason: locked.legalHoldReason,
      };
    }

    const deleted = await tx.envelope.delete({
      where: envelopeWhereInput,
    });

    return {
      legalHoldBlocked: false as const,
      template: deleted,
    };
  });

  if (deleteOutcome.legalHoldBlocked) {
    await assertEnvelopeNotUnderLegalHold({
      envelope: {
        id: templateToDelete.id,
        legalHold: true,
        legalHoldReason: deleteOutcome.legalHoldReason,
      },
      attemptedAction: 'TEMPLATE_DELETE',
      actorUser: { id: userId },
    });

    throw new AppError(AppErrorCode.ENVELOPE_LEGAL_HOLD_ACTIVE, {
      message: 'Envelope is under legal hold and cannot be deleted, cancelled, or shredded',
      statusCode: 409,
    });
  }

  const deletedTemplate = deleteOutcome.template;

  await triggerWebhook({
    event: WebhookTriggerEvents.TEMPLATE_DELETED,
    data: ZWebhookDocumentSchema.parse(mapEnvelopeToWebhookDocumentPayload(templateToDelete)),
    teamId,
  });

  return deletedTemplate;
};
