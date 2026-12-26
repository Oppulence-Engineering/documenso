import crypto from 'node:crypto';

import { prisma } from '@documenso/prisma';
import {
  DocumentSigningOrder,
  DocumentStatus,
  EnvelopeType,
  IdvVerificationStatus,
  ReadStatus,
  RecipientRole,
  SendStatus,
  SigningStatus,
  WebhookScope,
} from '@prisma/client';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { DOCUMENT_AUDIT_LOG_TYPE } from '../../types/document-audit-logs';
import { isTspEnvelope } from '../../types/signature-level';
import { type TWebhookV2EventData, WEBHOOK_V2_EVENT_TYPE, WEBHOOK_VERSION } from '../../types/webhook-v2';
import type { ApiRequestMetadata } from '../../universal/extract-request-metadata';
import { createDocumentAuditLogData } from '../../utils/document-audit-logs';
import { isRecipientTurnBySigningOrder } from '../../utils/recipient-groups';
import { isRecipientExpired } from '../../utils/recipients';
import { resendDocument } from '../document/resend-document';
import { getEnvelopeWhereInput } from '../envelope/get-envelope-by-id';
import { lockEnvelope } from '../envelope/lock-envelope';
import { assertEnvelopeNotExpired } from '../envelope/scheduling-policy';
import { assertSenderNotDisabled } from '../user/assert-user-not-disabled';
import {
  dispatchMultiChannelDelivery,
  shouldDispatchViaEmail,
  shouldDispatchViaWebhook,
} from '../webhooks/v2/dispatch-multi-channel-delivery';
import { type SendWebhookSyncResult, Webhook } from '../webhooks/v2/webhook';
import { assertReassignmentAllowed, extractEmailDomain, normalizeReassignmentEmail } from './reassign-recipient-policy';
import { updateRecipientNextReminder } from './update-recipient-next-reminder';

export { assertReassignmentAllowed, extractEmailDomain };

export type RecipientReassignedWebhookPayload = TWebhookV2EventData[typeof WEBHOOK_V2_EVENT_TYPE.RECIPIENT_REASSIGNED];

export type ReassignRecipientOptions = {
  envelopeId?: string;
  recipientId?: number;
  recipientToken?: string;
  newEmail: string;
  newName: string;
  reason?: string | null;
  sendEmail?: boolean;
  actorUser?: {
    id: number;
    email: string;
    name: string | null;
  };
  teamId?: number;
  apiRequestMetadata: ApiRequestMetadata;
  sendWebhookEvent?: (options: {
    webhook: { id: string; webhookUrl: string; secret: string | null };
    data: RecipientReassignedWebhookPayload;
  }) => Promise<SendWebhookSyncResult>;
};

export const reassignRecipient = async ({
  envelopeId,
  recipientId,
  recipientToken,
  newEmail,
  newName,
  reason,
  sendEmail = true,
  actorUser,
  teamId,
  apiRequestMetadata,
  sendWebhookEvent,
}: ReassignRecipientOptions) => {
  const normalizedNewEmail = normalizeReassignmentEmail(newEmail);

  if (!normalizedNewEmail) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: 'New recipient email must be a valid email address',
      statusCode: 400,
    });
  }

  const normalizedNewName = newName.trim();
  const normalizedReason = reason?.trim() ? reason.trim() : null;

  let resolvedEnvelopeId: string;
  let resolvedRecipientId: number;
  let initiatedBy: 'RECIPIENT' | 'TEAM_MEMBER';

  if (recipientToken) {
    const recipient = await prisma.recipient.findFirst({
      where: {
        token: recipientToken,
      },
      select: {
        id: true,
        envelopeId: true,
        signingStatus: true,
        expiresAt: true,
        envelope: {
          select: {
            id: true,
            userId: true,
            type: true,
            deletedAt: true,
            shreddedAt: true,
          },
        },
      },
    });

    if (
      !recipient ||
      recipient.envelope.type !== EnvelopeType.DOCUMENT ||
      recipient.envelope.deletedAt !== null ||
      recipient.envelope.shreddedAt !== null
    ) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Envelope recipient not found',
        statusCode: 404,
      });
    }

    await assertSenderNotDisabled({ userId: recipient.envelope.userId });

    resolvedEnvelopeId = recipient.envelopeId;
    resolvedRecipientId = recipient.id;
    initiatedBy = 'RECIPIENT';
  } else if (actorUser && teamId && envelopeId && recipientId) {
    const { envelopeWhereInput } = await getEnvelopeWhereInput({
      id: {
        type: 'envelopeId',
        id: envelopeId,
      },
      type: EnvelopeType.DOCUMENT,
      userId: actorUser.id,
      teamId,
    });

    const envelope = await prisma.envelope.findFirst({
      where: envelopeWhereInput,
      select: {
        id: true,
      },
    });

    if (!envelope) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Envelope not found',
        statusCode: 404,
      });
    }

    resolvedEnvelopeId = envelope.id;
    resolvedRecipientId = recipientId;
    initiatedBy = 'TEAM_MEMBER';
  } else {
    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'Provide either recipientToken or authenticated envelopeId and recipientId',
      statusCode: 401,
    });
  }

  const newToken = crypto.randomBytes(24).toString('base64url');
  const reassignedAt = new Date();

  const txResult = await prisma.$transaction(async (tx) => {
    const lockedEnvelope = await lockEnvelope(tx, resolvedEnvelopeId);

    const freshEnvelope = await tx.envelope.findUnique({
      where: {
        id: resolvedEnvelopeId,
      },
      select: {
        id: true,
        externalId: true,
        title: true,
        metadata: true,
        userId: true,
        teamId: true,
        status: true,
        signatureLevel: true,
        expiresAt: true,
        deletedAt: true,
        shreddedAt: true,
        requireIdv: true,
        reassignmentPolicy: true,
        distributionChannels: true,
        documentMeta: {
          select: {
            signingOrder: true,
            language: true,
          },
        },
        recipients: {
          select: {
            id: true,
            signingOrder: true,
            signingStatus: true,
            role: true,
          },
        },
        team: {
          select: {
            organisationId: true,
          },
        },
      },
    });

    if (!freshEnvelope || lockedEnvelope.deletedAt !== null || lockedEnvelope.shreddedAt !== null) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Envelope not found',
        statusCode: 404,
      });
    }

    if (initiatedBy === 'RECIPIENT' && freshEnvelope.status !== DocumentStatus.PENDING) {
      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'Envelope is not in a reassignable state',
        statusCode: 403,
      });
    }

    if (
      initiatedBy === 'TEAM_MEMBER' &&
      freshEnvelope.status !== DocumentStatus.PENDING &&
      freshEnvelope.status !== DocumentStatus.DRAFT
    ) {
      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'Completed or rejected envelopes cannot reassign recipients',
        statusCode: 403,
      });
    }

    assertEnvelopeNotExpired(freshEnvelope);

    const recipient = await tx.recipient.findFirst({
      where: {
        id: resolvedRecipientId,
        envelopeId: freshEnvelope.id,
        ...(initiatedBy === 'RECIPIENT' && recipientToken
          ? {
              token: recipientToken,
            }
          : {}),
      },
    });

    if (!recipient) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Recipient not found',
        statusCode: 404,
      });
    }

    if (recipient.signingStatus !== SigningStatus.NOT_SIGNED || isRecipientExpired(recipient)) {
      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'Recipient can no longer be reassigned',
        statusCode: 403,
      });
    }

    const isSequential = freshEnvelope.documentMeta?.signingOrder === DocumentSigningOrder.SEQUENTIAL;
    const isRecipientsTurn =
      !isSequential ||
      isRecipientTurnBySigningOrder(freshEnvelope.recipients, recipient, {
        strictlySequential: isTspEnvelope(freshEnvelope),
      });

    if (initiatedBy === 'RECIPIENT' && !isRecipientsTurn) {
      throw new AppError(AppErrorCode.RECIPIENT_OUT_OF_TURN, {
        message: 'It is not yet your turn to act on this envelope',
        statusCode: 400,
      });
    }

    assertReassignmentAllowed({
      policy: freshEnvelope.reassignmentPolicy,
      currentEmail: recipient.email,
      newEmail: normalizedNewEmail,
    });

    const duplicateRecipient = await tx.recipient.findFirst({
      where: {
        envelopeId: freshEnvelope.id,
        email: {
          equals: normalizedNewEmail,
          mode: 'insensitive',
        },
        id: {
          not: recipient.id,
        },
      },
      select: {
        id: true,
      },
    });

    if (duplicateRecipient) {
      throw new AppError(AppErrorCode.INVALID_BODY, {
        message: 'A recipient with the target email already exists on this envelope',
        statusCode: 400,
      });
    }

    const requiresIdv = freshEnvelope.requireIdv || recipient.requireIdv;

    // Clear any in-progress field entries, signatures, and CSC sessions from the previous signer.
    await tx.field.updateMany({
      where: {
        envelopeId: freshEnvelope.id,
        recipientId: recipient.id,
      },
      data: {
        inserted: false,
        customText: '',
      },
    });

    await tx.signature.deleteMany({
      where: {
        recipientId: recipient.id,
      },
    });

    await tx.cscSession.deleteMany({
      where: {
        recipientId: recipient.id,
      },
    });

    await tx.cscCredential.deleteMany({
      where: {
        recipientId: recipient.id,
      },
    });

    const updatedRecipient = await tx.recipient.update({
      where: {
        id: recipient.id,
      },
      data: {
        email: normalizedNewEmail,
        name: normalizedNewName,
        token: newToken,
        readStatus: ReadStatus.NOT_OPENED,
        sendStatus: SendStatus.NOT_SENT,
        sentAt: null,
        lastReminderSentAt: null,
        nextReminderAt: null,
        reminderCount: 0,
        idvProvider: null,
        idvStatus: requiresIdv ? IdvVerificationStatus.PENDING : IdvVerificationStatus.NOT_REQUIRED,
        idvSessionId: null,
        idvVerifiedAt: null,
      },
    });

    await tx.documentAuditLog.create({
      data: createDocumentAuditLogData({
        type: DOCUMENT_AUDIT_LOG_TYPE.RECIPIENT_REASSIGNED,
        envelopeId: freshEnvelope.id,
        user:
          initiatedBy === 'TEAM_MEMBER' && actorUser
            ? {
                id: actorUser.id,
                email: actorUser.email,
                name: actorUser.name,
              }
            : {
                email: recipient.email,
                name: recipient.name,
              },
        requestMetadata: apiRequestMetadata.requestMetadata,
        data: {
          recipientId: recipient.id,
          previousEmail: recipient.email,
          previousName: recipient.name,
          newEmail: updatedRecipient.email,
          newName: updatedRecipient.name,
          reason: normalizedReason,
          policy: freshEnvelope.reassignmentPolicy,
          initiatedBy,
        },
      }),
    });

    return {
      envelopeId: freshEnvelope.id,
      externalId: freshEnvelope.externalId,
      title: freshEnvelope.title,
      metadata: freshEnvelope.metadata,
      distributionChannels: freshEnvelope.distributionChannels,
      locale: freshEnvelope.documentMeta?.language ?? 'en',
      envelopeOwnerUserId: freshEnvelope.userId,
      teamId: freshEnvelope.teamId,
      organisationId: freshEnvelope.team.organisationId,
      envelopeStatus: freshEnvelope.status,
      policy: freshEnvelope.reassignmentPolicy,
      isRecipientsTurn,
      recipientId: updatedRecipient.id,
      recipientRole: updatedRecipient.role,
      recipientToken: updatedRecipient.token,
      recipientExpiresAt: updatedRecipient.expiresAt,
      previousEmail: recipient.email,
      previousName: recipient.name,
      newEmail: updatedRecipient.email,
      newName: updatedRecipient.name,
    };
  });

  const webhookPayload: RecipientReassignedWebhookPayload = {
    envelopeId: txResult.envelopeId,
    recipientId: txResult.recipientId,
    previousEmail: txResult.previousEmail,
    previousName: txResult.previousName,
    newEmail: txResult.newEmail,
    newName: txResult.newName,
    reason: normalizedReason,
    policy: txResult.policy,
    initiatedBy,
    reassignedAt: reassignedAt.toISOString(),
  };

  const receivers = await prisma.webhook.findMany({
    where: {
      enabled: true,
      version: WEBHOOK_VERSION.V2,
      events: {
        has: WEBHOOK_V2_EVENT_TYPE.RECIPIENT_REASSIGNED,
      },
      OR: [
        {
          scope: WebhookScope.TEAM,
          teamId: txResult.teamId,
        },
        {
          scope: WebhookScope.ORGANISATION,
          organisationId: txResult.organisationId,
        },
        {
          scope: WebhookScope.INSTANCE,
        },
      ],
    },
    select: {
      id: true,
      webhookUrl: true,
      secret: true,
    },
  });

  let webhooksDelivered = 0;

  if (receivers.length > 0) {
    const dispatch =
      sendWebhookEvent ??
      (async ({ webhook, data }) =>
        await Webhook.sendSync({
          webhook,
          type: WEBHOOK_V2_EVENT_TYPE.RECIPIENT_REASSIGNED,
          data,
          timeoutMs: 5000,
        }));

    const results = await Promise.allSettled(
      receivers.map((webhook) =>
        dispatch({
          webhook,
          data: webhookPayload,
        }),
      ),
    );

    webhooksDelivered = results.filter((result) => result.status === 'fulfilled' && result.value.success).length;
  }

  let emailDispatched = false;
  const shouldNotifyNow = txResult.envelopeStatus === DocumentStatus.PENDING && txResult.isRecipientsTurn;

  if (sendEmail && shouldNotifyNow && shouldDispatchViaEmail(txResult.distributionChannels)) {
    try {
      await resendDocument({
        id: {
          type: 'envelopeId',
          id: txResult.envelopeId,
        },
        userId: actorUser?.id ?? txResult.envelopeOwnerUserId,
        recipients: [txResult.recipientId],
        teamId: txResult.teamId,
        requestMetadata: apiRequestMetadata,
        skipWebhookDispatch: true,
      });

      const recipientAfterEmail = await prisma.recipient.findFirst({
        where: {
          id: txResult.recipientId,
          token: txResult.recipientToken,
        },
        select: {
          sendStatus: true,
        },
      });
      emailDispatched = recipientAfterEmail?.sendStatus === SendStatus.SENT;
    } catch {
      emailDispatched = false;
    }
  }

  if (
    shouldNotifyNow &&
    txResult.recipientRole !== RecipientRole.CC &&
    shouldDispatchViaWebhook(txResult.distributionChannels)
  ) {
    const deliveryResult = await dispatchMultiChannelDelivery({
      envelope: {
        id: txResult.envelopeId,
        externalId: txResult.externalId,
        title: txResult.title,
        metadata: txResult.metadata,
      },
      teamId: txResult.teamId,
      organisationId: txResult.organisationId,
      recipient: {
        id: txResult.recipientId,
        email: txResult.newEmail,
        name: txResult.newName,
        role: txResult.recipientRole,
        token: txResult.recipientToken,
        expiresAt: txResult.recipientExpiresAt,
      },
      deliveryKind: 'REASSIGNED',
      locale: txResult.locale,
    }).catch(() => ({ delivered: 0, attempted: 0 }));

    if (deliveryResult.delivered > 0) {
      const sentAt = new Date();
      const updated = await prisma.recipient.updateMany({
        where: {
          id: txResult.recipientId,
          token: txResult.recipientToken,
          sendStatus: SendStatus.NOT_SENT,
        },
        data: {
          sendStatus: SendStatus.SENT,
          sentAt,
        },
      });

      if (updated.count === 1) {
        await updateRecipientNextReminder({
          recipientId: txResult.recipientId,
          recipientToken: txResult.recipientToken,
          envelopeId: txResult.envelopeId,
          sentAt,
          lastReminderSentAt: null,
          resetReminderCount: true,
        });
      }
    }
  }

  return {
    envelopeId: txResult.envelopeId,
    recipientId: txResult.recipientId,
    previousEmail: txResult.previousEmail,
    newEmail: txResult.newEmail,
    newName: txResult.newName,
    policy: txResult.policy,
    tokenRotated: true,
    emailDispatched,
    webhooksDelivered,
  };
};
