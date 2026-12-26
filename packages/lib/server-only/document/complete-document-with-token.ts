import { DEFAULT_DOCUMENT_DATE_FORMAT } from '@documenso/lib/constants/date-formats';
import { DEFAULT_DOCUMENT_TIME_ZONE } from '@documenso/lib/constants/time-zones';
import { DOCUMENT_AUDIT_LOG_TYPE, RECIPIENT_DIFF_TYPE } from '@documenso/lib/types/document-audit-logs';
import type { RequestMetadata } from '@documenso/lib/universal/extract-request-metadata';
import { createDocumentAuditLogData } from '@documenso/lib/utils/document-audit-logs';
import { redactAuditFieldValue } from '@documenso/lib/utils/redact-audit-field';
import { assertRecipientFieldsComplete } from '@documenso/lib/utils/signing-items';
import { prisma } from '@documenso/prisma';
import {
  DocumentSigningOrder,
  EnvelopeType,
  FieldType,
  RecipientRole,
  SigningStatus,
  WebhookTriggerEvents,
} from '@prisma/client';
import { DateTime } from 'luxon';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { jobs } from '../../jobs/client';
import { DocumentAccessAuth, type TRecipientAccessAuth } from '../../types/document-auth';
import { isTspEnvelope } from '../../types/signature-level';
import { mapEnvelopeToWebhookDocumentPayload, ZWebhookDocumentSchema } from '../../types/webhook-payload';
import { extractDocumentAuthMethods } from '../../utils/document-auth';
import type { EnvelopeIdOptions } from '../../utils/envelope';
import { mapSecondaryIdToDocumentId, unsafeBuildEnvelopeIdQuery } from '../../utils/envelope';
import { getRecipientsInActiveSigningStep, isRecipientTurnBySigningOrder } from '../../utils/recipient-groups';
import { isRecipientBefore } from '../../utils/recipients';
import { evaluateRecipientRoutingCondition } from '../../utils/routing-condition';
import { lockEnvelope } from '../envelope/lock-envelope';
import { getIsRecipientsTurnToSign } from '../recipient/get-is-recipient-turn';
import { assertSenderNotDisabled } from '../user/assert-user-not-disabled';
import { triggerWebhook } from '../webhooks/trigger/trigger-webhook';
import { runFieldValidationWebhookHook } from '../webhooks/v2/run-field-validation-hook';
import { assertRecipientAccess2FA } from './assert-recipient-access-2fa';
import { assertRecipientCanComplete } from './assert-recipient-can-complete';
import { isRecipientAuthorized } from './is-recipient-authorized';

export type CompleteDocumentWithTokenOptions = {
  token: string;
  id: EnvelopeIdOptions;
  userId?: number;
  accessAuthOptions?: TRecipientAccessAuth;
  hasVerifiedAccess2FASession?: boolean;
  requestMetadata?: RequestMetadata;
  nextSigner?: {
    email: string;
    name: string;
  };
  /**
   * Override the recipient information. This will only work if the recipient
   * does not have a name or email set.
   */
  recipientOverride?: {
    email?: string;
    name?: string;
  };
  esignConsent?: {
    accepted: true;
    consentedAtIso?: string;
    disclosureVersion?: string;
  };
};

export const completeDocumentWithToken = async ({
  token,
  id,
  userId,
  accessAuthOptions,
  hasVerifiedAccess2FASession,
  requestMetadata,
  nextSigner: dictatedNextSigner,
  recipientOverride,
  esignConsent,
}: CompleteDocumentWithTokenOptions) => {
  const envelope = await prisma.envelope.findFirst({
    where: {
      ...unsafeBuildEnvelopeIdQuery(id, EnvelopeType.DOCUMENT),
      recipients: {
        some: {
          token,
        },
      },
    },
    include: {
      documentMeta: true,
      recipients: {
        where: {
          token,
        },
      },
    },
  });

  // The most common cause is a stale signing page: the document was deleted,
  // or the recipient was removed, after the link was opened. Surface a
  // NOT_FOUND instead of leaking a Prisma P2025 as a 500.
  if (!envelope) {
    throw new AppError(AppErrorCode.NOT_FOUND, {
      message: 'Document not found for the provided signing token',
      statusCode: 404,
    });
  }

  await assertSenderNotDisabled({ userId: envelope.userId });

  const legacyDocumentId = mapSecondaryIdToDocumentId(envelope.secondaryId);

  if (envelope.recipients.length === 0) {
    throw new AppError(AppErrorCode.NOT_FOUND, {
      message: `Document ${envelope.id} has no recipient with the provided token`,
      statusCode: 404,
    });
  }

  const [recipient] = envelope.recipients;

  assertRecipientCanComplete(envelope, recipient);

  if (envelope.documentMeta?.signingOrder === DocumentSigningOrder.SEQUENTIAL) {
    const isRecipientsTurn = await getIsRecipientsTurnToSign({
      token: recipient.token,
    });

    if (!isRecipientsTurn) {
      throw new AppError(AppErrorCode.RECIPIENT_OUT_OF_TURN, {
        message: `Recipient ${recipient.id} attempted to complete the document before it was their turn`,
        statusCode: 400,
      });
    }
  }

  const { derivedRecipientAccessAuth } = extractDocumentAuthMethods({
    documentAuth: envelope.authOptions,
    recipientAuth: recipient.authOptions,
  });

  if (derivedRecipientAccessAuth.includes(DocumentAccessAuth.ACCOUNT)) {
    const isAccountAuthorized = await isRecipientAuthorized({
      type: 'ACCESS',
      documentAuthOptions: envelope.authOptions,
      recipient,
      userId,
      hasVerifiedAccess2FASession: true,
    });

    if (!isAccountAuthorized) {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'Account authentication required',
        statusCode: 403,
      });
    }
  }

  await assertRecipientAccess2FA({
    envelope,
    recipient,
    accessAuthOptions,
    hasVerifiedAccess2FASession,
    userId,
    requestMetadata,
  });

  // Synchronous pre-seal `field.validate` hook (F092/F093 / #19): executed BEFORE
  // acquiring the envelope row lock, marking the recipient signed, or enqueueing sealing.
  if (envelope.validationWebhookId) {
    const recipientFieldsForValidation = await prisma.field.findMany({
      where: {
        envelopeId: envelope.id,
        recipientId: recipient.id,
      },
      select: {
        secondaryId: true,
        externalId: true,
        groupId: true,
        type: true,
        customText: true,
        inserted: true,
      },
    });

    await runFieldValidationWebhookHook({
      envelope: {
        id: envelope.id,
        externalId: envelope.externalId,
        teamId: envelope.teamId,
        validationWebhookId: envelope.validationWebhookId,
        validationFailMode: envelope.validationFailMode,
      },
      recipient: {
        id: recipient.id,
        email: recipient.email || recipientOverride?.email || '',
      },
      fields: recipientFieldsForValidation,
    });
  }

  // Signing a field takes the same lock, so no field can change between the checks below and
  // the recipient being marked as signed.
  const { recipientName, recipientEmail } = await prisma.$transaction(async (tx) => {
    const lockedEnvelope = await lockEnvelope(tx, envelope.id);

    const lockedRecipient = await tx.recipient.findFirst({
      where: {
        id: recipient.id,
        envelopeId: envelope.id,
      },
    });

    if (!lockedRecipient) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: `Document ${envelope.id} has no recipient with the provided token`,
        statusCode: 404,
      });
    }

    assertRecipientCanComplete(lockedEnvelope, lockedRecipient);

    let fields = await tx.field.findMany({
      where: {
        envelopeId: envelope.id,
        recipientId: lockedRecipient.id,
      },
    });

    // This should be scoped to the current recipient.
    const uninsertedDateFields = fields.filter((field) => field.type === FieldType.DATE && !field.inserted);

    let recipientName = lockedRecipient.name;
    let recipientEmail = lockedRecipient.email;

    // Only trim the name if it's been derived.
    if (!recipientName) {
      recipientName = (
        recipientOverride?.name ||
        fields.find((field) => field.type === FieldType.NAME)?.customText ||
        ''
      ).trim();
    }

    // Only trim the email if it's been derived.
    if (!lockedRecipient.email) {
      recipientEmail = (
        recipientOverride?.email ||
        fields.find((field) => field.type === FieldType.EMAIL)?.customText ||
        ''
      )
        .trim()
        .toLowerCase();
    }

    if (!recipientEmail) {
      throw new AppError(AppErrorCode.INVALID_BODY, {
        message: 'Recipient email is required',
      });
    }

    // Auto-insert all un-inserted date fields for V2 envelopes at completion time.
    if (envelope.internalVersion === 2 && uninsertedDateFields.length > 0) {
      const formattedDate = DateTime.now()
        .setZone(envelope.documentMeta?.timezone ?? DEFAULT_DOCUMENT_TIME_ZONE)
        .toFormat(envelope.documentMeta?.dateFormat ?? DEFAULT_DOCUMENT_DATE_FORMAT);

      const newDateFieldValues = {
        customText: formattedDate,
        inserted: true,
      };

      await tx.field.updateMany({
        where: {
          id: {
            in: uninsertedDateFields.map((field) => field.id),
          },
        },
        data: {
          ...newDateFieldValues,
        },
      });

      // Create audit log entries for each auto-inserted date field.
      await tx.documentAuditLog.createMany({
        data: uninsertedDateFields.map((field) =>
          createDocumentAuditLogData({
            type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_FIELD_INSERTED,
            envelopeId: envelope.id,
            user: {
              email: recipientEmail,
              name: recipientName,
            },
            requestMetadata,
            data: {
              recipientEmail: recipientEmail,
              recipientId: lockedRecipient.id,
              recipientName: recipientName,
              recipientRole: lockedRecipient.role,
              fieldId: field.secondaryId,
              field: redactAuditFieldValue({
                fieldId: field.secondaryId,
                fieldType: FieldType.DATE,
                value: formattedDate,
              }),
            },
          }),
        ),
      });

      // Update the local fields array so the subsequent validation check passes.
      fields = fields.map((field) => {
        if (field.type === FieldType.DATE && !field.inserted) {
          return {
            ...field,
            ...newDateFieldValues,
          };
        }

        return field;
      });
    }

    assertRecipientFieldsComplete({
      internalVersion: envelope.internalVersion,
      recipientId: lockedRecipient.id,
      fields,
    });

    await tx.recipient.update({
      where: {
        id: lockedRecipient.id,
      },
      data: {
        signingStatus: SigningStatus.SIGNED,
        signedAt: new Date(),
        name: recipientName,
        email: recipientEmail,
      },
    });

    if (recipientEmail !== lockedRecipient.email || recipientName !== lockedRecipient.name) {
      await tx.documentAuditLog.create({
        data: createDocumentAuditLogData({
          type: DOCUMENT_AUDIT_LOG_TYPE.RECIPIENT_UPDATED,
          envelopeId: envelope.id,
          user: {
            name: recipientName,
            email: recipientEmail,
          },
          requestMetadata,
          data: {
            recipientEmail: lockedRecipient.email,
            recipientName: lockedRecipient.name,
            recipientId: lockedRecipient.id,
            recipientRole: lockedRecipient.role,
            changes: [
              {
                type: RECIPIENT_DIFF_TYPE.NAME,
                from: lockedRecipient.name,
                to: recipientName,
              },
              {
                type: RECIPIENT_DIFF_TYPE.EMAIL,
                from: lockedRecipient.email,
                to: recipientEmail,
              },
            ],
          },
        }),
      });
    }

    const authOptions = extractDocumentAuthMethods({
      documentAuth: envelope.authOptions,
      recipientAuth: lockedRecipient.authOptions,
    });

    const serverStampedEsignConsent = esignConsent?.accepted
      ? {
          accepted: true as const,
          consentedAtIso: new Date().toISOString(),
          disclosureVersion: esignConsent.disclosureVersion ?? 'esign-ueta-v1',
        }
      : undefined;

    await tx.documentAuditLog.create({
      data: createDocumentAuditLogData({
        type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_RECIPIENT_COMPLETED,
        envelopeId: envelope.id,
        user: {
          name: recipientName,
          email: recipientEmail,
        },
        requestMetadata,
        data: {
          recipientEmail: recipientEmail,
          recipientName: recipientName,
          recipientId: lockedRecipient.id,
          recipientRole: lockedRecipient.role,
          actionAuth: authOptions.derivedRecipientActionAuth,
          ...(serverStampedEsignConsent ? { esignConsent: serverStampedEsignConsent } : {}),
        },
      }),
    });

    return {
      recipientName,
      recipientEmail,
    };
  });

  const envelopeWithRelations = await prisma.envelope.findUniqueOrThrow({
    where: { id: envelope.id },
    include: { documentMeta: true, recipients: true },
  });

  await triggerWebhook({
    event: WebhookTriggerEvents.DOCUMENT_RECIPIENT_COMPLETED,
    data: ZWebhookDocumentSchema.parse(mapEnvelopeToWebhookDocumentPayload(envelopeWithRelations)),
    teamId: envelope.teamId,
  });

  await jobs.triggerJob({
    name: 'send.recipient.signed.email',
    payload: {
      documentId: legacyDocumentId,
      recipientId: recipient.id,
    },
  });

  let pendingRecipients = await prisma.recipient.findMany({
    select: {
      id: true,
      signingOrder: true,
      signingStatus: true,
      name: true,
      email: true,
      role: true,
      routingConditionJson: true,
    },
    where: {
      envelopeId: envelope.id,
      signingStatus: SigningStatus.NOT_SIGNED,
      role: {
        not: RecipientRole.CC,
      },
    },
    // Composite sort so our next recipient is always the one with the lowest signing order or id
    // if there is a tie.
    orderBy: [{ signingOrder: { sort: 'asc', nulls: 'last' } }, { id: 'asc' }],
  });

  if (pendingRecipients.length > 0 && envelope.documentMeta?.signingOrder === DocumentSigningOrder.SEQUENTIAL) {
    const sequencing = { strictlySequential: isTspEnvelope(envelope) };

    const allEnvelopeFields = await prisma.field.findMany({
      where: {
        envelopeId: envelope.id,
      },
      select: {
        externalId: true,
        customText: true,
        inserted: true,
      },
    });

    // Deterministically advance past any sequential recipients whose routingConditionJson
    // evaluates false, recording each skip in DocumentAuditLog before activating the next step.
    while (pendingRecipients.length > 0) {
      const candidateStep = getRecipientsInActiveSigningStep(pendingRecipients, sequencing);
      const hasCompletedCurrentStep = candidateStep.every((pendingRecipient) =>
        isRecipientBefore(recipient, pendingRecipient, sequencing),
      );

      if (!hasCompletedCurrentStep || candidateStep.length === 0) {
        break;
      }

      const skippedIds: number[] = [];

      for (const candidate of candidateStep) {
        if (!candidate.routingConditionJson) {
          continue;
        }

        const evaluation = evaluateRecipientRoutingCondition(candidate.routingConditionJson, allEnvelopeFields);

        if (!evaluation.matched && evaluation.condition) {
          const matchedCondition = evaluation.condition;
          skippedIds.push(candidate.id);

          await prisma.$transaction(async (tx) => {
            await tx.recipient.update({
              where: {
                id: candidate.id,
              },
              data: {
                signingStatus: SigningStatus.SKIPPED_BY_CONDITION,
              },
            });

            await tx.documentAuditLog.create({
              data: createDocumentAuditLogData({
                type: DOCUMENT_AUDIT_LOG_TYPE.RECIPIENT_SKIPPED_BY_CONDITION,
                envelopeId: envelope.id,
                user: {
                  name: recipientName,
                  email: recipientEmail,
                },
                requestMetadata,
                data: {
                  recipientId: candidate.id,
                  recipientEmail: candidate.email,
                  recipientName: candidate.name,
                  whenFieldExternalId: matchedCondition.whenFieldExternalId,
                  operator: matchedCondition.operator,
                },
              }),
            });
          });
        }
      }

      if (skippedIds.length === 0) {
        break;
      }

      pendingRecipients = pendingRecipients.filter((pending) => !skippedIds.includes(pending.id));
    }
  }

  if (pendingRecipients.length > 0) {
    await jobs.triggerJob({
      name: 'send.document.pending.email',
      payload: {
        envelopeId: envelope.id,
        recipientId: recipient.id,
      },
    });

    if (envelope.documentMeta?.signingOrder === DocumentSigningOrder.SEQUENTIAL) {
      const sequencing = { strictlySequential: isTspEnvelope(envelope) };

      const nextRecipients = getRecipientsInActiveSigningStep(pendingRecipients, sequencing);

      // Peers still pending in the current step are not the "next" step:
      // nobody advances until the whole group has completed.
      const hasCompletedCurrentStep = nextRecipients.every((pendingRecipient) =>
        isRecipientBefore(recipient, pendingRecipient, sequencing),
      );

      if (
        nextRecipients.length > 0 &&
        hasCompletedCurrentStep &&
        // Ensure that the next recipient can actually act on the document.
        isRecipientTurnBySigningOrder(pendingRecipients, nextRecipients[0], sequencing)
      ) {
        // Dictation is only allowed when advancing to a single-recipient step.
        const canDictateNextSigner =
          Boolean(dictatedNextSigner) &&
          Boolean(envelope.documentMeta?.allowDictateNextSigner) &&
          nextRecipients.length === 1;

        if (canDictateNextSigner && dictatedNextSigner) {
          await prisma.$transaction(async (tx) => {
            const [nextRecipient] = nextRecipients;

            await tx.recipient.update({
              where: { id: nextRecipient.id },
              data: {
                name: dictatedNextSigner.name,
                email: dictatedNextSigner.email.toLowerCase(),
              },
            });

            await tx.documentAuditLog.create({
              data: createDocumentAuditLogData({
                type: DOCUMENT_AUDIT_LOG_TYPE.RECIPIENT_UPDATED,
                envelopeId: envelope.id,
                user: {
                  name: recipientName,
                  email: recipientEmail,
                },
                requestMetadata,
                data: {
                  recipientEmail: nextRecipient.email,
                  recipientName: nextRecipient.name,
                  recipientId: nextRecipient.id,
                  recipientRole: nextRecipient.role,
                  changes: [
                    {
                      type: RECIPIENT_DIFF_TYPE.NAME,
                      from: nextRecipient.name,
                      to: dictatedNextSigner.name,
                    },
                    {
                      type: RECIPIENT_DIFF_TYPE.EMAIL,
                      from: nextRecipient.email,
                      to: dictatedNextSigner.email.toLowerCase(),
                    },
                  ],
                },
              }),
            });
          });
        }

        await Promise.allSettled(
          nextRecipients.map((nextRecipient) =>
            jobs.triggerJob({
              name: 'send.signing.requested.email',
              payload: {
                userId: envelope.userId,
                documentId: legacyDocumentId,
                recipientId: nextRecipient.id,
                requestMetadata,
              },
            }),
          ),
        );
      }
    }
  }

  const haveAllRecipientsSigned = await prisma.envelope.findFirst({
    where: {
      id: envelope.id,
      recipients: {
        every: {
          OR: [
            { signingStatus: SigningStatus.SIGNED },
            { signingStatus: SigningStatus.SKIPPED_BY_CONDITION },
            { role: RecipientRole.CC },
          ],
        },
      },
    },
  });

  if (haveAllRecipientsSigned) {
    await jobs.triggerJob({
      name: 'internal.seal-document',
      payload: {
        documentId: legacyDocumentId,
        requestMetadata,
      },
    });
  }

  const updatedDocument = await prisma.envelope.findFirstOrThrow({
    where: {
      id: envelope.id,
      type: EnvelopeType.DOCUMENT,
    },
    include: {
      documentMeta: true,
      recipients: true,
    },
  });

  await triggerWebhook({
    event: WebhookTriggerEvents.DOCUMENT_SIGNED,
    data: ZWebhookDocumentSchema.parse(mapEnvelopeToWebhookDocumentPayload(updatedDocument)),
    teamId: updatedDocument.teamId ?? undefined,
  });
};
