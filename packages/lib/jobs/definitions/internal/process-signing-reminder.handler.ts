import DocumentReminderEmailTemplate from '@documenso/email/templates/document-reminder';
import { prisma } from '@documenso/prisma';
import { msg } from '@lingui/core/macro';
import {
  DocumentDistributionMethod,
  DocumentStatus,
  OrganisationType,
  RecipientRole,
  RevisionCommentStatus,
  SendStatus,
  SigningStatus,
  WebhookTriggerEvents,
} from '@prisma/client';
import { createElement } from 'react';

import { getI18nInstance } from '../../../client-only/providers/i18n-server';
import { NEXT_PUBLIC_WEBAPP_URL } from '../../../constants/app';
import { RECIPIENT_ROLES_DESCRIPTION } from '../../../constants/recipient-roles';
import { buildEnvelopeEmailHeaders } from '../../../server-only/email/build-envelope-email-headers';
import { getEmailContext } from '../../../server-only/email/get-email-context';
import {
  parseReminderSchedule,
  shouldPauseReminderForOpenRevisions,
} from '../../../server-only/envelope/scheduling-policy';
import { assertOrganisationRatesAndLimits } from '../../../server-only/rate-limit/assert-organisation-rates-and-limits';
import { updateRecipientNextReminder } from '../../../server-only/recipient/update-recipient-next-reminder';
import { triggerWebhook } from '../../../server-only/webhooks/trigger/trigger-webhook';
import {
  dispatchMultiChannelDelivery,
  shouldDispatchViaEmail,
  shouldDispatchViaWebhook,
} from '../../../server-only/webhooks/v2/dispatch-multi-channel-delivery';
import { DOCUMENT_AUDIT_LOG_TYPE, DOCUMENT_EMAIL_TYPE } from '../../../types/document-audit-logs';
import { extractDerivedDocumentEmailSettings } from '../../../types/document-email';
import { mapEnvelopeToWebhookDocumentPayload, ZWebhookDocumentSchema } from '../../../types/webhook-payload';
import { createDocumentAuditLogData } from '../../../utils/document-audit-logs';
import { isRecipientEmailValidForSending } from '../../../utils/recipients';
import { renderCustomEmailTemplate } from '../../../utils/render-custom-email-template';
import { renderEmailWithI18N } from '../../../utils/render-email-with-i18n';
import { shouldShowNewAccountWarning } from '../../../utils/sender-trust';
import type { JobRunIO } from '../../client/_internal/job';
import type { TProcessSigningReminderJobDefinition } from './process-signing-reminder';

export const run = async ({ payload, io }: { payload: TProcessSigningReminderJobDefinition; io: JobRunIO }) => {
  const { recipientId } = payload;
  const now = new Date();

  const precheck = await prisma.recipient.findUnique({
    where: {
      id: recipientId,
    },
    select: {
      envelope: {
        select: {
          reminderScheduleJson: true,
          _count: {
            select: {
              revisionComments: {
                where: {
                  status: RevisionCommentStatus.OPEN,
                },
              },
            },
          },
        },
      },
    },
  });

  const pauseOnOpenRevision =
    parseReminderSchedule(precheck?.envelope.reminderScheduleJson)?.pauseOnOpenRevision === true;

  if (
    precheck &&
    shouldPauseReminderForOpenRevisions({
      openRevisionCount: precheck.envelope._count.revisionComments,
      reminderScheduleJson: precheck.envelope.reminderScheduleJson,
    })
  ) {
    io.logger.info(`Recipient ${recipientId} reminder paused due to open revision comments`);
    return;
  }

  // Atomically claim this reminder by setting lastReminderSentAt and clearing
  // nextReminderAt so no other sweep picks it up. The expiration and open-revision
  // filters guard against races between the precheck and the atomic claim.
  const updatedCount = await prisma.recipient.updateMany({
    where: {
      id: recipientId,
      nextReminderAt: {
        lte: now,
      },
      signingStatus: SigningStatus.NOT_SIGNED,
      sendStatus: SendStatus.SENT,
      role: {
        not: RecipientRole.CC,
      },
      OR: [
        {
          expiresAt: null,
        },
        {
          expiresAt: {
            gt: now,
          },
        },
      ],
      envelope: {
        status: DocumentStatus.PENDING,
        deletedAt: null,
        shreddedAt: null,
        ...(pauseOnOpenRevision
          ? {
              revisionComments: {
                none: {
                  status: RevisionCommentStatus.OPEN,
                },
              },
            }
          : {}),
        OR: [
          {
            expiresAt: null,
          },
          {
            expiresAt: {
              gt: now,
            },
          },
        ],
      },
    },
    data: {
      lastReminderSentAt: now,
      nextReminderAt: null,
      reminderCount: {
        increment: 1,
      },
    },
  });

  if (updatedCount.count === 0) {
    io.logger.info(`Recipient ${recipientId} no longer eligible for reminder, skipping`);
    return;
  }

  const recipient = await prisma.recipient.findFirst({
    where: {
      id: recipientId,
      lastReminderSentAt: now,
      sendStatus: SendStatus.SENT,
      signingStatus: SigningStatus.NOT_SIGNED,
      envelope: {
        status: DocumentStatus.PENDING,
        deletedAt: null,
        shreddedAt: null,
      },
    },
    include: {
      envelope: {
        include: {
          documentMeta: true,
          user: true,
          recipients: true,
          team: {
            select: {
              name: true,
            },
          },
        },
      },
    },
  });

  if (!recipient) {
    io.logger.warn(`Recipient ${recipientId} not found`);
    return;
  }

  const { envelope } = recipient;

  if (!envelope.documentMeta) {
    io.logger.warn(`Envelope ${envelope.id} missing documentMeta`);
    return;
  }

  // Never dispatch reminders (email or webhook) when the envelope owner is disabled.
  if (envelope.user.disabled) {
    io.logger.info(`Envelope ${envelope.id} skipping reminder: owner account disabled`);
    return;
  }

  const dispatchEmail = shouldDispatchViaEmail(envelope.distributionChannels);
  const dispatchWebhook = shouldDispatchViaWebhook(envelope.distributionChannels);
  let webhookDelivered = false;

  if (dispatchWebhook) {
    try {
      const delivery = await dispatchMultiChannelDelivery({
        envelope: {
          id: envelope.id,
          externalId: envelope.externalId,
          title: envelope.title,
          metadata: envelope.metadata,
        },
        teamId: envelope.teamId,
        recipient,
        deliveryKind: 'REMINDER',
        locale: envelope.documentMeta.language ?? 'en',
      });
      webhookDelivered = delivery.delivered > 0;
    } catch (error) {
      io.logger.warn(
        `Envelope ${envelope.id} webhook reminder dispatch failed: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  const finishWithoutEmail = async () => {
    if (webhookDelivered) {
      await triggerWebhook({
        event: WebhookTriggerEvents.DOCUMENT_REMINDER_SENT,
        data: ZWebhookDocumentSchema.parse(mapEnvelopeToWebhookDocumentPayload(envelope)),
        teamId: envelope.teamId,
      });
    }

    // Keep advancing the reminder cadence after a transient webhook failure so
    // subsequent scheduled reminders are not permanently abandoned.
    if (dispatchWebhook && recipient.sentAt) {
      await updateRecipientNextReminder({
        recipientId: recipient.id,
        recipientToken: recipient.token,
        envelopeId: envelope.id,
        sentAt: recipient.sentAt,
        lastReminderSentAt: now,
        reminderCount: recipient.reminderCount,
      });
    }
  };

  if (!dispatchEmail) {
    await finishWithoutEmail();
    return;
  }

  // Skip if distribution method is NONE (manual link sharing, no emails).
  if (envelope.documentMeta.distributionMethod === DocumentDistributionMethod.NONE) {
    io.logger.info(`Envelope ${envelope.id} uses manual distribution, skipping email reminder`);
    await finishWithoutEmail();
    return;
  }

  if (!extractDerivedDocumentEmailSettings(envelope.documentMeta).recipientSigningRequest) {
    io.logger.info(`Envelope ${envelope.id} has email signing requests disabled, skipping`);
    await finishWithoutEmail();
    return;
  }

  if (!isRecipientEmailValidForSending(recipient)) {
    io.logger.info(`Recipient ${recipient.id} has no valid email address, skipping email reminder`);
    await finishWithoutEmail();
    return;
  }

  const {
    branding,
    emailLanguage,
    organisationType,
    senderEmail,
    replyToEmail,
    organisationId,
    claims,
    emailsDisabled,
    emailTransport,
  } = await getEmailContext({
    emailType: 'RECIPIENT',
    source: {
      type: 'team',
      teamId: envelope.teamId,
    },
    meta: envelope.documentMeta,
  });

  if (emailsDisabled) {
    io.logger.info(`Envelope ${envelope.id} skipping email reminder: organisation emails disabled`);
    await finishWithoutEmail();
    return;
  }

  const i18n = await getI18nInstance(emailLanguage);

  const recipientActionVerb = i18n._(RECIPIENT_ROLES_DESCRIPTION[recipient.role].actionVerb).toLowerCase();

  let emailSubject = i18n._(msg`Reminder: Please ${recipientActionVerb} the document "${envelope.title}"`);

  if (organisationType === OrganisationType.ORGANISATION) {
    emailSubject = i18n._(msg`Reminder: ${envelope.team.name} invited you to ${recipientActionVerb} a document`);
  }

  const customEmailTemplate = {
    'signer.name': recipient.name,
    'signer.email': recipient.email,
    'document.name': envelope.title,
  };

  if (envelope.documentMeta.subject) {
    emailSubject = renderCustomEmailTemplate(
      i18n._(msg`Reminder: ${envelope.documentMeta.subject}`),
      customEmailTemplate,
    );
  }

  const emailMessage = envelope.documentMeta.message
    ? renderCustomEmailTemplate(envelope.documentMeta.message, customEmailTemplate)
    : undefined;

  const assetBaseUrl = NEXT_PUBLIC_WEBAPP_URL() || 'http://localhost:3000';
  const signDocumentLink = `${NEXT_PUBLIC_WEBAPP_URL()}/sign/${recipient.token}`;
  const reportUrl = `${NEXT_PUBLIC_WEBAPP_URL()}/report/${recipient.token}`;

  // Meter reminder emails against the organisation email quota/stats. Reminders
  // are unsolicited (the recipient didn't opt in to them) and can recur, so they
  // must be bounded by the same org limits as other outbound emails.
  const isRateLimited = await assertOrganisationRatesAndLimits({
    organisationId,
    organisationClaim: claims,
    type: 'email',
    count: 1,
  })
    .then(() => false)
    .catch((_err) => {
      io.logger.warn({
        msg: 'Signing reminder dropped: org email limit exceeded',
        organisationId,
        recipientId: recipient.id,
        envelopeId: envelope.id,
      });

      return true;
    });

  if (!isRateLimited) {
    io.logger.info(
      `Sending signing reminder for envelope ${envelope.id} to recipient ${recipient.id} (${recipient.email})`,
    );

    const showNewAccountWarning =
      recipient.email !== envelope.user.email &&
      shouldShowNewAccountWarning({
        userCreatedAt: envelope.user.createdAt,
        organisationClaim: claims,
      });

    const template = createElement(DocumentReminderEmailTemplate, {
      recipientName: recipient.name,
      documentName: envelope.title,
      assetBaseUrl,
      signDocumentLink,
      customBody: emailMessage,
      role: recipient.role,
      reportUrl,
      newAccountWarningSenderEmail: showNewAccountWarning ? envelope.user.email : undefined,
    });

    const [html, text] = await Promise.all([
      renderEmailWithI18N(template, { lang: emailLanguage, branding }),
      renderEmailWithI18N(template, {
        lang: emailLanguage,
        branding,
        plainText: true,
      }),
    ]);

    let emailSent = false;

    try {
      await emailTransport.sendMail({
        to: {
          name: recipient.name,
          address: recipient.email,
        },
        from: senderEmail,
        replyTo: replyToEmail,
        subject: emailSubject,
        html,
        text,
        headers: buildEnvelopeEmailHeaders({
          userId: envelope.userId,
          envelopeId: envelope.id,
          teamId: envelope.teamId,
        }),
      });
      emailSent = true;
    } catch (mailError) {
      if (!webhookDelivered) {
        throw mailError;
      }

      io.logger.warn(
        `Envelope ${envelope.id} email reminder failed after webhook delivery succeeded: ${
          mailError instanceof Error ? mailError.message : String(mailError)
        }`,
      );
    }

    if (emailSent) {
      await prisma.documentAuditLog.create({
        data: createDocumentAuditLogData({
          type: DOCUMENT_AUDIT_LOG_TYPE.EMAIL_SENT,
          envelopeId: envelope.id,
          data: {
            recipientEmail: recipient.email,
            recipientName: recipient.name,
            recipientId: recipient.id,
            recipientRole: recipient.role,
            emailType: DOCUMENT_EMAIL_TYPE.REMINDER,
            isResending: false,
          },
        }),
      });
    }

    if (emailSent || webhookDelivered) {
      await triggerWebhook({
        event: WebhookTriggerEvents.DOCUMENT_REMINDER_SENT,
        data: ZWebhookDocumentSchema.parse(mapEnvelopeToWebhookDocumentPayload(envelope)),
        teamId: envelope.teamId,
      });
    }
  } else if (webhookDelivered) {
    await triggerWebhook({
      event: WebhookTriggerEvents.DOCUMENT_REMINDER_SENT,
      data: ZWebhookDocumentSchema.parse(mapEnvelopeToWebhookDocumentPayload(envelope)),
      teamId: envelope.teamId,
    });
  }

  // reminderCount was incremented in the atomic claim above, so the value read
  // here includes the reminder we just sent and gates the next one.
  if (recipient.sentAt) {
    await updateRecipientNextReminder({
      recipientId: recipient.id,
      recipientToken: recipient.token,
      envelopeId: envelope.id,
      sentAt: recipient.sentAt,
      lastReminderSentAt: now,
      reminderCount: recipient.reminderCount,
    });
  }
};
