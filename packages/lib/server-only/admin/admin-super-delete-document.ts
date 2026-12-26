import DocumentCancelTemplate from '@documenso/email/templates/document-cancel';
import { prisma } from '@documenso/prisma';
import { msg } from '@lingui/core/macro';
import { DocumentStatus, SendStatus } from '@prisma/client';
import { createElement } from 'react';

import { getI18nInstance } from '../../client-only/providers/i18n-server';
import { NEXT_PUBLIC_WEBAPP_URL } from '../../constants/app';
import { AppError, AppErrorCode } from '../../errors/app-error';
import { DOCUMENT_AUDIT_LOG_TYPE } from '../../types/document-audit-logs';
import { extractDerivedDocumentEmailSettings } from '../../types/document-email';
import type { RequestMetadata } from '../../universal/extract-request-metadata';
import { createDocumentAuditLogData } from '../../utils/document-audit-logs';
import { isRecipientEmailValidForSending } from '../../utils/recipients';
import { renderEmailWithI18N } from '../../utils/render-email-with-i18n';
import { getEmailContext } from '../email/get-email-context';
import { assertEnvelopeNotUnderLegalHold } from '../envelope/legal-hold';
import { lockEnvelope } from '../envelope/lock-envelope';

export type AdminSuperDeleteDocumentOptions = {
  envelopeId: string;
  requestMetadata?: RequestMetadata;
};

export const adminSuperDeleteDocument = async ({ envelopeId, requestMetadata }: AdminSuperDeleteDocumentOptions) => {
  const envelope = await prisma.envelope.findUnique({
    where: {
      id: envelopeId,
    },
    include: {
      recipients: true,
      documentMeta: true,
      user: {
        select: {
          id: true,
          email: true,
          name: true,
        },
      },
    },
  });

  if (!envelope) {
    throw new AppError(AppErrorCode.NOT_FOUND, {
      message: 'Document not found',
    });
  }

  await assertEnvelopeNotUnderLegalHold({
    envelope: {
      id: envelope.id,
      legalHold: envelope.legalHold,
      legalHoldReason: envelope.legalHoldReason,
    },
    attemptedAction: 'ADMIN_DELETE',
    actorUser: envelope.user,
    requestMetadata,
  });

  const { status, user } = envelope;

  const isDocumentDeletedEmailEnabled = extractDerivedDocumentEmailSettings(envelope.documentMeta).documentDeleted;

  const recipientsToNotify = envelope.recipients.filter((recipient) => isRecipientEmailValidForSending(recipient));

  const deleteOutcome = await prisma.$transaction(async (tx) => {
    const locked = await lockEnvelope(tx, envelopeId);

    if (locked.legalHold) {
      return {
        legalHoldBlocked: true as const,
        legalHoldReason: locked.legalHoldReason,
      };
    }

    await tx.documentAuditLog.create({
      data: createDocumentAuditLogData({
        envelopeId,
        type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_DELETED,
        user,
        requestMetadata,
        data: {
          type: 'HARD',
        },
      }),
    });

    const deleted = await tx.envelope.delete({
      where: {
        id: envelopeId,
      },
    });

    return {
      legalHoldBlocked: false as const,
      envelope: deleted,
    };
  });

  if (deleteOutcome.legalHoldBlocked) {
    await assertEnvelopeNotUnderLegalHold({
      envelope: {
        id: envelope.id,
        legalHold: true,
        legalHoldReason: deleteOutcome.legalHoldReason,
      },
      attemptedAction: 'ADMIN_DELETE',
      actorUser: envelope.user,
      requestMetadata,
    });

    throw new AppError(AppErrorCode.ENVELOPE_LEGAL_HOLD_ACTIVE, {
      message: 'Envelope is under legal hold and cannot be deleted, cancelled, or shredded',
      statusCode: 409,
    });
  }

  // Only send cancellation emails AFTER hard-delete commits so blocked legal-hold attempts never notify signers.
  if (status === DocumentStatus.PENDING && recipientsToNotify.length > 0 && isDocumentDeletedEmailEnabled) {
    const { branding, settings, senderEmail, replyToEmail, emailTransport } = await getEmailContext({
      emailType: 'RECIPIENT',
      source: {
        type: 'team',
        teamId: envelope.teamId,
      },
      meta: envelope.documentMeta,
    });

    await Promise.all(
      recipientsToNotify.map(async (recipient) => {
        if (recipient.sendStatus !== SendStatus.SENT) {
          return;
        }

        const assetBaseUrl = NEXT_PUBLIC_WEBAPP_URL() || 'http://localhost:3000';
        const template = createElement(DocumentCancelTemplate, {
          documentName: envelope.title,
          inviterName: user.name || undefined,
          inviterEmail: user.email,
          assetBaseUrl,
        });

        const lang = envelope.documentMeta?.language ?? settings.documentLanguage;

        const [html, text] = await Promise.all([
          renderEmailWithI18N(template, { lang, branding }),
          renderEmailWithI18N(template, {
            lang,
            branding,
            plainText: true,
          }),
        ]);

        const i18n = await getI18nInstance(lang);

        await emailTransport.sendMail({
          to: {
            address: recipient.email,
            name: recipient.name,
          },
          from: senderEmail,
          replyTo: replyToEmail,
          subject: i18n._(msg`Document Cancelled`),
          html,
          text,
        });
      }),
    );
  }

  return deleteOutcome.envelope;
};
