import { prisma } from '@documenso/prisma';
import type { Envelope, Recipient } from '@prisma/client';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { DOCUMENT_AUDIT_LOG_TYPE } from '../../types/document-audit-logs';
import type { TRecipientAccessAuth } from '../../types/document-auth';
import { DocumentAuth } from '../../types/document-auth';
import type { RequestMetadata } from '../../universal/extract-request-metadata';
import { createDocumentAuditLogData } from '../../utils/document-audit-logs';
import { extractDocumentAuthMethods } from '../../utils/document-auth';
import { assertRateLimit } from '../rate-limit/rate-limit-middleware';
import { verifyAccess2FACodeRateLimit } from '../rate-limit/rate-limits';
import { maskSmsDestination } from '../sms-otp/sms-otp';
import { isRecipientAuthorized } from './is-recipient-authorized';

export type AssertRecipientAccess2FAOptions = {
  envelope: Pick<Envelope, 'id' | 'teamId' | 'authOptions'>;
  recipient: Pick<Recipient, 'id' | 'name' | 'email' | 'authOptions' | 'envelopeId' | 'token'>;
  accessAuthOptions?: TRecipientAccessAuth;
  userId?: number;
  requestMetadata?: RequestMetadata;
  /**
   * When true, the caller already passed the pre-view OTP challenge via a signed
   * HttpOnly cookie bound to `(envelope.id, recipient.id)`.
   */
  hasVerifiedAccess2FASession?: boolean;
};

/**
 * Throws unless the recipient passes the 2FA that their access auth requires before they view or complete the document.
 * Each code counts against a per-recipient attempt limit, so a wrong guess cannot be repeated without bound.
 * Writes a validated or failed audit log including ipAddress and userAgent for each checked code.
 */
export const assertRecipientAccess2FA = async ({
  envelope,
  recipient,
  accessAuthOptions,
  userId,
  requestMetadata,
  hasVerifiedAccess2FASession = false,
}: AssertRecipientAccess2FAOptions) => {
  const { derivedRecipientAccessAuth } = extractDocumentAuthMethods({
    documentAuth: envelope.authOptions,
    recipientAuth: recipient.authOptions,
  });

  if (
    !derivedRecipientAccessAuth.includes(DocumentAuth.TWO_FACTOR_AUTH) &&
    !derivedRecipientAccessAuth.includes(DocumentAuth.EXTERNAL_TWO_FACTOR_AUTH)
  ) {
    return;
  }

  if (hasVerifiedAccess2FASession && !accessAuthOptions) {
    return;
  }

  if (!accessAuthOptions) {
    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'Access authentication required',
    });
  }

  if (!recipient.email.trim()) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, {
      message: `Recipient ${recipient.id} requires an email because they have auth requirements.`,
    });
  }

  assertRateLimit(
    await verifyAccess2FACodeRateLimit.check({
      ip: requestMetadata?.ipAddress ?? 'unknown',
      identifier: String(recipient.id),
    }),
  );

  const isValid = await isRecipientAuthorized({
    type: 'ACCESS_2FA',
    documentAuthOptions: envelope.authOptions,
    recipient,
    teamId: envelope.teamId,
    userId, // Can be undefined for non-account recipients
    authOptions: accessAuthOptions,
  });

  const auditLogData = {
    recipientId: recipient.id,
    recipientName: recipient.name,
    recipientEmail: recipient.email,
    method: getAccessAuth2FAMethod(accessAuthOptions),
  };

  if (!isValid) {
    await prisma.documentAuditLog.create({
      data: createDocumentAuditLogData({
        type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_ACCESS_AUTH_2FA_FAILED,
        envelopeId: envelope.id,
        user: {
          email: recipient.email,
          name: recipient.name,
        },
        requestMetadata,
        data: auditLogData,
      }),
    });

    throw new AppError(AppErrorCode.TWO_FACTOR_AUTH_FAILED, {
      message: 'Invalid 2FA authentication',
    });
  }

  const isSmsMethod =
    (accessAuthOptions.type === DocumentAuth.TWO_FACTOR_AUTH ||
      accessAuthOptions.type === DocumentAuth.EXTERNAL_TWO_FACTOR_AUTH) &&
    accessAuthOptions.method === 'sms';

  if (isSmsMethod) {
    await prisma.documentAuditLog.create({
      data: createDocumentAuditLogData({
        type: DOCUMENT_AUDIT_LOG_TYPE.SMS_OTP_VERIFIED,
        envelopeId: envelope.id,
        user: {
          email: recipient.email,
          name: recipient.name,
        },
        requestMetadata,
        data: {
          recipientId: recipient.id,
          recipientName: recipient.name,
          recipientEmail: recipient.email,
          channel: 'sms',
          destinationMasked: maskSmsDestination(`ref:recipient_${recipient.id}`),
        },
      }),
    });

    return;
  }

  await prisma.documentAuditLog.create({
    data: createDocumentAuditLogData({
      type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_ACCESS_AUTH_2FA_VALIDATED,
      envelopeId: envelope.id,
      user: {
        email: recipient.email,
        name: recipient.name,
      },
      requestMetadata,
      data: auditLogData,
    }),
  });
};

const getAccessAuth2FAMethod = (accessAuthOptions: TRecipientAccessAuth) => {
  if (accessAuthOptions.type === DocumentAuth.EXTERNAL_TWO_FACTOR_AUTH) {
    return 'external' as const;
  }

  if (accessAuthOptions.type !== DocumentAuth.TWO_FACTOR_AUTH) {
    return undefined;
  }

  if (accessAuthOptions.method === 'authenticator') {
    return 'authenticator' as const;
  }

  if (accessAuthOptions.method === 'sms') {
    return 'external' as const;
  }

  return 'email' as const;
};
