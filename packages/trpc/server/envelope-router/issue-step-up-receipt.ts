import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { verifyTwoFactorAuthenticationToken } from '@documenso/lib/server-only/2fa/verify-2fa-token';
import {
  assertStepUpAuthCounselCleared,
  issueStepUpAssertionReceipt,
  STEP_UP_MAX_AGE_SECONDS,
} from '@documenso/lib/server-only/auth/step-up-assertion';
import { assertRecipientTokenAccess } from '@documenso/lib/server-only/document/assert-recipient-token-access';
import { isRecipientAuthorized } from '@documenso/lib/server-only/document/is-recipient-authorized';
import { DocumentAuth } from '@documenso/lib/types/document-auth';
import { createDocumentAuthOptions } from '@documenso/lib/utils/document-auth';
import { prisma } from '@documenso/prisma';
import { DocumentStatus, EnvelopeType, SigningStatus } from '@prisma/client';

import { authenticatedProcedure } from '../trpc';
import { ZIssueStepUpReceiptRequestSchema, ZIssueStepUpReceiptResponseSchema } from './issue-step-up-receipt.types';

export const issueStepUpReceiptRoute = authenticatedProcedure
  .meta({ allowEmbedSession: true })
  .input(ZIssueStepUpReceiptRequestSchema)
  .output(ZIssueStepUpReceiptResponseSchema)
  .mutation(async ({ input, ctx }) => {
    assertStepUpAuthCounselCleared();

    const { token } = input;

    await assertRecipientTokenAccess({
      token,
      cookieHeader: ctx.req.headers.get('cookie'),
      userId: ctx.user.id,
      getHeader: (headerName) => ctx.req.headers.get(headerName),
      socketRemoteAddress: ctx.metadata.requestMetadata.socketRemoteAddress,
    });

    const recipient = await prisma.recipient.findFirst({
      where: {
        token,
        signingStatus: SigningStatus.NOT_SIGNED,
        envelope: {
          type: EnvelopeType.DOCUMENT,
          status: DocumentStatus.PENDING,
          deletedAt: null,
          shreddedAt: null,
        },
      },
      select: {
        id: true,
        email: true,
        envelopeId: true,
        authOptions: true,
      },
    });

    if (!recipient) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Active signing recipient not found for token',
        statusCode: 404,
      });
    }

    if (ctx.user.email.toLowerCase() !== recipient.email.toLowerCase()) {
      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'Authenticated user does not match signing recipient',
        statusCode: 403,
      });
    }

    if (input.method === 'MFA_TOTP') {
      const userRecord = await prisma.user.findUnique({
        where: {
          id: ctx.user.id,
        },
      });

      if (!userRecord || !userRecord.twoFactorEnabled) {
        throw new AppError(AppErrorCode.UNAUTHORIZED, {
          message: 'Two-factor authentication is not enabled for this account',
          statusCode: 401,
        });
      }

      const isValidTotp = await verifyTwoFactorAuthenticationToken({
        user: userRecord,
        totpCode: input.totpCode,
        window: 1,
      });

      if (!isValidTotp) {
        throw new AppError(AppErrorCode.UNAUTHORIZED, {
          message: 'Invalid two-factor authentication code',
          statusCode: 401,
        });
      }
    } else {
      const isPasskeyValid = await isRecipientAuthorized({
        type: 'ACTION',
        documentAuthOptions: createDocumentAuthOptions({
          globalAccessAuth: [],
          globalActionAuth: [DocumentAuth.PASSKEY],
        }),
        recipient: {
          id: recipient.id,
          email: recipient.email,
          envelopeId: recipient.envelopeId,
          authOptions: null,
        },
        userId: ctx.user.id,
        authOptions: {
          type: DocumentAuth.PASSKEY,
          tokenReference: input.tokenReference,
          authenticationResponse: input.authenticationResponse,
        },
      });

      if (!isPasskeyValid) {
        throw new AppError(AppErrorCode.UNAUTHORIZED, {
          message: 'Invalid passkey step-up authentication response',
          statusCode: 401,
        });
      }
    }

    const assertion = await issueStepUpAssertionReceipt({
      email: recipient.email,
      envelopeId: recipient.envelopeId,
      recipientId: recipient.id,
      method: input.method,
    });

    return {
      method: input.method,
      assertion,
      expiresInSeconds: STEP_UP_MAX_AGE_SECONDS,
    };
  });
