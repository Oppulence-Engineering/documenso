import { createHmac, hkdfSync } from 'node:crypto';
import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { verifyTwoFactorAuthenticationToken } from '@documenso/lib/server-only/2fa/verify-2fa-token';
import {
  assertStepUpAuthCounselCleared,
  issueStepUpAssertionReceipt,
  STEP_UP_MAX_AGE_SECONDS,
} from '@documenso/lib/server-only/auth/step-up-assertion';
import { assertRecipientTokenAccess } from '@documenso/lib/server-only/document/assert-recipient-token-access';
import { isRecipientAuthorized } from '@documenso/lib/server-only/document/is-recipient-authorized';
import { assertEnvelopeNotExpired } from '@documenso/lib/server-only/envelope/scheduling-policy';
import { recordRecipientAttestation } from '@documenso/lib/server-only/organisation/recipient-attestations';
import { assertRateLimit } from '@documenso/lib/server-only/rate-limit/rate-limit-middleware';
import { issueStepUpReceiptRateLimit } from '@documenso/lib/server-only/rate-limit/rate-limits';
import { assertSenderNotDisabled } from '@documenso/lib/server-only/user/assert-user-not-disabled';
import { DocumentAuth } from '@documenso/lib/types/document-auth';
import { createDocumentAuthOptions } from '@documenso/lib/utils/document-auth';
import { env } from '@documenso/lib/utils/env';
import { assertRecipientNotExpired } from '@documenso/lib/utils/recipients';
import { prisma } from '@documenso/prisma';
import { DocumentStatus, EnvelopeType, Prisma, RecipientAttestationType, SigningStatus } from '@prisma/client';

import { authenticatedProcedure } from '../trpc';
import { ZIssueStepUpReceiptRequestSchema, ZIssueStepUpReceiptResponseSchema } from './issue-step-up-receipt.types';

export const issueStepUpReceiptRoute = authenticatedProcedure
  .meta({
    allowEmbedSession: true,
    openapi: {
      method: 'POST',
      path: '/envelope/recipient/step-up',
      summary: 'Issue a fresh <=5m OIDC/MFA/Passkey step-up assertion receipt',
      description:
        'Validates TOTP or WebAuthn Passkey proof and returns a short-lived signed step-up assertion receipt.',
      tags: ['Envelope'],
    },
  })
  .input(ZIssueStepUpReceiptRequestSchema)
  .output(ZIssueStepUpReceiptResponseSchema)
  .mutation(async ({ input, ctx }) => {
    assertStepUpAuthCounselCleared();

    assertRateLimit(
      await issueStepUpReceiptRateLimit.check({
        ip: ctx.metadata.requestMetadata.ipAddress ?? 'unknown',
        identifier: String(ctx.user.id),
      }),
    );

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
        expiresAt: true,
        envelope: {
          select: {
            id: true,
            userId: true,
            status: true,
            expiresAt: true,
            team: {
              select: {
                organisationId: true,
              },
            },
          },
        },
      },
    });

    if (!recipient) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Active signing recipient not found for token',
        statusCode: 404,
      });
    }

    await assertSenderNotDisabled({ userId: recipient.envelope.userId });
    assertEnvelopeNotExpired(recipient.envelope);
    assertRecipientNotExpired(recipient);

    if (ctx.user.email.toLowerCase() !== recipient.email.toLowerCase()) {
      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'Authenticated user does not match signing recipient',
        statusCode: 403,
      });
    }

    if (input.method === 'MFA_TOTP') {
      if (!input.totpCode) {
        throw new AppError(AppErrorCode.INVALID_BODY, {
          message: 'totpCode is required for MFA_TOTP step-up verification',
          statusCode: 400,
        });
      }

      const userRecord = await prisma.user.findUnique({
        where: {
          id: ctx.user.id,
        },
      });

      if (!userRecord || !userRecord.twoFactorEnabled || !userRecord.twoFactorSecret) {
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

      // Single-use TOTP consumption prevents minting multiple step-up receipts within the 90s TOTP window.
      const replaySecret =
        env('NEXT_PRIVATE_ENCRYPTION_SECONDARY_KEY')?.trim() ||
        env('NEXT_PRIVATE_ENCRYPTION_KEY')?.trim() ||
        env('NEXTAUTH_SECRET')?.trim() ||
        (process.env.NODE_ENV === 'test' ? 'test-stepup-totp-replay-key-only' : '');

      if (!replaySecret) {
        throw new AppError(AppErrorCode.UNKNOWN_ERROR, {
          message: 'Server encryption secret is not configured for step-up replay protection',
          statusCode: 500,
        });
      }

      const replayKey = Buffer.from(
        hkdfSync(
          'sha256',
          Buffer.from(replaySecret, 'utf8'),
          'documenso-stepup-totp-salt-v1',
          'documenso:stepup-totp-replay:v1',
          32,
        ),
      );
      const totpReplayDigest = createHmac('sha256', replayKey)
        .update(`stepup-totp-v1:${userRecord.id}:${input.totpCode.trim()}`, 'utf8')
        .digest('hex');

      try {
        await prisma.consumedRecipientOtp.create({
          data: {
            digest: totpReplayDigest,
            expiresAt: new Date(Date.now() + 90_000),
          },
        });
      } catch (error) {
        if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002') {
          throw new AppError(AppErrorCode.UNAUTHORIZED, {
            message: 'Two-factor authentication code has already been used',
            statusCode: 401,
          });
        }

        throw error;
      }
    } else {
      if (!input.tokenReference || !input.authenticationResponse) {
        throw new AppError(AppErrorCode.INVALID_BODY, {
          message: 'tokenReference and authenticationResponse are required for WEBAUTHN_PASSKEY step-up verification',
          statusCode: 400,
        });
      }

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

    await recordRecipientAttestation({
      organisationId: recipient.envelope.team.organisationId,
      envelopeId: recipient.envelopeId,
      recipientEmail: recipient.email,
      attestationType: RecipientAttestationType.STEP_UP_AUTH,
      provider: input.method,
      expiresAt: new Date(Date.now() + STEP_UP_MAX_AGE_SECONDS * 1000),
    });

    return {
      method: input.method,
      assertion,
      expiresInSeconds: STEP_UP_MAX_AGE_SECONDS,
    };
  });
