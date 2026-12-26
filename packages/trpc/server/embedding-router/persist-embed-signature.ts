import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { assertRecipientTokenAccess } from '@documenso/lib/server-only/document/assert-recipient-token-access';
import { getEmbedSignatureSettingsByTeamId } from '@documenso/lib/server-only/embedding/get-embed-signature-settings';
import { upsertEmbedSignature } from '@documenso/lib/server-only/embedding/upsert-embed-signature';
import { isEnvelopeExpired } from '@documenso/lib/server-only/envelope/scheduling-policy';
import { assertRateLimit } from '@documenso/lib/server-only/rate-limit/rate-limit-middleware';
import { persistEmbedSignatureRateLimit } from '@documenso/lib/server-only/rate-limit/rate-limits';
import { assertSenderNotDisabled } from '@documenso/lib/server-only/user/assert-user-not-disabled';
import { isRecipientExpired } from '@documenso/lib/utils/recipients';
import { prisma } from '@documenso/prisma';
import { DocumentStatus, EnvelopeType, SigningStatus } from '@prisma/client';

import { maybeAuthenticatedProcedure } from '../trpc';
import {
  ZPersistEmbedSignatureRequestSchema,
  ZPersistEmbedSignatureResponseSchema,
} from './persist-embed-signature.types';

export const persistEmbedSignatureRoute = maybeAuthenticatedProcedure
  .meta({ allowEmbedSession: true })
  .input(ZPersistEmbedSignatureRequestSchema)
  .output(ZPersistEmbedSignatureResponseSchema)
  .mutation(async ({ input, ctx }) => {
    const { metadata } = ctx;
    const { token, clientUserId, signature } = input;

    await assertRecipientTokenAccess({
      token,
      cookieHeader: ctx.req.headers.get('cookie'),
      userId: ctx.user?.id,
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
        expiresAt: true,
        envelope: {
          select: {
            userId: true,
            teamId: true,
            expiresAt: true,
          },
        },
      },
    });

    if (!recipient || isEnvelopeExpired(recipient.envelope) || isRecipientExpired(recipient)) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Recipient not found',
      });
    }

    await assertSenderNotDisabled({ userId: recipient.envelope.userId });

    const { organisationId, isEnabled } = await getEmbedSignatureSettingsByTeamId({
      teamId: recipient.envelope.teamId,
    });

    if (!isEnabled) {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'Persisted embed signatures are not enabled for this organisation',
      });
    }

    // Per recipient rather than per organisation so one token holder can't
    // exhaust a budget shared with other signers.
    const rateLimitResult = await persistEmbedSignatureRateLimit.check({
      ip: metadata.requestMetadata.ipAddress ?? 'unknown',
      identifier: `recipient:${recipient.id}`,
    });

    assertRateLimit(rateLimitResult);

    await upsertEmbedSignature({
      organisationId,
      recipientId: recipient.id,
      email: recipient.email,
      clientUserId,
      signature,
    });

    return {
      success: true,
    };
  });
