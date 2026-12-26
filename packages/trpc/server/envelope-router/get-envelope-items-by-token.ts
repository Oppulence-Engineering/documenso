import { assertNotEmbedSession } from '@documenso/auth/server/lib/session/embed-session-restrictions';
import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { assertRecipientTokenAccess } from '@documenso/lib/server-only/document/assert-recipient-token-access';
import { getEnvelopeWhereInput } from '@documenso/lib/server-only/envelope/get-envelope-by-id';
import { isEnvelopeExpired } from '@documenso/lib/server-only/envelope/scheduling-policy';
import { getOrganisationTemplateWhereInput } from '@documenso/lib/server-only/template/get-organisation-template-by-id';
import { assertSenderNotDisabled } from '@documenso/lib/server-only/user/assert-user-not-disabled';
import { isRecipientExpired } from '@documenso/lib/utils/recipients';
import { prisma } from '@documenso/prisma';
import { DocumentStatus, EnvelopeType, SigningStatus } from '@prisma/client';

import { maybeAuthenticatedProcedure } from '../trpc';
import {
  ZGetEnvelopeItemsByTokenRequestSchema,
  ZGetEnvelopeItemsByTokenResponseSchema,
} from './get-envelope-items-by-token.types';

// Not intended for V2 API usage.
// NOTE: THIS IS A PUBLIC PROCEDURE
export const getEnvelopeItemsByTokenRoute = maybeAuthenticatedProcedure
  .meta({ allowEmbedSession: true })
  .input(ZGetEnvelopeItemsByTokenRequestSchema)
  .output(ZGetEnvelopeItemsByTokenResponseSchema)
  .query(async ({ input, ctx }) => {
    const { teamId, user } = ctx;

    const { envelopeId, access } = input;

    ctx.logger.info({
      input: {
        envelopeId,
        access,
      },
    });

    if (access.type === 'user') {
      assertNotEmbedSession(ctx.session);

      if (!user || !teamId) {
        throw new AppError(AppErrorCode.UNAUTHORIZED, {
          message: 'User not found',
        });
      }

      const { envelopeItems: data } = await handleGetEnvelopeItemsByUser({
        envelopeId,
        userId: user.id,
        teamId,
      });

      return {
        data,
      };
    }

    await assertRecipientTokenAccess({
      token: access.token,
      cookieHeader: ctx.req.headers.get('cookie'),
      userId: user?.id,
      getHeader: (headerName) => ctx.req.headers.get(headerName),
      socketRemoteAddress: ctx.metadata.requestMetadata.socketRemoteAddress,
    });

    const { envelopeItems: data } = await handleGetEnvelopeItemsByToken({
      envelopeId,
      token: access.token,
    });

    return {
      data,
    };
  });

const handleGetEnvelopeItemsByToken = async ({ envelopeId, token }: { envelopeId: string; token: string }) => {
  const envelope = await prisma.envelope.findFirst({
    where: {
      id: envelopeId,
      type: EnvelopeType.DOCUMENT, // You cannot get template envelope items by token.
      status: {
        not: DocumentStatus.DRAFT,
      },
      deletedAt: null,
      shreddedAt: null,
      recipients: {
        some: {
          token,
        },
      },
    },
    include: {
      envelopeItems: {
        include: {
          documentData: true,
        },
      },
      recipients: {
        where: {
          token,
        },
        select: {
          signingStatus: true,
          expiresAt: true,
        },
        take: 1,
      },
    },
  });

  if (!envelope) {
    throw new AppError(AppErrorCode.NOT_FOUND, {
      message: 'Envelope could not be found',
    });
  }

  await assertSenderNotDisabled({ userId: envelope.userId });

  const recipient = envelope.recipients[0];
  const isActioned =
    envelope.status === DocumentStatus.COMPLETED ||
    recipient?.signingStatus === SigningStatus.SIGNED ||
    recipient?.signingStatus === SigningStatus.REJECTED;

  if (!isActioned && (isEnvelopeExpired(envelope) || (recipient && isRecipientExpired(recipient)))) {
    throw new AppError(AppErrorCode.RECIPIENT_EXPIRED, {
      message: 'Envelope has expired',
      statusCode: 410,
    });
  }

  const shouldRedactRawPdfData =
    envelope.status !== DocumentStatus.COMPLETED &&
    envelope.watermarkConfigJson !== null &&
    envelope.watermarkConfigJson !== undefined;

  return {
    envelopeItems: shouldRedactRawPdfData
      ? envelope.envelopeItems.map((item) => ({
          ...item,
          documentData: {
            ...item.documentData,
            data: '',
            initialData: '',
          },
        }))
      : envelope.envelopeItems,
  };
};

const handleGetEnvelopeItemsByUser = async ({
  envelopeId,
  userId,
  teamId,
}: {
  envelopeId: string;
  userId: number;
  teamId: number;
}) => {
  const { envelopeWhereInput, team: callerTeam } = await getEnvelopeWhereInput({
    id: {
      type: 'envelopeId',
      id: envelopeId,
    },
    type: null,
    userId,
    teamId,
  });

  // Try the standard team-scoped access path first (owner / current team / team email).
  let envelope = await prisma.envelope.findUnique({
    where: envelopeWhereInput,
    include: {
      envelopeItems: {
        include: {
          documentData: true,
        },
      },
    },
  });

  // Fallback: if the envelope is an ORGANISATION template owned by a sibling team
  // in the caller's organisation, allow read access to the items metadata.
  // Mirrors the access logic used by `createDocumentFromTemplate` and the
  // file-download endpoint's `checkEnvelopeFileAccess` so this route stays in
  // sync with where actual file access is granted.
  if (!envelope) {
    envelope = await prisma.envelope.findFirst({
      where: getOrganisationTemplateWhereInput({
        id: { type: 'envelopeId', id: envelopeId },
        organisationId: callerTeam.organisationId,
        teamRole: callerTeam.currentTeamRole,
      }),
      include: {
        envelopeItems: {
          include: {
            documentData: true,
          },
        },
      },
    });
  }

  if (!envelope) {
    throw new AppError(AppErrorCode.NOT_FOUND, {
      message: 'Envelope could not be found',
    });
  }

  return {
    envelopeItems: envelope.envelopeItems,
  };
};
