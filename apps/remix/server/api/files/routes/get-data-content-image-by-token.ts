import { AppError } from '@documenso/lib/errors/app-error';
import { isEnvelopeExpired } from '@documenso/lib/server-only/envelope/scheduling-policy';
import { assertSenderNotDisabled } from '@documenso/lib/server-only/user/assert-user-not-disabled';
import { isRecipientExpired } from '@documenso/lib/utils/recipients';
import { prisma } from '@documenso/prisma';
import { sValidator } from '@hono/standard-validator';
import { DocumentStatus, EnvelopeType, type Prisma, SigningStatus } from '@prisma/client';
import { Hono } from 'hono';
import { z } from 'zod';

import type { HonoEnv } from '../../../router';
import { assertTokenFileAccess } from '../assert-token-file-access';
import { handleDataContentImageRequest } from './get-data-content-image';

const route = new Hono<HonoEnv>();

const ZGetDataContentImageByTokenParamsSchema = z.object({
  token: z.string().min(1),
  envelopeId: z.string().min(1),
  dataContentId: z.string().min(1),
});

route.get(
  '/token/:token/envelope/:envelopeId/dataContent/:dataContentId/image',
  sValidator('param', ZGetDataContentImageByTokenParamsSchema),
  async (c) => {
    const { token, envelopeId, dataContentId } = c.req.valid('param');

    if (!token) {
      return c.json({ error: 'Not found' }, 404);
    }

    const accessCheck = await assertTokenFileAccess(c, token);

    if (!accessCheck.allowed) {
      return accessCheck.response;
    }

    let envelopeWhereQuery: Prisma.EnvelopeWhereInput = {
      id: envelopeId,
      deletedAt: null,
      shreddedAt: null,
      NOT: {
        type: EnvelopeType.DOCUMENT,
        status: DocumentStatus.DRAFT,
      },
      recipients: {
        some: {
          token,
        },
      },
    };

    if (token.startsWith('qr_')) {
      envelopeWhereQuery = {
        id: envelopeId,
        qrToken: token,
        status: DocumentStatus.COMPLETED,
        deletedAt: null,
        shreddedAt: null,
      };
    }

    // The token must grant access to the envelope the data content is attached to.
    const envelopeContent = await prisma.envelopeContent.findFirst({
      where: {
        envelopeId,
        dataContentId,
        envelope: envelopeWhereQuery,
      },
      include: {
        dataContent: true,
        envelope: {
          select: {
            userId: true,
            status: true,
            expiresAt: true,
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
        },
      },
    });

    if (!envelopeContent?.dataContent) {
      return c.json({ error: 'Not found' }, 404);
    }

    if (!token.startsWith('qr_')) {
      try {
        await assertSenderNotDisabled({ userId: envelopeContent.envelope.userId });
      } catch (error) {
        if (error instanceof AppError) {
          const { status, body } = AppError.toRestAPIError(error);
          return c.json({ error: body.message, code: error.code }, error.statusCode === 413 ? 413 : status);
        }

        return c.json({ error: 'Forbidden' }, 403);
      }

      const recipient = envelopeContent.envelope.recipients[0];
      const isActioned =
        envelopeContent.envelope.status === DocumentStatus.COMPLETED ||
        recipient?.signingStatus === SigningStatus.SIGNED ||
        recipient?.signingStatus === SigningStatus.REJECTED;

      if (
        !isActioned &&
        (isEnvelopeExpired(envelopeContent.envelope) || (recipient && isRecipientExpired(recipient)))
      ) {
        return c.json({ error: 'Envelope has expired' }, 410);
      }
    }

    const response = await handleDataContentImageRequest({
      c,
      dataContent: envelopeContent.dataContent,
      cacheStrategy: 'private',
    });

    if (accessCheck.requiresAuth && response) {
      response.headers.set('Cache-Control', 'private, no-store');
    }

    return response;
  },
);

export default route;
