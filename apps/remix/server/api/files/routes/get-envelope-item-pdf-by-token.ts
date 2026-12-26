import { isEnvelopeExpired } from '@documenso/lib/server-only/envelope/scheduling-policy';
import {
  applyPresignWatermarkToPdf,
  parseWatermarkConfig,
} from '@documenso/lib/server-only/pdf/apply-presign-watermark';
import { assertSenderNotDisabled } from '@documenso/lib/server-only/user/assert-user-not-disabled';
import { isRecipientExpired } from '@documenso/lib/utils/recipients';
import { prisma } from '@documenso/prisma';
import { sValidator } from '@hono/standard-validator';
import { DocumentStatus, EnvelopeType, type Prisma, SigningStatus } from '@prisma/client';
import { Hono } from 'hono';
import { z } from 'zod';

import type { HonoEnv } from '../../../router';
import { assertTokenFileAccess } from '../assert-token-file-access';
import { handleEnvelopeItemPdfRequest } from './get-envelope-item-pdf';

const route = new Hono<HonoEnv>();

const ZGetEnvelopeItemByTokenParamsSchema = z.object({
  token: z.string().min(1),
  envelopeId: z.string().min(1),
  envelopeItemId: z.string().min(1),
  documentDataId: z.string().min(1),
  version: z.enum(['initial', 'current']),
});

/**
 * Returns a PDF file for an envelope item using a token.
 */
route.get(
  '/token/:token/envelope/:envelopeId/envelopeItem/:envelopeItemId/dataId/:documentDataId/:version/item.pdf',
  sValidator('param', ZGetEnvelopeItemByTokenParamsSchema),
  async (c) => {
    const { token, envelopeId, envelopeItemId, documentDataId, version } = c.req.valid('param');

    if (!token) {
      return c.json({ error: 'Not found' }, 404);
    }

    const accessCheck = await assertTokenFileAccess(c, token);

    if (!accessCheck.allowed) {
      return accessCheck.response;
    }

    const isQrToken = token.startsWith('qr_');

    // Recipient token based query.
    let envelopeItemWhereQuery: Prisma.EnvelopeItemWhereInput = {
      id: envelopeItemId,
      documentDataId,
      envelope: {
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
      },
    };

    // QR token is only valid for completed envelopes.
    if (isQrToken) {
      envelopeItemWhereQuery = {
        id: envelopeItemId,
        documentDataId,
        envelope: {
          id: envelopeId,
          deletedAt: null,
          shreddedAt: null,
          status: DocumentStatus.COMPLETED,
          qrToken: token,
        },
      };
    }

    // Validate envelope access.
    const envelopeItem = await prisma.envelopeItem.findFirst({
      where: envelopeItemWhereQuery,
      include: {
        documentData: true,
        envelope: {
          select: {
            id: true,
            userId: true,
            teamId: true,
            status: true,
            expiresAt: true,
            watermarkConfigJson: true,
            recipients: {
              where: {
                token,
              },
              select: {
                email: true,
                signingStatus: true,
                expiresAt: true,
              },
              take: 1,
            },
          },
        },
      },
    });

    if (!envelopeItem) {
      return c.json({ error: 'Not found' }, 404);
    }

    if (!isQrToken) {
      try {
        await assertSenderNotDisabled({ userId: envelopeItem.envelope.userId });
      } catch {
        c.header('Cache-Control', 'private, no-store');
        return c.json({ error: 'Envelope unavailable' }, 403);
      }

      const recipient = envelopeItem.envelope.recipients[0];
      const isSignedOrCompleted =
        envelopeItem.envelope.status === DocumentStatus.COMPLETED || recipient?.signingStatus === SigningStatus.SIGNED;

      if (
        !isSignedOrCompleted &&
        (isEnvelopeExpired(envelopeItem.envelope) || (recipient && isRecipientExpired(recipient)))
      ) {
        c.header('Cache-Control', 'private, no-store');
        return c.json({ error: 'Envelope has expired' }, 410);
      }
    }

    const rawWatermarkConfig = envelopeItem.envelope.watermarkConfigJson;
    const watermarkConfig = parseWatermarkConfig(rawWatermarkConfig);

    if (
      envelopeItem.envelope.status !== DocumentStatus.COMPLETED &&
      rawWatermarkConfig !== null &&
      rawWatermarkConfig !== undefined &&
      !watermarkConfig
    ) {
      c.header('Cache-Control', 'private, no-store');
      return c.json({ error: 'Invalid pre-sign watermark configuration', code: 'WATERMARK_FAILED' }, 500);
    }

    const shouldWatermark =
      envelopeItem.envelope.status !== DocumentStatus.COMPLETED && Boolean(watermarkConfig?.enabled);

    const recipientEmail = envelopeItem.envelope.recipients[0]?.email ?? null;
    const requestMetadata = c.get('context')?.requestMetadata;
    const viewerIp = requestMetadata?.ipAddress ?? requestMetadata?.socketRemoteAddress ?? null;

    const response = await handleEnvelopeItemPdfRequest({
      c,
      envelopeItem,
      version,
      cacheStrategy: 'private',
      noStoreCache: shouldWatermark,
      transformPdf: shouldWatermark
        ? async (pdfBytes) =>
            await applyPresignWatermarkToPdf({
              pdfBytes,
              config: watermarkConfig,
              envelopeStatus: envelopeItem.envelope.status,
              recipientEmail,
              viewerIp,
            })
        : undefined,
      cmekContext: {
        teamId: envelopeItem.envelope.teamId,
        envelopeId: envelopeItem.envelope.id,
      },
    });

    if (accessCheck.requiresAuth && response) {
      response.headers.set('Cache-Control', 'private, no-store');
    }

    return response;
  },
);

export default route;
