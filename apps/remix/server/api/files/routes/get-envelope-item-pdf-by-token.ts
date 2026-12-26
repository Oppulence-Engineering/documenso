import {
  applyPresignWatermarkToPdf,
  parseWatermarkConfig,
} from '@documenso/lib/server-only/pdf/apply-presign-watermark';
import { prisma } from '@documenso/prisma';
import { sValidator } from '@hono/standard-validator';
import { DocumentStatus, type Prisma } from '@prisma/client';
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

    // Recipient token based query.
    let envelopeItemWhereQuery: Prisma.EnvelopeItemWhereInput = {
      id: envelopeItemId,
      documentDataId,
      envelope: {
        id: envelopeId,
        recipients: {
          some: {
            token,
          },
        },
      },
    };

    // QR token based query.
    if (token.startsWith('qr_')) {
      envelopeItemWhereQuery = {
        id: envelopeItemId,
        documentDataId,
        envelope: {
          id: envelopeId,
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
            teamId: true,
            status: true,
            watermarkConfigJson: true,
            recipients: {
              where: {
                token,
              },
              select: {
                email: true,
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

    const watermarkConfig = parseWatermarkConfig(envelopeItem.envelope.watermarkConfigJson);
    const shouldWatermark =
      !token.startsWith('qr_') &&
      envelopeItem.envelope.status !== DocumentStatus.COMPLETED &&
      Boolean(watermarkConfig?.enabled);

    const recipientEmail = envelopeItem.envelope.recipients[0]?.email ?? null;
    const viewerIp = c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? c.req.header('x-real-ip') ?? null;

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
