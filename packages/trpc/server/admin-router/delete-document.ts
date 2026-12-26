import { adminSuperDeleteDocument } from '@documenso/lib/server-only/admin/admin-super-delete-document';
import { sendDeleteEmail } from '@documenso/lib/server-only/document/send-delete-email';
import { prisma } from '@documenso/prisma';

import { adminProcedure } from '../trpc';
import { ZDeleteDocumentRequestSchema, ZDeleteDocumentResponseSchema } from './delete-document.types';

export const deleteDocumentRoute = adminProcedure
  .input(ZDeleteDocumentRequestSchema)
  .output(ZDeleteDocumentResponseSchema)
  .mutation(async ({ ctx, input }) => {
    const { id, reason } = input;

    ctx.logger.info({
      input: {
        id,
      },
    });

    const envelopeSnapshot = await prisma.envelope.findFirst({
      where: {
        id,
      },
      include: {
        user: {
          select: {
            id: true,
            email: true,
            name: true,
          },
        },
        documentMeta: true,
      },
    });

    await adminSuperDeleteDocument({
      envelopeId: id,
      requestMetadata: ctx.metadata.requestMetadata,
    });

    if (envelopeSnapshot) {
      await sendDeleteEmail({
        envelopeId: id,
        reason,
        envelopeSnapshot,
      }).catch((err) => {
        ctx.logger.error({
          message: 'Failed to send admin document deletion notice after delete',
          error: err instanceof Error ? err.message : String(err),
        });
      });
    }
  });
