import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { getFileServerSide } from '@documenso/lib/universal/upload/get-file.server';
import { prisma } from '@documenso/prisma';
import { PDF } from '@libpdf/core';
import type { Envelope, EnvelopeItem, Prisma } from '@prisma/client';

import { createEnvelopeBudget, envelopeLimits } from '../document-conversion/envelope-budget';

export const getEditBudget = async (
  envelope: Pick<Envelope, 'id' | 'teamId'>,
  files: File[],
  edit: { items: EnvelopeItem[] } | { replacingId: string },
) => {
  const limits = envelopeLimits();

  const budget = createEnvelopeBudget(limits);
  for (const file of files) {
    budget.input(file.size);
  }

  const getItems = (db: Prisma.TransactionClient) =>
    db.envelopeItem.findMany({
      where: {
        envelopeId: envelope.id,
      },
      select: {
        id: true,
        order: true,
        documentDataId: true,
      },
    });

  // Additions must use the same snapshot the caller used for organisation limits and order.
  // A fresh read here could already include an intervening commit.
  const snapshot = 'items' in edit ? edit.items : await getItems(prisma);
  const expected = new Map(snapshot.map((item) => [item.id, item]));

  for (const item of snapshot) {
    if ('replacingId' in edit && item.id === edit.replacingId) {
      continue;
    }

    if (!limits.pages && !limits.bytes) {
      budget.input(0);
      continue;
    }

    const data = await prisma.documentData.findUniqueOrThrow({
      where: {
        id: item.documentDataId,
      },
      select: {
        type: true,
        data: true,
      },
    });
    const bytes = await getFileServerSide({
      ...data,
      cmekContext: {
        teamId: envelope.teamId,
        envelopeId: envelope.id,
      },
    });

    budget.input(bytes.length);
    budget.output(bytes.length, limits.pages ? (await PDF.load(bytes)).getPageCount() : 0);
  }

  return {
    ...budget,
    assertCurrent: async (tx: Prisma.TransactionClient) => {
      const current = await getItems(tx);
      if (
        current.length !== snapshot.length ||
        current.some((item) => {
          const previous = expected.get(item.id);
          return !previous || previous.documentDataId !== item.documentDataId || previous.order !== item.order;
        })
      ) {
        throw new AppError(AppErrorCode.INVALID_REQUEST, {
          message: 'Envelope files changed during upload. Reload and try again.',
          statusCode: 409,
        });
      }
    },
  };
};
