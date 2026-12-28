import { randomUUID } from 'node:crypto';
import { PDFDocument } from '@cantoo/pdf-lib';
import { UNSAFE_createEnvelopeItems } from '@documenso/lib/server-only/envelope-item/create-envelope-items';
import { prisma } from '@documenso/prisma';
import { seedBlankDocument } from '@documenso/prisma/seed/documents';
import { seedUser } from '@documenso/prisma/seed/users';
import { expect, test } from '@playwright/test';
import { DocumentDataType } from '@prisma/client';

for (const mode of ['default', 'limited']) {
  test(`concurrent and partially failed additions retain only the committed upload (${mode})`, async () => {
    const { user, team } = await seedUser();
    const document = await seedBlankDocument(user, team.id, { internalVersion: 2 });
    const envelope = await prisma.envelope.findUniqueOrThrow({
      where: {
        id: document.id,
      },
      include: {
        recipients: true,
        envelopeItems: true,
      },
    });

    const pdf = await PDFDocument.create();
    pdf.setTitle(randomUUID());
    pdf.addPage();
    const file = new File([new Uint8Array(await pdf.save())], 'unique.pdf', { type: 'application/pdf' });
    const add = (files: { file: File; orderOverride?: number }[]) =>
      UNSAFE_createEnvelopeItems({
        envelope,
        files,
        user,
        apiRequestMetadata: {
          requestMetadata: {},
          source: 'app',
          auth: null,
          auditUser: { id: user.id, name: user.name, email: user.email },
        },
      });

    const keys = [
      'NEXT_PRIVATE_ENVELOPE_MAX_FILES',
      'NEXT_PRIVATE_ENVELOPE_MAX_PAGES',
      'NEXT_PRIVATE_ENVELOPE_MAX_BYTES',
    ];
    const previous = new Map(keys.map((key) => [key, process.env[key]]));
    try {
      for (const key of keys) {
        delete process.env[key];
      }
      if (mode === 'limited') {
        process.env[keys[0]] = '2';
      }
      const outcomes = await Promise.allSettled([add([{ file }]), add([{ file }])]);
      const winners = outcomes.flatMap((result) => (result.status === 'fulfilled' ? result.value : []));
      expect(winners).toHaveLength(1);
      expect(outcomes.find((result) => result.status === 'rejected')?.reason).toMatchObject({
        statusCode: 409,
      });

      if (mode === 'limited') {
        process.env[keys[0]] = '5';
      }
      // The caller's count is stale before validation even starts.
      await expect(add([{ file }])).rejects.toMatchObject({ statusCode: 409 });
      envelope.envelopeItems.push(winners[0]);
      await prisma.envelopeItem.update({
        where: {
          id: winners[0].id,
        },
        data: {
          order: { increment: 1 },
        },
      });
      await expect(add([{ file }])).rejects.toMatchObject({ statusCode: 409 });
      envelope.envelopeItems = await prisma.envelopeItem.findMany({
        where: {
          envelopeId: document.id,
        },
        orderBy: {
          order: 'asc',
        },
      });
      // The second insert exceeds the database Int range after both PDFs were staged.
      await expect(add([{ file }, { file, orderOverride: 2 ** 32 }])).rejects.toThrow();
      const current = await prisma.envelopeItem.findMany({
        where: {
          envelopeId: document.id,
        },
        select: {
          documentDataId: true,
        },
      });
      expect(current.map((item) => item.documentDataId).sort()).toEqual(
        [envelope.envelopeItems[0].documentDataId, winners[0].documentDataId].sort(),
      );

      const stored = winners[0].documentData;
      if (stored.type === DocumentDataType.BYTES_64) {
        const matching = await prisma.documentData.findMany({
          where: {
            data: stored.data,
          },
          select: {
            id: true,
          },
        });
        expect(matching).toEqual([{ id: stored.id }]);
      }
    } finally {
      for (const [key, value] of previous) {
        if (value === undefined) {
          delete process.env[key];
        } else {
          process.env[key] = value;
        }
      }
    }
  });
}
