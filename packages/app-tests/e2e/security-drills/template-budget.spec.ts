import { createDocumentFromTemplate } from '@documenso/lib/server-only/template/create-document-from-template';
import { prefixedId } from '@documenso/lib/universal/id';
import { prisma } from '@documenso/prisma';
import { seedTemplate } from '@documenso/prisma/seed/templates';
import { seedUser } from '@documenso/prisma/seed/users';
import { expect, test } from '@playwright/test';

test('a stored replacement counts once per template slot before any copy is written', async () => {
  const { user, team } = await seedUser();
  const template = await seedTemplate({
    userId: user.id,
    teamId: team.id,
  });

  const first = await prisma.envelopeItem.findFirstOrThrow({
    where: {
      envelopeId: template.id,
    },
    include: {
      documentData: true,
    },
  });

  const replacement = await prisma.documentData.create({
    data: {
      type: first.documentData.type,
      data: first.documentData.data,
      initialData: first.documentData.initialData,
    },
  });

  const second = await prisma.envelopeItem.create({
    data: {
      id: prefixedId('envelope_item'),
      title: 'Second',
      order: 2,
      envelopeId: template.id,
      documentDataId: replacement.id,
    },
  });

  const previous = process.env.NEXT_PRIVATE_ENVELOPE_MAX_FILES;
  process.env.NEXT_PRIVATE_ENVELOPE_MAX_FILES = '1';
  try {
    await expect(
      createDocumentFromTemplate({
        id: {
          type: 'envelopeId',
          id: template.id,
        },
        userId: user.id,
        teamId: team.id,
        recipients: [],
        customDocumentData: [
          {
            documentDataId: second.documentDataId,
          },
        ],
        requestMetadata: {
          auth: null,
          requestMetadata: {},
          source: 'apiV2',
        },
      }),
    ).rejects.toThrow('Combined files, bytes or pages');
  } finally {
    if (previous === undefined) {
      delete process.env.NEXT_PRIVATE_ENVELOPE_MAX_FILES;
    } else {
      process.env.NEXT_PRIVATE_ENVELOPE_MAX_FILES = previous;
    }
  }
});
