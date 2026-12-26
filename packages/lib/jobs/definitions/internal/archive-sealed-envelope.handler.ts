import { prisma } from '@documenso/prisma';
import type { Prisma } from '@prisma/client';

import { getCertificatePdf } from '../../../server-only/htmltopdf/get-certificate-pdf';
import { ZEnvelopeSealProofSchema } from '../../../types/seal-proof';
import { getFileServerSide } from '../../../universal/upload/get-file.server';
import {
  archiveSealedEnvelopeArtifacts,
  resolveArchiveStorageConfig,
} from '../../../universal/upload/providers/s3-archive';
import { mapSecondaryIdToDocumentId } from '../../../utils/envelope';
import { logger } from '../../../utils/logger';
import type { JobRunIO } from '../../client/_internal/job';
import type { TArchiveSealedEnvelopeJobDefinition } from './archive-sealed-envelope';

export const run = async ({ payload }: { payload: TArchiveSealedEnvelopeJobDefinition; io: JobRunIO }) => {
  const archiveConfig = resolveArchiveStorageConfig();

  if (!archiveConfig) {
    return {
      archived: false,
      skipped: true,
    };
  }

  const envelope = await prisma.envelope.findUnique({
    where: {
      id: payload.envelopeId,
    },
    include: {
      team: {
        select: {
          id: true,
          organisationId: true,
        },
      },
      documentMeta: {
        select: {
          language: true,
        },
      },
      envelopeItems: {
        orderBy: {
          order: 'asc',
        },
        include: {
          documentData: true,
        },
      },
      sealProof: true,
    },
  });

  if (!envelope || !envelope.team || !envelope.sealProof) {
    logger.warn({
      msg: 'Skipping archival replication for incomplete envelope record',
      envelopeId: payload.envelopeId,
    });

    return {
      archived: false,
      skipped: true,
    };
  }

  const parsedProof = ZEnvelopeSealProofSchema.parse(envelope.sealProof.proof);

  // Idempotency guard: avoid writing duplicate immutable WORM versions on job redelivery.
  if (parsedProof.archive) {
    return {
      archived: true,
      skipped: true,
      bucket: parsedProof.archive.bucket,
      prefix: parsedProof.archive.prefix,
      objectCount: parsedProof.archive.objects.length,
    };
  }

  const sealedPdfs: Array<{
    artifactName: string;
    bytes: Buffer;
  }> = [];

  for (const item of envelope.envelopeItems) {
    const fileBytes = await getFileServerSide(item.documentData);

    sealedPdfs.push({
      artifactName: envelope.envelopeItems.length === 1 ? 'sealed.pdf' : `sealed-${item.id}.pdf`,
      bytes: Buffer.from(fileBytes),
    });
  }

  let completionCertPdf: Buffer | null = null;

  try {
    completionCertPdf = await getCertificatePdf({
      documentId: mapSecondaryIdToDocumentId(envelope.secondaryId),
      language: envelope.documentMeta?.language,
    });
  } catch (err) {
    // Certificate rendering is optional when Playwright is unavailable; the sealed PDF already embeds it.
    logger.warn({
      msg: 'Completion certificate standalone render skipped during archival replication',
      envelopeId: envelope.id,
      error: err instanceof Error ? err.message : 'Unknown error',
    });
  }

  const archiveMetadata = await archiveSealedEnvelopeArtifacts({
    config: archiveConfig,
    organisationId: envelope.team.organisationId,
    teamId: envelope.team.id,
    envelopeId: envelope.id,
    sealedPdfs,
    completionCertPdf,
    detachedProofJson: JSON.stringify(parsedProof, null, 2),
  });

  const updatedProof = {
    ...parsedProof,
    archive: archiveMetadata,
  };

  await prisma.envelopeSealProof.update({
    where: {
      envelopeId: envelope.id,
    },
    data: {
      // eslint-disable-next-line @typescript-eslint/consistent-type-assertions
      proof: updatedProof as unknown as Prisma.InputJsonValue,
    },
  });

  return {
    archived: true,
    bucket: archiveMetadata.bucket,
    prefix: archiveMetadata.prefix,
    objectCount: archiveMetadata.objects.length,
  };
};
