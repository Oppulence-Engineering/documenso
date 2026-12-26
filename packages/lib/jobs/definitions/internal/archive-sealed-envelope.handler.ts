import { prisma } from '@documenso/prisma';
import type { Prisma } from '@prisma/client';

import { NEXT_PRIVATE_USE_PLAYWRIGHT_PDF } from '../../../constants/app';
import { getCertificatePdf } from '../../../server-only/htmltopdf/get-certificate-pdf';
import { generateCertificatePdf } from '../../../server-only/pdf/generate-certificate-pdf';
import { ZEnvelopeSealProofSchema } from '../../../types/seal-proof';
import { getFileServerSide } from '../../../universal/upload/get-file.server';
import {
  archiveSealedEnvelopeArtifacts,
  resolveArchiveStorageConfig,
} from '../../../universal/upload/providers/s3-archive';
import { mapSecondaryIdToDocumentId } from '../../../utils/envelope';
import { logger } from '../../../utils/logger';
import { jobs } from '../../client';
import type { JobRunIO } from '../../client/_internal/job';
import type { TArchiveSealedEnvelopeJobDefinition } from './archive-sealed-envelope';

/**
 * Replicates sealed artifacts to secondary S3/WORM storage using three decoupled phases:
 * 1. Short read-only DB query + digest idempotency check.
 * 2. External S3 GETs, optional certificate render, and digest-scoped S3 PUTs with NO DB transaction held.
 * 3. Atomic CAS update on `(envelopeId, postSealSha256)` — re-enqueues if a newer reseal landed concurrently.
 */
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
      user: {
        select: {
          name: true,
          email: true,
        },
      },
      documentMeta: true,
      recipients: true,
      fields: {
        select: {
          id: true,
          type: true,
          secondaryId: true,
          recipientId: true,
          signature: {
            select: {
              signatureImageAsBase64: true,
              typedSignature: true,
            },
          },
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

  // Idempotency guard keyed on postSealSha256: skip duplicate deliveries for the same seal,
  // while allowing a newer reseal digest to be archived cleanly.
  if (
    parsedProof.archive &&
    (!parsedProof.archive.postSealSha256 || parsedProof.archive.postSealSha256 === parsedProof.postSealSha256)
  ) {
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
    const legacyDocId = mapSecondaryIdToDocumentId(envelope.secondaryId);

    if (NEXT_PRIVATE_USE_PLAYWRIGHT_PDF()) {
      completionCertPdf = await getCertificatePdf({
        documentId: legacyDocId,
        language: envelope.documentMeta?.language,
      });
    } else if (envelope.documentMeta) {
      const certDoc = await generateCertificatePdf({
        envelope: {
          ...envelope,
          documentMeta: envelope.documentMeta,
        },
        envelopeOwner: {
          name: envelope.user?.name || '',
          email: envelope.user?.email || '',
        },
        recipients: envelope.recipients,
        fields: envelope.fields,
        language: envelope.documentMeta.language,
        pageWidth: 595.28,
        pageHeight: 841.89,
        preSealDocumentSha256: parsedProof.preSealSha256,
        completedAt: envelope.completedAt,
      });
      completionCertPdf = Buffer.from(await certDoc.save());
    }
  } catch (err) {
    // Certificate rendering is optional when unavailable; the sealed PDF already embeds it.
    logger.warn({
      msg: 'Completion certificate standalone render skipped during archival replication',
      envelopeId: envelope.id,
      error: err instanceof Error ? err.message : 'Unknown error',
    });
  }

  // Strip any prior archive metadata before writing the detached proof artifact for this seal.
  const { archive: _previousArchive, ...baseProof } = parsedProof;

  const archiveMetadata = await archiveSealedEnvelopeArtifacts({
    config: archiveConfig,
    organisationId: envelope.team.organisationId,
    teamId: envelope.team.id,
    envelopeId: envelope.id,
    postSealSha256: parsedProof.postSealSha256,
    sealedPdfs,
    completionCertPdf,
    detachedProofJson: JSON.stringify(baseProof, null, 2),
  });

  const updatedProof = {
    ...baseProof,
    archive: {
      ...archiveMetadata,
      postSealSha256: parsedProof.postSealSha256,
    },
  };

  // Compare-and-swap on postSealSha256 so an older in-flight job can never overwrite a resealed proof.
  const updated = await prisma.envelopeSealProof.updateMany({
    where: {
      envelopeId: envelope.id,
      postSealSha256: parsedProof.postSealSha256,
    },
    data: {
      // eslint-disable-next-line @typescript-eslint/consistent-type-assertions
      proof: updatedProof as unknown as Prisma.InputJsonValue,
    },
  });

  if (updated.count === 0) {
    const latestProofRow = await prisma.envelopeSealProof.findUnique({
      where: {
        envelopeId: envelope.id,
      },
      select: {
        postSealSha256: true,
        proof: true,
      },
    });

    const latestParsed = latestProofRow ? ZEnvelopeSealProofSchema.safeParse(latestProofRow.proof) : null;
    const isLatestUnarchived =
      latestParsed?.success && latestParsed.data.archive?.postSealSha256 !== latestParsed.data.postSealSha256;

    if (isLatestUnarchived) {
      await jobs.triggerJob({
        name: 'internal.archive-sealed-envelope',
        payload: {
          envelopeId: envelope.id,
        },
      });
    }

    logger.warn({
      msg: 'Skipped stale archival proof write because envelope was resealed concurrently',
      envelopeId: envelope.id,
    });

    return {
      archived: false,
      skipped: true,
    };
  }

  return {
    archived: true,
    bucket: archiveMetadata.bucket,
    prefix: archiveMetadata.prefix,
    objectCount: archiveMetadata.objects.length,
  };
};
