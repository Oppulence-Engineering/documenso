import { createHash } from 'node:crypto';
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
import type { JobRunIO } from '../../client/_internal/job';
import type { TArchiveSealedEnvelopeJobDefinition } from './archive-sealed-envelope';

const deriveArchiveAdvisoryLockKey = (envelopeId: string): bigint => {
  const digest = createHash('sha256').update(`archive-sealed-envelope:${envelopeId}`).digest();
  return digest.readBigInt64BE(0);
};

export const run = async ({ payload }: { payload: TArchiveSealedEnvelopeJobDefinition; io: JobRunIO }) => {
  const archiveConfig = resolveArchiveStorageConfig();

  if (!archiveConfig) {
    return {
      archived: false,
      skipped: true,
    };
  }

  const lockKey = deriveArchiveAdvisoryLockKey(payload.envelopeId);

  return await prisma.$transaction(
    async (tx) => {
      const lockRows = await tx.$queryRaw<Array<{ locked: boolean }>>`
        SELECT pg_try_advisory_xact_lock(${lockKey}) AS locked
      `;

      if (!lockRows[0]?.locked) {
        return {
          archived: false,
          skipped: true,
        };
      }

      const envelope = await tx.envelope.findUnique({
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
        archive: {
          ...archiveMetadata,
          postSealSha256: parsedProof.postSealSha256,
        },
      };

      // Compare-and-swap on postSealSha256 so an older in-flight job can never overwrite a resealed proof.
      const updated = await tx.envelopeSealProof.updateMany({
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
    },
    {
      timeout: 60_000,
    },
  );
};
