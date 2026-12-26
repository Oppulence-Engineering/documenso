import { PDF_SIZE_A4_72PPI } from '@documenso/lib/constants/pdf';
import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import {
  buildEvidenceBundleZip,
  normalizeDeterministicPdfTrailerId,
} from '@documenso/lib/server-only/envelope/evidence-bundle';
import { getEnvelopeWhereInput } from '@documenso/lib/server-only/envelope/get-envelope-by-id';
import { extractPreSealSha256FromProof } from '@documenso/lib/server-only/pdf/certificate-metadata';
import { generateCertificatePdf } from '@documenso/lib/server-only/pdf/generate-certificate-pdf';
import { getFileServerSide } from '@documenso/lib/universal/upload/get-file.server';
import { verifyAuditLogChain } from '@documenso/lib/utils/audit-log-chain';
import { prisma } from '@documenso/prisma';
import { DocumentStatus } from '@prisma/client';

import { authenticatedProcedure } from '../trpc';
import {
  getEnvelopeEvidenceBundleMeta,
  ZGetEnvelopeEvidenceBundleRequestSchema,
  ZGetEnvelopeEvidenceBundleResponseSchema,
} from './get-envelope-evidence-bundle.types';

export const getEnvelopeEvidenceBundleRoute = authenticatedProcedure
  .meta(getEnvelopeEvidenceBundleMeta)
  .input(ZGetEnvelopeEvidenceBundleRequestSchema)
  .output(ZGetEnvelopeEvidenceBundleResponseSchema)
  .query(async ({ input, ctx }) => {
    const { envelopeId, batesPrefix, redactPii } = input;
    const { teamId, user } = ctx;

    const { envelopeWhereInput } = await getEnvelopeWhereInput({
      id: {
        type: 'envelopeId',
        id: envelopeId,
      },
      type: null,
      userId: user.id,
      teamId,
    });

    const envelope = await prisma.envelope.findFirst({
      where: envelopeWhereInput,
      include: {
        envelopeItems: {
          orderBy: [
            {
              order: 'asc',
            },
            {
              id: 'asc',
            },
          ],
          include: {
            documentData: true,
          },
        },
        sealProof: true,
        documentMeta: true,
        recipients: {
          orderBy: {
            id: 'asc',
          },
        },
        fields: {
          orderBy: {
            id: 'asc',
          },
          include: {
            signature: true,
          },
        },
        user: {
          select: {
            email: true,
            name: true,
          },
        },
      },
    });

    if (!envelope) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Envelope not found',
        statusCode: 404,
      });
    }

    if (envelope.shreddedAt) {
      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'Envelope has been crypto-shredded; retrieve the shred certificate instead',
        statusCode: 403,
      });
    }

    const documents: Array<{ title: string; bytes: Buffer }> = [];

    for (const item of envelope.envelopeItems) {
      const fileBytes = await getFileServerSide({
        type: item.documentData.type,
        data: item.documentData.data,
        cmekContext: {
          teamId: envelope.teamId,
          envelopeId: envelope.id,
        },
      });

      documents.push({
        title: item.title,
        bytes: Buffer.from(fileBytes),
      });
    }

    const auditLogs = await prisma.documentAuditLog.findMany({
      where: {
        envelopeId: envelope.id,
      },
      orderBy: [
        {
          sequenceNumber: 'asc',
        },
        {
          createdAt: 'asc',
        },
        {
          id: 'asc',
        },
      ],
      select: {
        id: true,
        envelopeId: true,
        sequenceNumber: true,
        type: true,
        createdAt: true,
        data: true,
        email: true,
        name: true,
        ipAddress: true,
        prevEventSha256: true,
        eventSha256: true,
      },
    });

    const auditChainVerification = verifyAuditLogChain(auditLogs);

    let completionCertificatePdf: Buffer | null = null;

    if (envelope.status === DocumentStatus.COMPLETED && !redactPii) {
      const certPdf = await generateCertificatePdf({
        envelope,
        recipients: envelope.recipients,
        fields: envelope.fields,
        language: envelope.documentMeta.language,
        envelopeOwner: {
          email: envelope.user.email,
          name: envelope.user.name || '',
        },
        preSealDocumentSha256: extractPreSealSha256FromProof(envelope.sealProof?.proof),
        completedAt: envelope.completedAt,
        pageWidth: PDF_SIZE_A4_72PPI.width,
        pageHeight: PDF_SIZE_A4_72PPI.height,
      });

      const rawCertBytes = Buffer.from(await certPdf.save());
      completionCertificatePdf = normalizeDeterministicPdfTrailerId(
        rawCertBytes,
        `evidence-cert-id-v1:${envelope.id}:${envelope.completedAt?.toISOString() ?? ''}`,
      );
    }

    const bundle = buildEvidenceBundleZip({
      envelope: {
        id: envelope.id,
        externalId: envelope.externalId,
        title: envelope.title,
        status: envelope.status,
        completedAt: envelope.completedAt,
        legalHold: envelope.legalHold,
        legalHoldReason: envelope.legalHoldReason,
      },
      documents,
      completionCertificatePdf,
      sealProof: (envelope.sealProof?.proof as Record<string, unknown> | null) ?? null,
      auditChainVerification: {
        valid: auditChainVerification.valid,
        verifiedCount: auditChainVerification.valid
          ? auditChainVerification.eventCount
          : Math.max(0, (auditChainVerification.brokenAtSequence ?? 1) - 1),
        brokenAtSequence: auditChainVerification.brokenAtSequence ?? null,
        chainHeadSha256: auditChainVerification.headSha256,
      },
      auditLogs,
      batesPrefix,
      redactPii,
    });

    return {
      envelopeId: envelope.id,
      filename: `${envelope.id}-evidence-bundle.zip`,
      contentType: 'application/zip' as const,
      zipBase64: bundle.zipBuffer.toString('base64'),
      zipSha256: bundle.zipSha256,
      manifestSha256: bundle.manifestSha256,
      fileCount: bundle.fileCount,
      batesIndex: bundle.batesIndex,
    };
  });
