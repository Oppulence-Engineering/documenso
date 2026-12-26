import { createHash } from 'node:crypto';
import { prisma } from '@documenso/prisma';
import { DocumentDataType } from '@prisma/client';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { DOCUMENT_AUDIT_LOG_TYPE } from '../../types/document-audit-logs';
import type { RequestMetadata } from '../../universal/extract-request-metadata';
import { getStorageProvider } from '../../universal/upload/providers';
import { createDocumentAuditLogData } from '../../utils/document-audit-logs';
import { assertEnvelopeNotUnderLegalHold } from './legal-hold';
import { lockEnvelope } from './lock-envelope';

export const anonymizeShreddedRecipientEmail = (email: string, envelopeId: string): string => {
  const digest = createHash('sha256')
    .update(`${envelopeId}:${email.trim().toLowerCase()}`, 'utf8')
    .digest('hex')
    .slice(0, 16);

  return `shredded+${digest}@redacted.invalid`;
};

export const computeShredCertificateSha256 = (payload: {
  organisationId: string;
  teamId: number;
  envelopeId: string;
  envelopeSecondaryId: string;
  shreddedAtIso: string;
  deletedObjectKeysCount: number;
  dekDestroyed: boolean;
  recipientCount: number;
  executedBy: string;
}): string => {
  const canonical = JSON.stringify({
    organisationId: payload.organisationId,
    teamId: payload.teamId,
    envelopeId: payload.envelopeId,
    envelopeSecondaryId: payload.envelopeSecondaryId,
    shreddedAtIso: payload.shreddedAtIso,
    deletedObjectKeysCount: payload.deletedObjectKeysCount,
    dekDestroyed: payload.dekDestroyed,
    recipientCount: payload.recipientCount,
    executedBy: payload.executedBy,
  });

  return createHash('sha256').update(canonical, 'utf8').digest('hex');
};

export const isEnvelopeEligibleForRetentionShred = ({
  legalHold,
  shreddedAt,
  retentionExpiresAt,
  completedAt,
  createdAt,
  orgPolicy,
  now = new Date(),
}: {
  legalHold: boolean;
  shreddedAt: Date | null;
  retentionExpiresAt: Date | null;
  completedAt: Date | null;
  createdAt: Date;
  orgPolicy?: { enabled: boolean; retentionDays: number } | null;
  now?: Date;
}): boolean => {
  if (legalHold || shreddedAt !== null) {
    return false;
  }

  if (retentionExpiresAt !== null && retentionExpiresAt.getTime() <= now.getTime()) {
    return true;
  }

  if (orgPolicy && orgPolicy.enabled && orgPolicy.retentionDays >= 1) {
    const anchor = completedAt ?? createdAt;
    const expiryMs = anchor.getTime() + orgPolicy.retentionDays * 24 * 60 * 60 * 1000;
    return expiryMs <= now.getTime();
  }

  return false;
};

/**
 * Crypto-shreds a non-held envelope: destroys wrapped DEK, scrubs recipient/field/audit PII,
 * removes hot-tier object storage blobs, emits a `SHRED_EXECUTED` tombstone audit event,
 * and persists a verifiable `ShredCertificate` while keeping redacted aggregate rows intact.
 *
 * Strictly fails closed with 409 Conflict if `Envelope.legalHold === true`.
 */
export const shredEnvelope = async ({
  envelopeId,
  organisationId,
  executedBy,
  requestMetadata,
}: {
  envelopeId: string;
  organisationId?: string;
  executedBy: string;
  requestMetadata?: RequestMetadata;
}) => {
  const { certificate, objectKeysToDelete } = await prisma.$transaction(async (tx) => {
    await lockEnvelope(tx, envelopeId);

    const envelope = await tx.envelope.findUnique({
      where: {
        id: envelopeId,
      },
      include: {
        team: {
          select: {
            id: true,
            organisationId: true,
          },
        },
        envelopeItems: {
          include: {
            documentData: {
              select: {
                id: true,
                type: true,
                data: true,
              },
            },
          },
        },
        signerAttachments: {
          select: {
            id: true,
            storageType: true,
            storageKey: true,
          },
        },
        recipients: {
          select: {
            id: true,
            email: true,
          },
        },
        dek: {
          select: {
            id: true,
            destroyedAt: true,
          },
        },
        shredCertificate: true,
      },
    });

    if (!envelope || (organisationId && envelope.team.organisationId !== organisationId)) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Envelope not found',
        statusCode: 404,
      });
    }

    if (envelope.legalHold) {
      await assertEnvelopeNotUnderLegalHold({
        envelope: {
          id: envelope.id,
          legalHold: envelope.legalHold,
          legalHoldReason: envelope.legalHoldReason,
        },
        attemptedAction: 'SHRED',
        requestMetadata,
      });
    }

    if (envelope.shreddedAt !== null && envelope.shredCertificate) {
      return {
        certificate: envelope.shredCertificate,
        objectKeysToDelete: [] as string[],
      };
    }

    const shreddedAt = new Date();
    const objectKeys: string[] = [];

    for (const item of envelope.envelopeItems) {
      if (item.documentData.type === DocumentDataType.S3_PATH && item.documentData.data) {
        objectKeys.push(item.documentData.data);
      }

      await tx.documentData.update({
        where: {
          id: item.documentData.id,
        },
        data: {
          data: '',
          initialData: '',
        },
      });
    }

    for (const attachment of envelope.signerAttachments) {
      if (attachment.storageType === DocumentDataType.S3_PATH && attachment.storageKey) {
        objectKeys.push(attachment.storageKey);
      }

      await tx.envelopeSignerAttachment.update({
        where: {
          id: attachment.id,
        },
        data: {
          storageKey: '',
          fileName: 'redacted',
          label: 'Redacted',
        },
      });
    }

    let dekDestroyed = false;

    if (envelope.dek && envelope.dek.destroyedAt === null) {
      await tx.envelopeDek.update({
        where: {
          id: envelope.dek.id,
        },
        data: {
          wrappedDekBase64: '',
          destroyedAt: shreddedAt,
        },
      });
      dekDestroyed = true;
    }

    for (const recipient of envelope.recipients) {
      await tx.recipient.update({
        where: {
          id: recipient.id,
        },
        data: {
          email: anonymizeShreddedRecipientEmail(recipient.email, envelope.id),
          name: 'Redacted',
          accessPinHash: null,
          idvProvider: null,
          idvSessionId: null,
        },
      });
    }

    await tx.field.updateMany({
      where: {
        envelopeId: envelope.id,
      },
      data: {
        customText: '',
      },
    });

    await tx.signature.updateMany({
      where: {
        field: {
          envelopeId: envelope.id,
        },
      },
      data: {
        signatureImageAsBase64: null,
        typedSignature: null,
      },
    });

    await tx.envelopeRevisionComment.updateMany({
      where: {
        envelopeId: envelope.id,
      },
      data: {
        text: '[redacted]',
      },
    });

    // Enable transaction-local GDPR audit scrub flag strictly for this non-held envelope.
    await tx.$executeRaw`SELECT set_config('documenso.allow_gdpr_audit_shred', 'on', true)`;

    await tx.documentAuditLog.updateMany({
      where: {
        envelopeId: envelope.id,
      },
      data: {
        email: null,
        name: null,
        ipAddress: null,
        userAgent: null,
      },
    });

    await tx.$executeRaw`SELECT set_config('documenso.allow_gdpr_audit_shred', 'off', true)`;

    const certificateSha256 = computeShredCertificateSha256({
      organisationId: envelope.team.organisationId,
      teamId: envelope.team.id,
      envelopeId: envelope.id,
      envelopeSecondaryId: envelope.secondaryId,
      shreddedAtIso: shreddedAt.toISOString(),
      deletedObjectKeysCount: objectKeys.length,
      dekDestroyed,
      recipientCount: envelope.recipients.length,
      executedBy,
    });

    const createdCertificate = await tx.shredCertificate.create({
      data: {
        organisationId: envelope.team.organisationId,
        teamId: envelope.team.id,
        envelopeId: envelope.id,
        envelopeSecondaryId: envelope.secondaryId,
        shreddedAt,
        deletedObjectKeysCount: objectKeys.length,
        dekDestroyed,
        recipientCount: envelope.recipients.length,
        certificateSha256,
        executedBy,
      },
    });

    await tx.documentAuditLog.create({
      data: createDocumentAuditLogData({
        envelopeId: envelope.id,
        type: DOCUMENT_AUDIT_LOG_TYPE.SHRED_EXECUTED,
        requestMetadata,
        data: {
          shredCertificateId: createdCertificate.id,
          certificateSha256,
          deletedObjectKeysCount: objectKeys.length,
          dekDestroyed,
          recipientCount: envelope.recipients.length,
          executedBy,
        },
      }),
    });

    await tx.envelope.update({
      where: {
        id: envelope.id,
      },
      data: {
        shreddedAt,
        title: '[Redacted]',
        accessPinHash: null,
      },
    });

    return {
      certificate: createdCertificate,
      objectKeysToDelete: objectKeys,
    };
  });

  if (objectKeysToDelete.length > 0) {
    const provider = getStorageProvider();

    await Promise.allSettled(
      objectKeysToDelete.map(async (key) => {
        await provider.deleteFile(key);
      }),
    );
  }

  return certificate;
};
