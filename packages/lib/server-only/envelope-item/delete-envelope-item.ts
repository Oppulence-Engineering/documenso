import { DOCUMENT_AUDIT_LOG_TYPE } from '@documenso/lib/types/document-audit-logs';
import type { ApiRequestMetadata } from '@documenso/lib/universal/extract-request-metadata';
import { createDocumentAuditLogData } from '@documenso/lib/utils/document-audit-logs';
import { prisma } from '@documenso/prisma';

import { assertEnvelopeNotUnderLegalHold } from '../envelope/legal-hold';
import { lockEnvelope } from '../envelope/lock-envelope';
import { reconcileEnvelopeFieldGroups } from '../field/reconcile-envelope-field-groups';

type UnsafeDeleteEnvelopeItemOptions = {
  envelopeId: string;
  envelopeItemId: string;
  user: {
    id: number;
    name: string | null;
    email: string;
  };
  apiRequestMetadata: ApiRequestMetadata;
};

export const UNSAFE_deleteEnvelopeItem = async ({
  envelopeId,
  envelopeItemId,
  user,
  apiRequestMetadata,
}: UnsafeDeleteEnvelopeItemOptions) => {
  const result = await prisma.$transaction(async (tx) => {
    const lockedEnvelope = await lockEnvelope(tx, envelopeId);

    if (lockedEnvelope.legalHold) {
      return {
        legalHoldBlocked: true as const,
        legalHoldReason: lockedEnvelope.legalHoldReason,
      };
    }

    const itemVersions = await tx.envelopeItemVersion.findMany({
      where: {
        envelopeId,
        envelopeItemId,
      },
      select: {
        documentDataId: true,
      },
    });

    await tx.envelopeItemVersion.deleteMany({
      where: {
        envelopeId,
        envelopeItemId,
      },
    });

    const deletedEnvelopeItem = await tx.envelopeItem.delete({
      where: {
        id: envelopeItemId,
        envelopeId,
      },
      select: {
        id: true,
        title: true,
        documentData: {
          select: {
            id: true,
          },
        },
      },
    });

    // The item's fields were deleted with it, which can leave the rest of a group with a
    // rule it can no longer satisfy.
    await reconcileEnvelopeFieldGroups({ envelopeId, tx });

    await tx.documentAuditLog.create({
      data: createDocumentAuditLogData({
        type: DOCUMENT_AUDIT_LOG_TYPE.ENVELOPE_ITEM_DELETED,
        envelopeId,
        data: {
          envelopeItemId: deletedEnvelopeItem.id,
          envelopeItemTitle: deletedEnvelopeItem.title,
        },
        user: {
          name: user.name,
          email: user.email,
        },
        requestMetadata: apiRequestMetadata.requestMetadata,
      }),
    });

    return {
      legalHoldBlocked: false as const,
      deletedEnvelopeItem,
      versionDocumentDataIds: Array.from(new Set(itemVersions.map((version) => version.documentDataId))),
    };
  });

  if (result.legalHoldBlocked) {
    await assertEnvelopeNotUnderLegalHold({
      envelope: {
        id: envelopeId,
        legalHold: true,
        legalHoldReason: result.legalHoldReason,
      },
      attemptedAction: 'ITEM_DELETE',
      actorUser: user,
      metadata: apiRequestMetadata,
    });
    return;
  }

  const candidateDocDataIds = Array.from(
    new Set([result.deletedEnvelopeItem.documentData.id, ...result.versionDocumentDataIds]),
  );

  await prisma.documentData.deleteMany({
    where: {
      id: {
        in: candidateDocDataIds,
      },
      envelopeItem: {
        is: null,
      },
    },
  });
};
