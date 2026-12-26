import { prisma } from '@documenso/prisma';
import { DocumentDataType, EncryptionKeyStatus } from '@prisma/client';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { getRawFileBytesServerSide } from '../../universal/upload/get-file.server';
import { getStorageProvider } from '../../universal/upload/providers';
import { putFileServerSide } from '../../universal/upload/put-file.server';
import { isCmekEncryptedPayload } from './cmek-envelope';

/**
 * Encrypts any plaintext `DocumentData` payloads attached to a newly created
 * envelope when the organisation has an active AWS KMS CMEK key configured.
 *
 * Runs immediately after the `Envelope` row is committed so `EnvelopeDek.envelopeId`
 * satisfies its foreign key constraint without leaving plaintext at rest.
 */
export const encryptExistingEnvelopeDocumentDataIfCmekEnabled = async ({
  organisationId,
  teamId,
  envelopeId,
}: {
  organisationId: string;
  teamId: number;
  envelopeId: string;
}): Promise<void> => {
  const orgKey = await prisma.organisationEncryptionKey.findUnique({
    where: {
      organisationId,
    },
    select: {
      status: true,
    },
  });

  if (!orgKey) {
    return;
  }

  if (orgKey.status === EncryptionKeyStatus.REVOKED) {
    throw new AppError(AppErrorCode.FORBIDDEN, {
      message: 'Organisation encryption key has been revoked',
      statusCode: 403,
    });
  }

  if (orgKey.status !== EncryptionKeyStatus.ACTIVE) {
    return;
  }

  const envelopeItems = await prisma.envelopeItem.findMany({
    where: {
      envelopeId,
    },
    include: {
      documentData: true,
    },
  });

  const cmekContext = {
    organisationId,
    envelopeId,
  };

  for (const item of envelopeItems) {
    const docData = item.documentData;

    if (!docData) {
      continue;
    }

    const encryptFieldValue = async (
      storageType: DocumentDataType,
      rawValue: string,
      fileName: string,
    ): Promise<{ type: DocumentDataType; value: string; oldS3Key: string | null }> => {
      if (!rawValue) {
        return { type: storageType, value: rawValue, oldS3Key: null };
      }

      const rawBytes = await getRawFileBytesServerSide({
        type: storageType,
        data: rawValue,
      });

      if (isCmekEncryptedPayload(rawBytes)) {
        return { type: storageType, value: rawValue, oldS3Key: null };
      }

      const stored = await putFileServerSide(
        {
          name: fileName,
          type: 'application/pdf',
          arrayBuffer: async () => Promise.resolve(rawBytes),
        },
        {
          tenant: {
            organisationId,
            teamId,
          },
          cmekContext,
        },
      );

      return {
        type: stored.type,
        value: stored.data,
        oldS3Key: storageType === DocumentDataType.S3_PATH && stored.data !== rawValue ? rawValue : null,
      };
    };

    const encryptedData = await encryptFieldValue(docData.type, docData.data, `${item.title || 'document'}.pdf`);

    let encryptedInitialData = encryptedData;

    if (docData.initialData !== docData.data) {
      encryptedInitialData = await encryptFieldValue(
        docData.type,
        docData.initialData,
        `${item.title || 'document'}_initial.pdf`,
      );
    }

    await prisma.documentData.update({
      where: {
        id: docData.id,
      },
      data: {
        type: encryptedData.type,
        data: encryptedData.value,
        initialData: encryptedInitialData.value,
      },
    });

    const oldS3Keys = Array.from(
      new Set([encryptedData.oldS3Key, encryptedInitialData.oldS3Key].filter((k): k is string => Boolean(k))),
    );

    if (oldS3Keys.length > 0) {
      const storageProvider = getStorageProvider();

      await Promise.allSettled(oldS3Keys.map((key) => storageProvider.deleteFile(key)));
    }
  }
};
