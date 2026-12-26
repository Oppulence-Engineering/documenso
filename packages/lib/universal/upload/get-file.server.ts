import { DocumentDataType } from '@prisma/client';
import { base64 } from '@scure/base';
import { match } from 'ts-pattern';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { decryptEnvelopeBytesForOrg, isCmekEncryptedPayload } from '../../server-only/crypto/cmek-envelope';
import { getPresignGetUrl } from './server-actions';

export type GetFileOptions = {
  type: DocumentDataType;
  data: string;
  cmekContext?: {
    organisationId: string;
    envelopeId: string;
  };
};

export const getFileServerSide = async ({ type, data, cmekContext }: GetFileOptions) => {
  const rawBytes = await match(type)
    .with(DocumentDataType.BYTES, () => getFileFromBytes(data))
    .with(DocumentDataType.BYTES_64, () => getFileFromBytes64(data))
    .with(DocumentDataType.S3_PATH, async () => getFileFromS3(data))
    .exhaustive();

  if (isCmekEncryptedPayload(rawBytes)) {
    if (!cmekContext) {
      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'Encrypted envelope requires organisation encryption context',
        statusCode: 403,
      });
    }

    return await decryptEnvelopeBytesForOrg({
      organisationId: cmekContext.organisationId,
      envelopeId: cmekContext.envelopeId,
      payload: rawBytes,
    });
  }

  return rawBytes;
};

const getFileFromBytes = (data: string) => {
  const encoder = new TextEncoder();

  const binaryData = encoder.encode(data);

  return binaryData;
};

const getFileFromBytes64 = (data: string) => {
  const binaryData = base64.decode(data);

  return binaryData;
};

const getFileFromS3 = async (key: string) => {
  const { url } = await getPresignGetUrl(key);

  const response = await fetch(url, {
    method: 'GET',
  });

  if (!response.ok) {
    throw new Error(`Failed to get file "${key}", failed with status code ${response.status}`);
  }

  const buffer = await response.arrayBuffer();

  const binaryData = new Uint8Array(buffer);

  return binaryData;
};
