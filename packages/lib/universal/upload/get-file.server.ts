import { prisma } from '@documenso/prisma';
import { DocumentDataType } from '@prisma/client';
import { base64 } from '@scure/base';
import { match } from 'ts-pattern';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { decryptEnvelopeBytesForOrg, isCmekEncryptedPayload } from '../../server-only/crypto/cmek-envelope';
import { getPresignGetUrl } from './server-actions';

export type CmekContext =
  | {
      organisationId: string;
      envelopeId: string;
    }
  | {
      teamId: number;
      envelopeId: string;
    };

export type GetFileOptions = {
  type: DocumentDataType;
  data: string;
  cmekContext?: CmekContext;
};

export const resolveCmekOrganisationId = async (cmekContext: CmekContext): Promise<string | null> => {
  if ('organisationId' in cmekContext) {
    return cmekContext.organisationId;
  }

  const team = await prisma.team.findUnique({
    where: {
      id: cmekContext.teamId,
    },
    select: {
      organisationId: true,
    },
  });

  return team?.organisationId ?? null;
};

export const getRawFileBytesServerSide = async ({
  type,
  data,
}: {
  type: DocumentDataType;
  data: string;
}): Promise<Uint8Array> => {
  return await match(type)
    .with(DocumentDataType.BYTES, () => getFileFromBytes(data))
    .with(DocumentDataType.BYTES_64, () => getFileFromBytes64(data))
    .with(DocumentDataType.S3_PATH, async () => getFileFromS3(data))
    .exhaustive();
};

export const getFileServerSide = async ({ type, data, cmekContext }: GetFileOptions) => {
  const rawBytes = await getRawFileBytesServerSide({ type, data });

  if (isCmekEncryptedPayload(rawBytes)) {
    if (!cmekContext) {
      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'Encrypted envelope requires organisation encryption context',
        statusCode: 403,
      });
    }

    const organisationId = await resolveCmekOrganisationId(cmekContext);

    if (!organisationId) {
      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'Organisation encryption context could not be resolved',
        statusCode: 403,
      });
    }

    return await decryptEnvelopeBytesForOrg({
      organisationId,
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
