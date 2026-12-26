import { prisma } from '@documenso/prisma';
import { AppError, AppErrorCode } from '../../errors/app-error';
import { DataContentType, ZDataContentMetaSchema } from '../../types/data-content-meta';
import { generateDatabaseId } from '../../universal/id';
import { putFileServerSide } from '../../universal/upload/put-file.server';
import type { TenantKeyScope } from '../../universal/upload/tenant-key';
import { getNormalizedImageFileName, type NormalizeImageOptions, normalizeImage } from './normalize-image';

export type CreateDataContentImageOptions = {
  file: {
    name: string;
    arrayBuffer: () => Promise<ArrayBuffer>;
  };
  normalizeOptions?: NormalizeImageOptions;
  tenant?: TenantKeyScope;
};

export const createDataContentImage = async ({ file, normalizeOptions, tenant }: CreateDataContentImageOptions) => {
  const normalized = await normalizeImage(Buffer.from(await file.arrayBuffer()), normalizeOptions);

  const fileName = getNormalizedImageFileName(file.name, normalized.mimeType);

  // Validated before anything is written to storage so a bad name or dimension
  // cannot leave behind an orphaned object.
  const parsedMetadata = ZDataContentMetaSchema.safeParse({
    type: DataContentType.IMAGE,
    width: normalized.width,
    height: normalized.height,
    mimeType: normalized.mimeType,
    fileName,
    fileSize: normalized.buffer.byteLength,
  });

  if (!parsedMetadata.success) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: 'Invalid image meta',
    });
  }

  const { type, data } = await putFileServerSide(
    {
      name: fileName,
      type: normalized.mimeType,
      arrayBuffer: async () => Promise.resolve(normalized.buffer),
    },
    tenant ? { tenant } : undefined,
  );

  return await prisma.dataContent.create({
    data: {
      id: generateDatabaseId('data'),
      type,
      data,
      metadata: parsedMetadata.data,
    },
  });
};
