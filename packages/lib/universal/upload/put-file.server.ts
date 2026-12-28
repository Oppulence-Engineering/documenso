import { env } from '@documenso/lib/utils/env';
import { PDF } from '@libpdf/core';
import { DocumentDataType } from '@prisma/client';
import { base64 } from '@scure/base';
import { match } from 'ts-pattern';

import { AppError } from '../../errors/app-error';
import { encryptEnvelopeBytesForOrg } from '../../server-only/crypto/cmek-envelope';
import { createEnvelopeBudget } from '../../server-only/document-conversion/envelope-budget';
import { createDocumentData } from '../../server-only/document-data/create-document-data';
import { normalizePdf } from '../../server-only/pdf/normalize-pdf';
import { type CmekContext, resolveCmekOrganisationId } from './get-file.server';
import { resolveTenantKeyPrefix, uploadS3File } from './server-actions';
import type { TenantKeyScope } from './tenant-key';

type File = {
  name: string;
  type: string;
  arrayBuffer: () => Promise<ArrayBuffer | Uint8Array>;
};

export type PutPdfFileOptions = {
  initialData?: string;
  tenant?: TenantKeyScope;
  cmekContext?: CmekContext;
};

/**
 * Uploads a document file to the appropriate storage location and creates
 * a document data record.
 */
export const putPdfFileServerSide = async (file: File, initialDataOrOptions?: string | PutPdfFileOptions) => {
  const options: PutPdfFileOptions =
    typeof initialDataOrOptions === 'string' ? { initialData: initialDataOrOptions } : (initialDataOrOptions ?? {});

  const { documentData, filePageCount } = await stagePdfFile(file, options);

  return {
    documentData: await createDocumentData(documentData),
    filePageCount,
  };
};

export const stagePdfFile = async (file: File, options: PutPdfFileOptions) => {
  const arrayBuffer = await file.arrayBuffer();

  const pdf = await PDF.load(new Uint8Array(arrayBuffer)).catch((e) => {
    console.error(`PDF upload parse error: ${e.message}`);

    throw new AppError('INVALID_DOCUMENT_FILE');
  });

  if (pdf.isEncrypted) {
    throw new AppError('INVALID_DOCUMENT_FILE');
  }

  if (!file.name.endsWith('.pdf')) {
    file.name = `${file.name}.pdf`;
  }

  const filePageCount = pdf.getPageCount();
  const { type, data } = await putFileServerSide(file, {
    tenant: options.tenant,
    cmekContext: options.cmekContext,
  });

  return {
    documentData: { type, data, initialData: options.initialData || data },
    filePageCount,
  };
};

type PutNormalizedPdfFileOptions = {
  enforceUploadLimits?: boolean;
  flattenForm?: boolean;
  initialData?: string;
  tenant?: TenantKeyScope;
  cmekContext?: CmekContext;
};

/**
 * Uploads a pdf file and normalizes it.
 */
export const putNormalizedPdfFileServerSide = async (
  file: File,
  { initialData, tenant, cmekContext, enforceUploadLimits, ...normalizePdfOptions }: PutNormalizedPdfFileOptions = {},
) => {
  const buffer = Buffer.from(await file.arrayBuffer());

  const budget = enforceUploadLimits ? createEnvelopeBudget() : undefined;
  budget?.input(buffer.length);
  const { pdf: normalized, pageCount } = await normalizePdf(buffer, normalizePdfOptions);
  budget?.output(normalized.length, pageCount);

  const fileName = file.name.endsWith('.pdf') ? file.name : `${file.name}.pdf`;

  const uploadedFile = await putFileServerSide(
    {
      name: fileName,
      type: 'application/pdf',
      arrayBuffer: async () => Promise.resolve(normalized),
    },
    { tenant, cmekContext },
  );

  const documentData = await createDocumentData({
    type: uploadedFile.type,
    data: uploadedFile.data,
    initialData,
  });

  return {
    documentData,
    filePageCount: pageCount,
  };
};

export type PutFileServerSideOptions = {
  tenant?: TenantKeyScope;
  tenantPrefixOverride?: string;
  cmekContext?: CmekContext;
};

const maybeEncryptFileForCmek = async (file: File, cmekContext?: CmekContext): Promise<File> => {
  if (!cmekContext) {
    return file;
  }

  const organisationId = await resolveCmekOrganisationId(cmekContext);

  if (!organisationId) {
    return file;
  }

  const rawBytes = Buffer.from(await file.arrayBuffer());
  const { bytes, encrypted } = await encryptEnvelopeBytesForOrg({
    organisationId,
    envelopeId: cmekContext.envelopeId,
    plaintext: rawBytes,
  });

  if (!encrypted) {
    return {
      ...file,
      arrayBuffer: async () => Promise.resolve(rawBytes),
    };
  }

  return {
    ...file,
    arrayBuffer: async () => Promise.resolve(bytes),
  };
};

/**
 * Uploads a file to the appropriate storage location.
 */
export const putFileServerSide = async (file: File, options?: PutFileServerSideOptions) => {
  const fileToStore = await maybeEncryptFileForCmek(file, options?.cmekContext);
  const NEXT_PUBLIC_UPLOAD_TRANSPORT = env('NEXT_PUBLIC_UPLOAD_TRANSPORT');

  return await match(NEXT_PUBLIC_UPLOAD_TRANSPORT)
    .with('s3', async () => putFileInObjectStorage(fileToStore, options))
    .with('azure-blob', async () => putFileInObjectStorage(fileToStore, options))
    .otherwise(async () => putFileInDatabase(fileToStore));
};

const putFileInDatabase = async (file: File) => {
  const contents = await file.arrayBuffer();

  const binaryData = new Uint8Array(contents);

  const asciiData = base64.encode(binaryData);

  return {
    type: DocumentDataType.BYTES_64,
    data: asciiData,
  };
};

const putFileInObjectStorage = async (file: File, options?: PutFileServerSideOptions) => {
  const buffer = await file.arrayBuffer();

  const blob = new Blob([buffer], { type: file.type });

  const newFile = new File([blob], file.name, {
    type: file.type,
  });

  const tenantPrefix = options?.tenantPrefixOverride ?? (await resolveTenantKeyPrefix(options?.tenant));

  const { key } = await uploadS3File(newFile, { tenantPrefix });

  return {
    type: DocumentDataType.S3_PATH,
    data: key,
  };
};
