import { createCipheriv, createDecipheriv, createHash, createHmac, hkdfSync, randomBytes } from 'node:crypto';
import { prisma } from '@documenso/prisma';
import { EncryptionKeyStatus } from '@prisma/client';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { env } from '../../utils/env';

// 18-byte container magic header for AES-256-GCM CMEK encrypted payloads.
export const CMEK_ENVELOPE_MAGIC = Buffer.from('DOCUMENSO_CMEK_V1\0', 'ascii');
const GCM_IV_BYTES = 12;
const GCM_AUTH_TAG_BYTES = 16;
const DEK_BYTES = 32;

export type KmsGenerateDataKeyResult = {
  plaintextDek: Buffer;
  wrappedDekBase64: string;
};

export type KmsKeyWrapper = {
  generateDataKey: (input: {
    kmsKeyArn: string;
    kmsRegion: string;
    encryptionContext: Record<string, string>;
  }) => Promise<KmsGenerateDataKeyResult>;
  decryptDataKey: (input: {
    kmsKeyArn: string;
    kmsRegion: string;
    wrappedDekBase64: string;
    encryptionContext: Record<string, string>;
  }) => Promise<Buffer>;
};

export const isCmekEncryptedPayload = (bytes: Uint8Array): boolean => {
  if (bytes.byteLength < CMEK_ENVELOPE_MAGIC.byteLength + GCM_IV_BYTES + GCM_AUTH_TAG_BYTES) {
    return false;
  }

  for (let i = 0; i < CMEK_ENVELOPE_MAGIC.byteLength; i += 1) {
    if (bytes[i] !== CMEK_ENVELOPE_MAGIC[i]) {
      return false;
    }
  }

  return true;
};

const buildEnvelopeAad = (organisationId: string, envelopeId: string): Buffer => {
  return Buffer.from(`documenso:cmek:v1:org:${organisationId}:env:${envelopeId}`, 'utf8');
};

export const encryptBytesWithDek = ({
  dek,
  plaintext,
  organisationId,
  envelopeId,
}: {
  dek: Buffer;
  plaintext: Uint8Array;
  organisationId: string;
  envelopeId: string;
}): Buffer => {
  if (dek.byteLength !== DEK_BYTES) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, {
      message: 'Invalid AES-256-GCM DEK length',
      statusCode: 500,
    });
  }

  const iv = randomBytes(GCM_IV_BYTES);
  const cipher = createCipheriv('aes-256-gcm', dek, iv);
  cipher.setAAD(buildEnvelopeAad(organisationId, envelopeId));

  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return Buffer.concat([CMEK_ENVELOPE_MAGIC, iv, authTag, ciphertext]);
};

export const decryptBytesWithDek = ({
  dek,
  payload,
  organisationId,
  envelopeId,
}: {
  dek: Buffer;
  payload: Uint8Array;
  organisationId: string;
  envelopeId: string;
}): Buffer => {
  if (dek.byteLength !== DEK_BYTES) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, {
      message: 'Invalid AES-256-GCM DEK length',
      statusCode: 500,
    });
  }

  if (!isCmekEncryptedPayload(payload)) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, {
      message: 'Payload is not a valid CMEK encrypted container',
      statusCode: 400,
    });
  }

  const buf = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  const ivStart = CMEK_ENVELOPE_MAGIC.byteLength;
  const tagStart = ivStart + GCM_IV_BYTES;
  const cipherStart = tagStart + GCM_AUTH_TAG_BYTES;

  const iv = buf.subarray(ivStart, tagStart);
  const authTag = buf.subarray(tagStart, cipherStart);
  const ciphertext = buf.subarray(cipherStart);

  try {
    const decipher = createDecipheriv('aes-256-gcm', dek, iv);
    decipher.setAAD(buildEnvelopeAad(organisationId, envelopeId));
    decipher.setAuthTag(authTag);

    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new AppError(AppErrorCode.FORBIDDEN, {
      message: 'Unable to decrypt envelope payload with current encryption key',
      statusCode: 403,
    });
  }
};

const deriveLocalKek = (kmsKeyArn: string, masterKey: string): Buffer => {
  return Buffer.from(
    hkdfSync(
      'sha256',
      Buffer.from(masterKey, 'utf8'),
      Buffer.from('documenso-local-kms-v1', 'utf8'),
      Buffer.from(kmsKeyArn, 'utf8'),
      32,
    ),
  );
};

const canonicalContextAad = (ctx: Record<string, string>): Buffer => {
  const sorted = Object.keys(ctx)
    .sort()
    .map((k) => `${k}=${ctx[k]}`)
    .join('&');
  return Buffer.from(sorted, 'utf8');
};

/**
 * Local HKDF-backed KEK wrapper strictly for `local-kms://` ARNs in non-production
 * or explicitly enabled local KMS environments. Never permitted for real `arn:aws:kms:` keys.
 */
export const createLocalKmsKeyWrapper = (
  masterSecret = env('NEXT_PRIVATE_ENCRYPTION_KEY') || 'documenso-local-kms-dev-secret',
): KmsKeyWrapper => {
  const isAllowed = env('NODE_ENV') !== 'production' || env('NEXT_PRIVATE_ALLOW_LOCAL_KMS') === 'true';

  return {
    generateDataKey: async ({ kmsKeyArn, encryptionContext }) => {
      if (!isAllowed || !kmsKeyArn.startsWith('local-kms://')) {
        throw new AppError(AppErrorCode.FORBIDDEN, {
          message: 'Local KMS wrapper is disabled for this key ARN',
          statusCode: 403,
        });
      }

      const plaintextDek = randomBytes(DEK_BYTES);
      const kek = deriveLocalKek(kmsKeyArn, masterSecret);
      const iv = randomBytes(GCM_IV_BYTES);
      const cipher = createCipheriv('aes-256-gcm', kek, iv);
      cipher.setAAD(canonicalContextAad(encryptionContext));
      const wrapped = Buffer.concat([cipher.update(plaintextDek), cipher.final()]);
      const tag = cipher.getAuthTag();
      kek.fill(0);

      return {
        plaintextDek,
        wrappedDekBase64: Buffer.concat([iv, tag, wrapped]).toString('base64'),
      };
    },

    decryptDataKey: async ({ kmsKeyArn, wrappedDekBase64, encryptionContext }) => {
      if (!isAllowed || !kmsKeyArn.startsWith('local-kms://')) {
        throw new AppError(AppErrorCode.FORBIDDEN, {
          message: 'Local KMS wrapper is disabled for this key ARN',
          statusCode: 403,
        });
      }

      const raw = Buffer.from(wrappedDekBase64, 'base64');

      if (raw.byteLength < GCM_IV_BYTES + GCM_AUTH_TAG_BYTES + DEK_BYTES) {
        throw new AppError(AppErrorCode.FORBIDDEN, {
          message: 'Corrupt wrapped DEK',
          statusCode: 403,
        });
      }

      const kek = deriveLocalKek(kmsKeyArn, masterSecret);
      const iv = raw.subarray(0, GCM_IV_BYTES);
      const tag = raw.subarray(GCM_IV_BYTES, GCM_IV_BYTES + GCM_AUTH_TAG_BYTES);
      const ciphertext = raw.subarray(GCM_IV_BYTES + GCM_AUTH_TAG_BYTES);

      try {
        const decipher = createDecipheriv('aes-256-gcm', kek, iv);
        decipher.setAAD(canonicalContextAad(encryptionContext));
        decipher.setAuthTag(tag);

        return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
      } catch {
        throw new AppError(AppErrorCode.FORBIDDEN, {
          message: 'Failed to unwrap envelope DEK',
          statusCode: 403,
        });
      } finally {
        kek.fill(0);
      }
    },
  };
};

const sha256Hex = (data: string): string => createHash('sha256').update(data, 'utf8').digest('hex');
const hmacSha256 = (key: Buffer | string, data: string): Buffer =>
  createHmac('sha256', key).update(data, 'utf8').digest();

/**
 * Pure AWS SigV4 KMS REST client (`TrentService.GenerateDataKey` & `TrentService.Decrypt`).
 */
export const createAwsKmsKeyWrapper = ({
  accessKeyId = env('NEXT_PRIVATE_AWS_KMS_ACCESS_KEY_ID') || env('AWS_ACCESS_KEY_ID') || '',
  secretAccessKey = env('NEXT_PRIVATE_AWS_KMS_SECRET_ACCESS_KEY') || env('AWS_SECRET_ACCESS_KEY') || '',
  sessionToken = env('AWS_SESSION_TOKEN') || undefined,
  fetchImpl = fetch,
}: {
  accessKeyId?: string;
  secretAccessKey?: string;
  sessionToken?: string;
  fetchImpl?: typeof fetch;
} = {}): KmsKeyWrapper => {
  const invokeKms = async <TResponse>(
    kmsRegion: string,
    action: 'GenerateDataKey' | 'Decrypt',
    payload: Record<string, unknown>,
  ): Promise<TResponse> => {
    if (!accessKeyId || !secretAccessKey) {
      throw new AppError(AppErrorCode.NOT_SETUP, {
        message: 'AWS KMS credentials are not configured',
        statusCode: 503,
      });
    }

    if (!/^[a-z0-9-]+$/.test(kmsRegion)) {
      throw new AppError(AppErrorCode.INVALID_BODY, {
        message: 'Invalid AWS KMS region',
        statusCode: 400,
      });
    }

    const host = `kms.${kmsRegion}.amazonaws.com`;
    const target = `TrentService.${action}`;
    const body = JSON.stringify(payload);
    const now = new Date();
    const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
    const dateStamp = amzDate.slice(0, 8);
    const payloadHash = sha256Hex(body);

    const headersToSign: Record<string, string> = {
      'content-type': 'application/x-amz-json-1.1',
      host,
      'x-amz-date': amzDate,
      'x-amz-target': target,
      ...(sessionToken ? { 'x-amz-security-token': sessionToken } : {}),
    };

    const sortedKeys = Object.keys(headersToSign).sort();
    const canonicalHeaders = sortedKeys.map((k) => `${k}:${headersToSign[k]}\n`).join('');
    const signedHeaders = sortedKeys.join(';');
    const canonicalRequest = `POST\n/\n\n${canonicalHeaders}\n${signedHeaders}\n${payloadHash}`;

    const credentialScope = `${dateStamp}/${kmsRegion}/kms/aws4_request`;
    const stringToSign = `AWS4-HMAC-SHA256\n${amzDate}\n${credentialScope}\n${sha256Hex(canonicalRequest)}`;

    const kDate = hmacSha256(`AWS4${secretAccessKey}`, dateStamp);
    const kRegion = hmacSha256(kDate, kmsRegion);
    const kService = hmacSha256(kRegion, 'kms');
    const kSigning = hmacSha256(kService, 'aws4_request');
    const signature = hmacSha256(kSigning, stringToSign).toString('hex');

    const authorization = `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

    const response = await fetchImpl(`https://${host}/`, {
      method: 'POST',
      headers: {
        ...headersToSign,
        Authorization: authorization,
      },
      body,
    });

    if (!response.ok) {
      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: `AWS KMS ${action} failed (${response.status})`,
        statusCode: 403,
      });
    }

    return (await response.json()) as TResponse;
  };

  return {
    generateDataKey: async ({ kmsKeyArn, kmsRegion, encryptionContext }) => {
      const result = await invokeKms<{ Plaintext: string; CiphertextBlob: string }>(kmsRegion, 'GenerateDataKey', {
        KeyId: kmsKeyArn,
        KeySpec: 'AES_256',
        EncryptionContext: encryptionContext,
      });

      return {
        plaintextDek: Buffer.from(result.Plaintext, 'base64'),
        wrappedDekBase64: result.CiphertextBlob,
      };
    },

    decryptDataKey: async ({ kmsKeyArn, kmsRegion, wrappedDekBase64, encryptionContext }) => {
      const result = await invokeKms<{ Plaintext: string }>(kmsRegion, 'Decrypt', {
        KeyId: kmsKeyArn,
        CiphertextBlob: wrappedDekBase64,
        EncryptionContext: encryptionContext,
      });

      return Buffer.from(result.Plaintext, 'base64');
    },
  };
};

export const resolveKmsWrapperForArn = (kmsKeyArn: string, override?: KmsKeyWrapper): KmsKeyWrapper => {
  if (override) {
    return override;
  }

  if (kmsKeyArn.startsWith('local-kms://')) {
    return createLocalKmsKeyWrapper();
  }

  return createAwsKmsKeyWrapper();
};

export const encryptEnvelopeBytesForOrg = async ({
  organisationId,
  envelopeId,
  plaintext,
  kmsWrapper,
}: {
  organisationId: string;
  envelopeId: string;
  plaintext: Uint8Array;
  kmsWrapper?: KmsKeyWrapper;
}): Promise<{ encrypted: boolean; bytes: Uint8Array }> => {
  const orgKey = await prisma.organisationEncryptionKey.findUnique({
    where: {
      organisationId,
    },
  });

  if (!orgKey) {
    return {
      encrypted: false,
      bytes: plaintext,
    };
  }

  if (orgKey.status === EncryptionKeyStatus.REVOKED) {
    throw new AppError(AppErrorCode.FORBIDDEN, {
      message: 'Organisation encryption key has been revoked',
      statusCode: 403,
    });
  }

  const wrapper = resolveKmsWrapperForArn(orgKey.kmsKeyArn, kmsWrapper);
  const encryptionContext = {
    organisationId,
    envelopeId,
  };

  const existingDek = await prisma.envelopeDek.findUnique({
    where: {
      envelopeId,
    },
  });

  let plaintextDek: Buffer;

  if (existingDek) {
    if (existingDek.destroyedAt !== null) {
      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'Envelope encryption key has been destroyed',
        statusCode: 403,
      });
    }

    plaintextDek = await wrapper.decryptDataKey({
      kmsKeyArn: existingDek.kmsKeyArn,
      kmsRegion: orgKey.kmsRegion,
      wrappedDekBase64: existingDek.wrappedDekBase64,
      encryptionContext,
    });
  } else {
    const generated = await wrapper.generateDataKey({
      kmsKeyArn: orgKey.kmsKeyArn,
      kmsRegion: orgKey.kmsRegion,
      encryptionContext,
    });
    plaintextDek = generated.plaintextDek;

    await prisma.envelopeDek.create({
      data: {
        envelopeId,
        organisationId,
        kmsKeyArn: orgKey.kmsKeyArn,
        wrappedDekBase64: generated.wrappedDekBase64,
      },
    });
  }

  try {
    const encryptedBytes = encryptBytesWithDek({
      dek: plaintextDek,
      plaintext,
      organisationId,
      envelopeId,
    });

    return {
      encrypted: true,
      bytes: encryptedBytes,
    };
  } finally {
    plaintextDek.fill(0);
  }
};

export const decryptEnvelopeBytesForOrg = async ({
  organisationId,
  envelopeId,
  payload,
  kmsWrapper,
}: {
  organisationId: string;
  envelopeId: string;
  payload: Uint8Array;
  kmsWrapper?: KmsKeyWrapper;
}): Promise<Uint8Array> => {
  if (!isCmekEncryptedPayload(payload)) {
    return payload;
  }

  const [orgKey, dekRecord] = await Promise.all([
    prisma.organisationEncryptionKey.findUnique({
      where: {
        organisationId,
      },
    }),
    prisma.envelopeDek.findUnique({
      where: {
        envelopeId,
      },
    }),
  ]);

  if (
    !orgKey ||
    orgKey.status === EncryptionKeyStatus.REVOKED ||
    !dekRecord ||
    dekRecord.destroyedAt !== null ||
    dekRecord.organisationId !== organisationId ||
    dekRecord.kmsKeyArn !== orgKey.kmsKeyArn
  ) {
    throw new AppError(AppErrorCode.FORBIDDEN, {
      message: 'Envelope encryption key is revoked or unavailable',
      statusCode: 403,
    });
  }

  const wrapper = resolveKmsWrapperForArn(orgKey.kmsKeyArn, kmsWrapper);
  const plaintextDek = await wrapper.decryptDataKey({
    kmsKeyArn: orgKey.kmsKeyArn,
    kmsRegion: orgKey.kmsRegion,
    wrappedDekBase64: dekRecord.wrappedDekBase64,
    encryptionContext: {
      organisationId,
      envelopeId,
    },
  });

  try {
    return decryptBytesWithDek({
      dek: plaintextDek,
      payload,
      organisationId,
      envelopeId,
    });
  } finally {
    plaintextDek.fill(0);
  }
};
