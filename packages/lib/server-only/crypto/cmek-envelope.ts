import { createCipheriv, createDecipheriv, createHash, createHmac, hkdfSync, randomBytes } from 'node:crypto';
import { prisma } from '@documenso/prisma';
import { EncryptionKeyStatus, Prisma } from '@prisma/client';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { env } from '../../utils/env';

// 18-byte container magic header for AES-256-GCM CMEK encrypted payloads.
export const CMEK_ENVELOPE_MAGIC = Buffer.from('DOCUMENSO_CMEK_V1\0', 'ascii');
const GCM_IV_BYTES = 12;
const GCM_AUTH_TAG_BYTES = 16;
const DEK_BYTES = 32;
const AWS_KMS_TIMEOUT_MS = 10_000;
const AWS_KMS_ARN_RE = /^arn:(aws|aws-us-gov|aws-cn):kms:([a-z0-9-]+):(\d{12}):(key|alias)\/[A-Za-z0-9/_-]+$/;

export type KmsGenerateDataKeyResult = {
  plaintextDek: Buffer;
  wrappedDekBase64: string;
  resolvedKeyArn?: string;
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

export const isLocalKmsAllowed = (): boolean => {
  const nodeEnv = env('NODE_ENV');
  return nodeEnv === 'development' || nodeEnv === 'test' || env('NEXT_PRIVATE_ALLOW_LOCAL_KMS') === 'true';
};

export const validateKmsKeyArnAndRegion = ({
  kmsKeyArn,
  kmsRegion,
}: {
  kmsKeyArn: string;
  kmsRegion: string;
}): void => {
  if (!/^[a-z0-9-]+$/.test(kmsRegion)) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: 'Invalid AWS KMS region',
      statusCode: 400,
    });
  }

  if (kmsKeyArn.startsWith('local-kms://')) {
    if (!isLocalKmsAllowed()) {
      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'local-kms:// key ARNs are disabled in this environment',
        statusCode: 403,
      });
    }

    return;
  }

  const match = AWS_KMS_ARN_RE.exec(kmsKeyArn);

  if (!match) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: 'Invalid AWS KMS key ARN format',
      statusCode: 400,
    });
  }

  const arnPartition = match[1];
  const arnRegion = match[2];

  if (arnRegion !== kmsRegion) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: `KMS key ARN region (${arnRegion}) does not match kmsRegion (${kmsRegion})`,
      statusCode: 400,
    });
  }

  const isPartitionRegionValid =
    (arnPartition === 'aws-cn' && kmsRegion.startsWith('cn-')) ||
    (arnPartition === 'aws-us-gov' && kmsRegion.startsWith('us-gov-')) ||
    (arnPartition === 'aws' && !kmsRegion.startsWith('cn-') && !kmsRegion.startsWith('us-gov-'));

  if (!isPartitionRegionValid) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: `KMS key ARN partition (${arnPartition}) is incompatible with kmsRegion (${kmsRegion})`,
      statusCode: 400,
    });
  }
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
 * Local HKDF-backed KEK wrapper strictly for `local-kms://` ARNs in development/test
 * or explicitly enabled local KMS environments. Fails closed if `NEXT_PRIVATE_ENCRYPTION_KEY` is missing.
 */
export const createLocalKmsKeyWrapper = (overrideSecret?: string): KmsKeyWrapper => {
  const resolveMasterSecret = (): string => {
    const master = overrideSecret ?? env('NEXT_PRIVATE_ENCRYPTION_KEY');

    if (!master) {
      throw new AppError(AppErrorCode.MISSING_ENV_VAR, {
        message: 'NEXT_PRIVATE_ENCRYPTION_KEY is required for local KMS encryption',
        statusCode: 500,
      });
    }

    return master;
  };

  return {
    generateDataKey: async ({ kmsKeyArn, encryptionContext }) => {
      if (!isLocalKmsAllowed() || !kmsKeyArn.startsWith('local-kms://')) {
        throw new AppError(AppErrorCode.FORBIDDEN, {
          message: 'Local KMS wrapper is disabled for this key ARN',
          statusCode: 403,
        });
      }

      const masterSecret = resolveMasterSecret();
      const plaintextDek = randomBytes(DEK_BYTES);
      const kek = deriveLocalKek(kmsKeyArn, masterSecret);

      try {
        const iv = randomBytes(GCM_IV_BYTES);
        const cipher = createCipheriv('aes-256-gcm', kek, iv);
        cipher.setAAD(canonicalContextAad(encryptionContext));
        const wrapped = Buffer.concat([cipher.update(plaintextDek), cipher.final()]);
        const tag = cipher.getAuthTag();

        return {
          plaintextDek,
          wrappedDekBase64: Buffer.concat([iv, tag, wrapped]).toString('base64'),
          resolvedKeyArn: kmsKeyArn,
        };
      } finally {
        kek.fill(0);
      }
    },

    decryptDataKey: async ({ kmsKeyArn, wrappedDekBase64, encryptionContext }) => {
      if (!isLocalKmsAllowed() || !kmsKeyArn.startsWith('local-kms://')) {
        throw new AppError(AppErrorCode.FORBIDDEN, {
          message: 'Local KMS wrapper is disabled for this key ARN',
          statusCode: 403,
        });
      }

      const masterSecret = resolveMasterSecret();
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

const resolveAwsKmsCredentials = (overrides?: {
  accessKeyId?: string;
  secretAccessKey?: string;
  sessionToken?: string;
}) => {
  if (overrides?.accessKeyId !== undefined || overrides?.secretAccessKey !== undefined) {
    return {
      accessKeyId: overrides.accessKeyId ?? '',
      secretAccessKey: overrides.secretAccessKey ?? '',
      sessionToken: overrides.sessionToken,
    };
  }

  const dedicatedAccessKey = env('NEXT_PRIVATE_AWS_KMS_ACCESS_KEY_ID');
  const dedicatedSecretKey = env('NEXT_PRIVATE_AWS_KMS_SECRET_ACCESS_KEY');

  // Resolve credential bundles atomically so static KMS credentials never inherit an
  // unrelated ambient ECS/EKS/Lambda AWS_SESSION_TOKEN.
  if (dedicatedAccessKey || dedicatedSecretKey) {
    return {
      accessKeyId: dedicatedAccessKey || '',
      secretAccessKey: dedicatedSecretKey || '',
      sessionToken: env('NEXT_PRIVATE_AWS_KMS_SESSION_TOKEN') || undefined,
    };
  }

  return {
    accessKeyId: env('AWS_ACCESS_KEY_ID') || '',
    secretAccessKey: env('AWS_SECRET_ACCESS_KEY') || '',
    sessionToken: env('AWS_SESSION_TOKEN') || undefined,
  };
};

/**
 * Pure AWS SigV4 KMS REST client (`TrentService.GenerateDataKey` & `TrentService.Decrypt`).
 */
export const createAwsKmsKeyWrapper = ({
  accessKeyId,
  secretAccessKey,
  sessionToken,
  fetchImpl = fetch,
}: {
  accessKeyId?: string;
  secretAccessKey?: string;
  sessionToken?: string;
  fetchImpl?: typeof fetch;
} = {}): KmsKeyWrapper => {
  const creds = resolveAwsKmsCredentials({ accessKeyId, secretAccessKey, sessionToken });

  const invokeKms = async <TResponse>(
    kmsRegion: string,
    action: 'GenerateDataKey' | 'Decrypt',
    payload: Record<string, unknown>,
  ): Promise<TResponse> => {
    if (!creds.accessKeyId || !creds.secretAccessKey) {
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

    const dnsSuffix = kmsRegion.startsWith('cn-') ? 'amazonaws.com.cn' : 'amazonaws.com';
    const host = `kms.${kmsRegion}.${dnsSuffix}`;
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
      ...(creds.sessionToken ? { 'x-amz-security-token': creds.sessionToken } : {}),
    };

    const sortedKeys = Object.keys(headersToSign).sort();
    const canonicalHeaders = sortedKeys.map((k) => `${k}:${headersToSign[k]}\n`).join('');
    const signedHeaders = sortedKeys.join(';');
    const canonicalRequest = `POST\n/\n\n${canonicalHeaders}\n${signedHeaders}\n${payloadHash}`;

    const credentialScope = `${dateStamp}/${kmsRegion}/kms/aws4_request`;
    const stringToSign = `AWS4-HMAC-SHA256\n${amzDate}\n${credentialScope}\n${sha256Hex(canonicalRequest)}`;

    const kDate = hmacSha256(`AWS4${creds.secretAccessKey}`, dateStamp);
    const kRegion = hmacSha256(kDate, kmsRegion);
    const kService = hmacSha256(kRegion, 'kms');
    const kSigning = hmacSha256(kService, 'aws4_request');
    const signature = hmacSha256(kSigning, stringToSign).toString('hex');

    const authorization = `AWS4-HMAC-SHA256 Credential=${creds.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

    const response = await fetchImpl(`https://${host}/`, {
      method: 'POST',
      headers: {
        ...headersToSign,
        Authorization: authorization,
      },
      body,
      signal: AbortSignal.timeout(AWS_KMS_TIMEOUT_MS),
    });

    if (!response.ok) {
      // Drain error body so Node's HTTP connection pool never leaks sockets.
      await response.text().catch(() => '');

      if (response.status >= 500 || response.status === 429) {
        throw new AppError(AppErrorCode.UNKNOWN_ERROR, {
          message: `AWS KMS ${action} temporarily unavailable (${response.status})`,
          statusCode: 503,
        });
      }

      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: `AWS KMS ${action} denied (${response.status})`,
        statusCode: 403,
      });
    }

    return (await response.json()) as TResponse;
  };

  return {
    generateDataKey: async ({ kmsKeyArn, kmsRegion, encryptionContext }) => {
      const result = await invokeKms<{ Plaintext?: unknown; CiphertextBlob?: unknown; KeyId?: unknown }>(
        kmsRegion,
        'GenerateDataKey',
        {
          KeyId: kmsKeyArn,
          KeySpec: 'AES_256',
          EncryptionContext: encryptionContext,
        },
      );

      if (typeof result.Plaintext !== 'string' || typeof result.CiphertextBlob !== 'string') {
        throw new AppError(AppErrorCode.UNKNOWN_ERROR, {
          message: 'Malformed AWS KMS GenerateDataKey response',
          statusCode: 503,
        });
      }

      return {
        plaintextDek: Buffer.from(result.Plaintext, 'base64'),
        wrappedDekBase64: result.CiphertextBlob,
        resolvedKeyArn: typeof result.KeyId === 'string' && result.KeyId.length > 0 ? result.KeyId : kmsKeyArn,
      };
    },

    decryptDataKey: async ({ kmsKeyArn, kmsRegion, wrappedDekBase64, encryptionContext }) => {
      const result = await invokeKms<{ Plaintext?: unknown }>(kmsRegion, 'Decrypt', {
        KeyId: kmsKeyArn,
        CiphertextBlob: wrappedDekBase64,
        EncryptionContext: encryptionContext,
      });

      if (typeof result.Plaintext !== 'string') {
        throw new AppError(AppErrorCode.UNKNOWN_ERROR, {
          message: 'Malformed AWS KMS Decrypt response',
          statusCode: 503,
        });
      }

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

export const assertOrgEncryptionKeyNotRevoked = async (organisationId: string): Promise<void> => {
  const orgKey = await prisma.organisationEncryptionKey.findUnique({
    where: {
      organisationId,
    },
    select: {
      status: true,
    },
  });

  if (orgKey?.status === EncryptionKeyStatus.REVOKED) {
    throw new AppError(AppErrorCode.FORBIDDEN, {
      message: 'Organisation encryption key has been revoked',
      statusCode: 403,
    });
  }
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

  const encryptionContext = {
    organisationId,
    envelopeId,
  };

  const existingDek = await prisma.envelopeDek.findUnique({
    where: {
      envelopeId,
    },
  });

  let plaintextDek: Buffer | null = null;

  try {
    if (existingDek) {
      if (existingDek.organisationId !== organisationId || existingDek.destroyedAt !== null) {
        throw new AppError(AppErrorCode.FORBIDDEN, {
          message: 'Envelope encryption key is unavailable or destroyed',
          statusCode: 403,
        });
      }

      const existingWrapper = resolveKmsWrapperForArn(existingDek.kmsKeyArn, kmsWrapper);
      plaintextDek = await existingWrapper.decryptDataKey({
        kmsKeyArn: existingDek.kmsKeyArn,
        kmsRegion: existingDek.kmsRegion,
        wrappedDekBase64: existingDek.wrappedDekBase64,
        encryptionContext,
      });
    } else {
      const activeWrapper = resolveKmsWrapperForArn(orgKey.kmsKeyArn, kmsWrapper);
      const generated = await activeWrapper.generateDataKey({
        kmsKeyArn: orgKey.kmsKeyArn,
        kmsRegion: orgKey.kmsRegion,
        encryptionContext,
      });
      plaintextDek = generated.plaintextDek;

      try {
        await prisma.envelopeDek.create({
          data: {
            envelopeId,
            organisationId,
            kmsKeyArn: generated.resolvedKeyArn ?? orgKey.kmsKeyArn,
            kmsRegion: orgKey.kmsRegion,
            wrappedDekBase64: generated.wrappedDekBase64,
          },
        });
      } catch (err) {
        const isDuplicate = err instanceof Prisma.PrismaClientKnownRequestError && err.code === 'P2002';

        if (!isDuplicate) {
          throw err;
        }

        // Concurrent request won the EnvelopeDek insert race: zero our losing DEK and unwrap the winner.
        plaintextDek.fill(0);
        plaintextDek = null;

        const winningDek = await prisma.envelopeDek.findUnique({
          where: {
            envelopeId,
          },
        });

        if (!winningDek || winningDek.organisationId !== organisationId || winningDek.destroyedAt !== null) {
          throw new AppError(AppErrorCode.FORBIDDEN, {
            message: 'Envelope encryption key is unavailable or destroyed',
            statusCode: 403,
          });
        }

        const winnerWrapper = resolveKmsWrapperForArn(winningDek.kmsKeyArn, kmsWrapper);
        plaintextDek = await winnerWrapper.decryptDataKey({
          kmsKeyArn: winningDek.kmsKeyArn,
          kmsRegion: winningDek.kmsRegion,
          wrappedDekBase64: winningDek.wrappedDekBase64,
          encryptionContext,
        });
      }
    }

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
    if (plaintextDek) {
      plaintextDek.fill(0);
    }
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

  // Allow decryption across CMK rotations using the DEK's recorded kmsKeyArn/kmsRegion while
  // failing closed immediately if the organisation key is REVOKED or the DEK is destroyed.
  if (
    !orgKey ||
    orgKey.status === EncryptionKeyStatus.REVOKED ||
    !dekRecord ||
    dekRecord.destroyedAt !== null ||
    dekRecord.organisationId !== organisationId
  ) {
    throw new AppError(AppErrorCode.FORBIDDEN, {
      message: 'Envelope encryption key is revoked or unavailable',
      statusCode: 403,
    });
  }

  const wrapper = resolveKmsWrapperForArn(dekRecord.kmsKeyArn, kmsWrapper);
  const plaintextDek = await wrapper.decryptDataKey({
    kmsKeyArn: dekRecord.kmsKeyArn,
    kmsRegion: dekRecord.kmsRegion,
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
