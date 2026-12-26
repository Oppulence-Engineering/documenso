import { createHash } from 'node:crypto';
import { ObjectLockMode, PutObjectCommand, type PutObjectCommandInput, S3Client } from '@aws-sdk/client-s3';

import type { EnvelopeSealProofArchive } from '../../../types/seal-proof';
import { env } from '../../../utils/env';

const SAFE_SEGMENT = /^[a-zA-Z0-9._-]+$/;
const SHA256_HEX_REGEX = /^[a-f0-9]{64}$/;

export type ArchiveObjectLockMode = 'GOVERNANCE' | 'COMPLIANCE';

export type ArchiveStorageConfig = {
  bucket: string;
  endpoint?: string;
  region: string;
  forcePathStyle: boolean;
  accessKeyId?: string;
  secretAccessKey?: string;
  objectLockMode?: ArchiveObjectLockMode;
  retentionDays?: number;
};

export type ArchiveS3ClientLike = {
  send: (command: PutObjectCommand) => Promise<unknown>;
};

const parseObjectLockMode = (raw: string | undefined): ArchiveObjectLockMode | undefined => {
  if (!raw?.trim()) {
    return undefined;
  }

  const normalized = raw.trim().toUpperCase();

  if (normalized === 'GOVERNANCE' || normalized === 'COMPLIANCE') {
    return normalized;
  }

  throw new Error(`Invalid NEXT_PRIVATE_ARCHIVE_OBJECT_LOCK_MODE "${raw}": expected GOVERNANCE or COMPLIANCE`);
};

const parseRetentionDays = (raw: string | undefined): number | undefined => {
  if (!raw?.trim()) {
    return undefined;
  }

  const parsed = Number(raw.trim());

  if (!Number.isInteger(parsed) || parsed <= 0 || parsed > 36_500) {
    throw new Error(`Invalid NEXT_PRIVATE_ARCHIVE_RETENTION_DAYS "${raw}": expected a positive integer (1..36500)`);
  }

  return parsed;
};

/**
 * Resolves secondary archival S3 configuration from environment variables.
 * Returns `null` when `NEXT_PRIVATE_ARCHIVE_S3_BUCKET` is unset so default
 * single-bucket deployments incur zero archival overhead.
 */
export const resolveArchiveStorageConfig = (
  envLookup: (key: string) => string | undefined = (key) => env(key as keyof NodeJS.ProcessEnv),
): ArchiveStorageConfig | null => {
  const bucket = envLookup('NEXT_PRIVATE_ARCHIVE_S3_BUCKET')?.trim();

  if (!bucket) {
    return null;
  }

  const objectLockMode = parseObjectLockMode(envLookup('NEXT_PRIVATE_ARCHIVE_OBJECT_LOCK_MODE'));
  const retentionDays = parseRetentionDays(envLookup('NEXT_PRIVATE_ARCHIVE_RETENTION_DAYS'));
  const accessKeyId = envLookup('NEXT_PRIVATE_ARCHIVE_S3_ACCESS_KEY_ID')?.trim() || undefined;
  const secretAccessKey = envLookup('NEXT_PRIVATE_ARCHIVE_S3_SECRET_ACCESS_KEY')?.trim() || undefined;

  if (Boolean(objectLockMode) !== Boolean(retentionDays)) {
    throw new Error(
      'NEXT_PRIVATE_ARCHIVE_OBJECT_LOCK_MODE and NEXT_PRIVATE_ARCHIVE_RETENTION_DAYS must be configured together',
    );
  }

  if (Boolean(accessKeyId) !== Boolean(secretAccessKey)) {
    throw new Error(
      'NEXT_PRIVATE_ARCHIVE_S3_ACCESS_KEY_ID and NEXT_PRIVATE_ARCHIVE_S3_SECRET_ACCESS_KEY must be configured together',
    );
  }

  return {
    bucket,
    endpoint: envLookup('NEXT_PRIVATE_ARCHIVE_S3_ENDPOINT')?.trim() || undefined,
    region: envLookup('NEXT_PRIVATE_ARCHIVE_S3_REGION')?.trim() || 'us-east-1',
    forcePathStyle: envLookup('NEXT_PRIVATE_ARCHIVE_S3_FORCE_PATH_STYLE') === 'true',
    accessKeyId,
    secretAccessKey,
    objectLockMode,
    retentionDays,
  };
};

export const isArchiveStorageConfigured = (): boolean => {
  return Boolean(env('NEXT_PRIVATE_ARCHIVE_S3_BUCKET')?.trim());
};

const assertSafeKeySegment = (value: string, label: string): string => {
  if (!value || value === '.' || value === '..' || !SAFE_SEGMENT.test(value)) {
    throw new Error(`Invalid archive key segment for ${label}`);
  }

  return value;
};

const assertValidSha256Segment = (value: string): string => {
  const normalized = value.trim().toLowerCase();

  if (!SHA256_HEX_REGEX.test(normalized)) {
    throw new Error('Invalid postSealSha256 for archival storage key');
  }

  return normalized;
};

/**
 * Builds deterministic digest-scoped tenant-prefixed archival keys:
 * `org_<orgId>/team_<teamId>/archive/<envelopeId>/<postSealSha256>/<artifactName>`
 */
export const buildArchivePrefix = ({
  organisationId,
  teamId,
  envelopeId,
  postSealSha256,
}: {
  organisationId: string;
  teamId: number;
  envelopeId: string;
  postSealSha256: string;
}): string => {
  const safeOrgId = assertSafeKeySegment(organisationId, 'organisationId');
  const safeEnvelopeId = assertSafeKeySegment(envelopeId, 'envelopeId');
  const safeSha = assertValidSha256Segment(postSealSha256);

  if (!Number.isInteger(teamId) || teamId <= 0) {
    throw new Error('Invalid teamId for archival storage key');
  }

  return `org_${safeOrgId}/team_${teamId}/archive/${safeEnvelopeId}/${safeSha}`;
};

export const buildArchiveObjectKey = ({
  organisationId,
  teamId,
  envelopeId,
  postSealSha256,
  artifactName,
}: {
  organisationId: string;
  teamId: number;
  envelopeId: string;
  postSealSha256: string;
  artifactName: string;
}): string => {
  const safeArtifact = assertSafeKeySegment(artifactName, 'artifactName');
  const prefix = buildArchivePrefix({
    organisationId,
    teamId,
    envelopeId,
    postSealSha256,
  });

  return `${prefix}/${safeArtifact}`;
};

export const buildArchivePutObjectInput = ({
  bucket,
  key,
  body,
  contentType,
  objectLockMode,
  retainUntilDate,
  now = new Date(),
}: {
  bucket: string;
  key: string;
  body: Buffer;
  contentType: string;
  objectLockMode?: ArchiveObjectLockMode;
  retainUntilDate?: Date;
  now?: Date;
}): {
  input: PutObjectCommandInput;
  sha256Hex: string;
  contentMd5: string;
} => {
  if (Boolean(objectLockMode) !== Boolean(retainUntilDate)) {
    throw new Error('objectLockMode and retainUntilDate must both be provided together');
  }

  if (retainUntilDate && (!Number.isFinite(retainUntilDate.getTime()) || retainUntilDate.getTime() <= now.getTime())) {
    throw new Error('ObjectLockRetainUntilDate must be a valid future timestamp');
  }

  const sha256Digest = createHash('sha256').update(body).digest();
  const sha256Hex = sha256Digest.toString('hex');
  const checksumSha256Base64 = sha256Digest.toString('base64');
  // S3 Object Lock requires Content-MD5 or a checksum header on PutObject requests.
  const contentMd5 = createHash('md5').update(body).digest('base64');

  const input: PutObjectCommandInput = {
    Bucket: bucket,
    Key: key,
    Body: body,
    ContentType: contentType,
    ContentMD5: contentMd5,
    ChecksumSHA256: checksumSha256Base64,
    ...(objectLockMode && retainUntilDate
      ? {
          ObjectLockMode: objectLockMode === 'COMPLIANCE' ? ObjectLockMode.COMPLIANCE : ObjectLockMode.GOVERNANCE,
          ObjectLockRetainUntilDate: retainUntilDate,
        }
      : {}),
  };

  return {
    input,
    sha256Hex,
    contentMd5,
  };
};

export type ArchiveSealedEnvelopeArtifactsInput = {
  config: ArchiveStorageConfig;
  client?: ArchiveS3ClientLike;
  organisationId: string;
  teamId: number;
  envelopeId: string;
  postSealSha256: string;
  sealedPdfs: Array<{
    artifactName: string;
    bytes: Buffer;
  }>;
  completionCertPdf?: Buffer | null;
  detachedProofJson: string;
  now?: Date;
};

/**
 * Replicates sealed PDF artifacts, optional completion certificate PDF, and detached
 * verification JSON to the configured secondary archival bucket with SHA-256 + Content-MD5
 * integrity headers and optional S3 Object Lock (WORM) retention headers.
 */
export const archiveSealedEnvelopeArtifacts = async ({
  config,
  client,
  organisationId,
  teamId,
  envelopeId,
  postSealSha256,
  sealedPdfs,
  completionCertPdf,
  detachedProofJson,
  now = new Date(),
}: ArchiveSealedEnvelopeArtifactsInput): Promise<EnvelopeSealProofArchive> => {
  const ownsClient = !client;
  const createdClient = ownsClient
    ? new S3Client({
        endpoint: config.endpoint,
        forcePathStyle: config.forcePathStyle,
        region: config.region,
        requestChecksumCalculation: 'WHEN_REQUIRED',
        responseChecksumValidation: 'WHEN_REQUIRED',
        credentials:
          config.accessKeyId && config.secretAccessKey
            ? {
                accessKeyId: config.accessKeyId,
                secretAccessKey: config.secretAccessKey,
              }
            : undefined,
      })
    : null;

  const s3Client: ArchiveS3ClientLike = client ?? createdClient!;

  const retainUntilDate =
    config.objectLockMode && config.retentionDays
      ? new Date(now.getTime() + config.retentionDays * 24 * 60 * 60 * 1000)
      : undefined;

  const normalizedPostSealSha256 = assertValidSha256Segment(postSealSha256);

  const prefix = buildArchivePrefix({
    organisationId,
    teamId,
    envelopeId,
    postSealSha256: normalizedPostSealSha256,
  });

  const artifacts: Array<{
    name: string;
    contentType: string;
    body: Buffer;
  }> = [
    ...sealedPdfs.map((item) => ({
      name: item.artifactName,
      contentType: 'application/pdf',
      body: item.bytes,
    })),
    ...(completionCertPdf
      ? [
          {
            name: 'completion-certificate.pdf',
            contentType: 'application/pdf',
            body: completionCertPdf,
          },
        ]
      : []),
    {
      name: 'detached-proof.json',
      contentType: 'application/json',
      body: Buffer.from(detachedProofJson, 'utf-8'),
    },
  ];

  const uploadedObjects: EnvelopeSealProofArchive['objects'] = [];

  try {
    for (const artifact of artifacts) {
      const key = buildArchiveObjectKey({
        organisationId,
        teamId,
        envelopeId,
        postSealSha256: normalizedPostSealSha256,
        artifactName: artifact.name,
      });

      const { input, sha256Hex, contentMd5 } = buildArchivePutObjectInput({
        bucket: config.bucket,
        key,
        body: artifact.body,
        contentType: artifact.contentType,
        objectLockMode: config.objectLockMode,
        retainUntilDate,
        now,
      });

      const putResult = (await s3Client.send(new PutObjectCommand(input))) as { VersionId?: string } | undefined;

      uploadedObjects.push({
        name: artifact.name,
        key,
        sha256: sha256Hex,
        contentMd5,
        byteLength: artifact.body.byteLength,
        versionId: putResult?.VersionId ?? null,
      });
    }
  } finally {
    if (createdClient) {
      createdClient.destroy();
    }
  }

  return {
    bucket: config.bucket,
    prefix,
    archivedAt: now.toISOString(),
    postSealSha256: normalizedPostSealSha256,
    objectLockMode: config.objectLockMode ?? null,
    retainUntilDate: retainUntilDate ? retainUntilDate.toISOString() : null,
    objects: uploadedObjects,
  };
};
