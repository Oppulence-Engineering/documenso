import { createHash } from 'node:crypto';
import type { PutObjectCommand } from '@aws-sdk/client-s3';
import { describe, expect, it } from 'vitest';

import { archiveSealedEnvelopeArtifacts, buildArchiveObjectKey, resolveArchiveStorageConfig } from './s3-archive';

describe('Dual-tier S3 Object Lock (WORM) archival provider', () => {
  it('returns null config when archival bucket env var is unset (single-bucket no-op)', () => {
    const config = resolveArchiveStorageConfig(() => undefined);
    expect(config).toBeNull();
  });

  it('rejects invalid Object Lock mode or missing retention days', () => {
    expect(() =>
      resolveArchiveStorageConfig((key) => {
        if (key === 'NEXT_PRIVATE_ARCHIVE_S3_BUCKET') {
          return 'worm-archive-bucket';
        }

        if (key === 'NEXT_PRIVATE_ARCHIVE_OBJECT_LOCK_MODE') {
          return 'INVALID_MODE';
        }

        return undefined;
      }),
    ).toThrow(/Invalid NEXT_PRIVATE_ARCHIVE_OBJECT_LOCK_MODE/);

    expect(() =>
      resolveArchiveStorageConfig((key) => {
        if (key === 'NEXT_PRIVATE_ARCHIVE_S3_BUCKET') {
          return 'worm-archive-bucket';
        }

        if (key === 'NEXT_PRIVATE_ARCHIVE_OBJECT_LOCK_MODE') {
          return 'COMPLIANCE';
        }

        return undefined;
      }),
    ).toThrow(/must be configured together/);

    expect(() =>
      resolveArchiveStorageConfig((key) => {
        if (key === 'NEXT_PRIVATE_ARCHIVE_S3_BUCKET') {
          return 'worm-archive-bucket';
        }

        if (key === 'NEXT_PRIVATE_ARCHIVE_RETENTION_DAYS') {
          return '365';
        }

        return undefined;
      }),
    ).toThrow(/must be configured together/);
  });

  it('replicates sealed PDF, completion cert, and detached proof JSON with SHA-256 checksum and Object Lock WORM headers', async () => {
    const sentCommands: PutObjectCommand[] = [];

    const config = resolveArchiveStorageConfig((key) => {
      const vars: Record<string, string> = {
        NEXT_PRIVATE_ARCHIVE_S3_BUCKET: 'oppu-worm-archive',
        NEXT_PRIVATE_ARCHIVE_S3_ENDPOINT: 'https://s3.us-east-1.amazonaws.com',
        NEXT_PRIVATE_ARCHIVE_S3_REGION: 'us-east-1',
        NEXT_PRIVATE_ARCHIVE_OBJECT_LOCK_MODE: 'COMPLIANCE',
        NEXT_PRIVATE_ARCHIVE_RETENTION_DAYS: '365',
      };

      return vars[key];
    });

    if (!config) {
      throw new Error('Expected archival config');
    }

    const sealedPdf = Buffer.from('%PDF-1.7 sealed final bytes');
    const completionCert = Buffer.from('%PDF-1.7 completion cert bytes');
    const detachedProofJson = JSON.stringify({
      schemaVersion: '1.0',
      envelopeId: 'env_worm_1',
    });

    const fixedNow = new Date('2026-12-26T00:00:00.000Z');
    const expectedRetainUntil = new Date('2027-12-26T00:00:00.000Z');
    const postSealSha256 = createHash('sha256').update(sealedPdf).digest('hex');

    const result = await archiveSealedEnvelopeArtifacts({
      config,
      client: {
        send: async (command) => {
          sentCommands.push(command);
          return {
            VersionId: `ver-${sentCommands.length}`,
          };
        },
      },
      organisationId: 'org_abc',
      teamId: 17,
      envelopeId: 'env_worm_1',
      postSealSha256,
      sealedPdfs: [
        {
          artifactName: 'sealed.pdf',
          bytes: sealedPdf,
        },
      ],
      completionCertPdf: completionCert,
      detachedProofJson,
      now: fixedNow,
    });

    expect(sentCommands).toHaveLength(3);
    expect(result.bucket).toBe('oppu-worm-archive');
    expect(result.prefix).toBe(`org_org_abc/team_17/archive/env_worm_1/${postSealSha256}`);
    expect(result.postSealSha256).toBe(postSealSha256);
    expect(result.objectLockMode).toBe('COMPLIANCE');
    expect(result.retainUntilDate).toBe(expectedRetainUntil.toISOString());

    const sealedInput = sentCommands[0].input;
    expect(sealedInput.Bucket).toBe('oppu-worm-archive');
    expect(sealedInput.Key).toBe(`org_org_abc/team_17/archive/env_worm_1/${postSealSha256}/sealed.pdf`);
    expect(sealedInput.ContentType).toBe('application/pdf');
    expect(sealedInput.ObjectLockMode).toBe('COMPLIANCE');
    expect(sealedInput.ObjectLockRetainUntilDate?.toISOString()).toBe(expectedRetainUntil.toISOString());
    expect(sealedInput.ChecksumAlgorithm).toBe('SHA256');
    expect(sealedInput.ChecksumSHA256).toBe(createHash('sha256').update(sealedPdf).digest('base64'));
    expect(sealedInput.ContentMD5).toBeUndefined();

    expect(sentCommands[1].input.Key).toBe(
      `org_org_abc/team_17/archive/env_worm_1/${postSealSha256}/completion-certificate.pdf`,
    );
    expect(sentCommands[2].input.Key).toBe(
      `org_org_abc/team_17/archive/env_worm_1/${postSealSha256}/detached-proof.json`,
    );
    expect(sentCommands[2].input.ContentType).toBe('application/json');

    expect(result.objects).toHaveLength(3);
    expect(result.objects[0].sha256).toBe(postSealSha256);
    expect(result.objects[0].versionId).toBe('ver-1');
  });

  it('rejects path-traversal segments in archival keys', () => {
    expect(() =>
      buildArchiveObjectKey({
        organisationId: '../escape',
        teamId: 1,
        envelopeId: 'env_1',
        postSealSha256: 'a'.repeat(64),
        artifactName: 'sealed.pdf',
      }),
    ).toThrow(/Invalid archive key segment/);
  });
});
