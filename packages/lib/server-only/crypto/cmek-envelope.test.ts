import { describe, expect, it } from 'vitest';

import {
  createAwsKmsKeyWrapper,
  createLocalKmsKeyWrapper,
  decryptBytesWithDek,
  encryptBytesWithDek,
  isCmekEncryptedPayload,
  validateKmsKeyArnAndRegion,
} from './cmek-envelope';

describe('per-organisation CMEK AES-256-GCM envelope encryption (F027 / #23)', () => {
  it('wraps unique DEKs per envelope, encrypts/decrypts round-trip, and rejects cross-tenant AAD tampering', async () => {
    const kms = createLocalKmsKeyWrapper('test-master-secret-32-bytes-minimum');
    const orgAArn = 'local-kms://org-a/cmk-1';
    const orgBArn = 'local-kms://org-b/cmk-1';

    const { plaintextDek, wrappedDekBase64 } = await kms.generateDataKey({
      kmsKeyArn: orgAArn,
      kmsRegion: 'us-east-1',
      encryptionContext: { organisationId: 'org_a', envelopeId: 'env_1' },
    });

    const pdfBytes = Buffer.from('%PDF-1.7\nConfidential Board Resolution\n%%EOF', 'utf8');
    const encrypted = encryptBytesWithDek({
      dek: plaintextDek,
      plaintext: pdfBytes,
      organisationId: 'org_a',
      envelopeId: 'env_1',
    });

    expect(isCmekEncryptedPayload(encrypted)).toBe(true);
    expect(isCmekEncryptedPayload(pdfBytes)).toBe(false);
    expect(encrypted.toString('utf8')).not.toContain('Confidential Board Resolution');

    // Unwrap DEK with Org A key & context -> succeeds
    const unwrappedDek = await kms.decryptDataKey({
      kmsKeyArn: orgAArn,
      kmsRegion: 'us-east-1',
      wrappedDekBase64,
      encryptionContext: { organisationId: 'org_a', envelopeId: 'env_1' },
    });
    const decrypted = decryptBytesWithDek({
      dek: unwrappedDek,
      payload: encrypted,
      organisationId: 'org_a',
      envelopeId: 'env_1',
    });
    expect(decrypted.equals(pdfBytes)).toBe(true);

    // Unwrapping with Org B's CMK fails immediately (tenant isolation)
    await expect(
      kms.decryptDataKey({
        kmsKeyArn: orgBArn,
        kmsRegion: 'us-east-1',
        wrappedDekBase64,
        encryptionContext: { organisationId: 'org_a', envelopeId: 'env_1' },
      }),
    ).rejects.toMatchObject({ statusCode: 403 });

    // Decrypting with wrong envelopeId AAD fails immediately (prevents ciphertext transplantation)
    expect(() =>
      decryptBytesWithDek({
        dek: unwrappedDek,
        payload: encrypted,
        organisationId: 'org_a',
        envelopeId: 'env_other',
      }),
    ).toThrow(/Unable to decrypt/i);

    // 1-byte ciphertext tamper fails GCM authentication
    const tampered = Buffer.from(encrypted);
    tampered[tampered.byteLength - 1] ^= 0x01;
    expect(() =>
      decryptBytesWithDek({
        dek: unwrappedDek,
        payload: tampered,
        organisationId: 'org_a',
        envelopeId: 'env_1',
      }),
    ).toThrow(/Unable to decrypt/i);
  });

  it('signs AWS KMS SigV4 GenerateDataKey/Decrypt requests and maps KMS errors deterministically', async () => {
    const capturedRequests: Array<{ url: string; headers: Record<string, string>; body: string }> = [];
    const dekBytes = Buffer.alloc(32, 0x42);

    const transport: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const headers = (init?.headers ?? {}) as Record<string, string>;
      const body = typeof init?.body === 'string' ? init.body : '';
      capturedRequests.push({ url, headers, body });

      if (headers['x-amz-target'] === 'TrentService.GenerateDataKey') {
        return new Response(
          JSON.stringify({
            Plaintext: dekBytes.toString('base64'),
            CiphertextBlob: Buffer.from('wrapped-blob').toString('base64'),
            KeyId: 'arn:aws:kms:us-east-1:123456789012:key/resolved-key-id',
          }),
          { status: 200 },
        );
      }

      return new Response(
        JSON.stringify({
          Plaintext: dekBytes.toString('base64'),
        }),
        { status: 200 },
      );
    };

    const awsWrapper = createAwsKmsKeyWrapper({
      accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
      secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
      sessionToken: 'session-token-123',
      fetchImpl: transport,
    });

    const generated = await awsWrapper.generateDataKey({
      kmsKeyArn: 'arn:aws:kms:us-east-1:123456789012:alias/org-cmk',
      kmsRegion: 'us-east-1',
      encryptionContext: { organisationId: 'org_1', envelopeId: 'env_1' },
    });

    expect(generated.plaintextDek.equals(dekBytes)).toBe(true);
    expect(generated.resolvedKeyArn).toBe('arn:aws:kms:us-east-1:123456789012:key/resolved-key-id');
    expect(capturedRequests[0]?.url).toBe('https://kms.us-east-1.amazonaws.com/');
    expect(capturedRequests[0]?.headers['x-amz-target']).toBe('TrentService.GenerateDataKey');
    expect(capturedRequests[0]?.headers['x-amz-security-token']).toBe('session-token-123');
    expect(capturedRequests[0]?.headers.Authorization).toMatch(
      /^AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE\/\d{8}\/us-east-1\/kms\/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target, Signature=[a-f0-9]{64}$/,
    );

    const unwrapped = await awsWrapper.decryptDataKey({
      kmsKeyArn: generated.resolvedKeyArn ?? '',
      kmsRegion: 'us-east-1',
      wrappedDekBase64: generated.wrappedDekBase64,
      encryptionContext: { organisationId: 'org_1', envelopeId: 'env_1' },
    });
    expect(unwrapped.equals(dekBytes)).toBe(true);
    expect(capturedRequests[1]?.headers['x-amz-target']).toBe('TrentService.Decrypt');

    // KMS AccessDenied (400) -> 403
    const deniedWrapper = createAwsKmsKeyWrapper({
      accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
      secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
      fetchImpl: async () => new Response(JSON.stringify({ __type: 'AccessDeniedException' }), { status: 400 }),
    });
    await expect(
      deniedWrapper.decryptDataKey({
        kmsKeyArn: 'arn:aws:kms:us-east-1:123456789012:key/revoked',
        kmsRegion: 'us-east-1',
        wrappedDekBase64: 'AAAA',
        encryptionContext: { organisationId: 'org_1', envelopeId: 'env_1' },
      }),
    ).rejects.toMatchObject({ statusCode: 403 });

    // Invalid region -> 400
    await expect(
      awsWrapper.generateDataKey({
        kmsKeyArn: 'arn:aws:kms:us-east-1:123456789012:key/abc',
        kmsRegion: 'us-east-1.attacker.invalid',
        encryptionContext: {},
      }),
    ).rejects.toMatchObject({ statusCode: 400 });

    // Missing credentials -> 503
    const unconfiguredWrapper = createAwsKmsKeyWrapper({
      accessKeyId: '',
      secretAccessKey: '',
      fetchImpl: transport,
    });
    await expect(
      unconfiguredWrapper.generateDataKey({
        kmsKeyArn: 'arn:aws:kms:us-east-1:123456789012:key/abc',
        kmsRegion: 'us-east-1',
        encryptionContext: {},
      }),
    ).rejects.toMatchObject({ statusCode: 503 });

    // GovCloud & AWS China partition validation and endpoint DNS resolution
    expect(() =>
      validateKmsKeyArnAndRegion({
        kmsKeyArn: 'arn:aws-us-gov:kms:us-gov-west-1:123456789012:key/gov-key-1',
        kmsRegion: 'us-gov-west-1',
      }),
    ).not.toThrow();

    expect(() =>
      validateKmsKeyArnAndRegion({
        kmsKeyArn: 'arn:aws-cn:kms:cn-north-1:123456789012:key/cn-key-1',
        kmsRegion: 'cn-north-1',
      }),
    ).not.toThrow();

    expect(() =>
      validateKmsKeyArnAndRegion({
        kmsKeyArn: 'arn:aws-us-gov:kms:us-gov-west-1:123456789012:key/gov-key-1',
        kmsRegion: 'us-east-1',
      }),
    ).toThrow(/does not match/i);

    expect(() =>
      validateKmsKeyArnAndRegion({
        kmsKeyArn: 'arn:aws:kms:cn-north-1:123456789012:key/wrong-partition',
        kmsRegion: 'cn-north-1',
      }),
    ).toThrow(/incompatible/i);

    await awsWrapper.generateDataKey({
      kmsKeyArn: 'arn:aws-cn:kms:cn-north-1:123456789012:key/cn-key-1',
      kmsRegion: 'cn-north-1',
      encryptionContext: { organisationId: 'org_cn', envelopeId: 'env_cn' },
    });
    expect(capturedRequests[capturedRequests.length - 1]?.url).toBe('https://kms.cn-north-1.amazonaws.com.cn/');
  });
});
