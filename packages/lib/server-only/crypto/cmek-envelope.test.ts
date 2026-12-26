import { describe, expect, it } from 'vitest';

import {
  createLocalKmsKeyWrapper,
  decryptBytesWithDek,
  encryptBytesWithDek,
  isCmekEncryptedPayload,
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
});
