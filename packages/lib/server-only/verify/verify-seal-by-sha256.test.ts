import { RecipientRole } from '@prisma/client';
import { describe, expect, it } from 'vitest';

import { buildDetachedSealProof, sha256Hex } from '../../types/seal-proof';
import { normalizeSha256Hex, verifySealBySha256 } from './verify-seal-by-sha256';

describe('Public SHA-256 tamper-evident seal verification', () => {
  it('validates strict 64-char hex SHA-256 digests and rejects malformed inputs', () => {
    const valid = sha256Hex(Buffer.from('%PDF-1.7 sealed'));
    expect(normalizeSha256Hex(valid.toUpperCase())).toBe(valid);
    expect(normalizeSha256Hex('not-a-hash')).toBeNull();
    expect(normalizeSha256Hex(valid.slice(0, 63))).toBeNull();
    expect(normalizeSha256Hex(`${valid}a`)).toBeNull();
  });

  it('returns verified=true with redacted metadata for exact sealed PDF hash and verified=false on 1-byte mutation', async () => {
    const sealedPdf = Buffer.from('%PDF-1.7 sealed contract content');
    const preSealPdf = Buffer.from('%PDF-1.7 draft contract content');
    const postSealHash = sha256Hex(sealedPdf);

    const proof = buildDetachedSealProof({
      envelopeId: 'envelope_verify_001',
      externalId: null,
      status: 'COMPLETED',
      sealedAt: '2026-12-26T00:00:00.000Z',
      aatlCertThumbprint: 'aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899',
      certSubject: 'CN=Oppulence Sign AATL',
      tsaUrl: 'https://tsa.example.com',
      items: [
        {
          envelopeItemId: 'item_1',
          title: 'NDA.pdf',
          preSealSha256: sha256Hex(preSealPdf),
          postSealSha256: postSealHash,
          byteLength: sealedPdf.byteLength,
        },
      ],
    });

    const lookup = async (hash: string) => {
      if (hash !== postSealHash) {
        return null;
      }

      return {
        envelopeId: 'envelope_verify_001',
        proof,
        envelope: {
          completedAt: new Date('2026-12-26T00:00:00.000Z'),
          status: 'COMPLETED',
          recipients: [{ role: RecipientRole.SIGNER }, { role: RecipientRole.SIGNER }, { role: RecipientRole.CC }],
        },
      };
    };

    const verified = await verifySealBySha256(postSealHash, lookup);

    expect(verified).toEqual({
      verified: true,
      sha256: postSealHash,
      envelopeUuid: 'envelope_verify_001',
      completedAt: '2026-12-26T00:00:00.000Z',
      aatlCertThumbprint: 'aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899',
      tsaSerial: null,
      tsaUrl: 'https://tsa.example.com',
      signerCount: 2,
      status: 'COMPLETED',
    });

    // Mutate 1 single byte of the sealed PDF -> completely different SHA-256 -> verified: false.
    const tamperedPdf = Buffer.from(sealedPdf);
    tamperedPdf[tamperedPdf.length - 1] ^= 0x01;
    const tamperedHash = sha256Hex(tamperedPdf);

    const tamperedResult = await verifySealBySha256(tamperedHash, lookup);

    expect(tamperedResult).toEqual({
      verified: false,
      sha256: tamperedHash,
      envelopeUuid: null,
      completedAt: null,
      aatlCertThumbprint: null,
      tsaSerial: null,
      tsaUrl: null,
      signerCount: 0,
      status: null,
    });
  });
});
