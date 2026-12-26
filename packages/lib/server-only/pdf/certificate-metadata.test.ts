import { describe, expect, it } from 'vitest';

import { buildDetachedSealProof, sha256Hex } from '../../types/seal-proof';
import {
  buildCertificateIntegrityMetadata,
  buildCertificateVerifyUrl,
  buildEsignConsentSummary,
  extractPreSealSha256FromProof,
  POST_SEAL_VERIFICATION_NOTE,
  resolveRecipientAuthMode,
} from './certificate-metadata';

describe('certificate evidentiary metadata', () => {
  it('builds verification lookup URL and integrity metadata with exact pre-seal SHA-256', () => {
    const sourcePdf = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x37]);
    const preSealSha256 = sha256Hex(sourcePdf);
    const completedAt = new Date('2026-12-26T00:00:00.000Z');

    const metadata = buildCertificateIntegrityMetadata({
      envelopeId: 'envelope_abc123',
      completedAt,
      preSealDocumentSha256: preSealSha256,
      webappUrl: 'https://sign.oppulence.com/',
    });

    expect(metadata.verifyUrl).toBe('https://sign.oppulence.com/verify?id=envelope_abc123');
    expect(metadata.preSealDocumentSha256).toBe(preSealSha256);
    expect(metadata.completedAtIso).toBe('2026-12-26T00:00:00.000Z');
    expect(metadata.postSealVerificationNote).toBe(POST_SEAL_VERIFICATION_NOTE);
  });

  it('maps recipient authentication methods into normalized evidentiary modes', () => {
    expect(resolveRecipientAuthMode({ actionAuthMethod: 'PASSKEY' })).toBe('PASSKEY');
    expect(resolveRecipientAuthMode({ actionAuthMethod: 'TWO_FACTOR_AUTH' })).toBe('EMAIL_OTP');
    expect(resolveRecipientAuthMode({ usedSmsOtp: true, accessAuthMethod: 'TWO_FACTOR_AUTH' })).toBe('SMS_OTP');
    expect(resolveRecipientAuthMode({ usedSmsOtp: true })).toBe('SMS_OTP');
    expect(resolveRecipientAuthMode({ usedExternal2FA: true })).toBe('EXTERNAL_IDV');
    expect(resolveRecipientAuthMode({ accessAuthMethod: 'TWO_FACTOR_AUTH' })).toBe('EMAIL_OTP');
    expect(resolveRecipientAuthMode({ accessAuthMethod: 'ACCOUNT' })).toBe('ACCOUNT');
    expect(resolveRecipientAuthMode({})).toBe('NONE');
  });

  it('extracts ESIGN consent timestamp, IP, and User-Agent without including any raw field text', () => {
    const consentedAt = new Date('2026-12-26T01:02:03.000Z');
    const summary = buildEsignConsentSummary({
      completedLog: {
        createdAt: consentedAt,
        ipAddress: '203.0.113.42',
        userAgent: 'Mozilla/5.0 TestBrowser',
      },
      openedLog: null,
    });

    expect(summary).toEqual({
      consentedAtIso: '2026-12-26T01:02:03.000Z',
      ipAddress: '203.0.113.42',
      userAgent: 'Mozilla/5.0 TestBrowser',
    });
    expect(JSON.stringify(summary)).not.toContain('customText');

    // Rejected/uncompleted recipients with only an openedLog must never receive fabricated ESIGN consent.
    const rejectedSummary = buildEsignConsentSummary({
      completedLog: null,
      openedLog: {
        createdAt: consentedAt,
        ipAddress: '203.0.113.42',
        userAgent: 'Mozilla/5.0 TestBrowser',
      },
    });

    expect(rejectedSummary).toEqual({
      consentedAtIso: null,
      ipAddress: null,
      userAgent: null,
    });
  });

  it('extracts preSealSha256 from stored EnvelopeSealProof JSON safely', () => {
    const validProof = buildDetachedSealProof({
      envelopeId: 'envelope_1',
      externalId: null,
      status: 'COMPLETED',
      sealedAt: '2026-12-26T00:00:00.000Z',
      aatlCertThumbprint: 'a'.repeat(64),
      certSubject: 'CN=Test',
      tsaUrl: 'https://tsa.example',
      items: [
        {
          envelopeItemId: 'envelope_item_1',
          title: 'contract.pdf',
          preSealSha256: 'b'.repeat(64),
          postSealSha256: 'c'.repeat(64),
          byteLength: 1024,
        },
      ],
    });

    expect(extractPreSealSha256FromProof(validProof)).toBe('b'.repeat(64));
    expect(extractPreSealSha256FromProof({ invalid: true })).toBeNull();
    expect(buildCertificateVerifyUrl('env/with space', 'https://sign.oppulence.com')).toBe(
      'https://sign.oppulence.com/verify?id=env%2Fwith%20space',
    );
  });
});
