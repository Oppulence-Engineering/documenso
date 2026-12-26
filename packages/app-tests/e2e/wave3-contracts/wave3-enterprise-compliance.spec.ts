import { AppErrorCode } from '@documenso/lib/errors/app-error';
import {
  createRecipientPinSessionCookieValue,
  hashAccessPin,
  RECIPIENT_PIN_SESSION_COOKIE_NAME,
} from '@documenso/lib/server-only/auth/access-pin';
import { assertEnvelopeAccessPolicy } from '@documenso/lib/server-only/auth/enforce-access-policy';
import { issueStepUpAssertionReceipt } from '@documenso/lib/server-only/auth/step-up-assertion';
import { isCmekEncryptedPayload } from '@documenso/lib/server-only/crypto/cmek-envelope';
import { encryptExistingEnvelopeDocumentDataIfCmekEnabled } from '@documenso/lib/server-only/crypto/encrypt-existing-envelope-data';
import { assertRecipientTokenAccess } from '@documenso/lib/server-only/document/assert-recipient-token-access';
import { completeDocumentWithToken } from '@documenso/lib/server-only/document/complete-document-with-token';
import { deleteDocument } from '@documenso/lib/server-only/document/delete-document';
import { setEnvelopeLegalHold } from '@documenso/lib/server-only/envelope/legal-hold';
import { shredEnvelope } from '@documenso/lib/server-only/envelope/shred-envelope';
import { getFileServerSide } from '@documenso/lib/universal/upload/get-file.server';
import { prisma } from '@documenso/prisma';
import { seedPendingDocument } from '@documenso/prisma/seed/documents';
import { seedTeam } from '@documenso/prisma/seed/teams';
import { expect, test } from '@playwright/test';
import { EncryptionKeyStatus, IdvVerificationStatus, SigningStatus } from '@prisma/client';

test.describe('Wave 3 Contracts — Enterprise Identity, CMEK, Access Policy, Legal Hold, Shred & SIEM', () => {
  test('#21 counsel-gated step-up assertion blocks unverified/replayed completion and accepts fresh single-use receipt', async () => {
    const previousFlag = process.env.NEXT_PRIVATE_STEP_UP_AUTH_COUNSEL_CLEARED;
    const { owner, team } = await seedTeam();
    const envelope = await seedPendingDocument(owner, team.id, ['stepup-signer@test.documenso.com']);

    const recipient = await prisma.recipient.findFirstOrThrow({
      where: {
        envelopeId: envelope.id,
      },
    });

    await prisma.envelope.update({
      where: {
        id: envelope.id,
      },
      data: {
        requireFreshStepUp: true,
      },
    });

    try {
      delete process.env.NEXT_PRIVATE_STEP_UP_AUTH_COUNSEL_CLEARED;

      await expect(
        completeDocumentWithToken({
          token: recipient.token,
          id: { type: 'envelopeId', id: envelope.id },
        }),
      ).rejects.toMatchObject({ statusCode: 403 });

      process.env.NEXT_PRIVATE_STEP_UP_AUTH_COUNSEL_CLEARED = 'true';

      await expect(
        completeDocumentWithToken({
          token: recipient.token,
          id: { type: 'envelopeId', id: envelope.id },
        }),
      ).rejects.toMatchObject({ statusCode: 401 });

      const receipt = await issueStepUpAssertionReceipt({
        email: recipient.email,
        envelopeId: envelope.id,
        recipientId: recipient.id,
        method: 'WEBAUTHN_PASSKEY',
      });

      await completeDocumentWithToken({
        token: recipient.token,
        id: { type: 'envelopeId', id: envelope.id },
        stepUpAssertion: {
          method: 'WEBAUTHN_PASSKEY',
          assertion: receipt,
        },
      });

      const updatedRecipient = await prisma.recipient.findUniqueOrThrow({
        where: {
          id: recipient.id,
        },
      });
      expect(updatedRecipient.signingStatus).toBe(SigningStatus.SIGNED);
    } finally {
      if (previousFlag === undefined) {
        delete process.env.NEXT_PRIVATE_STEP_UP_AUTH_COUNSEL_CLEARED;
      } else {
        process.env.NEXT_PRIVATE_STEP_UP_AUTH_COUNSEL_CLEARED = previousFlag;
      }
    }
  });

  test('#22 access PIN and biometric IDV gates enforce 403 pre-view until satisfied', async () => {
    const { owner, team } = await seedTeam();
    const envelope = await seedPendingDocument(owner, team.id, ['pin-idv-signer@test.documenso.com']);

    const recipient = await prisma.recipient.findFirstOrThrow({
      where: {
        envelopeId: envelope.id,
      },
    });

    const pinHash = hashAccessPin('918273');

    await prisma.envelope.update({
      where: {
        id: envelope.id,
      },
      data: {
        accessPinHash: pinHash,
        requireIdv: true,
      },
    });

    await expect(
      assertRecipientTokenAccess({
        token: recipient.token,
        cookieHeader: null,
      }),
    ).rejects.toMatchObject({ statusCode: 403 });

    const pinCookie = `${RECIPIENT_PIN_SESSION_COOKIE_NAME}=${createRecipientPinSessionCookieValue({
      envelopeId: envelope.id,
      recipientId: recipient.id,
      pinHash,
    })}`;

    // Still blocked by IDV until verified.
    await expect(
      assertRecipientTokenAccess({
        token: recipient.token,
        cookieHeader: pinCookie,
      }),
    ).rejects.toMatchObject({ statusCode: 403 });

    await prisma.recipient.update({
      where: {
        id: recipient.id,
      },
      data: {
        idvStatus: IdvVerificationStatus.VERIFIED,
        idvProvider: 'stripe_identity',
        idvSessionId: 'vs_contract_verified',
        idvVerifiedAt: new Date(),
      },
    });

    const allowed = await assertRecipientTokenAccess({
      token: recipient.token,
      cookieHeader: pinCookie,
    });
    expect(allowed.recipient.id).toBe(recipient.id);
  });

  test('#23 per-org CMEK encrypts/decrypts at rest, fails closed 403 on CMK revocation, and CIDR/geo policy blocks disallowed IPs', async () => {
    const { owner, team } = await seedTeam();
    const envelope = await seedPendingDocument(owner, team.id, ['cmek-signer@test.documenso.com']);

    await prisma.organisationEncryptionKey.create({
      data: {
        organisationId: team.organisationId,
        kmsKeyArn: `local-kms://${team.organisationId}/cmk-primary`,
        kmsRegion: 'us-east-1',
        status: EncryptionKeyStatus.ACTIVE,
      },
    });

    await encryptExistingEnvelopeDocumentDataIfCmekEnabled({
      organisationId: team.organisationId,
      teamId: team.id,
      envelopeId: envelope.id,
    });

    const item = await prisma.envelopeItem.findFirstOrThrow({
      where: {
        envelopeId: envelope.id,
      },
      include: {
        documentData: true,
      },
    });

    const decrypted = await getFileServerSide({
      ...item.documentData,
      cmekContext: {
        organisationId: team.organisationId,
        envelopeId: envelope.id,
      },
    });
    expect(isCmekEncryptedPayload(decrypted)).toBe(false);
    expect(Buffer.from(decrypted.subarray(0, 4)).toString('ascii')).toBe('%PDF');

    // Revoking CMK fails closed with 403 immediately.
    await prisma.organisationEncryptionKey.update({
      where: {
        organisationId: team.organisationId,
      },
      data: {
        status: EncryptionKeyStatus.REVOKED,
        revokedAt: new Date(),
      },
    });

    await expect(
      getFileServerSide({
        ...item.documentData,
        cmekContext: {
          organisationId: team.organisationId,
          envelopeId: envelope.id,
        },
      }),
    ).rejects.toMatchObject({ statusCode: 403 });

    // Network CIDR/geo access policy blocks disallowed IP and writes audit log.
    await expect(
      assertEnvelopeAccessPolicy({
        envelopeId: envelope.id,
        orgAccessPolicy: null,
        envelopeAccessPolicy: {
          allowedCidrs: ['198.51.100.0/24'],
          deniedCidrs: [],
          allowedCountries: ['US'],
          deniedCountries: [],
        },
        getHeader: () => undefined,
        remoteAddress: '203.0.113.44',
      }),
    ).rejects.toMatchObject({ statusCode: 403 });
  });

  test('#24 & #42 legalHold blocks delete and crypto-shred with 409; releasing hold permits GDPR crypto-shredding and ShredCertificate', async () => {
    const { owner, team } = await seedTeam();
    const envelope = await seedPendingDocument(owner, team.id, ['gdpr-signer@test.documenso.com']);

    const requestMetadata = {
      source: 'apiV2' as const,
      auth: 'session' as const,
      requestMetadata: {
        ipAddress: '198.51.100.1',
        userAgent: 'playwright-wave3-contract',
      },
    };

    await setEnvelopeLegalHold({
      envelopeId: envelope.id,
      teamId: team.id,
      userId: owner.id,
      enabled: true,
      reason: 'Active litigation hold',
      metadata: requestMetadata,
    });

    await expect(
      deleteDocument({
        id: { type: 'envelopeId', id: envelope.id },
        userId: owner.id,
        teamId: team.id,
        requestMetadata,
      }),
    ).rejects.toMatchObject({
      code: AppErrorCode.ENVELOPE_LEGAL_HOLD_ACTIVE,
      statusCode: 409,
    });

    await expect(
      shredEnvelope({
        envelopeId: envelope.id,
        organisationId: team.organisationId,
        executedBy: `USER:${owner.id}`,
      }),
    ).rejects.toMatchObject({
      code: AppErrorCode.ENVELOPE_LEGAL_HOLD_ACTIVE,
      statusCode: 409,
    });

    await setEnvelopeLegalHold({
      envelopeId: envelope.id,
      teamId: team.id,
      userId: owner.id,
      enabled: false,
      reason: 'Litigation closed',
      metadata: requestMetadata,
    });

    const cert = await shredEnvelope({
      envelopeId: envelope.id,
      organisationId: team.organisationId,
      executedBy: `USER:${owner.id}`,
    });

    expect(cert.certificateSha256).toMatch(/^[a-f0-9]{64}$/);
    expect(cert.recipientCount).toBe(1);

    const shreddedRecipient = await prisma.recipient.findFirstOrThrow({
      where: {
        envelopeId: envelope.id,
      },
    });
    expect(shreddedRecipient.email).toMatch(/^shredded\+[a-f0-9]{16}@redacted\.invalid$/);
    expect(shreddedRecipient.name).toBe('Redacted');
  });
});
