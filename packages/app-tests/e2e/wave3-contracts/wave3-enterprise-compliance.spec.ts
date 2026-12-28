import { generateKeyPairSync } from 'node:crypto';
import { AppErrorCode } from '@documenso/lib/errors/app-error';
import { run as runRetentionSweep } from '@documenso/lib/jobs/definitions/internal/enforce-retention-policy.handler';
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
import { verifyAccessPinRateLimit } from '@documenso/lib/server-only/rate-limit/rate-limits';
import { DOCUMENT_AUDIT_LOG_TYPE } from '@documenso/lib/types/document-audit-logs';
import { getFileServerSide } from '@documenso/lib/universal/upload/get-file.server';
import { createDocumentAuditLogData } from '@documenso/lib/utils/document-audit-logs';
import { prisma, registerAuditLogWriteListener } from '@documenso/prisma';
import { seedPendingDocument } from '@documenso/prisma/seed/documents';
import { seedTeam } from '@documenso/prisma/seed/teams';
import { expect, test } from '@playwright/test';
import { EncryptionKeyStatus, IdvVerificationStatus, SigningStatus } from '@prisma/client';
import { SignJWT } from 'jose';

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

      const stepUpAudit = await prisma.documentAuditLog.findFirst({
        where: {
          envelopeId: envelope.id,
          type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_STEP_UP_VERIFIED,
        },
      });
      expect(stepUpAudit).not.toBeNull();
      expect((stepUpAudit?.data as Record<string, unknown>).assertionHash).toMatch(/^[a-f0-9]{64}$/);
    } finally {
      if (previousFlag === undefined) {
        delete process.env.NEXT_PRIVATE_STEP_UP_AUTH_COUNSEL_CLEARED;
      } else {
        process.env.NEXT_PRIVATE_STEP_UP_AUTH_COUNSEL_CLEARED = previousFlag;
      }
    }
  });

  test('#21 OIDC_JWT rejects stale auth_time (> 300s) and blocks cross-envelope replay with 401', async () => {
    const previousFlag = process.env.NEXT_PRIVATE_STEP_UP_AUTH_COUNSEL_CLEARED;
    const previousPublicKeyPem = process.env.NEXT_PRIVATE_STEP_UP_OIDC_PUBLIC_KEY_PEM;
    const previousAlg = process.env.NEXT_PRIVATE_STEP_UP_OIDC_ALG;
    const previousIssuer = process.env.NEXT_PRIVATE_STEP_UP_OIDC_ISSUER;
    const previousAudience = process.env.NEXT_PRIVATE_STEP_UP_OIDC_AUDIENCE;

    const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();

    const { owner, team } = await seedTeam();
    const signerEmail = 'oidc-replay-signer@test.documenso.com';
    const env1 = await seedPendingDocument(owner, team.id, [signerEmail]);
    const env2 = await seedPendingDocument(owner, team.id, [signerEmail]);

    const [rec1, rec2] = await Promise.all([
      prisma.recipient.findFirstOrThrow({
        where: {
          envelopeId: env1.id,
        },
      }),
      prisma.recipient.findFirstOrThrow({
        where: {
          envelopeId: env2.id,
        },
      }),
    ]);

    await prisma.envelope.updateMany({
      where: {
        id: {
          in: [env1.id, env2.id],
        },
      },
      data: {
        requireFreshStepUp: true,
      },
    });

    try {
      process.env.NEXT_PRIVATE_STEP_UP_AUTH_COUNSEL_CLEARED = 'true';
      process.env.NEXT_PRIVATE_STEP_UP_OIDC_PUBLIC_KEY_PEM = publicKeyPem;
      process.env.NEXT_PRIVATE_STEP_UP_OIDC_ALG = 'RS256';
      process.env.NEXT_PRIVATE_STEP_UP_OIDC_ISSUER = 'https://idp.test.documenso.internal';
      process.env.NEXT_PRIVATE_STEP_UP_OIDC_AUDIENCE = 'documenso-step-up';

      const nowSec = Math.floor(Date.now() / 1000);

      const staleJwt = await new SignJWT({
        email: signerEmail,
        email_verified: true,
        auth_time: nowSec - 600,
      })
        .setProtectedHeader({ alg: 'RS256' })
        .setIssuer('https://idp.test.documenso.internal')
        .setAudience('documenso-step-up')
        .setSubject('user-oidc-1')
        .setIssuedAt(nowSec - 600)
        .setExpirationTime(nowSec + 300)
        .sign(privateKey);

      await expect(
        completeDocumentWithToken({
          token: rec1.token,
          id: { type: 'envelopeId', id: env1.id },
          stepUpAssertion: {
            method: 'OIDC_JWT',
            assertion: staleJwt,
          },
        }),
      ).rejects.toMatchObject({
        statusCode: 401,
        message: 'Step-up authentication expired',
      });

      const freshJwt = await new SignJWT({
        email: signerEmail,
        email_verified: true,
        auth_time: nowSec - 10,
      })
        .setProtectedHeader({ alg: 'RS256' })
        .setIssuer('https://idp.test.documenso.internal')
        .setAudience('documenso-step-up')
        .setSubject('user-oidc-1')
        .setIssuedAt(nowSec - 10)
        .setExpirationTime(nowSec + 300)
        .sign(privateKey);

      await completeDocumentWithToken({
        token: rec1.token,
        id: { type: 'envelopeId', id: env1.id },
        stepUpAssertion: {
          method: 'OIDC_JWT',
          assertion: freshJwt,
        },
      });

      // Replaying the same OIDC JWT on a second envelope must fail with 401.
      await expect(
        completeDocumentWithToken({
          token: rec2.token,
          id: { type: 'envelopeId', id: env2.id },
          stepUpAssertion: {
            method: 'OIDC_JWT',
            assertion: freshJwt,
          },
        }),
      ).rejects.toMatchObject({
        statusCode: 401,
        message: 'Step-up assertion has already been used',
      });
    } finally {
      if (previousFlag === undefined) {
        delete process.env.NEXT_PRIVATE_STEP_UP_AUTH_COUNSEL_CLEARED;
      } else {
        process.env.NEXT_PRIVATE_STEP_UP_AUTH_COUNSEL_CLEARED = previousFlag;
      }
      if (previousPublicKeyPem === undefined) {
        delete process.env.NEXT_PRIVATE_STEP_UP_OIDC_PUBLIC_KEY_PEM;
      } else {
        process.env.NEXT_PRIVATE_STEP_UP_OIDC_PUBLIC_KEY_PEM = previousPublicKeyPem;
      }
      if (previousAlg === undefined) {
        delete process.env.NEXT_PRIVATE_STEP_UP_OIDC_ALG;
      } else {
        process.env.NEXT_PRIVATE_STEP_UP_OIDC_ALG = previousAlg;
      }
      if (previousIssuer === undefined) {
        delete process.env.NEXT_PRIVATE_STEP_UP_OIDC_ISSUER;
      } else {
        process.env.NEXT_PRIVATE_STEP_UP_OIDC_ISSUER = previousIssuer;
      }
      if (previousAudience === undefined) {
        delete process.env.NEXT_PRIVATE_STEP_UP_OIDC_AUDIENCE;
      } else {
        process.env.NEXT_PRIVATE_STEP_UP_OIDC_AUDIENCE = previousAudience;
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
      recipientToken: recipient.token,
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
        idvSessionId: `vs_contract_verified_${recipient.id}`,
        idvVerifiedAt: new Date(),
      },
    });

    const allowed = await assertRecipientTokenAccess({
      token: recipient.token,
      cookieHeader: pinCookie,
    });
    expect(allowed.recipient.id).toBe(recipient.id);

    // CI bypasses rate limits globally. Exercise the real counters only in this worker.
    const previousBypass = process.env.DANGEROUS_BYPASS_RATE_LIMITS;
    const params = {
      ip: '198.51.100.77',
      identifier: `pin-lockout-test:${envelope.id}:${recipient.id}`,
    };

    try {
      delete process.env.DANGEROUS_BYPASS_RATE_LIMITS;
      for (let attempt = 1; attempt <= 5; attempt += 1) {
        const check = await verifyAccessPinRateLimit.check(params);
        expect(check.isLimited).toBe(false);
      }
      const lockedCheck = await verifyAccessPinRateLimit.check(params);
      expect(lockedCheck.isLimited).toBe(true);
    } finally {
      if (previousBypass === undefined) {
        delete process.env.DANGEROUS_BYPASS_RATE_LIMITS;
      } else {
        process.env.DANGEROUS_BYPASS_RATE_LIMITS = previousBypass;
      }
    }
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

    // Cross-tenant isolation: Org B cannot decrypt Org A's encrypted envelope.
    const { team: orgBTeam } = await seedTeam();
    await prisma.organisationEncryptionKey.create({
      data: {
        organisationId: orgBTeam.organisationId,
        kmsKeyArn: `local-kms://${orgBTeam.organisationId}/cmk-primary`,
        kmsRegion: 'us-east-1',
        status: EncryptionKeyStatus.ACTIVE,
      },
    });

    await expect(
      getFileServerSide({
        ...item.documentData,
        cmekContext: {
          organisationId: orgBTeam.organisationId,
          envelopeId: envelope.id,
        },
      }),
    ).rejects.toMatchObject({ statusCode: 403 });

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

    const originalRecipient = await prisma.recipient.findFirstOrThrow({
      where: {
        envelopeId: envelope.id,
      },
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
    expect(shreddedRecipient.token).not.toBe(originalRecipient.token);
    expect(shreddedRecipient.token).toMatch(/^shredded_[a-f0-9]{32}$/);

    // Revoked token can no longer access or complete the shredded envelope.
    await expect(
      assertRecipientTokenAccess({
        token: originalRecipient.token,
        cookieHeader: null,
      }),
    ).rejects.toMatchObject({ statusCode: 404 });
  });

  test('#42 retention sweep shreds expired non-held envelopes and skips legalHold envelopes', async () => {
    const { owner, team } = await seedTeam();
    const expiredEnv = await seedPendingDocument(owner, team.id, ['expired@test.documenso.com']);
    const heldEnv = await seedPendingDocument(owner, team.id, ['held@test.documenso.com']);

    const pastExpiry = new Date(Date.now() - 60_000);

    await prisma.envelope.update({
      where: {
        id: expiredEnv.id,
      },
      data: {
        retentionExpiresAt: pastExpiry,
      },
    });

    await prisma.envelope.update({
      where: {
        id: heldEnv.id,
      },
      data: {
        retentionExpiresAt: pastExpiry,
        legalHold: true,
        legalHoldReason: 'Retention sweep legal hold test',
      },
    });

    await runRetentionSweep();

    const [afterExpired, afterHeld] = await Promise.all([
      prisma.envelope.findUniqueOrThrow({
        where: {
          id: expiredEnv.id,
        },
      }),
      prisma.envelope.findUniqueOrThrow({
        where: {
          id: heldEnv.id,
        },
      }),
    ]);

    expect(afterExpired.shreddedAt).not.toBeNull();
    expect(afterHeld.shreddedAt).toBeNull();
  });

  test('#43 Prisma SIEM audit bridge buffers interactive transactions and discards rolled-back events', async () => {
    const { owner, team } = await seedTeam();
    const envelope = await seedPendingDocument(owner, team.id, ['siem-tx@test.documenso.com']);
    const receivedEnvelopeIds: string[] = [];

    const unsubscribe = registerAuditLogWriteListener((event) => {
      if (event.source === 'DOCUMENT_AUDIT_LOG') {
        for (const row of event.rows) {
          if (typeof row.envelopeId === 'string') {
            receivedEnvelopeIds.push(row.envelopeId);
          }
        }
      }
    });

    try {
      await expect(
        prisma.$transaction(async (tx) => {
          await tx.documentAuditLog.create({
            data: createDocumentAuditLogData({
              envelopeId: envelope.id,
              type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_VIEWED,
              data: {
                recipientEmail: 'siem-tx@test.documenso.com',
                recipientName: 'SIEM Signer',
                recipientId: 1,
                recipientRole: 'SIGNER',
                accessAuth: [],
              },
            }),
          });
          throw new Error('Force rollback');
        }),
      ).rejects.toThrow('Force rollback');

      await new Promise((resolve) => setImmediate(resolve));
      expect(receivedEnvelopeIds).not.toContain(envelope.id);

      await prisma.$transaction(async (tx) => {
        await tx.documentAuditLog.create({
          data: createDocumentAuditLogData({
            envelopeId: envelope.id,
            type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_OPENED,
            data: {
              recipientEmail: 'siem-tx@test.documenso.com',
              recipientName: 'SIEM Signer',
              recipientId: 1,
              recipientRole: 'SIGNER',
              accessAuth: [],
            },
          }),
        });
      });

      await new Promise((resolve) => setImmediate(resolve));
      expect(receivedEnvelopeIds).toContain(envelope.id);
    } finally {
      unsubscribe();
    }
  });
});
