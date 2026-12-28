import { createAuthHandoff } from '@documenso/auth/server/lib/handoff/create-auth-handoff';
import { redeemAuthHandoff } from '@documenso/auth/server/lib/handoff/redeem-auth-handoff';
import { createSession, generateSessionToken, validateSessionToken } from '@documenso/auth/server/lib/session/session';
import { AUTH_HANDOFF_TYPE } from '@documenso/lib/constants/auth-handoff';
import { assertUnprivilegedWithoutMfa } from '@documenso/lib/server-only/2fa/privileged-access';
import { setupTwoFactorAuthentication } from '@documenso/lib/server-only/2fa/setup-2fa';
import { prisma } from '@documenso/prisma';
import { seedUser } from '@documenso/prisma/seed/users';
import { resetTwoFactor } from '@documenso/trpc/server/admin-router/reset-two-factor-authentication';
import { expect, test } from '@playwright/test';

const previous = process.env.NEXT_PRIVATE_REQUIRE_ADMIN_MFA;

test.beforeEach(() => {
  process.env.NEXT_PRIVATE_REQUIRE_ADMIN_MFA = 'true';
});

test.afterEach(() => {
  if (previous === undefined) {
    delete process.env.NEXT_PRIVATE_REQUIRE_ADMIN_MFA;
  } else {
    process.env.NEXT_PRIVATE_REQUIRE_ADMIN_MFA = previous;
  }
});

test('a staff factor reset requires removal of privileges and revokes all sessions', async () => {
  const { user } = await seedUser({ isPersonalOrganisation: true });
  await setupTwoFactorAuthentication({ user });
  const oldToken = generateSessionToken();

  await createSession(oldToken, user.id, {});
  expect((await validateSessionToken(oldToken)).isAuthenticated).toBe(true);

  await prisma.user.update({
    where: {
      id: user.id,
    },
    data: {
      roles: ['USER', 'ADMIN'],
      twoFactorEnabled: true,
    },
  });

  await expect(assertUnprivilegedWithoutMfa(user.id)).rejects.toThrow('verified second factor');
  expect((await validateSessionToken(oldToken)).isAuthenticated).toBe(false);
  expect((await validateSessionToken(`mfa_${oldToken}`)).isAuthenticated).toBe(false);

  const verifiedToken = generateSessionToken(true);
  await createSession(verifiedToken, user.id, {});
  expect((await validateSessionToken(verifiedToken)).isAuthenticated).toBe(true);

  const before = await prisma.user.findUniqueOrThrow({
    where: {
      id: user.id,
    },
  });
  await expect(setupTwoFactorAuthentication({ user })).rejects.toThrow('Disable the current factor');
  await expect(resetTwoFactor({ userId: user.id })).rejects.toMatchObject({
    code: 'TWO_FACTOR_SETUP_REQUIRED',
  });
  const after = await prisma.user.findUniqueOrThrow({
    where: {
      id: user.id,
    },
  });
  expect(after.twoFactorEnabled).toBe(true);
  expect(after.twoFactorSecret).toBe(before.twoFactorSecret);
  expect(after.twoFactorBackupCodes).toBe(before.twoFactorBackupCodes);
  expect((await validateSessionToken(verifiedToken)).isAuthenticated).toBe(true);

  await prisma.user.update({
    where: {
      id: user.id,
    },
    data: {
      roles: ['USER'],
    },
  });
  await resetTwoFactor({ userId: user.id });

  expect((await validateSessionToken(verifiedToken)).isAuthenticated).toBe(false);
  const activeSessions = await prisma.session.count({
    where: {
      userId: user.id,
    },
  });
  expect(activeSessions).toBe(0);
  await expect(setupTwoFactorAuthentication({ user })).resolves.toHaveProperty('uri');
});

test('organisation owners require MFA, signing-only sessions still expire independently', async () => {
  const { user } = await seedUser();
  await expect(assertUnprivilegedWithoutMfa(user.id)).rejects.toThrow('verified second factor');
  await expect(resetTwoFactor({ userId: user.id })).rejects.toMatchObject({
    code: 'TWO_FACTOR_SETUP_REQUIRED',
  });
  const token = generateSessionToken();
  const session = await createSession(token, user.id, {}, { isEmbed: true });
  const result = await validateSessionToken(token);
  expect(result.session?.isEmbed).toBe(true);

  await prisma.session.update({
    where: {
      id: session.id,
    },
    data: {
      createdAt: new Date(Date.now() - 31 * 60_000),
    },
  });

  expect((await validateSessionToken(token)).isAuthenticated).toBe(false);
});

test('a fresh embed handoff cannot extend an expired staff session', async () => {
  const { user } = await seedUser({ isPersonalOrganisation: true });
  const session = await createSession(generateSessionToken(), user.id, {});
  const nonce = crypto.randomUUID();
  await createAuthHandoff({
    nonce,
    type: AUTH_HANDOFF_TYPE.EMBED_SESSION,
    payload: { userId: user.id, sessionId: session.id },
  });
  expect((await redeemAuthHandoff({ nonce }))?.type).toBe(AUTH_HANDOFF_TYPE.EMBED_SESSION);

  await prisma.session.update({
    where: {
      id: session.id,
    },
    data: {
      createdAt: new Date(Date.now() - 8 * 60 * 60_000),
    },
  });
  expect(await redeemAuthHandoff({ nonce })).toBeNull();
});
