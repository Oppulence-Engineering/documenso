import { createAuthHandoff } from '@documenso/auth/server/lib/handoff/create-auth-handoff';
import { redeemAuthHandoff } from '@documenso/auth/server/lib/handoff/redeem-auth-handoff';
import { createSession, generateSessionToken, validateSessionToken } from '@documenso/auth/server/lib/session/session';
import { setEmbedAuthFlowCookie } from '@documenso/auth/server/lib/session/session-cookies';
import { finishOAuthSignIn } from '@documenso/auth/server/lib/utils/handle-oauth-callback-url';
import type { HonoAuthContext } from '@documenso/auth/server/types/context';
import { AUTH_HANDOFF_TYPE } from '@documenso/lib/constants/auth-handoff';
import { formatEmbedAuthCompletePageUrl } from '@documenso/lib/constants/embed-auth';
import { assertUnprivilegedWithoutMfa } from '@documenso/lib/server-only/2fa/privileged-access';
import { setupTwoFactorAuthentication } from '@documenso/lib/server-only/2fa/setup-2fa';
import { prisma } from '@documenso/prisma';
import { seedUser } from '@documenso/prisma/seed/users';
import { resetTwoFactor } from '@documenso/trpc/server/admin-router/reset-two-factor-authentication';
import { expect, test } from '@playwright/test';
import { base32 } from '@scure/base';
import { Hono } from 'hono';
import { generateHOTP } from 'oslo/otp';

import { waitForHydration } from '../fixtures/hydration';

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

test('personal OAuth sign-in still goes directly to the requested page', async () => {
  const { user } = await seedUser({ isPersonalOrganisation: true });
  const callback = new Hono<HonoAuthContext>().get('/', (c) => {
    c.set('requestMetadata', {});
    return finishOAuthSignIn(c, user.id, '/settings/profile');
  });
  const response = await callback.request('/');
  expect(response.status).toBe(302);
  expect(response.headers.get('location')).toBe('/settings/profile');
  expect(response.headers.has('set-cookie')).toBe(true);
});

test('privileged OAuth in an embed reports failure to the waiting frame', async () => {
  const { user } = await seedUser({ isAdmin: true });
  const nonce = crypto.randomUUID();
  const state = crypto.randomUUID();
  const app = new Hono<HonoAuthContext>()
    .get('/start', async (c) => {
      await setEmbedAuthFlowCookie(c, nonce, state);
      return c.body(null);
    })
    .get('/callback', (c) => finishOAuthSignIn(c, user.id, '/'));
  const start = await app.request('/start');
  const response = await app.request(`/callback?state=${state}`, {
    headers: { cookie: start.headers.get('set-cookie')?.split(';')[0] ?? '' },
  });
  expect(response.headers.get('location')).toBe(formatEmbedAuthCompletePageUrl('error'));
  expect((await redeemAuthHandoff({ nonce }))?.type).toBe(AUTH_HANDOFF_TYPE.EMBED_FAILED);
});

test('OAuth requires a password and authenticator code before opening an administrator session', async ({ page }) => {
  test.setTimeout(90_000);
  const { user } = await seedUser({ isAdmin: true, isPersonalOrganisation: true });
  const { secret } = await setupTwoFactorAuthentication({ user });
  await prisma.user.update({
    where: {
      id: user.id,
    },
    data: {
      twoFactorEnabled: true,
    },
  });

  const destination = '/settings/profile?source=R%26D';
  const callback = new Hono<HonoAuthContext>().get('/', (c) => finishOAuthSignIn(c, user.id, destination));
  const response = await callback.request('/');
  expect(response.status).toBe(302);
  expect(response.headers.has('set-cookie')).toBe(false);
  const location = new URL(response.headers.get('location') ?? '');
  expect(location.pathname).toBe('/signin');
  expect(location.searchParams.get('error')).toBe('TWO_FACTOR_SETUP_REQUIRED');

  await page.goto(location.pathname + location.search);
  await waitForHydration(page, 'input[name="totpCode"]');
  await expect(page.getByRole('button', { name: 'Passkey' })).toHaveCount(0);
  const back = page.getByRole('link', { name: 'Back to sign in' });
  const backUrl = new URL((await back.getAttribute('href')) ?? '', page.url());
  expect(backUrl.searchParams.has('error')).toBe(false);
  expect(backUrl.searchParams.get('returnTo')).toBe(location.searchParams.get('returnTo'));
  await page.getByLabel('Email', { exact: true }).fill(user.email);
  await page.getByLabel('Password', { exact: true }).fill('password');
  const code = page.getByLabel('Authenticator code');
  const submit = page.getByRole('button', { name: 'Sign In', exact: true });
  const currentCode = () => generateHOTP(base32.decode(secret), Math.floor(Date.now() / 30_000));
  await code.fill((await currentCode()) === '000000' ? '111111' : '000000');
  await submit.click();
  await expect(
    page.getByText('The two-factor authentication code provided is incorrect.', { exact: true }),
  ).toBeVisible();
  const sessions = () =>
    prisma.session.count({
      where: {
        userId: user.id,
      },
    });
  expect(await sessions()).toBe(0);

  // The verifier accepts only the current 30-second window.
  await expect.poll(() => Date.now() % 30_000, { timeout: 10_000 }).toBeLessThan(25_000);
  await code.fill(await currentCode());
  await submit.click();
  await expect(page).toHaveURL(destination);
  expect(await sessions()).toBe(1);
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
