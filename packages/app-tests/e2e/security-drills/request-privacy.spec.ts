import { execFileSync } from 'node:child_process';
import { createSession, generateSessionToken } from '@documenso/auth/server/lib/session/session';
import { getAuthSecret } from '@documenso/auth/server/lib/session/session-cookies';
import { formatSecureCookieName } from '@documenso/lib/constants/auth';
import { prisma } from '@documenso/prisma';
import { seedUser } from '@documenso/prisma/seed/users';
import { adminMiddleware } from '@documenso/remix/app/middleware/admin';
import { expect, test } from '@playwright/test';
import { generateSignedCookie } from 'hono/cookie';
import { RouterContextProvider } from 'react-router';

test('admin pages reject a valid admin session on the public host', async () => {
  const { user } = await seedUser({ isAdmin: true });
  await prisma.user.update({
    where: {
      id: user.id,
    },
    data: {
      twoFactorEnabled: true,
    },
  });

  const token = generateSessionToken(true);
  await createSession(token, user.id, {});
  const cookie = await generateSignedCookie(formatSecureCookieName('sessionId'), token, getAuthSecret());
  const privateHost = 'admin.example.test';
  const previousHost = process.env.NEXT_PRIVATE_ADMIN_HOST;

  const loadAdminPage = (host: string) => {
    const url = new URL(`https://${host}/admin/documents`);
    const request = new Request(url, { headers: { cookie, host, 'x-forwarded-host': privateHost } });

    return adminMiddleware(
      { request, url, params: {}, pattern: url.pathname, context: new RouterContextProvider() },
      () => Promise.resolve(new Response(null, { status: 204 })),
    );
  };

  try {
    process.env.NEXT_PRIVATE_ADMIN_HOST = privateHost;
    await expect(loadAdminPage('public.example.test')).rejects.toMatchObject({ status: 403 });
    await expect(loadAdminPage(privateHost)).resolves.toMatchObject({ status: 204 });
  } finally {
    if (previousHost === undefined) {
      delete process.env.NEXT_PRIVATE_ADMIN_HOST;
    } else {
      process.env.NEXT_PRIVATE_ADMIN_HOST = previousHost;
    }
  }
});

test('redacted logs retain request correlation without child error details', () => {
  const output = execFileSync(
    process.execPath,
    [
      '--require',
      'tsx/cjs',
      '-e',
      `const { logger } = require('@documenso/lib/utils/logger');
       const child = logger.child({ requestId: 'request-test' });
       child.child({ appError: { message: 'CANARY_FIELD_TEXT' } }).error(new Error('CANARY_ERROR'));`,
    ],
    {
      encoding: 'utf8',
      env: {
        NODE_ENV: 'production',
        NEXT_PRIVATE_REDACT_REQUEST_LOGS: 'true',
        NEXT_PRIVATE_DATABASE_URL: '',
        NEXT_PRIVATE_ENCRYPTION_KEY: '',
        NEXT_PRIVATE_ENCRYPTION_SECONDARY_KEY: '',
      },
    },
  );

  expect(JSON.parse(output)).toMatchObject({ requestId: 'request-test' });
  expect(output).not.toContain('CANARY');
});
