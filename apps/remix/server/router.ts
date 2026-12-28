import { tsRestHonoApp } from '@documenso/api/hono';
import { auth } from '@documenso/auth/server';
import { rejectEmbedSessionMiddleware } from '@documenso/auth/server/lib/session/embed-session-restrictions';
import { getAgplSourceLinkHeader } from '@documenso/lib/constants/app';
import { jobsClient } from '@documenso/lib/jobs/client';
import { migrateBrandingLogoDimensions } from '@documenso/lib/server-only/branding/migrate-branding-logo-dimensions';
import { createRateLimitMiddleware } from '@documenso/lib/server-only/rate-limit/rate-limit-middleware';
import {
  aiRateLimit,
  apiTrpcRateLimit,
  apiV1RateLimit,
  apiV2RateLimit,
  fileUploadRateLimit,
} from '@documenso/lib/server-only/rate-limit/rate-limits';
import { registerSiemAuditLogBridge } from '@documenso/lib/server-only/siem/siem-event-stream';
import { migrateDeletedAccountServiceAccount } from '@documenso/lib/server-only/user/service-accounts/deleted-account';
import { migrateLegacyServiceAccount } from '@documenso/lib/server-only/user/service-accounts/legacy-service-account';
import { env } from '@documenso/lib/utils/env';
import { logger } from '@documenso/lib/utils/logger';
import { openApiDocument } from '@documenso/trpc/server/open-api';
import { Hono } from 'hono';
import { contextStorage } from 'hono/context-storage';
import { cors } from 'hono/cors';
import type { RequestIdVariables } from 'hono/request-id';
import { requestId } from 'hono/request-id';
import type { Logger } from 'pino';

import { aiRoute } from './api/ai/route';
import { downloadRoute } from './api/download/download';
import { filesRoute } from './api/files/files';
import { siemExportRoute } from './api/siem/audit-logs-export';
import { verifyRoute } from './api/verify/verify';
import { idvWebhooksRoute } from './api/webhooks/idv';
import { webhooksRoute } from './api/webhooks/ses-sns';
import { bodyLimitMiddleware } from './body-limit-middleware';
import { type AppContext, appContext } from './context';
import { csrfMiddleware } from './csrf-middleware';
import { resolveEmbedSigningFrameAncestors } from './embed-csp';
import { idempotencyMiddleware } from './idempotency-middleware';
import { appMiddleware } from './middleware';
import { FRAME_ANCESTORS_OVERRIDE_KEY, securityHeadersMiddleware } from './security-headers';
import { openApiTrpcServerHandler } from './trpc/hono-trpc-open-api';
import { reactRouterTrpcServer } from './trpc/hono-trpc-remix';

// Re-export so the rollup build (entry: server/router.ts) bundles
// load-context.ts. server/main.js imports getLoadContext from the rolled-up
// output to wire it into the React Router adapter.
export { getLoadContext } from './load-context';

export interface HonoEnv {
  Variables: RequestIdVariables & {
    context: AppContext;
    logger: Logger;
    cspNonce: string;
    frameAncestorsOverride?: string | null;
  };
}

const basePath = (env('NEXT_PUBLIC_BASE_PATH') ?? '').replace(/\/$/, '');

const app = new Hono<HonoEnv>().basePath(basePath || '/');

/**
 * Database-backed rate limiting for API routes.
 */
const apiV1RateLimitMiddleware = createRateLimitMiddleware(apiV1RateLimit);
const apiV2RateLimitMiddleware = createRateLimitMiddleware(apiV2RateLimit);
const aiRateLimitMiddleware = createRateLimitMiddleware(aiRateLimit);
const trpcRateLimitMiddleware = createRateLimitMiddleware(apiTrpcRateLimit);
const fileRateLimitMiddleware = createRateLimitMiddleware(fileUploadRateLimit);

/**
 * Attach session and context to requests.
 */
if (env('NEXT_PRIVATE_NO_STORE') === 'true') {
  app.use('*', async (c, next) => {
    await next();

    const isStaticAsset =
      c.req.path.startsWith(`${basePath}/assets/`) &&
      c.res.status === 200 &&
      !c.res.headers.has('Set-Cookie') &&
      c.res.headers.get('Cache-Control')?.includes('immutable');

    if (!isStaticAsset) {
      c.header('Cache-Control', 'private, no-store');
      c.header('Referrer-Policy', 'no-referrer');
    }
  });
}

app.use(contextStorage());
app.use(appContext);

/**
 * Emit response security headers (CSP with per-request nonce, plus
 * Referrer-Policy and X-Content-Type-Options on embed routes). Must run
 * after `contextStorage()` so the nonce is readable via `getContext()` from
 * `getLoadContext`, and before the React Router handler so the response
 * carries the header.
 */
app.use(securityHeadersMiddleware);
for (const signingPattern of ['/embed/*', '/sign/*', '/d/*']) {
  app.use(signingPattern, async (c, next) => {
    try {
      const frameAncestors = await resolveEmbedSigningFrameAncestors(c.req.path, c.req.raw);
      if (frameAncestors) {
        c.set(FRAME_ANCESTORS_OVERRIDE_KEY, frameAncestors);
      }
    } catch {
      // Fail closed on lookup error with a valid CSP frame-ancestors directive.
      c.set(FRAME_ANCESTORS_OVERRIDE_KEY, "frame-ancestors 'none'");
    }
    await next();
  });
}

/**
 * RR7 app middleware.
 */
app.use('*', appMiddleware);
app.use('*', requestId(env('NEXT_PRIVATE_REDACT_REQUEST_LOGS') === 'true' ? { limitLength: 0 } : {}));
app.use(async (c, next) => {
  const metadata = c.get('context').requestMetadata;

  const honoLogger = logger.child({
    requestId: c.var.requestId,
    requestPath: c.req.path,
    ipAddress: metadata.ipAddress,
    userAgent: metadata.userAgent,
  });

  c.set('logger', honoLogger);

  await next();
});

// Reject oversized bodies before anything parses them. Must run after the logger.
app.use('*', bodyLimitMiddleware);

// CSRF: mount on every route that accepts a session cookie. Must run after the logger.
// Not mounted on `/api/v1` (Authorization header only, see `authenticatedMiddleware`),
// `/api/jobs` (signature auth) or `/api/csc` (GET only).
app.use('/api/auth/*', csrfMiddleware);
app.use('/api/trpc/*', csrfMiddleware);
app.use('/api/v2/*', csrfMiddleware);
app.use('/api/v2-beta/*', csrfMiddleware);
app.use('/api/files/*', csrfMiddleware);
app.use('/api/ai/*', csrfMiddleware);

// Embed sessions are signing-only. `/api/files` instead ignores them per route
// (`getOptionalNonEmbedSession`) so embedded authoring on a host that also ran
// embedded signing still falls through to its presign token.
app.use('/api/ai/*', rejectEmbedSessionMiddleware);

// Emit AGPL-3.0 Section 13 source link header on API v2 responses.
const agplSourceLinkHeaderMiddleware = async (
  c: Parameters<Parameters<typeof app.use>[1]>[0],
  next: () => Promise<void>,
) => {
  await next();

  const sourceLink = getAgplSourceLinkHeader();
  const existing = c.res.headers.get('Link');

  if (!existing || !existing.includes('rel="source"')) {
    c.res.headers.append('Link', sourceLink);
  }
};

// Apply cors, AGPL source header, and rate limits to API routes.
app.use(`/api/v1/*`, cors());
app.use('/api/v1/*', agplSourceLinkHeaderMiddleware);
app.use('/api/v1/*', apiV1RateLimitMiddleware);
app.use(`/api/v2/*`, cors());
app.use('/api/v2/*', agplSourceLinkHeaderMiddleware);
app.use('/api/v2/*', apiV2RateLimitMiddleware);
app.use('/api/v2/*', idempotencyMiddleware);
app.use(`/api/v2-beta/*`, cors());
app.use('/api/v2-beta/*', agplSourceLinkHeaderMiddleware);
app.use('/api/v2-beta/*', apiV2RateLimitMiddleware);
app.use('/api/v2-beta/*', idempotencyMiddleware);

// Auth server.
app.route('/api/auth', auth);

// Inbound provider webhooks (authenticated via cryptographic provider signatures, e.g. AWS SNS X.509, Stripe Identity).
app.route('/api/webhooks', webhooksRoute);
app.route('/api/webhooks/idv', idvWebhooksRoute);

// Files route.
app.use('/api/files/upload-pdf', fileRateLimitMiddleware);
app.use('/api/files/token/*/signer-attachments', fileRateLimitMiddleware);
app.route('/api/files', filesRoute);

// AI route.
app.use('/api/ai/*', aiRateLimitMiddleware);
app.route('/api/ai', aiRoute);

// API servers.
app.route('/api/v1', tsRestHonoApp);
app.use('/api/jobs/*', jobsClient.getApiHandler());

app.use('/api/trpc/*', trpcRateLimitMiddleware);
app.use('/api/trpc/*', reactRouterTrpcServer);

// Unstable API server routes. Order matters for these two.
app.get(`/api/v2/openapi.json`, (c) => c.json(openApiDocument));
app.route(`/api/v2`, verifyRoute);
app.route(`/api/v2`, siemExportRoute);
// Shadows the download routes that tRPC defines since tRPC-to-openapi doesn't support their return types.
app.route(`/api/v2`, downloadRoute);
app.use(`/api/v2/*`, async (c) =>
  openApiTrpcServerHandler(c, {
    isBeta: false,
  }),
);

// Unstable API server routes. Order matters for these two.
app.get(`/api/v2-beta/openapi.json`, (c) => c.json(openApiDocument));
app.route(`/api/v2-beta`, verifyRoute);
app.route(`/api/v2-beta`, siemExportRoute);
// Shadows the download routes that tRPC defines since tRPC-to-openapi doesn't support their return types.
app.route(`/api/v2-beta`, downloadRoute);
app.use(`/api/v2-beta/*`, async (c) =>
  openApiTrpcServerHandler(c, {
    isBeta: true,
  }),
);

// Start cron scheduler for background jobs (e.g. envelope expiration sweep).
// No-op for Inngest provider which handles cron externally.
jobsClient.startCron();
registerSiemAuditLogBridge();

void migrateDeletedAccountServiceAccount();
void migrateLegacyServiceAccount();
void migrateBrandingLogoDimensions().catch((err) => console.error('Branding logo dimension migration failed', err));

export const closeBackgroundJobs = async () => {
  await jobsClient.close();
};

export default app;
