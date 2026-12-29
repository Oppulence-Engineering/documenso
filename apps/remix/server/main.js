/**
 * This is the main entry point for the server which will launch the RR7 application
 * and spin up auth, api, etc.
 *
 * Note:
 *  This file will be copied to the build folder during build time.
 *  Running this file will not work without a build.
 */
import { createServer as createHttpsServer } from 'node:https';
import { createSecureContext } from 'node:tls';
import { serve } from '@hono/node-server';
import { serveStatic } from '@hono/node-server/serve-static';
import handle from 'hono-react-router-adapter/node';

const cert = process.env.NEXT_PRIVATE_SERVER_TLS_CERT;
const key = process.env.NEXT_PRIVATE_SERVER_TLS_KEY;
const useTLS = process.env.NEXT_PRIVATE_SERVER_TLS_REQUIRED === 'true';

if (!useTLS && (cert !== undefined || key !== undefined)) {
  throw new Error('Server TLS credentials require NEXT_PRIVATE_SERVER_TLS_REQUIRED=true');
}

if (useTLS && (!cert?.trim() || !key?.trim())) {
  throw new Error('Server TLS requires both NEXT_PRIVATE_SERVER_TLS_CERT and NEXT_PRIVATE_SERVER_TLS_KEY');
}

if (useTLS) {
  createSecureContext({ cert, key });
}

// Router initialization starts workers. Reject invalid TLS before it runs.
const { getLoadContext } = await import('./hono/server/load-context.js');
const { default: server, closeBackgroundJobs } = await import('./hono/server/router.js');
const build = await import('./index.js');

// Sub-path the app is served under (e.g. "/ESign"). Empty = root.
// Must match the basePath used by the Hono router and the Vite `base`/RR
// `basename` so that hashed asset URLs like `/ESign/assets/app-xxx.css`
// resolve to files on disk at `build/client/assets/app-xxx.css`.
const basePath = (process.env.NEXT_PUBLIC_BASE_PATH ?? '').replace(/\/$/, '');

server.use(
  serveStatic({
    root: 'build/client',
    rewriteRequestPath: (path) => {
      if (basePath && (path === basePath || path.startsWith(`${basePath}/`))) {
        const stripped = path.slice(basePath.length);
        return stripped === '' ? '/' : stripped;
      }
      return path;
    },
    onFound: (path, c) => {
      if (path.startsWith('build/client/assets')) {
        // Hard cache assets with hashed file names.
        c.header('Cache-Control', 'public, immutable, max-age=31536000');
      } else {
        // Cache with revalidation for rest of static files.
        c.header('Cache-Control', 'public, max-age=0, stale-while-revalidate=86400');
      }
    },
  }),
);

const handler = handle(build, server, { getLoadContext });

const port = parseInt(process.env.PORT || '3000', 10);

const httpServer = serve({
  fetch: handler.fetch,
  port,
  ...(useTLS ? { createServer: createHttpsServer, serverOptions: { cert, key } } : {}),
});

const SHUTDOWN_TIMEOUT_MS = 25_000;
let isShuttingDown = false;

const gracefulShutdown = (signal) => {
  if (isShuttingDown) {
    return;
  }

  isShuttingDown = true;
  console.log(`[SERVER]: Received ${signal}; draining HTTP connections and background workers`);

  const forceTimer = setTimeout(() => {
    console.error('[SERVER]: Shutdown timed out; exiting forcefully');
    process.exit(1);
  }, SHUTDOWN_TIMEOUT_MS);
  forceTimer.unref();

  const closeHttp = new Promise((resolve) => {
    httpServer.close(() => resolve());
  });

  // Drain HTTP requests completely before closing background job producers/workers so
  // in-flight HTTP mutations can still enqueue jobs cleanly during rolling deploys.
  (async () => {
    try {
      await closeHttp;
      await closeBackgroundJobs();
      clearTimeout(forceTimer);
      process.exit(0);
    } catch (error) {
      console.error('[SERVER]: Error during graceful shutdown', error);
      clearTimeout(forceTimer);
      process.exit(1);
    }
  })();
};

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));
