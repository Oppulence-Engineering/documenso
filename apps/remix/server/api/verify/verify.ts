import { createRateLimitMiddleware } from '@documenso/lib/server-only/rate-limit/rate-limit-middleware';
import { publicVerifyRateLimit } from '@documenso/lib/server-only/rate-limit/rate-limits';
import { verifySealBySha256 } from '@documenso/lib/server-only/verify/verify-seal-by-sha256';
import { Hono } from 'hono';

import type { HonoEnv } from '../../router';

const publicVerifyRateLimitMiddleware = createRateLimitMiddleware(publicVerifyRateLimit);

export const verifyRoute = new Hono<HonoEnv>().get('/verify/:sha256', publicVerifyRateLimitMiddleware, async (c) => {
  const sha256Param = c.req.param('sha256') ?? '';
  const result = await verifySealBySha256(sha256Param);

  if (!result) {
    return c.json(
      {
        error: 'Invalid SHA-256 hash: expected 64 lowercase hexadecimal characters.',
      },
      400,
    );
  }

  c.header('Cache-Control', result.verified ? 'public, max-age=60' : 'no-store');

  return c.json(result, 200);
});
