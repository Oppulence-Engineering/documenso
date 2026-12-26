import { handleSesSnsWebhook } from '@documenso/lib/server-only/email/ses-sns-bounce';
import { createRateLimitMiddleware } from '@documenso/lib/server-only/rate-limit/rate-limit-middleware';
import { sesSnsWebhookRateLimit } from '@documenso/lib/server-only/rate-limit/rate-limits';
import { Hono } from 'hono';

import type { HonoEnv } from '../../router';

const sesSnsRateLimitMiddleware = createRateLimitMiddleware(sesSnsWebhookRateLimit);

export const webhooksRoute = new Hono<HonoEnv>().post('/ses-sns', sesSnsRateLimitMiddleware, async (c) => {
  const rawBody = await c.req.text();
  const result = await handleSesSnsWebhook(rawBody);

  if (!result.ok) {
    return c.json(
      {
        error: result.error,
      },
      result.status,
    );
  }

  return c.json({
    ok: true,
    action: result.action,
    dispatchedCount: result.dispatchedCount,
    failedCount: result.failedCount,
  });
});
