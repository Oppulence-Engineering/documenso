import { handleSesSnsWebhook } from '@documenso/lib/server-only/email/ses-sns-bounce';
import { Hono } from 'hono';

export const webhooksRoute = new Hono().post('/ses-sns', async (c) => {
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
