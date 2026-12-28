import { NEXT_PUBLIC_WEBAPP_URL } from '@documenso/lib/constants/app';
import { redactWebhookPayload, restrictedWebhooks } from '@documenso/lib/server-only/webhooks/destination-policy';
import { generateSampleWebhookPayload } from '@documenso/lib/server-only/webhooks/trigger/generate-sample-data';
import { prisma } from '@documenso/prisma';
import { seedUser } from '@documenso/prisma/seed/users';
import { expect, test } from '@playwright/test';

import { WEBAPP_ORIGIN_HEADERS } from '../../fixtures/authentication';

test('replay and resend preserve dead letters when the policy or stored call is restricted', async ({ request }) => {
  const { user, team } = await seedUser();
  const base = NEXT_PUBLIC_WEBAPP_URL();
  const csrf = await request.get(`${base}/api/auth/csrf`);
  const { csrfToken } = await csrf.json();
  const login = await request.post(`${base}/api/auth/email-password/authorize`, {
    headers: WEBAPP_ORIGIN_HEADERS,
    data: { email: user.email, password: 'password', csrfToken },
  });
  expect(login.ok()).toBe(true);

  const webhook = await prisma.webhook.create({
    data: {
      webhookUrl: 'https://hooks.example.test/events',
      eventTriggers: ['DOCUMENT_CREATED'],
      teamId: team.id,
      userId: user.id,
    },
  });

  // Exercise history from the opposite policy mode to cover both activation and rollback.
  const delivery = generateSampleWebhookPayload('DOCUMENT_CREATED', webhook.webhookUrl);
  const call = await prisma.webhookCall.create({
    data: {
      webhookId: webhook.id,
      url: restrictedWebhooks ? webhook.webhookUrl : '[redacted]',
      event: 'DOCUMENT_CREATED',
      status: 'DEAD_LETTER',
      responseCode: 503,
      requestBody: restrictedWebhooks ? JSON.parse(JSON.stringify(delivery)) : redactWebhookPayload(delivery),
    },
  });

  for (const procedure of ['webhook.dlq.replay', 'webhook.calls.resend']) {
    const response = await request.post(`${base}/api/trpc/${procedure}`, {
      headers: { ...WEBAPP_ORIGIN_HEADERS, 'x-team-id': team.id.toString() },
      data: { json: { webhookId: webhook.id, webhookCallId: call.id } },
    });
    expect(response.status()).toBe(400);
    expect(await response.text()).toContain('Restricted webhook calls cannot be replayed or resent');

    const retained = await prisma.webhookCall.findUniqueOrThrow({
      where: {
        id: call.id,
      },
    });
    expect(retained).toEqual(call);
  }
});
