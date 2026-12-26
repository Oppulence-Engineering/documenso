import { randomUUID } from 'node:crypto';
import { jobs } from '../../../jobs/client';
import { logger } from '../../../utils/logger';
import { verify } from '../../crypto/verify';
import { getAllWebhooksByEventTrigger } from '../get-all-webhooks-by-event-trigger';
import { ZTriggerWebhookBodySchema } from './schema';

export type HandlerTriggerWebhooksResponse =
  | {
      success: true;
      message: string;
    }
  | {
      success: false;
      error: string;
    };

// Todo: [Webhooks] delete after deployment.
export const handlerTriggerWebhooks = async (req: Request) => {
  const signature = req.headers.get('x-webhook-signature');

  if (typeof signature !== 'string') {
    console.log('Missing signature');
    return Response.json({ success: false, error: 'Missing signature' }, { status: 400 });
  }

  const body = await req.json();

  const valid = verify(body, signature);

  if (!valid) {
    console.log('Invalid signature');
    return Response.json({ success: false, error: 'Invalid signature' }, { status: 400 });
  }

  const result = ZTriggerWebhookBodySchema.safeParse(body);

  if (!result.success) {
    console.log('Invalid request body');
    return Response.json({ success: false, error: 'Invalid request body' }, { status: 400 });
  }

  const { event, data, teamId } = result.data;

  const allWebhooks = await getAllWebhooksByEventTrigger({ event, teamId });

  const results = await Promise.allSettled(
    allWebhooks.map(async (webhook) => {
      const eventId = `msg_${randomUUID().replace(/-/g, '')}`;

      await jobs.triggerJob({
        name: 'internal.execute-webhook',
        payload: {
          event,
          webhookId: webhook.id,
          data,
          teamId,
          eventId,
        },
      });
    }),
  );

  for (let index = 0; index < results.length; index += 1) {
    const settled = results[index];
    if (settled.status === 'rejected') {
      logger.error({
        msg: 'Failed to enqueue webhook delivery job',
        event,
        teamId,
        webhookId: allWebhooks[index]?.id,
        err: settled.reason,
      });
    }
  }

  return Response.json({ success: true, message: 'Webhooks queued for execution' }, { status: 200 });
};
