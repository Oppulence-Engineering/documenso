import { processScheduledAndExpiredEnvelopes } from '../../../server-only/envelope/process-scheduled-and-expired-envelopes';
import type { JobRunIO } from '../../client/_internal/job';
import type { TProcessScheduledEnvelopesSweepJobDefinition } from './process-scheduled-envelopes-sweep';

export const run = async ({ io }: { payload: TProcessScheduledEnvelopesSweepJobDefinition; io: JobRunIO }) => {
  const result = await processScheduledAndExpiredEnvelopes();

  if (result.scheduledDispatched > 0 || result.expiredProcessed > 0) {
    io.logger.info(
      `Scheduled/expired envelope sweep processed ${result.scheduledDispatched} scheduled send(s) and ${result.expiredProcessed} expiration(s)`,
    );
  }
};
