import { checkAndDispatchCertExpiryAlerts } from '../../../server-only/cert/cert-expiry-alert';
import type { JobRunIO } from '../../client/_internal/job';

export const run = async ({ io }: { io: JobRunIO }) => {
  await io.runTask('check-signing-cert-expiry', async () => {
    const result = await checkAndDispatchCertExpiryAlerts();

    io.logger.info('Checked signing certificate expiry', {
      provider: result.status.provider,
      status: result.status.status,
      daysToExpiry: result.status.daysToExpiry,
      thresholdDays: result.thresholdDays,
      alerted: result.alerted,
    });
  });
};
