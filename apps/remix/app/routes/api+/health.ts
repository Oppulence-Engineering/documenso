import { getCertificateStatus } from '@documenso/lib/server-only/cert/cert-status';
import {
  checkGotenbergHealth,
  type GotenbergHealthStatus,
} from '@documenso/lib/server-only/document-conversion/gotenberg';
import { prisma } from '@documenso/prisma';

type CheckStatus = 'ok' | 'warning' | 'error';

export const loader = async () => {
  const checks: {
    database: { status: CheckStatus };
    certificate: { status: CheckStatus };
    conversion: GotenbergHealthStatus;
  } = {
    database: { status: 'ok' },
    certificate: { status: 'ok' },
    conversion: { status: 'unconfigured' },
  };

  let overallStatus: CheckStatus = 'ok';

  try {
    await prisma.$queryRaw`SELECT 1`;
  } catch {
    checks.database = { status: 'error' };
    overallStatus = 'error';
  }

  try {
    const certStatus = await getCertificateStatus();

    if (certStatus.isAvailable) {
      checks.certificate = { status: 'ok' };
    } else {
      checks.certificate = { status: 'warning' };

      if (overallStatus === 'ok') {
        overallStatus = 'warning';
      }
    }
  } catch {
    checks.certificate = { status: 'error' };
    overallStatus = 'error';
  }

  // Gotenberg is optional/non-fatal: report its readiness accurately without leaking internal error strings.
  const conversionHealth = await checkGotenbergHealth();
  checks.conversion = {
    status: conversionHealth.status,
    ...(conversionHealth.latencyMs !== undefined ? { latencyMs: conversionHealth.latencyMs } : {}),
  };

  if (checks.conversion.status === 'degraded' && overallStatus === 'ok') {
    overallStatus = 'warning';
  }

  return Response.json(
    {
      status: overallStatus,
      timestamp: new Date().toISOString(),
      checks,
    },
    { status: overallStatus === 'error' ? 500 : 200 },
  );
};
