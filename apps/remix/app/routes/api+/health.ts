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

  const [dbResult, certResult, conversionHealth] = await Promise.all([
    prisma.$queryRaw`SELECT 1`.then(() => ({ ok: true as const })).catch(() => ({ ok: false as const })),
    getCertificateStatus()
      .then((certStatus) => ({ ok: true as const, isAvailable: certStatus.isAvailable }))
      .catch(() => ({ ok: false as const, isAvailable: false })),
    checkGotenbergHealth(),
  ]);

  if (!dbResult.ok) {
    checks.database = { status: 'error' };
    overallStatus = 'error';
  }

  if (!certResult.ok) {
    checks.certificate = { status: 'error' };
    overallStatus = 'error';
  } else if (!certResult.isAvailable) {
    checks.certificate = { status: 'warning' };

    if (overallStatus === 'ok') {
      overallStatus = 'warning';
    }
  }

  // Gotenberg is optional/non-fatal: report its readiness accurately without leaking internal error strings.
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
