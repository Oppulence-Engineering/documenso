import { createHash, timingSafeEqual } from 'node:crypto';
import { formatSigningCertPrometheusMetrics } from '@documenso/lib/server-only/cert/cert-expiry-metrics';
import { getCertificateStatus } from '@documenso/lib/server-only/cert/cert-status';
import { env } from '@documenso/lib/utils/env';
import type { LoaderFunctionArgs } from 'react-router';

const isAuthorizedHealthRequest = (request: Request): boolean => {
  const expectedToken = env('NEXT_PRIVATE_HEALTH_BEARER_TOKEN');

  if (!expectedToken) {
    return true;
  }

  const authHeader = request.headers.get('authorization');

  if (!authHeader) {
    return false;
  }

  const actualDigest = createHash('sha256').update(authHeader, 'utf8').digest();
  const expectedDigest = createHash('sha256').update(`Bearer ${expectedToken}`, 'utf8').digest();

  return timingSafeEqual(actualDigest, expectedDigest);
};

export const loader = async ({ request }: LoaderFunctionArgs) => {
  if (!isAuthorizedHealthRequest(request)) {
    return Response.json({ error: 'Unauthorized' }, { status: 401 });
  }

  const url = new URL(request.url);
  const slot = url.searchParams.get('slot') === 'staged' ? 'staged' : 'active';
  const status = await getCertificateStatus({ slot });

  const accept = request.headers.get('accept') ?? '';
  const wantsPrometheus =
    url.searchParams.get('format') === 'prometheus' ||
    (accept.includes('text/plain') && !accept.includes('application/json'));

  if (wantsPrometheus) {
    // Prometheus requires HTTP 200 to ingest gauges (including available=0 / expired alerts).
    return new Response(formatSigningCertPrometheusMetrics(status), {
      status: 200,
      headers: {
        'Content-Type': 'text/plain; version=0.0.4; charset=utf-8',
        'Cache-Control': 'no-store',
      },
    });
  }

  return Response.json(
    {
      ...status,
      timestamp: new Date().toISOString(),
    },
    {
      status: status.isAvailable ? 200 : 503,
      headers: {
        'Cache-Control': 'no-store',
      },
    },
  );
};
