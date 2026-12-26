import { getCertificateStatus } from '@documenso/lib/server-only/cert/cert-status';
import { env } from '@documenso/lib/utils/env';
import type { LoaderFunctionArgs } from 'react-router';

const isAuthorizedHealthRequest = (request: Request): boolean => {
  const expectedToken = env('NEXT_PRIVATE_HEALTH_BEARER_TOKEN');

  if (!expectedToken) {
    return true;
  }

  const authHeader = request.headers.get('authorization');

  return authHeader === `Bearer ${expectedToken}`;
};

export const loader = async ({ request }: LoaderFunctionArgs) => {
  if (!isAuthorizedHealthRequest(request)) {
    return Response.json({ error: 'Unauthorized' }, { status: 401 });
  }

  const url = new URL(request.url);
  const slot = url.searchParams.get('slot') === 'staged' ? 'staged' : 'active';
  const status = await getCertificateStatus({ slot });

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
