import { getOptionalSession } from '@documenso/auth/server/lib/utils/get-session';
import { isAdmin } from '@documenso/lib/utils/is-admin';
import { type MiddlewareFunction, redirect } from 'react-router';

export const adminMiddleware: MiddlewareFunction = async ({ request }, next) => {
  const privateHost = process.env.NEXT_PRIVATE_ADMIN_HOST;

  if (privateHost && request.headers.get('host') !== privateHost) {
    throw new Response('Private administration only', { status: 403 });
  }

  const { user } = await getOptionalSession(request);

  if (!user || !isAdmin(user)) {
    throw redirect('/');
  }

  return next();
};
