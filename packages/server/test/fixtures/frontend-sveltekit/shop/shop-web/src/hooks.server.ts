import { redirect, type Handle } from '@sveltejs/kit';
import { userBySession } from '$lib/server/db';

export const handle: Handle = async ({ event, resolve }) => {
  const id = event.cookies.get('session');
  const session = id ? await userBySession(id) : null;
  event.locals.user = session?.user;
  if (event.url.pathname.startsWith('/account') && !event.locals.user) redirect(303, '/login');
  return resolve(event);
};
