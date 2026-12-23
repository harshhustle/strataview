import { error, json } from '@sveltejs/kit';

export const GET = async ({ locals }) => {
  if (!locals.user) throw error(401, 'sign in');
  return json(locals.user);
};
