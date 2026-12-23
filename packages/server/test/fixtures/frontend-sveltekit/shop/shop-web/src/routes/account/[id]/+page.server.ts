import { fail } from '@sveltejs/kit';
import { API_URL } from '$env/static/private';
import type { Actions, PageServerLoad } from './$types';

export const load: PageServerLoad = async ({ fetch, params }) => {
  const r = await fetch(`${API_URL}/accounts/${params.id}`);
  return { account: await r.json() };
};

export const actions: Actions = {
  rename: async ({ request }) => {
    const form = await request.formData();
    if (!form.get('name')) return fail(400);
  },
};
