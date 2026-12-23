import type { PageLoad } from './$types';
import { CatalogApi } from '$lib/api';

export const load: PageLoad = async ({ fetch, url }) => {
  const me = await fetch('/api/me');
  const status = await fetch(`${url.origin}/api/status`);
  return { me, status, products: await new CatalogApi().products() };
};
