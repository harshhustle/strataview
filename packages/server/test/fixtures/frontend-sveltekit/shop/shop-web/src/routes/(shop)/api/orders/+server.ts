import { json } from '@sveltejs/kit';
import { API_URL } from '$env/static/private';
import { prisma } from '$lib/server/db';

export async function POST({ request, locals }) {
  const { sku } = await request.json();
  const by = locals.user?.id ?? 'guest';
  await prisma.audit.create({ data: { by } });
  const r = await fetch(`${API_URL}/orders`, { method: 'POST', body: JSON.stringify({ sku }) });
  return json(await r.json());
}
