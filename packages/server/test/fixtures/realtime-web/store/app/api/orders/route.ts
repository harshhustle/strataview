import { charge } from '@/lib/billing';

export async function POST(request: Request) {
  const { sku, qty } = await request.json();
  await charge(sku, qty);
  return Response.json({ ok: true });
}
