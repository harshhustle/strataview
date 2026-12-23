import { db } from '../../../lib/db';
export async function POST(req: Request) {
  const { amount } = await req.json();
  await db.query('INSERT INTO pay (amount) VALUES ($1)', [amount]);
  return Response.json({ ok: true });
}
