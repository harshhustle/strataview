import { getServerSession } from 'next-auth';
import { db } from '@/lib/db';

export async function GET(req: Request, { params }: { params: { id: string } }) {
  const session = await getServerSession();
  if (!session) return new Response(null, { status: 401 });
  const { rows } = await db.query('SELECT id, total FROM orders WHERE id = $1', [params.id]);
  return Response.json(rows[0]);
}

export const DELETE = async (req: Request) => new Response(null, { status: 204 });
