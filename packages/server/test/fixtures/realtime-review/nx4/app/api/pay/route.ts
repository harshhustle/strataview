export async function POST(req: Request) {
  const { amount } = await req.json();
  return Response.json({ amount });
}
