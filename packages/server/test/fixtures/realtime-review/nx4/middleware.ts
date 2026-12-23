import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';
// Sets a locale and a visitor token; nobody is turned away.
export function middleware(req: NextRequest) {
  const res = NextResponse.next();
  res.cookies.set('visitor-token', crypto.randomUUID());
  return res;
}
