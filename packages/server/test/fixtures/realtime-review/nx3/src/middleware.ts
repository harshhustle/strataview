import { NextResponse } from 'next/server';
import { jwtVerify } from 'jose';

export async function middleware(req) {
  if (req.nextUrl.pathname.startsWith('/api/public')) return NextResponse.next();
  try {
    await jwtVerify(req.cookies.get('token')?.value, new TextEncoder().encode(process.env.KEY));
  } catch {
    return NextResponse.json({ error: 'unauthorized' }, { status: 401 });
  }
}
export const config = { matcher: ['/api/((?!health|login).*)', '/dashboard/:path*'] };
