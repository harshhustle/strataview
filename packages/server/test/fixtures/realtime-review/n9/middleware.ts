import { NextResponse } from 'next/server';
import { verifySession } from './lib/session';
export async function middleware(request) {
  if (request.nextUrl.pathname.startsWith('/admin')) {
    if (!(await verifySession(request))) return NextResponse.redirect(new URL('/login', request.url));
  }
  return NextResponse.next();
}
