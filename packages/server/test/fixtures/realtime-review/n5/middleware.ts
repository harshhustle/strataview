import { auth } from '@/auth';
export default auth((req) => {
  const isLoggedIn = !!req.auth;
  const { pathname } = req.nextUrl;
  if (pathname.startsWith('/api/public')) return;
  if (!isLoggedIn && pathname !== '/login') return Response.redirect(new URL('/login', req.nextUrl.origin));
});
export const config = { matcher: ['/((?!_next/static|favicon.ico).*)'] };
