import jwt from 'jsonwebtoken';
import type { H3Event } from 'h3';

export function requireUser(event: H3Event) {
  const token = getCookie(event, 'token');
  if (!token) throw createError({ statusCode: 401 });
  return jwt.verify(token, process.env.JWT_SECRET!);
}
