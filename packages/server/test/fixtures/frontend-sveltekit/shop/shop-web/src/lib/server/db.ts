import { PrismaClient } from '@prisma/client';

export const prisma = new PrismaClient();
export const userBySession = (id: string) => prisma.session.findUnique({ where: { id }, include: { user: true } });
