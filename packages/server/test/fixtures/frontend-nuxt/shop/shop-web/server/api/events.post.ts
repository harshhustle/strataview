import { z } from 'zod';

export default defineEventHandler(async (event) => {
  const { name } = await readValidatedBody(event, z.object({ name: z.string() }).parse);
  await saveEvent(name);
  return { ok: true };
});
