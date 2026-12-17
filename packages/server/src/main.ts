import Fastify from 'fastify';
import fastifyStatic from '@fastify/static';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { openDb } from './db.ts';
import { Store } from './store.ts';
import { ModelCache } from './model.ts';
import { registerApi } from './api.ts';
import { registerMcp } from './mcp.ts';
import { setupAuth } from './auth.ts';
import { registerAccess } from './access.ts';

const PORT = Number(process.env.PORT ?? 4319);
const HOST = process.env.HOST ?? '127.0.0.1';
const DEFAULT_ORG = process.env.STRATAVIEW_DEFAULT_ORG ?? 'default';

const db = await openDb();
const store = new Store(db);
await store.ensureOrg(DEFAULT_ORG);
const cache = new ModelCache(store);

const app = Fastify({ logger: { level: process.env.LOG_LEVEL ?? 'warn' }, bodyLimit: 64 * 1024 * 1024 });

const kit = await setupAuth(app, db, { host: HOST, port: PORT });
registerAccess(app, db, kit);
registerApi(app, store, cache, kit);
registerMcp(app, store, cache, DEFAULT_ORG, kit);
app.get('/healthz', async () => ({ ok: true }));

const here = path.dirname(fileURLToPath(import.meta.url));
const webDist = path.resolve(here, '../../web/dist');
if (existsSync(webDist)) {
  await app.register(fastifyStatic, {
    root: webDist,
    cacheControl: false,
  });
  // hashed assets are immutable; the HTML shell must revalidate so new builds show up
  app.addHook('onSend', async (req, reply) => {
    if (req.url.startsWith('/api/') || req.url.startsWith('/mcp')) return;
    reply.header('cache-control', req.url.startsWith('/assets/') ? 'public, max-age=31536000, immutable' : 'no-cache');
  });
  app.setNotFoundHandler((req, reply) => {
    if (req.url.startsWith('/api/') || req.url.startsWith('/mcp')) return reply.code(404).send({ error: 'not found' });
    return reply.header('cache-control', 'no-cache').sendFile('index.html');
  });
}

await app.listen({ port: PORT, host: HOST });
console.log(`StrataView listening on ${kit.base}  (MCP: ${kit.base}/mcp/<org>, default org "${DEFAULT_ORG}")${kit.off ? '  [STRATAVIEW_AUTH=off: no sign-in, everyone is admin]' : ''}`);
