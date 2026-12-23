/**
 * SvelteKit and Nuxt endpoints that look protected and are not. Each case is code a caller nobody knows gets through;
 * next to it stands the version that does refuse, which has to stay recognised.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { withTree, type Tree } from './scan-tree.ts';
const { scan } = await import('../../cli/src/scan.ts');

const JWT = 'JWT_Custom', SESSION = 'Session_Cookie';
const authnOf = (tree: Tree) => withTree(tree, async (root) => Object.fromEntries((await scan(root, 'r')).bundle.endpoints.map((e: any) => [e.path, e.authn])) as Record<string, any>);
const IMPORTS = "import { error, redirect, json } from '@sveltejs/kit';\nimport jwt from 'jsonwebtoken';\nimport { jwtVerify } from 'jose';\nimport { prisma, db } from '$lib/server/db';\n";
const kitApp = (files: Tree, version = '^2.5.0'): Tree => ({ 'package.json': { name: 'k', devDependencies: { '@sveltejs/kit': version } }, 'src/routes/+page.svelte': '<p/>', ...files });
const hook = (body: string) => `${IMPORTS}export const handle = async ({ event, resolve }) => {\n${body}\n};\n`;
const OPEN = "export const GET = async () => new Response('x');\n";
/** GET /api/x of a SvelteKit app: the body of its handler, or of the hook in front of a handler that checks nothing. */
const kit = async (o: { get?: string; raw?: string; hook?: string; version?: string; more?: Tree }) => (await authnOf(kitApp({
  'src/routes/api/x/+server.ts': o.raw ? IMPORTS + o.raw : o.get ? `${IMPORTS}export const GET = async (event) => {\n  const { cookies, locals, request } = event;\n${o.get}\n  return json({});\n};\n` : OPEN,
  ...(o.hook ? { 'src/hooks.server.ts': hook(o.hook) } : {}), ...o.more,
}, o.version)))['/api/x'];
const nuxt = (files: Tree) => authnOf({ 'package.json': { name: 'n', dependencies: { nuxt: '3' } }, 'nuxt.config.ts': 'export default defineNuxtConfig({});\n', 'app.vue': '<template><p/></template>\n', ...files });
const nuxtX = async (body: string, more: Tree = {}) => (await nuxt({ 'server/api/x.ts': `export default defineEventHandler(async (event) => {\n${body}\n  return { ok: 1 };\n});\n`, ...more }))['/api/x'];
const guard = (code: string): Tree => ({ 'src/lib/server/auth.ts': IMPORTS + code });
const open = (a: any, why: string) => assert.ok(a.mechanism === 'None' || a.mechanism === 'Unknown', `${why}: ${a.mechanism}, ${a.notes}`);
const unknown = (a: any, why: string, note?: RegExp) => { assert.equal(a.mechanism, 'Unknown', `${why}: ${a.notes}`); if (note) assert.match(a.notes, note); };
const held = (a: any, how: string, why: string) => assert.equal(a.mechanism, how, `${why}: ${a.notes}`);

const REQUIRE = guard("export async function requireUser(event) {\n  const { payload } = await jwtVerify(event.cookies.get('token'), key);\n  if (!payload) throw error(401);\n  return payload;\n}\n");
const withRequire = (body: string) => ({ raw: `import { requireUser } from '$lib/server/auth';\nexport const GET = async (event) => {\n${body}\n  return new Response(await secrets());\n};\n`, more: REQUIRE });

test('a rejection caught on the spot refuses nobody', async () => {
  open(await kit({ hook: "  const p = await jwtVerify(event.cookies.get('token'), key).catch(() => null);\n  event.locals.user = p?.payload ?? null;\n  return resolve(event);" }), 'a hook that only looks');
  unknown(await kit(withRequire('  const user = await requireUser(event).catch(() => null);')), 'a local guard');
  unknown(await kit(withRequire('  const [user] = await Promise.allSettled([requireUser(event)]);')), 'allSettled never rejects');
  open(await nuxtX('  const s = await requireUserSession(event).catch(() => null);'), 'Nuxt');
  held(await kit(withRequire('  const user = await requireUser(event);')), JWT, 'without the catch');
  held(await kit(withRequire('  const [user, rows] = await Promise.all([requireUser(event), load()]);')), JWT, 'Promise.all rejects');
  held(await kit(withRequire('  const user = await requireUser(event).catch(() => { throw error(401); });')), JWT, 'a catch that throws');
  held(await kit({ get: "  const p = await jwtVerify(cookies.get('token'), key).catch(() => null);\n  if (!p) throw error(401);" }), JWT, 'null is refused afterwards');
});

test('a guard nobody waits for refuses nobody', async () => {
  unknown(await kit(withRequire('  requireUser(event);')), 'no await', /without waiting/);
  unknown(await kit({ get: "  jwtVerify(cookies.get('token'), key);" }), 'jose without await', /without waiting/);
  unknown(await nuxtX('  requireUserSession(event);'), 'Nuxt', /without waiting/);
  unknown(await kit({ raw: `import { currentUser } from '$lib/server/auth';\nexport const GET = async (event) => {\n  const user = currentUser(event);\n  if (!user) throw error(401);\n  return json({});\n};\n`, more: guard("export async function currentUser(event) {\n  const { payload } = await jwtVerify(event.cookies.get('token'), key);\n  return payload;\n}\n") }), 'a promise is never empty');
});

test('a lookup counts only when keyed by a secret nobody can guess', async () => {
  const lookup = (id: string, where = '{ id }') => ({ get: `  const id = ${id};\n  const user = await prisma.user.findUnique({ where: ${where} });\n  if (!user) throw error(401);` });
  unknown(await kit(lookup("cookies.get('user_id')")), 'a user id in a cookie');
  unknown(await kit(lookup("jwt.decode(cookies.get('token'))", '{ id: id.sub }')), 'a token that is only decoded');
  unknown(await kit(lookup("JSON.parse(atob(cookies.get('session'))).user")), 'a session that is only decoded');
  unknown(await kit({ get: "  const user = await prisma.user.findUnique({ where: { id: cookies.get('uid') } });\n  if (!user) throw error(401);" }), 'inline');
  unknown(await kit({ raw: "import { byId } from '$lib/server/auth';\nexport const GET = async ({ cookies }) => {\n  const user = await byId(cookies.get('user_id'));\n  if (!user) throw error(401);\n  return json({});\n};\n", more: guard('// looks up a session user\nexport const byId = (id) => prisma.user.findUnique({ where: { id } });\n') }), 'through a helper');
  unknown(await kit({ hook: "  const email = event.request.headers.get('x-user-email-token');\n  event.locals.user = await db.users.findOne({ email });\n  return resolve(event);", get: '  if (!locals.user) throw error(401);' }), 'a header that names the user');
  unknown(await kit({ get: "  const token = cookies.get('session');\n  const rows = await prisma.session.findMany({ where: { token } });\n  if (!rows) throw error(401);" }), 'a list is never empty enough to be falsy');
  held(await kit(lookup("cookies.get('session')")), SESSION, 'a session id');
  held(await kit({ get: "  const token = request.headers.get('authorization')?.replace('Bearer ', '');\n  const s = await prisma.session.findFirst({ where: { token } });\n  if (!s) throw error(401);" }), SESSION, 'a bearer token');
});

test('a refusal inside a try whose catch goes on', async () => {
  unknown(await kit({ get: "  try {\n    const p = jwt.verify(cookies.get('token'), 'k');\n    if (!p) throw error(401);\n  } catch (e) { console.error(e); }" }), 'verify and throw');
  const sets = "  event.locals.user = await getServerSession(event);\n  return resolve(event);";
  unknown(await kit({ hook: sets, get: '  try {\n    if (!locals.user) throw error(401);\n    audit(locals.user);\n  } catch (e) { console.error(e); }' }), 'throw alone');
  held(await kit({ hook: sets, get: "  try {\n    if (!locals.user) return json({}, { status: 401 });\n    audit(locals.user);\n  } catch (e) { console.error(e); }" }), SESSION, 'a return is not caught');
  const some = (c: string) => ({ get: `  try { jwt.verify(cookies.get('token'), 'k'); } catch (e) {\n${c}\n  }` });
  unknown(await kit(some("    if (e.name === 'TokenExpiredError') throw error(401);\n    console.warn(e);")), 'only an expired token is refused');
  held(await kit(some("    if (e.name === 'TokenExpiredError') throw error(401, 'expired');\n    throw error(403);")), JWT, 'both ways refuse');
  unknown(await kit({ get: "  try {\n    try { jwt.verify(cookies.get('token'), 'k'); } catch { throw error(401); }\n  } catch (e) { console.warn(e); }" }), 'the outer catch swallows it');
  unknown(await kit({ raw: "import { check } from '$lib/server/auth';\nexport const GET = async (event) => {\n  check(event);\n  return json({});\n};\n", more: guard("export function check(event) {\n  try { jwt.verify(event.cookies.get('t'), 'k'); } catch { return json({}, { status: 401 }); }\n}\n") }), 'a helper hands the refusal back and nobody looks');
});

test('a hook that checks after the route has run', async () => {
  unknown(await kit({ hook: "  const response = await resolve(event);\n  const user = jwt.verify(event.cookies.get('t') ?? '', 'k');\n  return response;" }), 'after resolve()', /already run/);
  held(await kit({ hook: "  jwt.verify(event.cookies.get('t') ?? '', 'k');\n  const response = await resolve(event);\n  return response;" }), JWT, 'before resolve()');
  unknown((await nuxt({ 'server/utils/w.ts': 'export const authed = (h) => defineEventHandler(async (event) => {\n  const r = await h(event);\n  await requireUserSession(event);\n  return r;\n});\n', 'server/api/x.ts': 'export default authed(async () => ({}));\n' }))['/api/x'], 'a wrapper that calls the handler first', /already run/);
});

test('a path condition on a route with parameters', async () => {
  const route = 'export default defineEventHandler(() => ({}));\n';
  const n = await nuxt({
    'server/middleware/auth.ts': "export default defineEventHandler(async (event) => {\n  if (event.path.startsWith('/api/public')) return;\n  await requireUserSession(event);\n});\n",
    'server/api/[...].ts': route, 'server/api/[tenant]/[...path].ts': route, 'server/api/orders/[id].ts': route, 'server/api/publicity.ts': route,
  });
  for (const p of ['/api/**', '/api/{tenant}/{path}']) unknown(n[p], p, /depends on/);
  held(n['/api/orders/{id}'], SESSION, 'no parameter can make it /api/public');
  assert.equal(n['/api/publicity'].mechanism, 'None');
  const k = await authnOf(kitApp({
    'src/hooks.server.ts': hook("  if (event.url.pathname.startsWith('/api/proxy/public')) return resolve(event);\n  if (event.url.pathname === '/api/one/open') return resolve(event);\n  if (/^\\/files\\//.test(event.url.pathname)) return resolve(event);\n  jwt.verify(event.cookies.get('t'), 'k');\n  return resolve(event);"),
    'src/routes/api/proxy/[...path]/+server.ts': OPEN, 'src/routes/api/one/[id]/+server.ts': OPEN, 'src/routes/api/one/[id]/more/+server.ts': OPEN, 'src/routes/files/[id]/+server.ts': OPEN, 'src/routes/[[lang]]/api/y/+server.ts': OPEN,
  }));
  assert.deepEqual(Object.fromEntries(Object.entries(k).map(([p, a]) => [p, a.mechanism])), { '/api/proxy/{path}': 'Unknown', '/api/one/{id}': 'Unknown', '/api/one/{id}/more': JWT, '/files/{id}': 'None', '/{lang}/api/y': 'Unknown' });
});

test('Nuxt middleware has to throw or answer; event.path carries the query string', async () => {
  const gate = (body: string): Tree => ({ 'server/middleware/auth.ts': `export default defineEventHandler(async (event) => {\n${body}\n});\n` });
  const session = '  const session = await getServerSession(event);\n';
  unknown(await nuxtX('', gate(`${session}  if (!session) { setResponseStatus(event, 401); return; }`)), 'status set, request goes on', /goes on/);
  held(await nuxtX('', gate(`${session}  if (!session) { setResponseStatus(event, 401); return { error: 'no' }; }`)), SESSION, 'a value answers');
  held(await nuxtX('', gate(`${session}  if (!session) return sendRedirect(event, '/login');`)), SESSION, 'a redirect answers');
  unknown((await nuxt({ 'server/api/x.ts': `export default defineEventHandler({ onRequest: async (event) => {\n${session}  if (!session) return { statusCode: 401 };\n}, handler: () => ({}) });\n` }))['/api/x'], 'what onRequest returns is dropped');
  unknown(await nuxtX('', gate("  if (event.path === '/api/x') await requireUserSession(event);")), '/api/x?a=1 gets past');
  held(await nuxtX('', gate("  if (getRequestURL(event).pathname === '/api/x') await requireUserSession(event);")), SESSION, 'the path alone');
});

test('SvelteKit 1: error() has to be thrown', async () => {
  const o = { hook: '  event.locals.user = await getSession(event);\n  return resolve(event);', get: "  if (!locals.user) error(401, 'no');" };
  unknown(await kit({ ...o, version: '^1.20.0' }), 'version 1 only makes an object', /SvelteKit 2/);
  held(await kit(o), SESSION, 'version 2 throws');
  held(await kit({ ...o, get: "  if (!locals.user) throw error(401, 'no');", version: '1.20.0' }), SESSION, 'thrown');
});

test('Supabase: getSession() on the server believes the cookie, getUser() asks', async () => {
  const gate = (call: string) => ({ hook: `  ${call}\n  return resolve(event);` });
  unknown(await kit(gate("const { data: { session } } = await event.locals.supabase.auth.getSession();\n  if (!session) throw redirect(303, '/login');")), 'getSession');
  held(await kit(gate("const { data: { user } } = await event.locals.supabase.auth.getUser();\n  if (!user) throw redirect(303, '/login');")), SESSION, 'getUser');
  const own = (body: string) => ({ hook: `  event.locals.getSession = async () => {\n${body}\n  };\n  return resolve(event);`, get: '  const session = await locals.getSession();\n  if (!session) throw error(401);' });
  unknown(await kit(own('    const { data: { session } } = await event.locals.supabase.auth.getSession();\n    return session;')), 'behind a function of the app');
});

test('one unchecked source of the user is enough to doubt it', async () => {
  const sets = '  event.locals.user = await getServerSession(event);\n';
  unknown(await kit({ get: "  const user = (await getServerSession(event)) ?? { id: 'guest' };\n  if (!user) throw error(401);" }), 'a guest for everybody else');
  unknown(await kit({ get: "  let user;\n  try { user = jwt.verify(cookies.get('t'), 'k'); } catch { user = { id: 0 }; }\n  if (!user) throw error(401);" }), 'filled in the catch');
  unknown(await kit({ hook: `${sets}  if (!event.locals.user) event.locals.user = { id: 'guest' };\n  return resolve(event);`, get: '  if (!locals.user) throw error(401);' }), 'a guest from the hook');
  unknown(await kit({ raw: "import other from '@tsndr/cloudflare-worker-jwt';\nexport const GET = async ({ cookies }) => {\n  await other.verify(cookies.get('t'), 'k');\n  return json({});\n};\n".replaceAll('other', 'JWT') }), 'that package answers false and does not throw');
  held(await kit({ hook: `${sets}  return resolve(event);`, get: '  if (locals.user) { audit(); } else { throw error(401); }' }), SESSION, 'refused on the other side');
  unknown(await kit({ get: "  if (cookies.get('session')) { audit(); } else { throw error(401); }" }), 'any cookie will do');
  held(await kit({ get: "  const token = cookies.get('session');\n  const { rows } = await db.query('select * from s where t = $1', [token]);\n  const user = rows[0];\n  if (!user) throw error(401);" }), SESSION, 'the first row, or nothing');
});
