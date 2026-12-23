/**
 * SvelteKit (fixtures/frontend-sveltekit): +page.ts loads, .svelte scripts, +page.server.ts loads and form actions, and
 * +server.ts endpoints behind hooks.server.ts, next to an Express API.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { org } from './org.ts';
import { withTree } from './scan-tree.ts';
const { scan } = await import('../../cli/src/scan.ts');

const { m, bundles } = await org('frontend-sveltekit');
const calls: any[] = bundles[0].outbound_calls.filter((c: any) => c.service === 'shop-web');
const short = (k: string) => k.replace(/^shop-web\/src\/|@shop-web(?=$|#)/g, '');
const eps = Object.fromEntries(bundles[0].endpoints.filter((e: any) => e.service === 'shop-web').map((e: any) => [e.key.replace('shop-web|', ''), e]));

test('calls of pages, components and server code', () => {
  assert.deepEqual(bundles[0].services.map((s: any) => [s.name, s.framework, s.tier ?? null]), [['shop-api', 'express', null], ['shop-web', 'SvelteKit', 'Frontend']]);
  assert.deepEqual(Object.fromEntries(calls.map((c) => [short(c.key), `${c.method} ${c.url_template}${c.runs_on ? ` (${c.runs_on})` : ''}`])), {
    'lib/api.ts:8': 'GET ${env:PUBLIC_API_URL}/catalog/products',
    'routes/+page.svelte:7': 'POST /api/orders',
    'routes/+page.svelte:8': 'GET ${env:PUBLIC_API_URL}/catalog/products/{sku}',
    'routes/+page.ts:5': 'GET /api/me',
    'routes/+page.ts:6': 'GET /api/status',
    'routes/account/[id]/+page.server.ts:6': 'GET ${env:API_URL}/accounts/{id} (server)',
    'routes/(shop)/api/orders/+server.ts:9@shop-web|POST|/api/orders': 'POST ${env:API_URL}/orders (server)',
  });
});

test('the calls link to the API and to the app\'s own endpoints', () => {
  assert.deepEqual(Object.fromEntries(m.edges.filter((e) => e.from_service === 'shop-web').map((e) => [short(e.call_key), e.to_endpoint ?? e.status])), {
    'lib/api.ts:8': 'shop-api|GET|/catalog/products',
    'routes/+page.svelte:7': 'shop-web|POST|/api/orders',
    'routes/+page.svelte:8': 'shop-api|GET|/catalog/products/{id}',
    'routes/+page.ts:5': 'shop-web|GET|/api/me',
    'routes/+page.ts:6': 'shop-web|GET|/api/status',
    'routes/account/[id]/+page.server.ts:6': 'shop-api|GET|/accounts/{id}',
    'routes/(shop)/api/orders/+server.ts:9@shop-web|POST|/api/orders': 'shop-api|POST|/orders',
  });
});

test('endpoints: +server.ts and form actions; reading the user is not a check', () => {
  assert.deepEqual(Object.fromEntries(Object.entries<any>(eps).map(([k, e]) => [k, e.authn.mechanism])), {
    'GET|/api/me': 'Session_Cookie', 'GET|/api/status': 'None', 'POST|/api/orders': 'None', 'POST|/login': 'None', 'POST|/account/{id}?/rename': 'Session_Cookie',
  });
  assert.match(eps['POST|/account/{id}?/rename'].authn.notes, /hooks\.server\.ts/);
  assert.deepEqual(eps['POST|/api/orders'].execution_steps.map((s: any) => s.target_ref.split('#').pop().replace(/^.*@/, '@')), ['audit', '@shop-web|POST|/api/orders']);
  assert.deepEqual(eps['POST|/account/{id}?/rename'].request_schema.map((f: any) => `${f.location}.${f.name}`), ['body.name', 'path.id']);
});

/** The authentication of GET /api/x in a small app with this handler and hooks file. */
const authn = (handler: string, hooks = '', more: Record<string, string> = {}) => withTree({
  'package.json': { name: 'k', devDependencies: { '@sveltejs/kit': '2' }, dependencies: { jsonwebtoken: '9' } }, 'src/routes/+page.svelte': '<p/>', 'src/routes/api/x/+server.ts': handler, ...(hooks ? { 'src/hooks.server.ts': hooks } : {}), ...more,
}, async (root) => (await scan(root, 'r')).bundle.endpoints[0].authn.mechanism);
const REFUSE = "  if (!event.locals.user) throw error(401);\n";
const handler = (body: string) => `import { error } from '@sveltejs/kit';\nimport jwt from 'jsonwebtoken';\nexport async function GET(event) {\n${body}  return new Response('');\n}\n`;
const hooks = (body: string) => `import { error, redirect } from '@sveltejs/kit';\nimport jwt from 'jsonwebtoken';\nexport async function handle({ event, resolve }) {\n${body}  return resolve(event);\n}\n`;

/** Fills locals.user from a checked token, and lets everybody through. */
const KNOWS = hooks("  try {\n    event.locals.user = jwt.verify(event.cookies.get('t'), 'k');\n  } catch {}\n");

test('never "protected" on a guess', async () => {
  assert.equal(await authn(handler(REFUSE), KNOWS), 'Session_Cookie');
  assert.equal(await authn(handler(REFUSE), hooks("  event.locals.user = JSON.parse(event.cookies.get('user') ?? 'null');\n")), 'Unknown', 'the cookie is taken at its word');
  assert.equal(await authn(handler(''), KNOWS), 'None', 'the hook only looks');
  assert.equal(await authn(handler("  jwt.verify(event.cookies.get('t'), 'k', (err, user) => { console.log(err, user); });\n")), 'Unknown', 'the callback ignores the error');
  assert.equal(await authn(handler(REFUSE)), 'Unknown', 'nothing sets locals.user');
  assert.equal(await authn(handler("  if (event.url.searchParams.has('admin')) {\n    if (!event.locals.user) throw error(401);\n  }\n"), KNOWS), 'Unknown', 'checked on one branch only');
  assert.equal(await authn(handler("  try {\n    jwt.verify(event.cookies.get('t'), 'k');\n  } catch {\n    console.log('bad token');\n  }\n")), 'Unknown', 'the failure is swallowed');
  assert.equal(await authn(handler("  try {\n    jwt.verify(event.cookies.get('t'), 'k');\n  } catch {\n    throw error(401);\n  }\n")), 'JWT_Custom');
  assert.equal(await authn(handler("  const p = jwt.decode(event.cookies.get('token'));\n  if (!p) throw error(401);\n")), 'Unknown', 'decoded, not verified');
  assert.equal(await authn(handler("  if (event.request.headers.get('origin') !== 'https://a.example') throw error(403);\n")), 'None', 'an origin check is no login');
  const gate = (cond: string) => hooks(`  const user = jwt.verify(event.cookies.get('t'), 'k');\n  if (${cond}) return resolve(event);\n  if (!user) throw redirect(302, '/login');\n`);
  assert.equal(await authn(handler(''), gate("event.url.pathname.startsWith('/public')")), 'JWT_Custom');
  const loose = (cond: string) => hooks(`  if (${cond}) return resolve(event);\n  jwt.verify(event.cookies.get('t'), 'k');\n`);
  assert.equal(await authn(handler(''), loose("event.url.pathname.startsWith('/api')")), 'None', 'let through before the check');
  assert.equal(await authn(handler(''), loose('isPublic(event.url.pathname)')), 'Unknown', 'which paths are public cannot be read');
  assert.equal(await authn(handler(''), hooks("  for (const p of OPEN) {\n    if (event.url.pathname.startsWith(p)) return resolve(event);\n  }\n  jwt.verify(event.cookies.get('t'), 'k');\n")), 'Unknown', 'a loop can let it through');
  assert.equal(await authn(handler("  const hit = await cache.get('x');\n  if (hit) return new Response(hit);\n  jwt.verify(event.cookies.get('t'), 'k');\n")), 'Unknown', 'a cached answer goes out unchecked');
  assert.equal(await authn(handler("  if (process.env.AUTH === 'on') jwt.verify(event.cookies.get('t'), 'k');\n")), 'Unknown', 'only when switched on');
  assert.equal(await authn(handler(''), hooks("  if (event.request.method === 'OPTIONS') return new Response(null);\n  jwt.verify(event.cookies.get('t'), 'k');\n")), 'JWT_Custom', 'preflight aside, always checked');
  assert.equal(await authn("import { withAuth } from '@corp/auth';\nexport const GET = withAuth(async () => new Response(''));\n"), 'Unknown', 'a wrapper from outside the repository');
});

const GET = "export const GET = () => new Response('');\n";
test('every folder under src/routes is a path: public, docs, test, build, .well-known and encoded characters', async () => {
  await withTree({
    'package.json': { name: 'k', devDependencies: { '@sveltejs/kit': '2' } }, 'src/routes/+page.svelte': '<p/>', 'static/old.js': "fetch('/never');\n",
    ...Object.fromEntries(['api/public/config', 'docs', 'api/test', 'api/build', '.well-known/a', '[x+2e]well-known/b', 'smile/[u+1f600]', 'api/ok', 'api/node_modules/x'].map((p) => [`src/routes/${p}/+server.ts`, GET])),
    'src/routes/api/ok/server.test.ts': "fetch('/never');\n", 'src/routes/docs/+page.svelte': "<script>\n  fetch('/api/public/config');\n</script>\n",
  }, async (root) => {
    const { bundle } = await scan(root, 'r');
    assert.deepEqual(bundle.endpoints.map((e: any) => e.path).sort(), ['/.well-known/a', '/.well-known/b', '/api/build', '/api/ok', '/api/public/config', '/api/test', '/docs', '/smile/\u{1f600}']);
    assert.deepEqual(bundle.outbound_calls.map((c: any) => `${c.citations[0].file_path} ${c.url_template}`), ['src/routes/docs/+page.svelte /api/public/config']);
  });
});

test('kit.paths.base stands in front of endpoints and of the calls that use it', async () => {
  const run = (config: string, page: string) => withTree({
    'package.json': { name: 'k', devDependencies: { '@sveltejs/kit': '2' }, dependencies: { jsonwebtoken: '9' } }, 'svelte.config.js': config, 'src/routes/api/x/+server.ts': GET, 'src/routes/+page.svelte': `<script>\n${page}\n</script>\n`,
    'src/hooks.server.ts': hooks("  if (event.url.pathname.startsWith('/shop/api')) jwt.verify(event.cookies.get('t'), 'k');\n"),
  }, async (root) => { const { bundle } = await scan(root, 'r'); return [...bundle.endpoints.map((e: any) => `${e.path} ${e.authn.mechanism}`), ...bundle.outbound_calls.map((c: any) => c.url_template)]; });
  const page = "import { base, resolve } from '$app/paths';\nfetch(`${base}/api/x`);\nfetch(resolve('/api/x'));";
  assert.deepEqual(await run("export default { kit: { paths: { base: '/shop' } } };\n", page), ['/shop/api/x JWT_Custom', '/shop/api/x', '/shop/api/x']);
  assert.deepEqual(await run("const dev = process.argv.includes('dev');\nconst config = { kit: { paths: { base: dev ? '' : '/shop' } } };\nexport default config;\n", page), ['/shop/api/x JWT_Custom', '/shop/api/x', '/shop/api/x']);
  assert.deepEqual(await run('export default { kit: {} };\n', page), ['/api/x None', '/api/x', '/api/x']);
});
