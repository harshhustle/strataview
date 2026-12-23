/**
 * Nuxt 3 (fixtures/frontend-nuxt): auto-imported composables, runtimeConfig, a Pinia store, a plugin that provides a
 * client, and server/ routes that are endpoints of the app, next to an Express API.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { org } from './org.ts';
import { withTree, modelOf } from './scan-tree.ts';
const { scan } = await import('../../cli/src/scan.ts');

const { m, bundles } = await org('frontend-nuxt');
const calls: any[] = bundles[0].outbound_calls.filter((c: any) => c.service === 'shop-web');
const short = (k: string) => k.replace(/^shop-web\/|@shop-web(?=$|#)/g, '');
const api = '${env:NUXT_PUBLIC_API_BASE:http://localhost:4000/v1}';

test('calls: useFetch, $fetch, composables, the store and a provided client', () => {
  assert.deepEqual(bundles[0].services.map((s: any) => [s.name, s.framework, s.tier ?? null]), [['shop-api', 'express', null], ['shop-web', 'Nuxt', 'Frontend']]);
  assert.deepEqual(Object.fromEntries(calls.map((c) => [short(c.key), `${c.method} ${c.url_template}${c.runs_on ? ` (${c.runs_on})` : ''}`])), {
    'stores/cart.ts:8': `GET ${api}/cart`,
    'stores/cart.ts:11': `POST ${api}/cart`,
    'pages/index.vue:4': `GET ${api}/products`,
    'pages/index.vue:5': 'GET /api/me',
    'pages/index.vue:6': `GET ${api}/products/featured`,
    'pages/index.vue:9': 'POST /api/events',
    'pages/orders/[id].vue:7': 'GET /api/orders/{id}',
    'server/api/orders/[id].ts:5@shop-web|ANY|/api/orders/{id}': 'GET ${env:ORDERS_URL:http://localhost:4000/v1/orders}/{getRouterParam} (server)',
  });
});

test('the calls link: to the API next door, and to the app\'s own routes', () => {
  assert.deepEqual(Object.fromEntries(m.edges.filter((e) => e.from_service === 'shop-web').map((e) => [short(e.call_key), e.to_endpoint ?? e.status])), {
    'stores/cart.ts:8': 'shop-api|GET|/v1/cart',
    'stores/cart.ts:11': 'shop-api|POST|/v1/cart',
    'pages/index.vue:4': 'shop-api|GET|/v1/products',
    'pages/index.vue:5': 'shop-web|GET|/api/me',
    'pages/index.vue:6': 'shop-api|GET|/v1/products/{id}',
    'pages/index.vue:9': 'shop-web|POST|/api/events',
    'pages/orders/[id].vue:7': 'shop-web|ANY|/api/orders/{id}',
    'server/api/orders/[id].ts:5@shop-web|ANY|/api/orders/{id}': 'shop-api|GET|/v1/orders/{id}',
  });
});

test('server routes are endpoints, authenticated only when the code checks', () => {
  const eps = Object.fromEntries(bundles[0].endpoints.filter((e: any) => e.service === 'shop-web').map((e: any) => [e.key.replace('shop-web|', ''), e]));
  assert.deepEqual(Object.fromEntries(Object.entries<any>(eps).map(([k, e]) => [k, e.authn.mechanism])), { 'GET|/api/me': 'JWT_Custom', 'POST|/api/events': 'None', 'ANY|/api/orders/{id}': 'Unknown', 'ANY|/health': 'None' });
  assert.match(eps['ANY|/api/orders/{id}'].authn.notes, /only asks whether a credential was sent/);
  assert.equal(eps['POST|/api/events'].input_validation.library, 'zod');
  assert.deepEqual(eps['POST|/api/events'].request_schema.map((f: any) => f.name), ['name']);
  assert.deepEqual(eps['POST|/api/events'].execution_steps.map((s: any) => s.target_ref), ['shop-web|PostgreSQL|default#events']);
});

test('server/middleware guards the paths it covers, and only those', async () => {
  const route = 'export default defineEventHandler(() => ({}));\n';
  await withTree({
    'package.json': { name: 'site', dependencies: { nuxt: '3' } }, 'nuxt.config.ts': 'export default defineNuxtConfig({});\n', 'app.vue': '<template><p/></template>\n',
    'server/middleware/1.log.ts': 'export default defineEventHandler((event) => { console.log(event.path); });\n',
    'server/middleware/2.auth.ts': "const open = ['/api/login', '/api/ping'];\nexport default defineEventHandler(async (event) => {\n  if (open.includes(event.path)) return;\n  if (!event.path.startsWith('/api/')) return;\n  const session = await getServerSession(event);\n  if (!session) throw createError({ statusCode: 401 });\n  event.context.user = session.user;\n});\n",
    'server/api/login.post.ts': route, 'server/api/ping.ts': route, 'server/api/things/[id].delete.ts': route, 'server/routes/feed.get.ts': route,
  }, async (root) => {
    const { bundle } = await scan(root, 'r');
    assert.deepEqual(Object.fromEntries(bundle.endpoints.map((e: any) => [e.key, e.authn.mechanism])), { 'site|POST|/api/login': 'None', 'site|ANY|/api/ping': 'None', 'site|DELETE|/api/things/{id}': 'Session_Cookie', 'site|GET|/feed': 'None' });
  });
});

test('wrappers and onRequest: the function that runs has to refuse', async () => {
  await withTree({
    'package.json': { name: 'n', dependencies: { nuxt: '4' } }, 'nuxt.config.ts': 'export default defineNuxtConfig({});\n', 'app/app.vue': '<template><p/></template>\n',
    'server/utils/h.ts': "export const authed = (h) => defineEventHandler(async (event) => { await requireUserSession(event); return h(event); });\nexport const authLogged = (h) => defineEventHandler(async (event) => { console.log(event.path); return h(event); });\nexport const mustLogin = async (event) => { if (!(await getUserSession(event)).user) throw createError({ statusCode: 401 }); };\n",
    'server/api/a.ts': 'export default authed(async (event) => ({}));\n',
    'server/api/b.ts': 'export default authLogged(async (event) => ({}));\n',
    'server/api/c.ts': 'export default defineEventHandler({ onRequest: [mustLogin], handler: async () => ({}) });\n',
    'server/api/d.ts': "import { authed } from '@corp/h3';\nexport default authed(async (event) => ({}));\n",
    'server/api/e.ts': 'export default defineEventHandler(async (event) => { const s = await getUserSession(event); return { s }; });\n',
    'server/api/f.ts': 'export default defineEventHandler(async (event) => { const s = await getUserSession(event); if (!s) throw createError({ statusCode: 401 }); return {}; });\n',
    'server/api/g.ts': 'export default defineEventHandler(async (event) => { const { user } = await getUserSession(event); if (!user) throw createError({ statusCode: 401 }); return {}; });\n',
  }, async (root) => {
    const { bundle } = await scan(root, 'r');
    // f: getUserSession always hands back an object, so its check never refuses anybody.
    assert.deepEqual(bundle.endpoints.map((e: any) => `${e.path} ${e.authn.mechanism}`), ['/api/a Session_Cookie', '/api/b None', '/api/c Session_Cookie', '/api/d Unknown', '/api/e None', '/api/f Unknown', '/api/g Session_Cookie']);
  });
});

test('Nuxt 2: the axios module, inject() and asyncData', async () => {
  await withTree({
    'package.json': { name: 'old', dependencies: { nuxt: '2', '@nuxtjs/axios': '5' } },
    'nuxt.config.js': "export default {\n  modules: ['@nuxtjs/axios'],\n  axios: { baseURL: 'http://localhost:3000' },\n};\n",
    'plugins/api.js': "export default ({ $axios }, inject) => {\n  const api = $axios.create({ baseURL: '/v2' });\n  inject('api', api);\n};\n",
    'pages/index.vue': "<template><p/></template>\n<script>\nexport default {\n  async asyncData({ $axios, params }) {\n    const user = await $axios.$get(`/users/${params.id}`);\n    return { user };\n  },\n  methods: {\n    save() { return this.$axios.$post('/users', { name: this.name }); },\n    list() { return this.$api.get('/things'); },\n  },\n};\n</script>\n",
  }, async (root) => {
    const { bundle } = await scan(root, 'r');
    assert.deepEqual(bundle.outbound_calls.map((c: any) => `${c.key} ${c.method} ${c.url_template}`), ['pages/index.vue:5@old GET http://localhost:3000/users/{id}', 'pages/index.vue:9@old POST http://localhost:3000/users', 'pages/index.vue:10@old GET /v2/things']);
  });
});

test('server/api folders named public, scripts or test are endpoints too', async () => {
  const route = 'export default defineEventHandler(() => ({}));\n';
  await withTree({
    'package.json': { name: 'n', dependencies: { nuxt: '3' } }, 'nuxt.config.ts': 'export default defineNuxtConfig({});\n', 'app.vue': "<script setup>\nawait $fetch('/api/public/config');\n</script>\n", 'public/x.js': "fetch('/never');\n",
    'server/api/public/config.get.ts': route, 'server/api/scripts/run.post.ts': route, 'server/api/ok.ts': route, 'server/routes/test/a.ts': route,
  }, async (root) => {
    const { bundle } = await scan(root, 'r');
    assert.deepEqual(bundle.endpoints.map((e: any) => `${e.method} ${e.path}`).sort(), ['ANY /api/ok', 'ANY /test/a', 'GET /api/public/config', 'POST /api/scripts/run']);
    assert.deepEqual(bundle.outbound_calls.map((c: any) => c.url_template), ['/api/public/config']);
    assert.deepEqual(modelOf(bundle).edges.map((e) => e.to_endpoint), ['n|GET|/api/public/config']);
  });
});
