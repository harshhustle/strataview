/** The organisation's own API on a public domain: reported with evidence, never linked by itself, and either fix links it. */
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import Fastify from 'fastify';
import { DEFAULT_TAXONOMY } from '@strataview/schema';
import { withTree } from './scan-tree.ts';

const tmp = mkdtempSync(path.join(tmpdir(), 'sv-own-'));
process.env.STRATAVIEW_DATA_DIR = path.join(tmp, 'data');
delete process.env.DATABASE_URL;
const { openDb } = await import('../src/db.ts');
const { Store } = await import('../src/store.ts');
const { ModelCache, buildModel } = await import('../src/model.ts');
const { registerApi } = await import('../src/api.ts');
const { registerMcp } = await import('../src/mcp.ts');
const { probableOwnHosts, hostOf } = await import('../src/linker.ts');
const { scan } = await import('../../cli/src/scan.ts');
let db: Awaited<ReturnType<typeof openDb>>;
let base: string;
const app = Fastify();
before(async () => {
  db = await openDb();
  const store = new Store(db);
  const kit: any = { roleIn: async () => 'admin', rank: (r: string) => ['viewer', 'editor', 'admin'].indexOf(r), mcpPrincipal: async () => ({ p: { email: 'a@x' } }), orgsOf: async () => ({ all: true, orgs: new Map() }) };
  const cache = new ModelCache(store);
  registerApi(app, store, cache, kit);
  registerMcp(app, store, cache, 'default', kit);
  base = await app.listen({ port: 0, host: '127.0.0.1' });
});
after(async () => { await app.close(); await db.close(); rmSync(tmp, { recursive: true, force: true }); });
const http = async (method: string, url: string, body?: any) => {
  const r = await fetch(`${base}${url}`, { method, headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' }, body: body && JSON.stringify(body) });
  return r.json() as Promise<any>;
};
const mcp = async (org: string, name: string, args = {}) => JSON.parse((await http('POST', `/mcp/${org}`, { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } })).result.content[0].text);

type Call = [method: string, url: string];
/** An app and services by name -> "METHOD /path" endpoints. */
function bundle(calls: Call[], services: Record<string, string[]>, extra: any = {}) {
  return {
    source: { connector: 'ci_cli', repo: 'r' }, mode: 'full',
    services: [{ name: 'web', runtime: { platform: 'Browser' } }, ...Object.keys(services).map((name) => ({ name }))],
    endpoints: Object.entries(services).flatMap(([service, eps]) => eps.map((e) => { const [method, p] = e.split(' '); return { key: `${service}|${method}|${p}`, service, method, path: p, protocol: 'REST' }; })),
    outbound_calls: calls.map(([method, url], i) => ({ key: `api.ts:${i + 1}@web`, service: 'web', protocol: 'REST', method, url_template: url, citations: [{ file_path: 'api.ts', line_start: i + 1 }] })),
    ...extra,
  };
}
function model(b: any, internal_domains?: string[]) {
  const kinds = { services: 'service', endpoints: 'endpoint', outbound_calls: 'outbound_call', routing_facts: 'routing_fact' };
  const rows = Object.entries(kinds).flatMap(([k, kind]) => (b[k] ?? []).map((x: any) => ({ kind, key: kind === 'service' ? x.name : x.key, service: null, data: structuredClone(x), locked_fields: [], status: 'active' })));
  return buildModel('t', 1, { ...DEFAULT_TAXONOMY, internal_domains } as any, rows as any, new Map());
}
const A = 'https://api.acme.com';
const CALLS: Call[] = [['GET', `${A}/users`], ['GET', `${A}/users/{id}`], ['POST', `${A}/orders`], ['GET', `${A}/health`]];
const SHOP = ['GET /users', 'GET /users/{userId}', 'POST /orders', 'GET /health'];

test('three distinct calls that match one service make a host probably ours, and it still counts as external', () => {
  const m = model(bundle(CALLS, { shop: SHOP, other: ['GET /things', 'GET /health'] }));
  assert.ok(m.edges.every((e) => e.status === 'external'));
  const [h, ...rest] = probableOwnHosts(m);
  assert.deepEqual([rest.length, h.host, h.service, h.apps, h.calls, h.matched], [0, 'api.acme.com', 'shop', ['web'], 3, 3]);
  assert.deepEqual(h.evidence.map((e) => [e.call, e.endpoint, e.citations[0].line_start]), [['GET /users', 'shop|GET|/users', 1], ['GET /users/{id}', 'shop|GET|/users/{userId}', 2], ['POST /orders', 'shop|POST|/orders', 3]]);
  assert.match(h.summary, /3 of 3 distinct calls of web match endpoints of shop.*internal_domains/);
});

test('what does not qualify', () => {
  const none = (calls: Call[], services: Record<string, string[]>, why: string) => assert.deepEqual(probableOwnHosts(model(bundle(calls, services))), [], why);
  none([['GET', `${A}/health`], ['GET', `${A}/version`], ['GET', `${A}/api/v1/status`], ['GET', `${A}/`]], { shop: ['GET /health', 'GET /version', 'GET /api/v1/status', 'GET /'] }, 'paths every service has');
  none(CALLS.slice(0, 2), { shop: SHOP }, 'two calls');
  none([['GET', `${A}/users`], ['POST', `${A}/users`], ['DELETE', `${A}/users`]], { shop: ['GET /users', 'POST /users', 'DELETE /users'] }, 'one path');
  none(CALLS, { shop: SHOP, copy: SHOP }, 'two services answer equally');
  none([...CALLS, ['GET', `${A}/bills`]], { shop: SHOP, billing: ['GET /bills'] }, 'another service answers a call this one does not');
  none([...CALLS, ...['a', 'b', 'c', 'd'].map((x): Call => ['GET', `${A}/${x}`])], { shop: SHOP }, 'most calls match nothing');
  none(CALLS.map(([, u]): Call => ['PATCH', u]), { shop: SHOP }, 'other methods');
  none([['GET', `${A}/users/7`], ['GET', `${A}/a/7`], ['GET', `${A}/b/7`]], { shop: ['GET /users/{id}', 'GET /a/{id}', 'GET /b/{id}'] }, 'a literal against a parameter is no exact match');
  // A server's calls are not judged: a service that shares paths with a partner's API is no client app.
  const b = bundle(CALLS, { shop: SHOP });
  delete (b.services[0] as any).runtime;
  assert.deepEqual(probableOwnHosts(model(b)), []);
});

test('an internal domain links calls on method and path, but not generic paths or calls nobody answers', () => {
  const b = bundle([...CALLS, ['GET', `${A}/nowhere`], ['GET', 'https://api.other.com/users']], { shop: SHOP });
  for (const typed of ['api.acme.com', 'acme.com', '*.acme.com', 'https://api.acme.com/v1', '.acme.com'])
    assert.deepEqual(model(b, [typed]).edges.map((e) => e.to_endpoint ?? e.status), ['shop|GET|/users', 'shop|GET|/users/{userId}', 'shop|POST|/orders', 'unmapped', 'unmapped', 'external'], typed);
  const tied = model(bundle(CALLS.slice(0, 1), { shop: SHOP, copy: SHOP }), ['acme.com']).edges[0];
  assert.deepEqual([tied.status, tied.to_service], ['unresolved', null]);
  assert.equal(probableOwnHosts(model(b, ['acme.com'])).length, 0);
});

test('a manual fact links the host, also written as a URL, and wins over a compose fact', () => {
  const fact = (kind: string, name: string, value: string) => ({ key: `${kind}||${name}`, kind, scope: null, name, value });
  const b = bundle(CALLS, { shop: SHOP, other: [] }, { routing_facts: [fact('manual', 'https://API.acme.com/', 'shop'), fact('compose_service', 'api.acme.com', 'other')] });
  assert.deepEqual(model(b).edges.map((e) => e.to_endpoint), ['shop|GET|/users', 'shop|GET|/users/{userId}', 'shop|POST|/orders', 'shop|GET|/health']);
  assert.equal(hostOf(' https://u:p@api.acme.com:8443/x?y '), 'api.acme.com');
});

test('a host that names another service of an internal domain stays unmapped', () => {
  const shop = ['GET /users', 'GET /users/{id}', 'DELETE /users/{id}'];
  const at = (host: string, domains: string[]) => model(bundle([['GET', `https://${host}/users/{id}`], ['GET', `https://${host}/users`], ['DELETE', `https://${host}/api/users/7`]], { shop }), domains).edges;
  for (const host of ['billing.acme.com', 'hr.acme.com', 'legacy-crm.acme.com', 'billing.api.acme.com', 'billing-api.acme.com'])
    for (const e of at(host, ['acme.com'])) assert.deepEqual([e.status, e.to_service, /service not in the map/.test(e.resolution.join())], ['unmapped', null, true], host);
  for (const [host, d] of [['api.acme.com', 'acme.com'], ['api-staging.acme.com', 'acme.com'], ['www.dev.acme.com', 'acme.com'], ['acme.com', 'acme.com'], ['crm.acme.com', 'crm.acme.com']])
    assert.deepEqual(at(host, [d]).map((e) => e.to_service), ['shop', 'shop', 'shop'], host);
  // The listing that names the host itself counts, whatever the order.
  assert.ok(at('crm.acme.com', ['acme.com', 'crm.acme.com']).every((e) => e.status === 'linked'));
});

test('a manual fact with a path maps only the calls below that path', () => {
  const fact = (name: string, value: string) => ({ key: `manual||${name}`, kind: 'manual', scope: null, name, value });
  const calls: Call[] = [['GET', `${A}/billing/invoices`], ['GET', `${A}/users`], ['GET', `${A}/users/admin/roles`], ['GET', `${A}/billingx/invoices`]];
  const services = { billing: ['GET /billing/invoices'], users: ['GET /users'], admin: ['GET /roles'] };
  const to = (facts: any[]) => model(bundle(calls, services, { routing_facts: facts })).edges.map((e) => e.to_endpoint ?? e.to_service ?? e.status);
  const three = [fact(`${A}/billing`, 'billing'), fact('api.acme.com/users/', 'users'), fact(`${A}/users/admin/*`, 'admin')];
  const want = ['billing|GET|/billing/invoices', 'users|GET|/users', 'admin|GET|/roles', 'external'];
  assert.deepEqual([to(three), to([...three].reverse())], [want, want]);
  assert.deepEqual(to(three.slice(0, 1)), ['billing|GET|/billing/invoices', 'external', 'external', 'external']);
  assert.deepEqual(to([fact(A, 'users'), three[0]]), ['billing|GET|/billing/invoices', 'users|GET|/users', 'users', 'users'], 'the rest of the host goes to the fact without a path');
});

test('from push to fix over HTTP and MCP', async () => {
  const b = bundle(CALLS, { shop: SHOP });
  const own = (org: string) => http('GET', `/api/v1/orgs/${org}/own-hosts`);
  const statuses = async (org: string) => (await http('GET', `/api/v1/orgs/${org}/edges`)).map((e: any) => e.status).sort();
  for (const org of ['fact', 'domain']) {
    const r = await http('POST', `/api/v1/orgs/${org}/ingest`, b);
    assert.deepEqual(r.probably_own_api.map((h: any) => h.host), ['api.acme.com']);
    assert.deepEqual([(await own(org)).length, await statuses(org)], [1, Array(4).fill('external')]);
  }
  const listed = await mcp('fact', 'strataview_list_unresolved_calls');
  assert.equal(listed.probably_own_api[0].evidence[0].at, 'api.ts:1');
  const up = await mcp('fact', 'strataview_upsert', { bundle: { mode: 'partial', routing_facts: [listed.probably_own_api[0].fix.manual_fact] } });
  assert.equal(up.errors, undefined);
  assert.deepEqual([await own('fact'), await statuses('fact')], [[], Array(4).fill('linked')]);
  assert.equal((await http('POST', '/api/v1/orgs/fact/ingest', b)).probably_own_api, undefined);
  assert.deepEqual(await statuses('fact'), Array(4).fill('linked'), 'a later push keeps the fix');
  const t = await http('GET', '/api/v1/orgs/domain/taxonomy');
  await http('PUT', '/api/v1/orgs/domain/taxonomy', { ...t, internal_domains: [...(t.internal_domains ?? []), 'api.acme.com'] });
  assert.deepEqual([await own('domain'), await statuses('domain')], [[], ['linked', 'linked', 'linked', 'unmapped']]);
});

test('strataview_list_repos gives the report of every scan folder, also without git', () =>
  withTree({ 'a/x.kt': 'import io.ktor.server.engine.*\n', 'b/y.rb': "require 'sinatra'\n" }, async (root) => {
    for (const d of ['a', 'b']) await http('POST', '/api/v1/orgs/reports/ingest', (await scan(path.join(root, d), 'mono', undefined, undefined, { pathPrefix: d })).bundle);
    const { scans, rows } = await mcp('reports', 'strataview_list_repos');
    assert.deepEqual(rows.map((r: any) => r[0]), ['mono']);
    assert.deepEqual(scans.map((s: any) => [s.path_prefix, s.report.unsupported[0].framework, s.report.unsupported[0].example]), [['a', 'Ktor', 'x.kt:1'], ['b', 'Sinatra or Grape', 'y.rb:1']]);
    assert.ok(scans[0].report.could_not_read.some((l: string) => /Ktor/.test(l)));
    const repos = await http('GET', '/api/v1/orgs/reports/repos');
    assert.deepEqual(repos.map((r: any) => [r.repo, r.scans.length]), [['mono', 2]]);
  }));

test('strataview_list_repos lists the catch-all routes that show no calls', () =>
  withTree({ 'package.json': { name: 'edge', dependencies: { express: '4' } }, 'index.js': "const app = require('express')();\nconst ops = require('./ops');\napp.post('/:service/:method', (req, res) => ops[req.params.service][req.params.method](req, res));\n" }, async (root) => {
    await http('POST', '/api/v1/orgs/open/ingest', (await scan(root, 'edge')).bundle);
    const { scans } = await mcp('open', 'strataview_list_repos');
    assert.deepEqual(scans[0].report.open_routes, [{ endpoint: 'edge|POST|/{service}/{method}', why: 'picked', example: 'index.js:3' }]);
  }));
