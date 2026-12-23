/**
 * React pack and path-only linking (fixtures/react-app): a Vite React app next to the Express API it calls. The app
 * becomes a Frontend service; its fetch, axios-instance, wrapper, SWR and RTK Query calls are extracted with their
 * URLs; same-origin paths and a localhost base URL link to the API's endpoints on path alone.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULT_TAXONOMY } from '@strataview/schema';
import { buildModel } from '../src/model.ts';
import { org } from './org.ts';

const { m, bundles } = await org('react-app');
const calls: any[] = bundles[0].outbound_calls.filter((c: any) => c.service === 'shop-web');
const at = (where: string) => {
  const c = calls.find((x) => x.key.startsWith(`shop-web/src/${where}@`));
  assert.ok(c, `call at ${where}; have ${calls.map((x) => x.key).join(', ')}`);
  return c;
};
const edge = (where: string) => m.edges.find((e) => e.call_key === at(where).key)!;

test('a React app is a Frontend service; the API next to it is still a Node service', () => {
  const web = bundles[0].services.find((s: any) => s.name === 'shop-web');
  assert.deepEqual([web.language, web.framework, web.tier, web.runtime.platform], ['TypeScript', 'React', 'Frontend', 'Browser']);
  assert.equal(bundles[0].services.find((s: any) => s.name === 'shop-api').framework, 'express');
  assert.equal(m.services.get('shop-web')!.tier, 'Frontend');
  assert.equal(bundles[0].services.length, 2);
});

test('calls: fetch, axios instance with baseURL, wrappers, SWR and RTK Query', () => {
  const got = Object.fromEntries(calls.map((c) => [c.key.replace(/^shop-web\/src\/|@shop-web$/g, ''), `${c.method} ${c.url_template}`]));
  assert.deepEqual(got, {
    'api/orders.ts:3': 'GET ${env:VITE_API_URL:http://localhost:4000}/api/orders',
    'api/orders.ts:4': 'GET ${env:VITE_API_URL:http://localhost:4000}/api/orders/{id}',
    'api/orders.ts:5': 'POST ${env:VITE_API_URL:http://localhost:4000}/api/orders',
    'pages/Profile.tsx:9': 'GET /api/products',
    'pages/Profile.tsx:12': 'GET /api/users/me',
    'pages/Profile.tsx:16': 'POST /api/login',
    'pages/Profile.tsx:18': 'DELETE /api/orders/{orderId}',
    'pages/Profile.tsx:19': 'POST https://api.stripe.com/v1/tokens',
    'pages/Profile.tsx:20': 'GET /internal/metrics',
    'store/catalogApi.ts:7': 'GET /api/products/{id}',
    'store/catalogApi.ts:8': 'POST /api/products/{id}/reviews',
  });
  assert.ok(calls.every((c) => c.source_endpoint === null), 'a browser app has no endpoints to hang calls on');
  assert.ok(!calls.some((c) => /never-scanned/.test(c.url_template)), 'test files are skipped');
});

test('request fields and credentials', () => {
  assert.deepEqual(at('api/orders.ts:5').request_fields.map((f: any) => f.name), ['sku', 'qty']);
  assert.deepEqual(at('pages/Profile.tsx:16').request_fields.map((f: any) => f.name), ['email', 'password']);
  assert.deepEqual(at('store/catalogApi.ts:8').request_fields.map((f: any) => f.name), ['stars']);
  assert.equal(at('api/orders.ts:3').auth.identity_propagation, 'forwarded_user_token', 'interceptor sets Authorization');
  assert.equal(at('pages/Profile.tsx:12').auth.identity_propagation, 'forwarded_user_token', 'wrapper sends cookies');
  assert.equal(at('pages/Profile.tsx:16').auth.identity_propagation, 'Unknown');
});

test('linker: same-origin paths and a localhost base URL reach the API by path', () => {
  const to = (where: string) => { const e = edge(where); return `${e.status} ${e.to_endpoint ?? e.external_name ?? ''}`.trim(); };
  assert.equal(to('api/orders.ts:3'), 'linked shop-api|GET|/api/orders');
  assert.equal(to('api/orders.ts:4'), 'linked shop-api|GET|/api/orders/{id}');
  assert.equal(to('api/orders.ts:5'), 'linked shop-api|POST|/api/orders');
  assert.equal(to('pages/Profile.tsx:9'), 'linked shop-api|GET|/api/products');
  assert.equal(to('pages/Profile.tsx:12'), 'linked shop-api|GET|/api/users/me');
  assert.equal(to('pages/Profile.tsx:16'), 'linked shop-api|POST|/api/login');
  assert.equal(to('pages/Profile.tsx:18'), 'linked shop-api|DELETE|/api/orders/{id}');
  assert.equal(to('store/catalogApi.ts:7'), 'linked shop-api|GET|/api/products/{id}');
  assert.equal(to('store/catalogApi.ts:8'), 'linked shop-api|POST|/api/products/{id}/reviews');
  assert.equal(to('pages/Profile.tsx:19'), 'external api.stripe.com');
  assert.equal(to('pages/Profile.tsx:20'), 'unresolved');
  const e = edge('pages/Profile.tsx:9');
  assert.equal(e.confidence, 'Medium');
  assert.match(e.resolution.join(' | '), /no host: a same-origin call from a browser app/);
  assert.equal(edge('api/orders.ts:3').tls, null, 'a localhost dev URL says nothing about TLS in production');
  assert.deepEqual([...m.inboundByService.get('shop-api') ?? []].map((x: any) => x.from_service ?? x).filter((v, i, a) => a.indexOf(v) === i), ['shop-web']);
});

// ---- the linker rule on its own

const row = (kind: string, key: string, data: any) => ({ kind, key, service: data.service ?? data.name ?? null, data: { key, ...data }, locked_fields: [], status: 'active' }) as any;
const ep = (service: string, method: string, path: string) => row('endpoint', `${service}|${method}|${path}`, { service, method, path, protocol: 'REST' });
const call = (service: string, n: number, method: string, url: string) => row('outbound_call', `${service}|call|${n}`, { service, source_endpoint: null, protocol: 'REST', method, url_template: url });
const model = (rows: any[]) => buildModel('t', 1, DEFAULT_TAXONOMY, rows, new Map());
const browser = row('service', 'app', { name: 'app', runtime: { platform: 'Browser' } });

test('path-only: only for client apps, and never a guess between two services', () => {
  const rows = [row('service', 'users', { name: 'users' }), row('service', 'admin', { name: 'admin' }), ep('users', 'GET', '/api/users/{id}'), ep('admin', 'GET', '/api/users/{id}'), ep('users', 'GET', '/api/me')];
  const m1 = model([browser, ...rows, call('app', 1, 'GET', '/api/users/7'), call('app', 2, 'GET', '/api/me'), call('app', 3, 'POST', '/api/me'), call('users', 1, 'GET', '/api/me')]);
  const by = Object.fromEntries(m1.edges.map((e) => [e.call_key, e]));
  assert.equal(by['app|call|1'].status, 'unresolved');
  assert.match(by['app|call|1'].resolution.join(' '), /matches endpoints of (users, admin|admin, users) equally well/);
  assert.equal(by['app|call|2'].to_endpoint, 'users|GET|/api/me');
  assert.equal(by['app|call|3'].status, 'unresolved', 'method must match');
  assert.equal(by['users|call|1'].status, 'unresolved', 'a server calling a bare path is not matched on path');
});

test('path-only: unknown base URL matches the end of a path; a stripped /api prefix is a low-confidence match', () => {
  const rows = [browser, row('service', 'orders', { name: 'orders' }), ep('orders', 'GET', '/api/v1/orders/{id}'), ep('orders', 'GET', '/health'), ep('orders', 'GET', '/carts')];
  const m1 = model([...rows, call('app', 1, 'GET', '${env:VITE_API}/orders/9'), call('app', 2, 'GET', '/orders/9'), call('app', 3, 'GET', '/api/carts'), call('app', 4, 'GET', '{base}/{id}')]);
  const by = Object.fromEntries(m1.edges.map((e) => [e.call_key, e]));
  assert.deepEqual([by['app|call|1'].to_endpoint, by['app|call|1'].confidence], ['orders|GET|/api/v1/orders/{id}', 'Low']);
  assert.equal(by['app|call|2'].status, 'unresolved', 'a known base (same origin) needs the whole path');
  assert.deepEqual([by['app|call|3'].to_endpoint, by['app|call|3'].confidence], ['orders|GET|/carts', 'Low']);
  assert.equal(by['app|call|4'].status, 'unresolved', 'no literal segment to match on');
});

test('the API is public because the browser app calls it; the app itself gets no findings for lacking endpoints', () => {
  assert.equal(m.services.get('shop-web')!.trust_boundary, 'Public_Internet');
  const e = m.endpoints.get('shop-api|GET|/api/orders')!;
  assert.deepEqual([e.visibility, e.exposure], ['Public_Internet', 'via browser app shop-web']);
  const by = (rule: string, key: string) => m.findings.find((f) => f.rule === rule && f.target_key === key)?.severity;
  assert.equal(by('R01', 'shop-api|DELETE|/api/orders/{id}'), 'High');
  assert.equal(by('R01', 'shop-api|POST|/api/login'), 'Low', 'signing in happens before there is anything to check');
  assert.deepEqual(m.findings.filter((f) => f.target_key.startsWith('shop-web')).map((f) => f.rule), ['R14']);
});
