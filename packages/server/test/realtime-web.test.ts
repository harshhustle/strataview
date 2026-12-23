/**
 * Browser apps and what they talk to (fixtures/realtime-web): socket.io-client, WebSocket and EventSource link to the
 * endpoints that serve them, and those endpoints are public because a browser app calls them.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULT_TAXONOMY } from '@strataview/schema';
import { buildModel } from '../src/model.ts';
import { buildFlow } from '../src/flows.ts';
import { serviceThreats } from '../src/threats.ts';
import { org } from './org.ts';

const { m, ep, bundles } = await org('realtime-web');
const from = (svc: string) => m.edges.filter((e) => e.from_service === svc && !e.from_endpoint).map((e) => `${e.protocol} ${e.path} -> ${e.to_endpoint ?? `${e.status} ${e.external_name ?? ''}`.trim()} tls=${e.tls}`).sort();

test('sockets and event streams from the browser link to their endpoints', () => {
  assert.deepEqual(from('talk-web'), [
    'SSE /api/feed -> talk-api|GET|/api/feed tls=null',
    'WebSocket /prices -> talk-api|WS|/prices tls=false',
    'WebSocket /prices -> talk-api|WS|/prices tls=null',
    'WebSocket /room -> talk-api|WS|/room tls=null',
    'WebSocket /room say -> talk-api|WS|/room say tls=null',
    'WebSocket /ticks -> external stream.example.com tls=true',
  ]);
});

test('a push reaches the app that listens for it; an event nobody listens for goes to unknown clients', () => {
  const push = (key: string) => { const e = m.edgesByEndpoint.get(key)![0]; return `${e.path} -> ${e.to_service ?? e.external_name}`; };
  assert.equal(push('talk-api|WS|/room say'), '/room said -> talk-web');
  assert.equal(push('talk-api|WS|/room typing'), '/room is-typing -> WebSocket clients');
});

test('a browser app is in the user\'s hands, and what it calls is public, with the reason', () => {
  const web = m.services.get('talk-web')!;
  assert.deepEqual([web.tier, web.trust_boundary], ['Frontend', 'Public_Internet']);
  assert.equal(m.services.get('talk-api')!.trust_boundary, 'Internal_Core');
  for (const key of ['talk-api|WS|/room', 'talk-api|WS|/room say', 'talk-api|WS|/prices', 'talk-api|GET|/api/feed']) assert.deepEqual([ep(key).visibility, ep(key).exposure], ['Public_Internet', 'via browser app talk-web'], key);
  assert.equal(ep('talk-api|WS|/room typing').visibility, 'Public_Internet', 'every event of a reachable socket can be sent');
  assert.ok(!m.findings.some((f) => f.target_key === 'talk-web' || f.target_key.startsWith('talk-web|')), 'the app itself is not reported for having no endpoints or auth');
});

test('findings follow the exposure', () => {
  const got = m.findings.filter((f) => f.target_key.includes('talk-')).map((f) => `${f.rule} ${f.severity} ${f.target_key.replace(/^.*->/, '')}`).sort();
  assert.deepEqual(got, [
    'R01 High talk-api|WS|/room say', 'R01 Medium talk-api|GET|/api/feed', 'R01 Medium talk-api|WS|/prices', 'R01 Medium talk-api|WS|/room', 'R01 Medium talk-api|WS|/room typing',
    'R04 Medium talk-api|WS|/prices', 'R04 Medium talk-api|WS|/room say', 'R06 Medium talk-api|WS|/prices',
  ]);
});

test('flow and threat model start at the browser app', () => {
  const flow = buildFlow(m, 'talk-api|WS|/room say', 10, { upstream: true });
  assert.ok(flow.hops.some((h) => h.upstream && h.service === 'talk-web'));
  const t = serviceThreats(m, 'talk-api')!;
  assert.ok(t.threats.some((x) => x.status === 'open'));
});

test('visibility a person set wins', () => {
  const row = (kind: string, key: string, data: any, locked_fields: string[] = []) => ({ kind, key, service: data.service ?? data.name, data: { key, ...data }, locked_fields, status: 'active' }) as any;
  const build = (set: any, locked: string[]) => buildModel('t', 1, DEFAULT_TAXONOMY, [
    row('service', 'app', { name: 'app', runtime: { platform: 'Browser' } }), row('service', 'api', { name: 'api' }),
    row('endpoint', 'api|GET|/a', { service: 'api', method: 'GET', path: '/a', protocol: 'REST', ...set }, locked),
    row('outbound_call', 'app|1', { service: 'app', source_endpoint: null, protocol: 'REST', method: 'GET', url_template: '/a' }),
  ], new Map()).endpoints.get('api|GET|/a')!.visibility;
  assert.equal(build({}, []), 'Public_Internet');
  assert.equal(build({ visibility: 'Partner_Network' }, ['visibility']), 'Partner_Network');
});

test('React and Express in one package.json are two services', () => {
  const mono = bundles.find((b) => b.source.repo === 'mono')!;
  assert.deepEqual(mono.services.map((s: any) => [s.name, s.repo_path, s.framework]), [['board', '.', 'express'], ['board-client', 'client', 'React']]);
  assert.deepEqual(from('board-client'), ['REST /api/notes -> board|GET|/api/notes tls=null']);
});

test('Next.js: API routes are endpoints of the app, and its pages call them', () => {
  const store = bundles.find((b) => b.source.repo === 'store')!;
  assert.deepEqual(store.endpoints.map((e: any) => e.key).sort(), ['store|DELETE|/api/orders/{id}', 'store|GET|/api/health', 'store|GET|/api/orders/{id}', 'store|POST|/api/orders']);
  assert.equal(ep('store|GET|/api/orders/{id}').data.authn.mechanism, 'Session_Cookie');
  assert.deepEqual([m.services.get('store')!.tier, m.services.get('store')!.trust_boundary], ['Frontend', 'DMZ_Edge']);
  assert.ok(from('store').includes('REST /api/orders -> store|POST|/api/orders tls=null'));
});
