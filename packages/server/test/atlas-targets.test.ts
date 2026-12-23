/** Calls that leave the map become placeholder targets on the atlas: grouped, labelled for what they are, bounded. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULT_TAXONOMY } from '@strataview/schema';
import { buildModel } from '../src/model.ts';
import { buildFlow } from '../src/flows.ts';
import { outsideTargets, MAX_ROWS, MAX_ALL_ROWS, MAX_TARGETS } from '../src/atlas-targets.ts';

const row = (kind: string, key: string, data: any) => ({ kind, key, service: data.service ?? data.name ?? null, data: { key, ...data }, locked_fields: [], status: 'active' }) as any;
const svc = (name: string) => row('service', name, { name });
const ep = (service: string, method: string, path: string, extra: any = {}) => row('endpoint', `${service}|${method}|${path}`, { service, method, path, protocol: 'REST', authn: { mechanism: 'JWT' }, ...extra });
let n = 0;
const call = (service: string, url: string | null, extra: any = {}) => row('outbound_call', `${service}|call|${++n}`, { service, protocol: 'REST', method: 'GET', url_template: url, ...extra });
const build = (...rows: any[]) => outsideTargets(buildModel('t', 1, DEFAULT_TAXONOMY, rows, new Map()));
const brief = (r: ReturnType<typeof build>) => r.targets.map((t) => [t.kind, t.name, t.calls, t.services]);

test('one node per missing host and per third party, one unknown node per calling service', () => {
  const cite = { repo: 'acme/web', commit_sha: 'abc', file_path: 'src/pay.ts', line_start: 7, line_end: 7, snippet: 'fetch(...)' };
  const r = build(
    svc('orders'), svc('web'), ep('orders', 'POST', '/orders'),
    call('orders', 'http://payments/charge', { method: 'POST', source_endpoint: 'orders|POST|/orders', request_fields: [{ name: 'card', sensitivity: 'PCI' }], auth: { identity_propagation: 'none' }, citations: [cite] }),
    call('web', 'http://payments:8080/refund'),
    call('orders', 'https://api.stripe.com/v1/charges'),
    call('web', 'https://api.stripe.com/v1/tokens'),
    call('orders', '${env:MISSING}/x'),
    call('web', '${env:OTHER}/y'),
    call('web', 'http://orders/orders', { method: 'POST' }), // linked: not ours
    call('web', 'http://orders/nope'), // service_only: not ours
  );
  assert.deepEqual(brief(r), [
    ['unmapped', 'payments', 2, 2],
    ['external', 'api.stripe.com', 2, 2],
    ['unknown', 'orders', 1, 1],
    ['unknown', 'web', 1, 1],
  ]);
  assert.equal(r.links.length, 6);
  const pay = r.links.find((l) => l.from === 'orders' && l.to_name === 'payments')!;
  assert.match(pay.edge_key!, /->payments$/); // the flow page finds the clicked step by this key
  assert.deepEqual({ ...pay, to: undefined, edge_key: undefined }, {
    kind: 'call', target_kind: 'unmapped', from: 'orders', to: undefined, to_name: 'payments', from_ep: 'orders|POST|/orders', to_ep: null, edge_key: undefined,
    from_label: 'POST /orders', to_label: 'POST /charge', identity: 'none', tls: false, sensitivity: 'PCI', status: 'unmapped',
    reason: 'service "payments" is not in the map', calls: 1,
    citations: [{ repo: 'acme/web', commit_sha: 'abc', file_path: 'src/pay.ts', line_start: 7, line_end: 7 }],
  });
  const lost = r.links.find((l) => l.target_kind === 'unknown' && l.from === 'orders')!;
  assert.equal(lost.to_label, 'GET ${env:MISSING}/x');
  assert.match(lost.reason!, /host could not be resolved/);
  const ids = new Set(r.targets.map((t) => t.id));
  assert.equal(ids.size, r.targets.length);
  assert.ok(r.links.every((l) => ids.has(l.to)));
});

test('a row names the flow step of its first call, and a link that stands for many calls names none', () => {
  const e = ep('big', 'GET', '/all');
  const calls = Array.from({ length: MAX_ROWS + 5 }, (_, i) => call('big', `https://api.twilio.com/v1/p${i}`, { source_endpoint: e.key }));
  const m = buildModel('t', 1, DEFAULT_TAXONOMY, [svc('big'), e, ...calls], new Map());
  const flow = buildFlow(m, e.key, 2, { upstream: true });
  const steps = new Map(flow.hops.map((h) => [h.edge_key, h]));
  const r = outsideTargets(m);
  const rows = r.links.filter((l) => !l.rest);
  assert.equal(rows.length, MAX_ROWS);
  for (const l of rows) assert.equal(steps.get(l.edge_key!)?.title, l.to_label);
  assert.deepEqual(r.links.filter((l) => l.rest).map((l) => l.edge_key), [null]);
});

test('unconsumed topics are topics, unresolved topic names are unknown, consumed ones are absent', () => {
  const pub = (service: string, topic: string) => call(service, null, { protocol: 'Kafka_Produce', method: null, topic });
  const r = build(
    svc('orders'), svc('stock'), ep('stock', 'N/A', 'reserved', { protocol: 'Kafka_Consumer' }),
    pub('orders', 'order-placed'), pub('stock', 'order-placed'), pub('orders', 'reserved'), pub('orders', '{TOPIC_NAME}'),
  );
  assert.deepEqual(brief(r), [['topic', 'order-placed', 2, 2], ['unknown', 'orders', 1, 1]]);
  const l = r.links.find((x) => x.target_kind === 'topic')!;
  assert.equal(l.kind, 'async');
  assert.equal(l.to_label, 'topic order-placed');
  assert.match(l.reason!, /no consumer found/);
});

test('a push to WebSocket clients is not a third party', () => {
  const push = (s: string) => call(s, null, { protocol: 'WebSocket_Publish', method: null, topic: '/ws tick' });
  assert.deepEqual(brief(build(svc('a'), svc('b'), push('a'), push('b'))), [['clients', 'a', 1, 1], ['clients', 'b', 1, 1]]);
});

test('repeated calls collapse, and what the limits cut is counted', () => {
  const rows = [svc('big')];
  for (let i = 0; i < 500; i++) rows.push(call('big', 'https://api.stripe.com/v1/same'));
  for (let i = 0; i < 300; i++) rows.push(call('big', `https://api.twilio.com/v1/p${i}`));
  const last = ep('big', 'GET', '/last');
  rows.push(last, call('big', 'https://api.twilio.com/v1/z', { source_endpoint: last.key }));
  const r = build(...rows);
  const to = (h: string) => r.links.filter((l) => l.to_name === h);
  assert.equal(to('api.stripe.com').length, 1);
  assert.equal(to('api.stripe.com')[0].calls, 500);
  const tw = to('api.twilio.com');
  assert.equal(tw.filter((l) => !l.rest).length, MAX_ROWS);
  assert.equal(tw.filter((l) => l.rest).length, 1);
  assert.equal(tw.reduce((s, l) => s + l.calls, 0), 301);
  assert.ok(tw.some((l) => l.from_ep === last.key), 'every calling endpoint keeps a row');

  const many = build(svc('a'), ...Array.from({ length: MAX_TARGETS + 30 }, (_, i) => call('a', `https://h${i}.example.com/x`)));
  assert.equal(many.targets.length, MAX_TARGETS);
  const fold = many.targets.at(-1)!;
  assert.deepEqual([fold.name, fold.folded, fold.calls], ['31 more', 31, 31]);
  assert.equal(new Set(many.links.map((l) => l.to_name)).size, MAX_TARGETS - 1 + 31); // folded links keep their host
  assert.equal(many.targets.reduce((s, t) => s + t.calls, 0), MAX_TARGETS + 30);
});

test('every calling endpoint keeps its line past the row limit', () => {
  const rows = [svc('g')];
  for (let i = 0; i < 80; i++) { const e = ep('g', 'GET', `/e${i}`); rows.push(e, call('g', `https://api.stripe.com/${i}`, { source_endpoint: e.key, request_fields: i === 79 ? [{ name: 'card', sensitivity: 'PCI' }] : [] })); }
  const r = build(...rows);
  const rest = r.links.find((l) => l.rest)!;
  assert.deepEqual([rest.to_name, rest.calls, rest.sensitivity, rest.rest!.hosts], ['api.stripe.com', 40, 'PCI', 0]);
  assert.equal(new Set([...r.links.map((l) => l.from_ep), ...rest.rest!.eps.map((x) => x[0])].filter(Boolean)).size, 80);
  assert.equal(rest.reason, 'external host api.stripe.com'); // shared by all of them
  assert.deepEqual(rest.rest!.eps.at(-1), ['g|GET|/e79', 1, 'PCI']);
});

test('calls left out of a folded node name the folded node and its hosts, not one host', () => {
  const r = build(svc('stock'), ...Array.from({ length: 300 }, (_, i) => call('stock', `https://api${i}.vendor${i}.com/x`)));
  const fold = r.links.filter((l) => l.to === 'x:more:external');
  const rest = fold.find((l) => l.rest)!;
  assert.deepEqual([rest.to_name, rest.calls, rest.rest!.hosts, rest.rest!.names.length], ['181 more', 141, 141, 141]);
  assert.equal(rest.reason, null);
  const rows = new Set(fold.filter((l) => !l.rest).map((l) => l.to_name));
  assert.equal(rows.size, MAX_ROWS);
  assert.ok(rest.rest!.names.every((n) => !rows.has(n)));
});

test('unknown targets are never shared between services, however many there are', () => {
  const r = build(...Array.from({ length: MAX_TARGETS + 80 }, (_, i) => [svc(`s${i}`), call(`s${i}`, '${env:X}/y')]).flat());
  assert.equal(r.targets.length, MAX_TARGETS + 80);
  assert.ok(r.targets.every((t) => t.kind === 'unknown' && t.services === 1 && !t.folded));
});

test('the whole payload is bounded, with every pair still linked and every call counted', () => {
  const S = 200, C = 60;
  const r = build(...Array.from({ length: S }, (_, i) => [svc(`s${i}`), ...Array.from({ length: C }, (_, j) => call(`s${i}`, `https://api.h${j % 5}.com/p${j}`))]).flat());
  assert.ok(r.links.filter((l) => !l.rest).length <= MAX_ALL_ROWS);
  assert.equal(new Set(r.links.map((l) => `${l.from}>${l.to}`)).size, S * 5);
  assert.equal(r.links.reduce((n, l) => n + l.calls, 0), S * C);
  assert.ok(JSON.stringify(r).length < 3e6);
});

test('credentials go in every form, and do not split a host', () => {
  const r = build(svc('s'), ...['https://ghp_SECRET@api.github.com/x', 'https://api.github.com/x', 'http://:SECRET@cache:6379/x', 'http://u:SE.CRET@SECRET@api.ns.svc.cluster.local/x', 'https://tok_SECRET@${env:H}/z', 'u:SECRET@${env:H}/z', 'https://SECRET@api.x.corp/x'].map((u) => call('s', u)));
  assert.doesNotMatch(JSON.stringify(r), /secret|SE\.CRET|u:se/i);
  assert.deepEqual(brief(r).map((t) => t.slice(0, 3)), [['unmapped', 'api', 1], ['unmapped', 'api.x.corp', 1], ['unmapped', 'cache', 1], ['external', 'api.github.com', 2], ['unknown', 's', 2]]);
  assert.ok(r.links.some((l) => l.reason === 'service "cache" is not in the map'));
});

test('an @ in a topic name is part of the name', () => {
  const pub = (topic: string) => call('s', null, { protocol: 'Kafka_Produce', method: null, topic });
  const r = build(svc('s'), pub('orders:created@v1'), pub('orders:deleted@v1'));
  assert.deepEqual(r.targets.map((t) => t.name), ['orders:created@v1', 'orders:deleted@v1']);
  assert.equal(r.links[0].reason, 'no consumer found for topic "orders:created@v1"');
});

test('one name in two namespaces is two missing services; in one namespace it keeps its short name', () => {
  const url = (h: string) => call('s', `http://${h}.svc.cluster.local:8080/x`);
  const env = row('routing_fact', 'env', { kind: 'env_var', scope: 's', name: 'API', value: 'http://api.team-c.svc.cluster.local' });
  const r = build(svc('s'), env, url('api.team-a'), url('api.team-b'), call('s', '${env:API}/x'), url('auth.team-a'));
  assert.deepEqual(r.targets.map((t) => t.name), ['api.team-a', 'api.team-b', 'api.team-c', 'auth']);
  assert.ok(r.links.some((l) => l.reason === 'cluster service "auth.team-a" is not in the map'));
});

test('localhost is an unknown target, and its reason says why', () => {
  const r = build(svc('s'), call('s', 'http://localhost:80/me'));
  assert.equal(r.targets[0].kind, 'unknown');
  assert.match(r.links[0].reason!, /"localhost", the caller's own machine/);
});

test('hostile names stay inert text with safe, distinct ids', () => {
  const evil = ['http://<img src=x onerror=alert(1)>/a', 'http://a"]{}*{display:none}/a', 'http://__proto__/a', 'http://\u202egro.live\ud800/a', `http://${'x'.repeat(5000)}/a`, 'http://bob:hunter2@vault/a', 'http://>/a'];
  const r = build(svc('s'), ...evil.map((u) => call('s', u)));
  assert.equal(r.targets.reduce((s, t) => s + t.calls, 0), evil.length);
  for (const t of r.targets) {
    assert.match(t.id, /^x:[a-z]+:[\w.~-]+$/);
    assert.ok(t.name.length > 0 && t.name.length <= 200);
    assert.doesNotMatch(t.name, /[\u0000-\u001f\u202a-\u202e]/);
  }
  assert.equal(new Set(r.targets.map((t) => t.id)).size, r.targets.length);
  assert.doesNotMatch(JSON.stringify(r), /hunter2/);
});

test('nothing leaves the map: nothing to draw', () => {
  assert.deepEqual(build(svc('a'), svc('b'), ep('b', 'GET', '/x'), call('a', 'http://b/x')), { targets: [], links: [] });
  assert.deepEqual(build(), { targets: [], links: [] });
});
