/**
 * Partial maps: calls to services that were not uploaded become `unmapped` edges and "not in map" flow hops,
 * public hosts stay external, and hops cut by the depth limit say how many steps they hide.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULT_TAXONOMY } from '@strataview/schema';
import { buildModel } from '../src/model.ts';
import { classifyHost } from '../src/linker.ts';
import { buildFlow, flowDossier } from '../src/flows.ts';
import { flowOutline } from '../src/nav.ts';

const row = (kind: string, key: string, data: any) => ({ kind, key, service: data.service ?? data.name ?? null, data: { key, ...data }, locked_fields: [], status: 'active' }) as any;
const ep = (service: string, method: string, path: string) => row('endpoint', `${service}|${method}|${path}`, { service, method, path, protocol: 'REST', authn: { mechanism: 'JWT' } });
const call = (service: string, n: number, from: string, url: string, extra: any = {}) =>
  row('outbound_call', `${service}|call|${n}`, { service, source_endpoint: from, protocol: 'REST', method: 'POST', url_template: url, step_order: n, ...extra });

function model(taxonomy: any = DEFAULT_TAXONOMY) {
  const rows = [
    row('service', 'orders', { name: 'orders' }),
    row('service', 'stock', { name: 'stock' }),
    ep('orders', 'POST', '/orders'),
    ep('stock', 'POST', '/reserve'),
    call('orders', 1, 'orders|POST|/orders', 'http://stock/reserve'),
    call('orders', 2, 'orders|POST|/orders', 'http://payments/charge', { tls: false, request_fields: [{ name: 'card_number', type: 'string' }] }),
    call('orders', 3, 'orders|POST|/orders', 'https://api.stripe.com/v1/charges'),
    call('orders', 4, 'orders|POST|/orders', 'http://shipping.prod.svc.cluster.local:8080/ship'),
    call('orders', 5, 'orders|POST|/orders', 'https://ledger.corp.acme.com/post'),
    call('stock', 1, 'stock|POST|/reserve', 'http://warehouse/pick'),
  ];
  return buildModel('t', 1, taxonomy, rows, new Map());
}

test('classifyHost tells internal-but-missing from third party', () => {
  const none = new Set<string>();
  assert.deepEqual(classifyHost('payments', [], none).kind, 'unmapped');
  assert.deepEqual(classifyHost('shipping.prod.svc.cluster.local:8080', [], none), { kind: 'unmapped', name: 'shipping', why: 'cluster service "shipping" is not in the map' });
  assert.equal(classifyHost('billing.prod', [], none).kind, 'unmapped');
  assert.equal(classifyHost('10.2.3.4', [], none).kind, 'unmapped');
  assert.equal(classifyHost('8.8.8.8', [], none).kind, 'external');
  assert.equal(classifyHost('api.stripe.com', [], none).kind, 'external');
  assert.equal(classifyHost('ledger.corp.acme.com', ['corp.acme.com'], none).name, 'ledger');
  assert.equal(classifyHost('localhost:9000', [], none).kind, 'unknown');
  assert.equal(classifyHost('{url}', [], none).kind, 'unknown');
});

test('linker marks calls to services not uploaded as unmapped', () => {
  const m = model({ ...DEFAULT_TAXONOMY, internal_domains: ['corp.acme.com'] });
  const by = Object.fromEntries(m.edges.map((e) => [e.call_key, e]));
  assert.equal(by['orders|call|1'].status, 'linked');
  assert.equal(by['orders|call|2'].status, 'unmapped');
  assert.equal(by['orders|call|2'].target_host, 'payments');
  assert.equal(by['orders|call|3'].status, 'external');
  assert.equal(by['orders|call|4'].status, 'unmapped');
  assert.equal(by['orders|call|4'].target_host, 'shipping');
  assert.equal(by['orders|call|5'].status, 'unmapped');
  assert.equal(by['orders|call|5'].target_host, 'ledger');
  // Without the internal domain, a public-looking host is a third party.
  assert.equal(model().edges.find((e) => e.call_key === 'orders|call|5')!.status, 'external');
});

test('flow ends unmapped calls in "not in map" hops that are not security warnings', () => {
  const m = model();
  const f = buildFlow(m, 'orders|POST|/orders', 10);
  const unmapped = f.hops.filter((h) => h.kind === 'unmapped');
  assert.deepEqual(unmapped.map((h) => h.service).sort(), ['payments', 'shipping', 'warehouse']);
  const pay = unmapped.find((h) => h.service === 'payments')!;
  assert.match(pay.note!, /not in the map/);
  assert.equal(pay.passport.authn, 'Not in map');
  assert.equal(pay.passport.transport, 'Plain HTTP');
  // Plain HTTP carrying card data is still a warning; the missing upload is not.
  assert.deepEqual(pay.warnings, ['Plain-text transport carrying PCI data']);
  assert.deepEqual(unmapped.find((h) => h.service === 'shipping')!.warnings, []);
  assert.equal(f.summary.leaves_map, 3);
  assert.equal(f.summary.truncated, 0);
  assert.match(flowDossier(m, f), /Leaves the map:\*\* 3 call\(s\)/);
  // The agent outline says why the flow stops there.
  assert.ok((flowOutline(m, 'orders|POST|/orders') as any).hops.some((r: any[]) => r[4] === 'payments' && /not in the map/.test(r.at(-1) ?? '')));
  // R14 names what to upload next.
  const r14 = m.findings.find((x) => x.rule === 'R14' && x.service === 'orders')!;
  assert.match(r14.description, /services not in the map \(payments, shipping/);
});

test('hops cut by the depth limit carry how many steps they hide', () => {
  const f = buildFlow(model(), 'orders|POST|/orders', 1);
  const stock = f.hops.find((h) => h.service === 'stock')!;
  assert.equal(stock.truncated, 1);
  assert.equal(f.summary.truncated, 1);
  assert.equal(f.hops.some((h) => h.service === 'warehouse'), false);
});

test('hosts: credentials, a trailing dot and the IPv6 loopback do not change where a call goes', () => {
  const rows = [
    row('service', 'orders', { name: 'orders' }), row('service', 'stock', { name: 'stock' }), ep('orders', 'POST', '/orders'), ep('stock', 'POST', '/reserve'),
    call('orders', 1, 'orders|POST|/orders', 'http://svc:s3cret@stock/reserve'),
    call('orders', 2, 'orders|POST|/orders', 'https://tok123@api.stripe.com./v1/charges'),
    call('orders', 3, 'orders|POST|/orders', 'http://[::1]:9000/x'),
  ];
  const by = Object.fromEntries(buildModel('t', 1, DEFAULT_TAXONOMY, rows, new Map()).edges.map((e) => [e.call_key, e]));
  assert.equal(by['orders|call|1'].to_endpoint, 'stock|POST|/reserve');
  assert.deepEqual([by['orders|call|2'].status, by['orders|call|2'].external_name], ['external', 'api.stripe.com']);
  assert.equal(by['orders|call|3'].status, 'unresolved');
  assert.equal(classifyHost('api.stripe.com.', [], new Set()).kind, 'external');
  for (const e of Object.values(by)) assert.doesNotMatch(JSON.stringify([e.target_host, e.external_name, e.resolution]), /s3cret|tok123/);
});
