/** Threat model: computed statuses with evidence, stable ids across scopes, and a safe Markdown / Mermaid report. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULT_TAXONOMY } from '@strataview/schema';
import { buildModel } from '../src/model.ts';
import { CATALOGUE, flowThreats, serviceThreats, type ThreatModel } from '../src/threats.ts';
import { dfdMermaid, threatReport } from '../src/threat-report.ts';

const row = (kind: string, key: string, data: any) => ({ kind, key, service: data.service ?? data.name ?? null, data: { key, ...data }, locked_fields: [], status: 'active' }) as any;
const at = (f: string) => [{ file_path: f, line_start: 3 }];
const SHOP = 'shop|POST|/orders/{orderId}', PAY = 'payment|POST|/charge';

function model(o: { shop?: any; pay?: any; call?: any; ds?: any; asset?: any; triage?: Map<string, any>; extra?: any[] } = {}) {
  return buildModel('t', 1, DEFAULT_TAXONOMY, [
    row('service', 'shop', { name: 'shop' }), row('service', 'payment', { name: 'payment' }),
    row('endpoint', SHOP, {
      service: 'shop', method: 'POST', path: '/orders/{orderId}', protocol: 'REST', visibility: 'Public_Internet', citations: at('shop.ts'),
      authn: { mechanism: 'JWT_Custom', citations: at('auth.ts') }, authz: { model: 'RBAC', citations: at('auth.ts') }, request_schema: [{ name: 'email' }], ...o.shop,
    }),
    row('endpoint', PAY, { service: 'payment', method: 'POST', path: '/charge', protocol: 'REST', citations: at('pay.ts'), authn: { mechanism: 'None' }, request_schema: [{ name: 'card_number' }], input_validation: { library: 'None' }, ...o.pay }),
    row('outbound_call', 'shop|c1', { service: 'shop', source_endpoint: SHOP, protocol: 'REST', method: 'POST', url_template: 'http://payment/charge', tls: false, auth: { identity_propagation: 'none' }, request_fields: [{ name: 'card_number' }], citations: at('client.ts'), ...o.call }),
    row('datastore', 'payment|pg|main', {
      service: 'payment', engine: 'PostgreSQL', instance_name: 'main', connection: { credential_source: 'env', citations: at('db.yml') }, access: [{ endpoint: PAY, container: 'cards', operation: 'write' }],
      containers: [{ name: 'cards', kind: 'table', fields: [{ name: 'card_number' }], citations: at('card.ts') }, { name: 'rates', kind: 'table', fields: [{ name: 'percent' }] }], ...o.ds,
    }),
    ...(o.asset ? [row('crypto_asset', 'payment|a1', { service: 'payment', asset_type: 'algorithm', citations: at('crypto.ts'), ...o.asset })] : []),
    ...(o.extra ?? []),
  ], o.triage ?? new Map());
}
const get = (t: ThreatModel, tpl: string, key: string) => t.threats.find((x) => x.id === `${tpl}|${key}`);

test('catalogue ids are unique and its rules exist', async () => {
  const { RULES } = await import('../src/rules.ts');
  assert.ok(CATALOGUE.length >= 15);
  assert.equal(new Set(CATALOGUE.map((c) => c.id)).size, CATALOGUE.length);
  for (const c of CATALOGUE) for (const r of c.rules) assert.ok(RULES[r], `${c.id} names ${r}`);
});

test('statuses follow the facts, with evidence and findings', () => {
  const m = model();
  const t = flowThreats(m, SHOP)!;
  const edge = m.edges[0].key;
  assert.equal(get(t, 'TM-S-01', SHOP)!.status, 'mitigated');
  assert.equal(get(t, 'TM-S-01', SHOP)!.citations[0].file_path, 'auth.ts');
  assert.equal(get(t, 'TM-S-01', PAY)!.status, 'open');
  assert.equal(get(t, 'TM-T-01', SHOP)!.status, 'unknown');
  assert.equal(get(t, 'TM-T-01', PAY)!.status, 'open');
  assert.equal(get(t, 'TM-T-01', PAY)!.findings[0].rule, 'R04');
  for (const id of ['TM-T-02', 'TM-I-02', 'TM-S-03']) assert.equal(get(t, id, edge)!.status, 'open', id);
  assert.equal(get(t, 'TM-I-02', edge)!.severity, 'High');
  assert.equal(get(t, 'TM-E-02', SHOP)!.status, 'unknown', 'no ownership check found is not proof there is none');
  assert.equal(get(t, 'TM-S-04', 'payment|pg|main')!.status, 'mitigated');
  assert.equal(get(t, 'TM-I-04', 'payment|pg|main#cards')!.status, 'open');
  assert.equal(get(t, 'TM-R-01', 'payment')!.status, 'unknown');
  assert.equal(get(t, 'TM-R-01', 'shop'), undefined, 'shop writes nothing sensitive');
  assert.equal(get(t, 'TM-D-01', 'payment'), undefined, 'payment is not public');
  for (const x of t.threats) if (x.status !== 'unknown') assert.ok(x.citations.length, `${x.id} has evidence`);
  for (const x of t.threats) assert.equal(x.needs !== null, x.status === 'unknown', x.id);
});

test('a control without a code location is unknown, not mitigated', () => {
  const x = get(flowThreats(model({ shop: { authn: { mechanism: 'JWT_Custom' } } }), SHOP)!, 'TM-S-01', SHOP)!;
  assert.equal(x.status, 'unknown');
  assert.match(x.reason, /no code location/);
});

test('field encryption mitigates; crypto somewhere before the write only leaves it unknown', () => {
  const store = (fields: any[]) => ({ containers: [{ name: 'cards', kind: 'table', fields, citations: at('card.ts') }] });
  const key = 'payment|pg|main#cards';
  assert.equal(get(flowThreats(model({ ds: store([{ name: 'card_number', encryption: { is_encrypted: true } }]) }), SHOP)!, 'TM-I-04', key)!.status, 'mitigated');
  const aes = { name: 'AES-256-GCM', algorithm: 'AES', mode: 'gcm', key_size: 256, primitive: 'ae', crypto_functions: ['encrypt'], purpose: 'field_encryption', bound_to: { kind: 'endpoint', key: PAY } };
  const t = flowThreats(model({ asset: aes }), SHOP)!;
  assert.equal(get(t, 'TM-I-04', key)!.status, 'unknown');
  assert.equal(get(t, 'TM-I-06', 'payment|a1')!.status, 'mitigated');
});

test('weakened TLS on the same call overrules its TLS flag', () => {
  const m = model({ call: { tls: true }, asset: { asset_type: 'protocol', protocol: 'tls', certificate_validation: false, bound_to: { kind: 'outbound_call', key: 'shop|c1' } } });
  const x = get(flowThreats(m, SHOP)!, 'TM-I-02', m.edges[0].key)!;
  assert.equal(x.status, 'open');
  assert.equal(x.findings[0].rule, 'R19');
});

test('unverified tokens are open; a verified one with an allow-list is mitigated', () => {
  const jwt = (j: any) => get(serviceThreats(model({ asset: { algorithm: 'HMAC', name: 'JWT HS256', primitive: 'mac', jwt: j } }), 'payment')!, 'TM-S-02', 'payment|a1')!;
  assert.equal(jwt({ verifies: false }).status, 'open');
  assert.equal(jwt({ verifies: true, algorithms: ['HS256'] }).status, 'mitigated');
  assert.equal(jwt({}).status, 'unknown');
});

test('flow and service scope agree on every shared threat', () => {
  const m = model();
  const flow = new Map(flowThreats(m, SHOP)!.threats.map((x) => [x.id, x.status]));
  let shared = 0;
  for (const s of ['shop', 'payment']) for (const x of serviceThreats(m, s)!.threats) if (flow.has(x.id)) { shared++; assert.equal(x.status, flow.get(x.id), x.id); }
  assert.ok(shared > 10);
});

test('the diagram has the right elements, boundaries and flows', () => {
  const t = flowThreats(model(), SHOP)!;
  assert.deepEqual(t.elements.map((e) => `${e.type} ${e.name} ${e.boundary} ${e.in_scope}`).sort(), [
    'datastore PostgreSQL main Restricted_PCI_Vault true', 'external_entity Internet user null false', 'process payment Restricted_PCI_Vault true', 'process shop Internal_Core true',
  ]);
  const f = t.flows.find((x) => x.to === 'process|payment')!;
  assert.deepEqual([f.crosses_boundary, f.tls, f.data], [true, false, ['PCI']]);
  assert.equal(t.flows.length, 3);
  // Service scope: neighbours are drawn but not assessed.
  const s = serviceThreats(model(), 'shop')!;
  assert.equal(s.elements.find((e) => e.name === 'payment')!.in_scope, false);
  assert.equal(get(s, 'TM-S-01', PAY), undefined);
});

test('calls that leave the map are reported as gaps', () => {
  const t = flowThreats(model({ extra: [row('outbound_call', 'shop|c2', { service: 'shop', source_endpoint: SHOP, protocol: 'REST', method: 'POST', url_template: 'http://ledger/post', citations: at('client.ts') })] }), SHOP)!;
  assert.ok(t.gaps.some((g) => g.includes('ledger')));
  assert.equal(t.elements.find((e) => e.name === 'ledger')!.type, 'external_entity');
});

test('triage shows next to an open threat without hiding it', () => {
  const t = flowThreats(model({ triage: new Map([[`R04|${PAY}`, { status: 'Accepted_Risk' }]]) }), SHOP)!;
  assert.equal(get(t, 'TM-T-01', PAY)!.status, 'open');
  assert.match(threatReport(t), /risk accepted/);
});

test('names from scanned code cannot break the diagram or the table', () => {
  const t = flowThreats(model({ ds: { instance_name: 'x"]; click n0 "javascript:1" <img src=x> `|', containers: [{ name: 'a|b<script>', kind: 'table', fields: [{ name: 'email' }], citations: at('x.ts') }] , access: [{ endpoint: PAY, container: 'a|b<script>', operation: 'write' }] } }), SHOP)!;
  const node = dfdMermaid(t).split('\n').find((l) => l.includes('PostgreSQL'))!;
  assert.match(node, /^\s+n\d+\[\("[^"<>`]*"\)\]$/);
  const md = threatReport(t);
  assert.ok(!md.includes('<script>') && !md.includes('<img'));
  assert.ok(md.includes('a\\|b&lt;script&gt;'));
});

test('a database named by an env placeholder shows its default', () => {
  const t = flowThreats(model({ ds: { instance_name: '${env:PAY_DB:cards}' } }), SHOP)!;
  assert.ok(t.elements.some((e) => e.name === 'PostgreSQL cards'));
});

test('unknown keys return null', () => {
  assert.equal(flowThreats(model(), 'nope'), null);
  assert.equal(serviceThreats(model(), 'nope'), null);
});
