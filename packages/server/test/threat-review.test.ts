/** Threat model T2-T5: exports, decisions, added threats, sign-off and diff, estate scope, and service-wide controls. */
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import YAML from 'yaml';
import { DEFAULT_TAXONOMY } from '@strataview/schema';
import { buildModel } from '../src/model.ts';
import { openDb } from '../src/db.ts';
import { Store } from '../src/store.ts';
import { ThreatReview, overlay } from '../src/threat-review.ts';
import { threatReport } from '../src/threat-report.ts';
import { toThreagile, toThreatDragon } from '../src/threat-export.ts';
import { estateThreats, flowThreats, serviceThreats, type ThreatModel } from '../src/threats.ts';

const at = (f: string) => [{ file_path: f, line_start: 3 }];
const row = (kind: string, key: string, data: any) => ({ kind, key, service: data.service ?? data.name ?? null, data: { key, ...data }, locked_fields: [], status: 'active' }) as any;
const SHOP = 'shop|POST|/orders', PAY = 'pay|POST|/charge', DB = 'pay|PostgreSQL|main';
function model(o: { shop?: any; pay?: any; payEp?: any; shopEp?: any; call?: any; extra?: any[] } = {}) {
  return buildModel('t', 1, DEFAULT_TAXONOMY, [
    row('service', 'shop', { name: 'shop', repo: 'r', domain_cluster: 'Sales', citations: at('shop/pom.xml'), ...o.shop }),
    row('service', 'pay', { name: 'pay', repo: 'r', domain_cluster: 'Money', citations: at('pay/pom.xml'), ...o.pay }),
    row('endpoint', SHOP, { service: 'shop', method: 'POST', path: '/orders', protocol: 'REST', visibility: 'Public_Internet', citations: at('shop.ts'), authn: { mechanism: 'None' }, request_schema: [{ name: 'email' }], ...o.shopEp }),
    row('endpoint', PAY, { service: 'pay', method: 'POST', path: '/charge', protocol: 'REST', citations: at('pay.ts'), authn: { mechanism: 'None' }, request_schema: [{ name: 'card_number' }], ...o.payEp }),
    row('outbound_call', 'shop|c1', { service: 'shop', source_endpoint: SHOP, protocol: 'REST', method: 'POST', url_template: 'http://pay/charge', tls: false, auth: { identity_propagation: 'none' }, request_fields: [{ name: 'card_number' }], citations: at('client.ts'), ...o.call }),
    row('datastore', DB, { service: 'pay', engine: 'PostgreSQL', instance_name: 'main', connection: { credential_source: 'env', citations: at('db.yml') }, access: [{ endpoint: PAY, container: 'cards', operation: 'write' }], containers: [{ name: 'cards', kind: 'table', fields: [{ name: 'card_number', sensitivity: 'PCI' }], citations: at('card.ts') }] }),
    ...(o.extra ?? []),
  ], new Map());
}
const get = (t: ThreatModel, tpl: string, key: string) => t.threats.find((x) => x.id === `${tpl}|${key}`);

const dir = mkdtempSync(path.join(tmpdir(), 'sv-threats-'));
const saved = { url: process.env.DATABASE_URL, dir: process.env.STRATAVIEW_DATA_DIR };
delete process.env.DATABASE_URL;
process.env.STRATAVIEW_DATA_DIR = dir;
const db = await openDb();
if (saved.url) process.env.DATABASE_URL = saved.url;
if (saved.dir) process.env.STRATAVIEW_DATA_DIR = saved.dir; else delete process.env.STRATAVIEW_DATA_DIR;
await new Store(db).ensureOrg('t');
const review = new ThreatReview(db);
after(async () => { await db.close(); rmSync(dir, { recursive: true, force: true }); });

const S01 = `TM-S-01|${SHOP}`;
const rejects = (p: Promise<any>, re: RegExp) => assert.rejects(p, (e: any) => re.test(e.message) && e.statusCode >= 400);

test('a decision needs a reason, survives a re-scan and asks for another look when the code changes', async () => {
  const m = model();
  await rejects(review.decide(m, 'a@x', { threat_id: S01, status: 'Accepted', rationale: '  ' }), /rationale/i);
  await rejects(review.decide(m, 'a@x', { threat_id: S01, status: 'constructor', rationale: 'x' }), /status must be/);
  await rejects(review.decide(m, 'a@x', { threat_id: S01, status: 'Accepted', rationale: 'x', due: '2026-02-31' }), /real date/);
  await rejects(review.decide(m, 'a@x', { threat_id: 'TM-S-01|nope', status: 'Accepted', rationale: 'x' }), /no threat/);
  const before = (await review.get(m, 'service', 'shop'))!.summary;
  await review.decide(m, 'a@x', { threat_id: S01, status: 'Mitigated_Elsewhere', rationale: 'WAF | checks it', owner: 'Edge team', due: '2099-01-01' });
  for (const [scope, key] of [['service', 'shop'], ['flow', SHOP], ['estate', '']]) {
    const x = (await review.get(model(), scope, key))!.threats.find((t) => t.id === S01)!;
    assert.equal(x.status, 'open', 'the computed status stays');
    assert.equal(x.decision?.status, 'Mitigated_Elsewhere');
    assert.equal(x.decision?.revisit, null);
  }
  const now = (await review.get(m, 'service', 'shop'))!.summary;
  assert.equal(now.open, before.open);
  assert.equal(now.needs_decision, before.needs_decision - 1);
  assert.equal(now.decided, 1);
  const changed = (await review.get(model({ shopEp: { authn: { mechanism: 'Unknown' } } }), 'flow', SHOP))!;
  assert.match(changed.threats.find((t) => t.id === S01)!.decision!.revisit!, /was open when decided, now unknown/);
  const d = new Map([[S01, { status: 'Accepted' as const, rationale: 'x', owner: null, due: '2026-01-01', by: 'a', at: '2025-12-01T00:00:00Z', status_then: 'open' as const }]]);
  assert.match(overlay(serviceThreats(m, 'shop')!, d, [], '2026-01-02').threats.find((t) => t.id === S01)!.decision!.revisit!, /passed/);
  assert.equal(overlay(serviceThreats(m, 'shop')!, d, [], '2026-01-01').threats.find((t) => t.id === S01)!.decision!.revisit, null, 'due today is not overdue');
  assert.equal(serviceThreats(m, 'shop')!.threats.every((t) => t.decision === null), true, 'the computed model is not changed');
});

test('an agent threat needs a citation and counts only once a person confirms it', async () => {
  const m = model();
  const t = { target_kind: 'endpoint', target_key: SHOP, stride: 'Tampering', severity: 'High', title: 'Client sets the price', threat: 'Pay 1 cent', mitigation: 'Price on the server' };
  await rejects(review.add(m, 'bot', 'llm', t), /cite the code/);
  await rejects(review.add(m, 'bot', 'llm', { ...t, target_key: 'nope', citations: at('x') }), /nothing in the model/);
  await rejects(review.add(m, 'bot', 'llm', { ...t, citations: [{ file_path: 'x', line_start: 0 }] }), /line_start/);
  const before = (await review.get(m, 'flow', SHOP))!.summary;
  const id = await review.add(m, 'bot', 'llm', { ...t, citations: at('price.ts') });
  await rejects(review.add(m, 'bot', 'llm', { ...t, title: 'client sets the PRICE', citations: at('price.ts') }), /already added/);
  let now = (await review.get(m, 'flow', SHOP))!;
  assert.deepEqual({ ...now.summary, unconfirmed: 0 }, before);
  assert.equal(now.summary.unconfirmed, 1);
  await rejects(review.decide(m, 'a@x', { threat_id: id, status: 'Accepted', rationale: 'x' }), /confirm it first/);
  assert.match(threatReport(now), /Suggested by an agent, not confirmed/);
  const n = Number(/TM-C-(\d+)/.exec(id)![1]);
  await review.signOff(m, 'a@x', 'flow', SHOP, null);
  assert.equal((await review.history('t', now)).diff!.changes.length, 0, 'a suggestion is not part of a sign-off');
  await review.confirm('t', n);
  now = (await review.get(m, 'flow', SHOP))!;
  assert.equal(now.summary.open, before.open + 1);
  assert.deepEqual((await review.history('t', now)).diff!.changes.map((c) => [c.change, c.id]), [['New', id]]);
  assert.equal((await review.get(m, 'service', 'pay'))!.threats.some((x) => x.id === id), false);
  await rejects(review.confirm('other', n), /no added threat/);
  await review.remove('t', n);
  assert.equal((await review.get(m, 'flow', SHOP))!.threats.some((x) => x.id === id), false);
});

test('an added threat whose target is gone is reported, not dropped silently', async () => {
  const id = await review.add(model(), 'a@x', 'human', { target_kind: 'endpoint', target_key: SHOP, stride: 'Spoofing', severity: 'Low', title: 'T', threat: 'x', mitigation: 'y' });
  const m = buildModel('t', 2, DEFAULT_TAXONOMY, [row('service', 'pay', { name: 'pay' })], new Map());
  const t = (await review.get(m, 'estate', ''))!;
  assert.equal(t.threats.some((x) => x.id === id), false);
  assert.ok(t.gaps.some((g) => g.includes(SHOP) && g.includes('no longer in the model')));
  await review.remove('t', Number(/TM-C-(\d+)/.exec(id)![1]));
});

test('sign-off keeps a snapshot and the diff says what changed since', async () => {
  const m = model();
  await review.undecide('t', S01);
  const first = await review.signOff(m, 'lead@x', 'service', 'pay', 'v1');
  const same = await review.history('t', (await review.get(model(), 'service', 'pay'))!);
  assert.equal(same.diff!.changes.length, 0);
  assert.equal(same.signoffs[0].reviewer, 'lead@x');
  const next = model({ payEp: { authn: { mechanism: 'JWT_Custom', citations: at('auth.ts') }, request_schema: [] } });
  await review.decide(next, 'lead@x', { threat_id: `TM-I-02|${next.edges[0].key}`, status: 'Accepted', rationale: 'same host' });
  const t = (await review.get(next, 'service', 'pay'))!;
  const c = (await review.history('t', t)).diff!.changes;
  assert.ok(c.some((x) => x.change === 'Status' && x.id === `TM-S-01|${PAY}` && /open → mitigated/.test(x.detail)));
  assert.ok(c.some((x) => x.change === 'Decision' && /no decision → Risk accepted \(same host\)/.test(x.detail)));
  const second = await review.signOff(next, 'lead@x', 'service', 'pay', null);
  assert.equal((await review.history('t', t)).diff!.signoff, second);
  assert.equal((await review.history('t', t)).diff!.changes.length, 0);
  assert.equal((await review.history('t', t, first)).diff!.changes.length, c.length);
  await rejects(review.history('t', t, 9999), /no sign-off/);
  const md = threatReport(t, { signoff: same.signoffs[0], diff: { signoff: first, changes: c } });
  assert.match(md, /Signed off by lead@x on \d{4}-\d\d-\d\d: v1/);
  assert.match(md, /Risk accepted: same host/);
});

test('the estate has every threat of every flow and service, with the same status', () => {
  const m = model();
  const est = estateThreats(m);
  const all = new Map(est.threats.map((x) => [x.id, x]));
  for (const t of [flowThreats(m, SHOP)!, flowThreats(m, PAY)!, serviceThreats(m, 'shop')!, serviceThreats(m, 'pay')!])
    for (const x of t.threats) assert.equal(all.get(x.id)?.status, x.status, x.id);
  assert.deepEqual(est.elements.filter((e) => e.type === 'process').map((e) => [e.name, e.members]).sort(), [['Money', ['pay']], ['Sales', ['shop']]]);
  for (const x of est.threats) assert.ok(est.elements.some((e) => e.id === x.element) || est.flows.some((f) => f.id === x.element), x.id);
});

test('Threat Dragon: every element and flow is a cell, every threat is on one, decisions map to its three statuses', async () => {
  const m = model();
  await review.decide(m, 'a@x', { threat_id: S01, status: 'Not_Applicable', rationale: 'public form' });
  const t = (await review.get(m, 'flow', SHOP))!;
  const d = toThreatDragon(t);
  const cells = d.detail.diagrams[0].cells;
  const ids = new Set(cells.map((c: any) => c.id));
  assert.equal(ids.size, cells.length);
  assert.equal(cells.length, t.elements.length + t.flows.length + t.boundaries.length);
  for (const c of cells) if (c.source) assert.ok(ids.has(c.source.cell) && ids.has(c.target.cell));
  const threats = cells.flatMap((c: any) => c.data.threats ?? []);
  assert.equal(threats.length, t.threats.length);
  assert.equal(threats.find((x: any) => x.description.includes(S01)).status, 'NotApplicable');
  assert.ok(threats.some((x: any) => x.status === 'Open' && x.severity === 'TBD' && /could not tell/.test(x.description)), 'unknown says so');
  const mini = (c: any) => [c.id, c.position];
  assert.deepEqual(toThreatDragon(t).detail.diagrams[0].cells.map(mini), cells.map(mini), 'stable ids');
  assert.ok(cells.some((c: any) => c.attrs.label?.text === t.boundaries[0].label), "the name Threat Dragon draws on a box");
  // Boxes hold their elements.
  const box = cells.filter((c: any) => c.shape === 'trust-boundary-box');
  for (const b of t.boundaries) for (const e of t.elements.filter((x) => x.boundary === b.id)) {
    const bx = box.find((c: any) => c.data.name === b.label), c = cells.find((x: any) => x.data.name === e.name);
    assert.ok(c.position.x >= bx.position.x && c.position.x + c.size.width <= bx.position.x + bx.size.width && c.position.y + c.size.height <= bx.position.y + bx.size.height, e.name);
  }
});

test('Threagile: links, data assets and boundaries refer to assets that exist; a hostile name stays a string', () => {
  const m = model({ extra: [row('service', 'x: &a\n- !!js', { name: 'x: &a\n- !!js', repo: 'r' })] });
  const y = YAML.parse(toThreagile(m, estateThreats(m)));
  const assets = Object.values<any>(y.technical_assets);
  const ids = new Set(assets.map((a) => a.id));
  assert.equal(ids.size, estateThreats(m).elements.length);
  for (const a of assets) for (const l of Object.values<any>(a.communication_links)) assert.ok(ids.has(l.target));
  for (const b of Object.values<any>(y.trust_boundaries)) for (const i of b.technical_assets_inside) assert.ok(ids.has(i));
  assert.equal(y.data_assets['Payment card data'].id, 'pci');
  assert.match(y.data_assets['Payment card data'].description, /cards\.card_number/);
  const pay = YAML.parse(toThreagile(m, flowThreats(m, SHOP)!)).technical_assets;
  assert.equal(pay.shop.communication_links['To pay'].protocol, 'http');
  assert.equal(pay.shop.communication_links['To pay'].authentication, 'none');
  assert.equal(pay.pay.confidentiality, 'strictly-confidential');
});

test('rate limiting and audit logging: proven, absent, partial and not known are four different answers', () => {
  const st = (o: any, tpl: string, k: string) => get(estateThreats(model(o)), tpl, k)!;
  const c = (x: any) => ({ library: 'lib', citations: at('limit.ts'), ...x });
  assert.equal(st({}, 'TM-D-01', 'shop').status, 'unknown');
  assert.equal(st({ shop: { rate_limiting: c({ detected: 'Unknown' }) } }, 'TM-D-01', 'shop').status, 'unknown');
  const some = st({ shop: { rate_limiting: c({ detected: true, coverage: 'Unknown' }) } }, 'TM-D-01', 'shop');
  assert.equal(some.status, 'unknown'); assert.match(some.reason, /nothing proves/);
  assert.equal(st({ shop: { rate_limiting: c({ detected: true, coverage: 'all' }) } }, 'TM-D-01', 'shop').status, 'mitigated');
  assert.equal(st({ shop: { rate_limiting: { detected: false } } }, 'TM-D-01', 'shop').status, 'open');
  assert.equal(st({ shop: { rate_limiting: { detected: true, coverage: 'all' } } }, 'TM-D-01', 'shop').status, 'unknown', 'no citation, no mitigation');
  assert.equal(st({}, 'TM-R-01', 'pay').status, 'unknown');
  assert.equal(st({ pay: { audit_logging: { detected: false } } }, 'TM-R-01', 'pay').status, 'open');
  assert.equal(st({ pay: { audit_logging: c({ detected: true, coverage: 'all' }) } }, 'TM-R-01', 'pay').status, 'mitigated');
});

test('new catalogue threats: shared store, key storage, certificate expiry', () => {
  const crypto = (k: string, x: any) => row('crypto_asset', `pay|${k}`, { service: 'pay', citations: at('k.ts'), status: 'active', ...x });
  const m = model({ extra: [
    crypto('k1', { asset_type: 'related-crypto-material', name: 'k1', material: { type: 'secret-key', stored_in: 'env' } }),
    crypto('k2', { asset_type: 'related-crypto-material', name: 'k2', material: { type: 'secret-key', stored_in: 'Unknown' } }),
    crypto('c1', { asset_type: 'certificate', name: 'c1', certificate: { not_after: '2099-01-01T00:00:00Z' } }),
    crypto('c2', { asset_type: 'certificate', name: 'c2', certificate: { not_after: '2020-01-01T00:00:00Z' } }),
    crypto('c3', { asset_type: 'certificate', name: 'c3' }),
    row('datastore', 'shop|PostgreSQL|s', { service: 'shop', engine: 'PostgreSQL', citations: at('s.yml'), access: [{ endpoint: PAY, container: 'orders', operation: 'write' }], containers: [{ name: 'orders', kind: 'table', fields: [] }] }),
  ] });
  const t = estateThreats(m);
  assert.equal(get(t, 'TM-I-10', 'pay|k1')!.status, 'mitigated');
  assert.equal(get(t, 'TM-I-10', 'pay|k2')!.status, 'unknown');
  assert.equal(get(t, 'TM-D-02', 'pay|c1')!.status, 'mitigated');
  assert.equal(get(t, 'TM-D-02', 'pay|c2')!.status, 'open');
  assert.equal(get(t, 'TM-D-02', 'pay|c3')!.status, 'unknown');
  assert.equal(get(t, 'TM-T-03', 'shop|PostgreSQL|s#orders')!.status, 'open');
  assert.equal(get(t, 'TM-T-03', `${DB}#cards`), undefined);
});

test('the scanner finds rate limiters and audit logs, and never says there is none', async () => {
  const { scan } = await import('../../cli/src/scan.ts');
  const root = mkdtempSync(path.join(tmpdir(), 'sv-ctl-'));
  const put = (f: string, s: string) => { mkdirSync(path.dirname(path.join(root, f)), { recursive: true }); writeFileSync(path.join(root, f), s); };
  const pkg = (n: string) => JSON.stringify({ name: n, dependencies: { express: '4' } });
  const app = (body: string) => `const express = require('express');\nconst app = express();\n${body}\napp.post('/a', (req, res) => res.json({}));\napp.listen(1);\n`;
  try {
    put('all/package.json', pkg('all')); put('all/index.js', app(`const rateLimit = require('express-rate-limit');\napp.use(rateLimit({ max: 5 }));`));
    put('some/package.json', pkg('some')); put('some/index.js', app(`const rateLimit = require('express-rate-limit');\nconst one = rateLimit({ max: 5 });\nauditLog.record('changed', 1);`));
    put('none/package.json', pkg('none')); put('none/index.js', app(`// const rateLimit = require('express-rate-limit');\n/* auditLog.record(1) */`));
    put('none/test/limit.js', `require('express-rate-limit');`);
    put('py/requirements.txt', 'flask\n'); put('py/app.py', `from flask import Flask\nfrom flask_limiter import Limiter\napp = Flask(__name__)\nlimiter = Limiter(get_remote_address, app=app, default_limits=["5 per minute"])\n@app.route('/x')\ndef x():\n    return ''\n`);
    const { bundle } = await scan(root, 'r');
    const s = new Map<string, any>(bundle.services.map((x: any) => [x.name, x]));
    assert.deepEqual([s.get('all').rate_limiting.detected, s.get('all').rate_limiting.coverage, s.get('all').rate_limiting.citations[0].line_start], [true, 'all', 4]);
    assert.deepEqual([s.get('some').rate_limiting.detected, s.get('some').rate_limiting.coverage], [true, 'Unknown']);
    assert.equal(s.get('some').audit_logging.citations[0].line_start, 5);
    assert.equal(s.get('none').rate_limiting.detected, 'Unknown');
    assert.equal(s.get('none').audit_logging.detected, 'Unknown');
    assert.deepEqual([s.get('py').rate_limiting.library, s.get('py').rate_limiting.coverage], ['Flask-Limiter', 'all']);
  } finally { rmSync(root, { recursive: true, force: true }); }
});
