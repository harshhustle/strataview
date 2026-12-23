/** Services that leave a scan folder leave the map, renamed ones keep what people entered, and nothing human goes unsaid. */
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { execFileSync } from 'node:child_process';
import { express, writeTree } from './scan-tree.ts';

const tmp = mkdtempSync(path.join(tmpdir(), 'sv-life-'));
process.env.STRATAVIEW_DATA_DIR = path.join(tmp, 'data');
delete process.env.DATABASE_URL;
const { openDb } = await import('../src/db.ts');
const { Store } = await import('../src/store.ts');
const { ModelCache } = await import('../src/model.ts');
const { ThreatReview } = await import('../src/threat-review.ts');
const { scan } = await import('../../cli/src/scan.ts');
let db: Awaited<ReturnType<typeof openDb>>;
let store: InstanceType<typeof Store>;
before(async () => { db = await openDb(); store = new Store(db); });
after(async () => { await db.close(); rmSync(tmp, { recursive: true, force: true }); });

const git = (root: string, ...a: string[]) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', ...a], { cwd: root, stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim();
const commit = (root: string) => { git(root, 'add', '-A'); git(root, 'commit', '-qm', 'x'); return git(root, 'rev-parse', 'HEAD'); };
const repo = (name: string, tree: any) => { const r = path.join(tmp, name); writeTree(r, tree); git(r, 'init', '-q', '-b', 'main'); commit(r); return r; };
const active = async (org: string, kind: string) => (await store.loadEntities(org)).filter((e) => e.kind === kind);
const keys = async (org: string, kind: string) => (await active(org, kind)).map((e) => e.key).sort();
const push = async (org: string, dir: string, since?: string, opts = {}) => {
  const r = await store.ingest(org, (await scan(dir, 'mono', undefined, since, opts)).bundle);
  assert.equal(r.errors, undefined);
  return r;
};

test('ignored and deleted services leave the map, those of other folders and repos stay', async () => {
  const root = repo('r1', { ...express('a/orders', 'orders', '/o'), ...express('a/old', 'old', '/x', "require('crypto').createHash('md5');"), 'a/old/.env': 'K=v\n', ...express('a/gone', 'gone', '/g'), ...express('b/users', 'users', '/u') });
  await push('l1', path.join(root, 'a'));
  await push('l1', path.join(root, 'b'));
  await store.ingest('l1', { source: { connector: 'ci_cli', repo: 'other' }, mode: 'full', services: [{ name: 'elsewhere', repo: 'other', repo_path: 'old', detected_by: 'x' }] });
  await store.ingest('l1', { source: { connector: 'manual_ui' }, mode: 'partial', services: [{ name: 'mainframe', repo: 'mono', path_prefix: 'a' }] });
  assert.ok((await active('l1', 'crypto_asset')).length);
  writeTree(root, { 'a/.strataview.yml': 'ignore: [old]\n' });
  rmSync(path.join(root, 'a/gone'), { recursive: true });
  commit(root);
  const r = await push('l1', path.join(root, 'a'));
  assert.deepEqual(r.removed_services, ['gone', 'old']);
  assert.match(r.warnings!.join('\n'), /services "gone", "old" of repo "mono" were removed from the map: this scan of folder "a"/);
  assert.equal(r.removed_work, undefined);
  assert.deepEqual(await keys('l1', 'service'), ['elsewhere', 'mainframe', 'orders', 'users']); // what no scanner made is not the scanner's to remove
  assert.deepEqual(await keys('l1', 'endpoint'), ['orders|GET|/o', 'users|GET|/u']);
  assert.deepEqual([await keys('l1', 'crypto_asset'), await keys('l1', 'routing_fact')], [[], []]);
});

test('human and agent work on a removed service is reported, kept in the database, and locks hold when it returns', async () => {
  const root = repo('r2', { ...express('orders', 'orders', '/o'), ...express('pay', 'pay', '/p') });
  await push('l2', root);
  await store.patchEntity('l2', 'endpoint', 'pay|GET|/p', [{ path: '/authn', value: { mechanism: 'mTLS_Client_Cert', source: 'human' } }]);
  await store.patchEntity('l2', 'service', 'pay', [{ path: '/owner_squad', value: 'money' }]);
  await store.ingest('l2', { source: { connector: 'mcp_agent' }, mode: 'partial', routing_facts: [{ key: 'manual|pay|pay.acme.com', kind: 'manual', scope: 'pay', name: 'pay.acme.com', value: 'pay' }] });
  await store.setTriage('l2', 'R1|pay|GET|/p', 'Accepted_Risk', 'x');
  await push('l2', root); // a plain re-scan keeps the manual fact
  assert.ok((await keys('l2', 'routing_fact')).includes('manual|pay|pay.acme.com'));
  writeTree(root, { '.strataview.yml': 'ignore: [pay]\n' });
  commit(root);
  const dry = await store.ingest('l2', (await scan(root, 'mono')).bundle, { dryRun: true });
  assert.deepEqual(dry.removed_services, ['pay']);
  const r = await push('l2', root);
  const work = new Map(r.removed_work!.map((w) => [`${w.kind} ${w.key}`, w]));
  assert.deepEqual(work.get('service pay')?.what, ['/owner_squad (locked)']);
  assert.ok(work.get('endpoint pay|GET|/p')?.what.includes('/authn (locked)'));
  assert.ok(work.get('endpoint pay|GET|/p')?.what.includes('finding R1 marked Accepted Risk'));
  assert.deepEqual(work.get('endpoint pay|GET|/p')?.by, ['human']);
  assert.ok(work.has('routing_fact manual|pay|pay.acme.com'));
  assert.match(r.warnings!.join('\n'), /held work of a person or an agent \(2 edited or decided by a person\): see removed_work/);
  assert.deepEqual(await keys('l2', 'service'), ['orders']);
  writeTree(root, { '.strataview.yml': '\n' });
  commit(root);
  await push('l2', root);
  const back = (await active('l2', 'endpoint')).find((e) => e.key === 'pay|GET|/p')!;
  assert.deepEqual([back.data.authn.mechanism, back.locked_fields], ['mTLS_Client_Cert', ['/authn']]);
  assert.equal((await active('l2', 'service')).find((e) => e.key === 'pay')!.data.owner_squad, 'money');
});

test('decisions about a renamed service move with it', async () => {
  const root = repo('r3', express('pay', 'pay', '/p'));
  await push('l3', root);
  const cache = new ModelCache(store);
  const review = new ThreatReview(db);
  const m = await cache.get('l3');
  const open = (await review.get(m, 'service', 'pay'))!.threats.find((t) => t.target.key === 'pay|GET|/p' && t.status !== 'mitigated')!;
  await review.decide(m, 'a@x', { threat_id: open.id, status: 'Accepted', rationale: 'known' });
  await store.patchEntity('l3', 'endpoint', 'pay|GET|/p', [{ path: '/visibility', value: 'Partner_External' }]);
  const r = await push('l3', root, undefined, { servicePrefix: 'shop-' });
  assert.deepEqual(r.renamed_services, [{ from: 'pay', to: 'shop-pay', kept: 1 }]);
  assert.deepEqual(await keys('l3', 'endpoint'), ['shop-pay|GET|/p']);
  assert.equal((await active('l3', 'endpoint'))[0].data.visibility, 'Partner_External');
  const now = (await review.get(await cache.get('l3'), 'service', 'shop-pay'))!.threats.find((t) => t.id === open.id.replace('|pay|', '|shop-pay|'))!;
  assert.equal(now.decision?.rationale, 'known');
});

test('from a plain directory, --path-prefix or path_prefix tells folders apart', async () => {
  const root = path.join(tmp, 'plain');
  writeTree(root, { ...express('a/api', 'orders', '/o'), ...express('a/old', 'old', '/x'), ...express('b/api', 'users', '/u'), 'b/.strataview.yml': 'path_prefix: b\n' });
  const a = (o = {}) => push('l4', path.join(root, 'a'), undefined, { pathPrefix: 'a', ...o });
  const b = () => push('l4', path.join(root, 'b'));
  await a();
  await b();
  assert.deepEqual(await keys('l4', 'service'), ['old', 'orders', 'users']);
  assert.deepEqual((await store.listScans('l4')).map((s) => s.path_prefix), ['a', 'b']);
  rmSync(path.join(root, 'a/old'), { recursive: true });
  assert.equal((await b()).removed_services, undefined);
  assert.deepEqual((await a()).removed_services, ['old']);
  assert.deepEqual((await a({ servicePrefix: 'p-' })).renamed_services, [{ from: 'orders', to: 'p-orders', kept: 0 }]);
  assert.deepEqual(await keys('l4', 'service'), ['p-orders', 'users']);
  // Citations name the folder, for source links.
  assert.equal((await active('l4', 'endpoint')).find((e) => e.service === 'users')!.data.citations[0].path_prefix, 'b');
});

test('a scan that names no folder removes nothing and says so', async () => {
  const root = path.join(tmp, 'unknown');
  writeTree(root, { ...express('a', 'orders', '/o'), ...express('b', 'users', '/u') });
  await push('l5', path.join(root, 'a'));
  const r = await push('l5', path.join(root, 'b'));
  assert.deepEqual([r.removed_services, await keys('l5', 'service')], [undefined, ['orders', 'users']]);
  assert.match(r.warnings!.join('\n'), /service "orders" of repo "mono" is on the map but not in this scan.*--path-prefix/);
});

test('an incremental scan with another manifest is refused; one that sends everything is not', async () => {
  const root = repo('r6', { ...express('a', 'a', '/a'), ...express('b', 'b', '/b') });
  const base = git(root, 'rev-parse', 'HEAD');
  await push('l6', root);
  writeTree(root, { '.strataview.yml': 'ignore: [b]\n' });
  const head = commit(root);
  // Since the commit of the change itself, git shows no difference: only the server knows.
  const r = await store.ingest('l6', (await scan(root, 'mono', undefined, head)).bundle);
  assert.match(r.errors!.join('\n'), /\.strataview\.yml is not the one of the model's scan.*full scan/);
  const whole = await scan(root, 'mono', undefined, base);
  assert.equal(whole.stats.all_services_because, '.strataview.yml changed');
  assert.deepEqual((await store.ingest('l6', whole.bundle)).removed_services, ['b']);
  assert.deepEqual(await keys('l6', 'service'), ['a']);
});

test('another service in the same folder inherits nothing: no lock, no accepted risk, and the push says so', async () => {
  const flask = { 'api/requirements.txt': 'flask\n', 'api/app.py': "from flask import Flask\napp = Flask(__name__)\n@app.get('/users')\ndef users(): return 'x'\n", '.strataview.yml': 'services:\n  - { name: public-catalog, path: api }\n' };
  for (const [org, next] of [['s1', express('api', 'public-catalog', '/users')], ['s2', flask]] as const) {
    const root = repo(org, express('api', 'legacy-admin', '/users'));
    await push(org, root);
    await store.patchEntity(org, 'endpoint', 'legacy-admin|GET|/users', [{ path: '/authn', value: { mechanism: 'mTLS_Client_Cert', source: 'human' } }]);
    await store.setTriage(org, 'R1|legacy-admin|GET|/users', 'Accepted_Risk', 'behind VPN');
    rmSync(path.join(root, 'api'), { recursive: true });
    writeTree(root, next);
    commit(root);
    const r = await push(org, root);
    assert.deepEqual([r.renamed_services, r.removed_services], [undefined, ['legacy-admin']], org);
    const ep = (await active(org, 'endpoint')).find((e) => e.key === 'public-catalog|GET|/users')!;
    assert.deepEqual([ep.locked_fields, ep.data.authn?.source === 'human'], [[], false], org);
    assert.deepEqual([...(await store.triage(org)).keys()], ['R1|legacy-admin|GET|/users'], org);
    const work = r.removed_work!.find((w) => w.key === 'legacy-admin|GET|/users')!;
    assert.deepEqual(work.what.filter((w) => /authn|R1/.test(w)), ['/authn (locked)', 'finding R1 marked Accepted Risk'], org);
    assert.match(r.warnings!.join('\n'), /The folder of "legacy-admin" now holds "public-catalog"[^]*nothing was carried over/, org);
  }
});

test('a name given or taken back in .strataview.yml, and another prefix, keep the work of the same code', async () => {
  const root = repo('s3', express('api', 'pay', '/p'));
  await push('s3', root);
  await store.patchEntity('s3', 'endpoint', 'pay|GET|/p', [{ path: '/authn', value: { mechanism: 'mTLS_Client_Cert', source: 'human' } }]);
  const step = async (yml: string, from: string, to: string, prefix?: string) => {
    writeTree(root, { '.strataview.yml': yml });
    commit(root);
    const r = await push('s3', root, undefined, { servicePrefix: prefix });
    assert.deepEqual(r.renamed_services, [{ from, to, kept: 1 }]);
    assert.match(r.warnings!.join('\n'), new RegExp(`"${from}" is now called "${to}"`));
    assert.deepEqual((await active('s3', 'endpoint')).map((e) => [e.key, e.locked_fields]), [[`${to}|GET|/p`, ['/authn']]]);
  };
  await step('services: [{ name: checkout, path: api }]\n', 'pay', 'checkout');
  await step('# none\n', 'checkout', 'pay');
  await step('# a\n', 'pay', 'a-pay', 'a-');
  await step('# b\n', 'a-pay', 'b-pay', 'b-');
});

test('a decision about an endpoint that goes while its service gets another name is reported', async () => {
  const root = repo('s4', express('api', 'pay', '/p'));
  await push('s4', root);
  await store.setTriage('s4', 'R1|pay|GET|/p', 'Accepted_Risk', 'x');
  writeTree(root, express('api', 'pay', '/q'));
  commit(root);
  const r = await push('s4', root, undefined, { servicePrefix: 'shop-' });
  assert.deepEqual(r.renamed_services, [{ from: 'pay', to: 'shop-pay', kept: 0 }]);
  assert.deepEqual(r.removed_work, [{ kind: 'endpoint', key: 'pay|GET|/p', by: ['human'], what: ['finding R1 marked Accepted Risk'] }]);
  // One that is still there moves with the service: nothing to report.
  await store.setTriage('s4', 'R1|shop-pay|GET|/q', 'Accepted_Risk', 'x');
  assert.equal((await push('s4', root)).removed_work, undefined);
  assert.ok((await store.triage('s4')).has('R1|pay|GET|/q'));
});

test('a sign-off records the commit of each scan folder involved', async () => {
  const root = repo('r7', { ...express('a/orders', 'orders', '/o', "await axios.get('http://users/u');"), ...express('b/users', 'users', '/u') });
  const c1 = git(root, 'rev-parse', 'HEAD');
  await push('l7', path.join(root, 'a'));
  writeTree(root, { 'b/users/x.js': '//\n' });
  const c2 = commit(root);
  await push('l7', path.join(root, 'b'));
  const review = new ThreatReview(db);
  const m = await new ModelCache(store).get('l7');
  await review.signOff(m, 'a@x', 'estate', '', '');
  await review.signOff(m, 'a@x', 'service', 'orders', '');
  const commits = async (scope: string, key: string) => (await review.history('l7', (await review.get(m, scope, key))!)).signoffs[0].commits;
  assert.deepEqual(await commits('estate', ''), { 'mono (a)': c1, 'mono (b)': c2 });
  assert.equal((await commits('service', 'orders'))['mono (a)'], c1);
});
