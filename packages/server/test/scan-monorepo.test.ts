/** A monorepo pushed folder by folder: each (repo, path_prefix) is replaced on its own. */
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { execFileSync } from 'node:child_process';
import { express, writeTree, modelOf } from './scan-tree.ts';

const tmp = mkdtempSync(path.join(tmpdir(), 'sv-mono-'));
process.env.STRATAVIEW_DATA_DIR = path.join(tmp, 'data');
delete process.env.DATABASE_URL;
const { openDb } = await import('../src/db.ts');
const { Store } = await import('../src/store.ts');
const { scan } = await import('../../cli/src/scan.ts');
let db: Awaited<ReturnType<typeof openDb>>;
let store: InstanceType<typeof Store>;
before(async () => { db = await openDb(); store = new Store(db); });
after(async () => { await db.close(); rmSync(tmp, { recursive: true, force: true }); });

const git = (root: string, ...a: string[]) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', ...a], { cwd: root, stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim();
const commit = (root: string) => { git(root, 'add', '-A'); git(root, 'commit', '-qm', 'x'); return git(root, 'rev-parse', 'HEAD'); };
const repo = (name: string, tree: any) => { const r = path.join(tmp, name); writeTree(r, tree); git(r, 'init', '-q', '-b', 'main'); commit(r); return r; };
const keys = async (org: string, kind: string) => (await store.loadEntities(org)).filter((e) => e.kind === kind).map((e) => e.key).sort();
const push = async (org: string, dir: string, since?: string, opts = {}) => {
  const r = await store.ingest(org, (await scan(dir, 'mono', undefined, since, opts)).bundle);
  assert.equal(r.errors, undefined);
  return r;
};

test('a second full push under another prefix keeps the first; each is replaced on its own', async () => {
  const root = repo('r1', { ...express('team-a/orders', 'orders', '/o'), ...express('team-b/billing', 'billing', '/b') });
  await push('o1', path.join(root, 'team-a'));
  const r = await push('o1', path.join(root, 'team-b'));
  assert.equal(r.counts.service.removed + r.counts.endpoint.removed, 0);
  assert.deepEqual(await keys('o1', 'service'), ['billing', 'orders']);
  const c1 = git(root, 'rev-parse', 'HEAD');
  writeTree(root, express('team-a/orders', 'orders', '/o2'));
  const c2 = commit(root);
  await push('o1', path.join(root, 'team-a'));
  assert.deepEqual(await keys('o1', 'endpoint'), ['billing|GET|/b', 'orders|GET|/o2']);
  // Each folder remembers its own commit and report, for --since model.
  const scans = await store.listScans('o1');
  assert.deepEqual(scans.map((s) => [s.path_prefix, s.commit_sha]), [['team-a', c2], ['team-b', c1]]);
  assert.ok(Array.isArray(scans[0].report.lines));
});

test('an incremental push does not touch the same relative path of another folder', async () => {
  const root = repo('r2', { ...express('a/one', 'one', '/1'), ...express('b/stock', 'b-stock', '/2'), 'a/stock/note.txt': 'x' });
  await push('o2', path.join(root, 'b'));
  await push('o2', path.join(root, 'a'));
  const base = git(root, 'rev-parse', 'HEAD');
  rmSync(path.join(root, 'a/stock'), { recursive: true });
  commit(root);
  const { bundle } = await scan(path.join(root, 'a'), 'mono', undefined, base);
  assert.deepEqual(bundle.changes.deleted_dirs, ['stock']);
  assert.equal((await store.ingest('o2', bundle)).errors, undefined);
  assert.deepEqual(await keys('o2', 'service'), ['one', 'stock'], 'b/stock is another folder than the deleted a/stock');
  const svc = (await store.loadEntities('o2')).find((e) => e.key === 'stock')!;
  assert.equal(svc.data.citations[0].commit_sha, base, 'citations of the other folder stay at their commit');
});

test('the same service name from two folders is called out', async () => {
  const root = repo('r3', { ...express('a/orders', 'x', '/1'), ...express('b/orders', 'y', '/2') });
  await push('o3', path.join(root, 'a'));
  const r = await push('o3', path.join(root, 'b'));
  assert.match(r.warnings!.join('\n'), /service "orders" of repo "mono" was pushed from a\/orders and now comes from b\/orders/);
  await push('o3b', path.join(root, 'a'), undefined, { servicePrefix: 'a-' });
  await push('o3b', path.join(root, 'b'), undefined, { servicePrefix: 'b-' });
  assert.deepEqual(await keys('o3b', 'service'), ['a-orders', 'b-orders']);
});

test('a renamed service replaces its old entry and keeps what someone worked on', async () => {
  const root = repo('r4', express('orders', 'x', '/1'));
  await push('o4', root);
  await push('o4', root, undefined, { servicePrefix: 'p-' });
  assert.deepEqual([await keys('o4', 'service'), await keys('o4', 'endpoint')], [['p-orders'], ['p-orders|GET|/1']]);
  // Declared later under another name: same folder, so the first entry goes too.
  writeTree(root, { '.strataview.yml': 'services:\n  - { name: sales, path: orders }\n' });
  await push('o4', root);
  assert.deepEqual(await keys('o4', 'service'), ['sales']);
  rmSync(path.join(root, '.strataview.yml'));
  await push('o5', root);
  await store.patchEntity('o5', 'service', 'orders', [{ path: '/owner_squad', value: 'team' }]);
  const r = await push('o5', root, undefined, { servicePrefix: 'p-' });
  assert.deepEqual(r.renamed_services, [{ from: 'orders', to: 'p-orders', kept: 1 }]);
  assert.equal(r.removed_work, undefined);
  assert.deepEqual(await keys('o5', 'service'), ['p-orders']);
  const now = (await store.loadEntities('o5')).find((e) => e.key === 'p-orders')!;
  assert.deepEqual([now.data.name, now.data.owner_squad, now.locked_fields], ['p-orders', 'team', ['/owner_squad']]);
});

test('what an agent entered for a declared service survives the next scan', async () => {
  const root = repo('r5', { '.strataview.yml': 'services:\n  - { name: pricing, path: pricing }\n', 'pricing/a.cob': 'x' });
  await push('o6', root);
  await store.ingest('o6', { source: { connector: 'mcp_agent' }, mode: 'partial', services: [{ name: 'pricing', framework: 'CICS', coverage: { expected_endpoints: 1, extracted_endpoints: 1 } }], endpoints: [{ key: 'pricing|GET|/p', service: 'pricing', method: 'GET', path: '/p' }] });
  await push('o6', root);
  assert.deepEqual(await keys('o6', 'endpoint'), ['pricing|GET|/p']);
  const s = (await store.loadEntities('o6')).find((e) => e.key === 'pricing')!;
  assert.deepEqual([s.data.framework, s.data.coverage.extracted_endpoints], ['CICS', 1]);
});

test('unowned facts of an earlier scan go when the scan no longer has them', async () => {
  const root = repo('r6', { ...express('orders', 'x', '/1'), '.env': 'A=1\nB=2\n' });
  await push('o7', root);
  assert.deepEqual(await keys('o7', 'routing_fact'), ['env_var||A|.env', 'env_var||B|.env']);
  writeTree(root, { '.env': 'A=1\n' });
  commit(root);
  await push('o7', root);
  assert.deepEqual(await keys('o7', 'routing_fact'), ['env_var||A|.env']);
});

test('without git, folders pushed one by one do not remove each other', async () => {
  const root = path.join(tmp, 'nogit');
  writeTree(root, { ...express('orders', 'orders', '/o'), ...express('users', 'users', '/u'), ...express('x/api', 'x-api', '/x'), ...express('y/api', 'y-api', '/y') });
  for (const d of ['orders', 'users', 'x/api', 'y/api']) {
    const r = await push('n1', path.join(root, d));
    assert.equal(r.counts.service.removed + r.counts.endpoint.removed, 0, d);
  }
  assert.deepEqual(await keys('n1', 'service'), ['orders', 'users', 'x-api', 'y-api']);
  // A rename cannot be told from another folder: the old entry stays, with a warning.
  const r = await push('n1', path.join(root, 'orders'), undefined, { servicePrefix: 'p-' });
  assert.equal(r.counts.service.removed, 0);
  assert.match(r.warnings!.join('\n'), /"p-orders" was called "orders".*no git/);
});

test('a scanned service rewritten in an unsupported framework loses its old endpoints; what an agent adds stays', async () => {
  const root = repo('r7', express('orders', 'orders', '/o'));
  await push('o8', root);
  writeTree(root, { 'orders/index.js': "import { Hono } from 'hono';\nconst app = build(Hono);\nexport default app;\n" });
  commit(root);
  const r = await push('o8', root);
  assert.equal(r.counts.endpoint.removed, 1);
  const cov = async () => (await store.loadEntities('o8')).find((e) => e.kind === 'service')!.data.coverage;
  assert.deepEqual([await keys('o8', 'endpoint'), (await cov()).status, (await cov()).extracted_endpoints], [[], 'unknown', 0]);
  // The same key the scanner once had, now entered by an agent.
  await store.ingest('o8', { source: { connector: 'mcp_agent' }, mode: 'partial', services: [{ name: 'orders', coverage: { expected_endpoints: 1, extracted_endpoints: 1 } }], endpoints: [{ key: 'orders|GET|/o', service: 'orders', method: 'GET', path: '/o' }] });
  await push('o8', root);
  assert.deepEqual([await keys('o8', 'endpoint'), (await cov()).extracted_endpoints], [['orders|GET|/o'], 1]);
});

test('an incremental scan after a naming change sends every service, or says a full scan is needed', async () => {
  const root = repo('r8', {
    ...express('orders', 'orders', '/o', 'await axios.get(`${process.env.BILL}/b`);'), 'orders/.env': 'BILL=http://bill-host\n', ...express('billing', 'billing', '/b'),
    'docker-compose.yml': 'services:\n  bill-host:\n    image: billing\n',
  });
  const base = git(root, 'rev-parse', 'HEAD');
  await push('o9', root);
  await push('o10', root);
  const edges = async (org: string) => modelOf({ ...Object.fromEntries((['service', 'endpoint', 'outbound_call', 'routing_fact'] as const).map((k) => [`${k}s`, []])), ...group(await store.loadEntities(org)) }).edges.map((e) => `${e.from_service} ${e.status} ${e.to_endpoint}`);
  const group = (rows: any[]) => { const o: any = {}; for (const r of rows) (o[`${r.kind}s`] ??= []).push(r.data); return o; };
  assert.deepEqual(await edges('o9'), ['orders linked billing|GET|/b']);
  writeTree(root, { '.strataview.yml': 'service_prefix: shop-\n' });
  commit(root);
  await push('o9', root, base);
  assert.deepEqual(await keys('o9', 'service'), ['shop-billing', 'shop-orders']);
  assert.deepEqual(await edges('o9'), ['shop-orders linked shop-billing|GET|/b']);
  // The same file at both ends: only the changed service is sent again.
  const named = git(root, 'rev-parse', 'HEAD');
  git(root, 'config', 'core.autocrlf', 'true');
  writeTree(root, { 'orders/x.js': '// x\n', '.strataview.yml': 'service_prefix: shop-\r\n' });
  commit(root);
  assert.deepEqual((await scan(root, 'mono', undefined, named)).bundle.services.map((s: any) => s.name), ['shop-orders']);
  // A prefix on the command line leaves no trace in git: the server compares it with the setup of the model's scan.
  const r = await store.ingest('o10', (await scan(root, 'mono', undefined, named, { servicePrefix: 'q-' })).bundle);
  assert.match(r.errors!.join('\n'), /service prefix is "q-" but the model's scan used "".*full scan/);
  assert.equal(r.run_id, null);
  // scan --since model knows that setup, so it sends every service itself.
  const whole = await scan(root, 'mono', undefined, named, { servicePrefix: 'q-', modelConfig: { service_prefix: 'shop-', manifest: null } });
  assert.match(whole.stats.all_services_because, /from "shop-" to "q-"/);
  assert.equal((await store.ingest('o10', whole.bundle)).errors, undefined);
  assert.deepEqual(await keys('o10', 'service'), ['q-billing', 'q-orders']);
});

test('facts of two folders with the same file names stay apart', async () => {
  const side = (host: string, image: string) => ({ '.env': `URL=http://${host}\n`, 'docker-compose.yml': `services:\n  app:\n    image: ${image}\n  db:\n    image: mysql\n    environment:\n      MODE: ${host}\n` });
  const at = (d: string, t: any) => Object.fromEntries(Object.entries(t).map(([k, v]) => [`${d}/${k}`, v]));
  const root = repo('r9', { ...at('a', side('one', 'orders')), ...express('a/orders', 'orders', '/o'), ...at('b', side('two', 'users')), ...express('b/users', 'users', '/u') });
  await push('o11', path.join(root, 'a'));
  const first = await keys('o11', 'routing_fact');
  const r = await push('o11', path.join(root, 'b'));
  assert.deepEqual([r.counts.routing_fact.changed, r.counts.routing_fact.removed, r.counts.routing_fact.added], [0, 0, 3]);
  const vals = async () => (await store.loadEntities('o11')).filter((e) => e.kind === 'routing_fact').map((e) => `${e.data.name}=${e.data.value}`).sort();
  assert.deepEqual(await vals(), ['MODE=one', 'MODE=two', 'URL=http://one', 'URL=http://two', 'app=orders', 'app=users']);
  // A later scan of one folder retires its own facts only.
  rmSync(path.join(root, 'a/docker-compose.yml'));
  commit(root);
  await push('o11', path.join(root, 'a'));
  assert.deepEqual(await vals(), ['MODE=two', 'URL=http://one', 'URL=http://two', 'app=users']);
  assert.equal(first.length, 3);
});
