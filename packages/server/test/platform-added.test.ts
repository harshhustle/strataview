/** Endpoints and calls an agent added to a service the scanner reads: they stay, go stale with their code, and can be taken off. */
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { execFileSync } from 'node:child_process';
import { express, writeTree } from './scan-tree.ts';

const tmp = mkdtempSync(path.join(tmpdir(), 'sv-added-'));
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
const keys = async (org: string, kind: string) => (await store.loadEntities(org)).filter((e) => e.kind === kind).map((e) => e.key).sort();
const push = async (org: string, dir: string, since?: string, opts = {}) => {
  const r = await store.ingest(org, (await scan(dir, 'mono', undefined, since, opts)).bundle);
  assert.equal(r.errors, undefined);
  return r;
};
const agent = (org: string, b: any) => store.ingest(org, { source: { connector: 'mcp_agent' }, mode: 'partial', ...b });

const EP = 'orders|POST|/s/orders/create', CALL = `${EP}|billing`;
/** A service with a registry file, and the endpoint, call and store an agent read from line 2 of it. */
async function setup(org: string) {
  const root = path.join(tmp, org);
  writeTree(root, { ...express('orders', 'orders', '/o'), 'orders/registry.txt': 'one\ncreate -> billing\nthree\n' });
  git(root, 'init', '-q', '-b', 'main');
  const base = commit(root);
  await push(org, root);
  const citations = [{ repo: 'mono', commit_sha: base, file_path: 'orders/registry.txt', line_start: 2, line_end: 2, snippet: 'create -> billing' }];
  const added = {
    endpoints: [{ key: EP, service: 'orders', method: 'POST', path: '/s/orders/create', protocol: 'REST', citations }],
    outbound_calls: [{ key: CALL, service: 'orders', source_endpoint: EP, protocol: 'REST', method: 'POST', url_template: 'http://billing/b', citations }],
    datastores: [{ key: 'orders|Redis|cache', service: 'orders', engine: 'Redis', citations }],
  };
  assert.equal((await agent(org, added)).errors, undefined);
  return { root, base, added };
}
const all = async (org: string) => [await keys(org, 'endpoint'), await keys(org, 'outbound_call'), await keys(org, 'datastore')];
const ALL = [['orders|GET|/o', EP], [CALL], ['orders|Redis|cache']];

test('what an agent added to a scanned service survives a full scan, which warns when it cites an older commit', async () => {
  const { root } = await setup('a1');
  const same = await push('a1', root);
  assert.deepEqual([await all('a1'), same.warnings, same.removed_work], [ALL, undefined, undefined]);
  writeTree(root, express('orders', 'orders', '/o2'));
  commit(root);
  const r = await push('a1', root);
  assert.deepEqual(await all('a1'), [['orders|GET|/o2', EP], [CALL], ['orders|Redis|cache']]); // what the scan found itself does go
  assert.match(r.warnings!.join('\n'), /3 entries added by an agent or a person were kept but cite an older commit/);
});

test('an incremental scan moves the citations of added entries, or lists the entry as stale until it is sent again', async () => {
  const { root, base, added } = await setup('a2');
  writeTree(root, { 'orders/registry.txt': 'zero\none\ncreate -> billing\nthree\n' });
  const moved = commit(root);
  assert.equal((await push('a2', root, base)).stale_added, 0);
  const cite = async () => (await store.loadEntities('a2')).find((e) => e.key === EP)!.data.citations[0];
  assert.deepEqual([(await cite()).line_start, (await cite()).commit_sha], [3, moved]);
  writeTree(root, { 'orders/registry.txt': 'zero\none\ncreate -> invoices\nthree\n' });
  commit(root);
  await push('a2', root, moved);
  assert.deepEqual(await all('a2'), ALL);
  assert.deepEqual((await store.listStale('a2', 'orders', 10)).map((s: any) => [s.key, s.pointer, s.reason]).sort(), [['orders|Redis|cache', '/', 'lines_changed'], [EP, '/', 'lines_changed'], [CALL, '/', 'lines_changed']].sort());
  await agent('a2', added);
  assert.equal((await store.listStale('a2', 'orders', 10)).length, 0);
});

test('an added entry the scanner later finds itself goes when its code goes', async () => {
  const { root, base } = await setup('a3');
  writeTree(root, { 'orders/registry.txt': 'changed\n', 'orders/index.js': "const app = require('express')();\napp.get('/o', (q, r) => r.json({}));\napp.post('/s/orders/create', (q, r) => r.json({}));\napp.listen(1);\n" });
  commit(root);
  await push('a3', root, base);
  assert.deepEqual((await store.listStale('a3', 'orders', 10)).map((s: any) => s.key).sort(), ['orders|Redis|cache', CALL].sort()); // not the endpoint: the scan vouches for it
  writeTree(root, express('orders', 'orders', '/o'));
  commit(root);
  await push('a3', root);
  assert.deepEqual(await keys('a3', 'endpoint'), ['orders|GET|/o']);
});

test('added entries follow a rename by prefix and leave with their service', async () => {
  const { root } = await setup('a4');
  await push('a4', root, undefined, { servicePrefix: 'p-' });
  assert.deepEqual([await keys('a4', 'service'), await keys('a4', 'endpoint')], [['p-orders'], ['p-orders|GET|/o', 'p-orders|POST|/s/orders/create']]);
  const other = await setup('a5');
  writeTree(other.root, express('users', 'users', '/u'));
  rmSync(path.join(other.root, 'orders'), { recursive: true });
  commit(other.root);
  const r = await push('a5', other.root);
  assert.deepEqual(await all('a5'), [['users|GET|/u'], [], []]);
  assert.equal(r.removed_work!.length, 3);
});

test('remove takes off added entries only, and all or nothing', async () => {
  const { root } = await setup('a6');
  const bad = await agent('a6', { remove: [{ kind: 'outbound_call', key: CALL }, { kind: 'endpoint', key: 'orders|GET|/o' }, { kind: 'endpoint', key: 'nope' }] });
  assert.match(bad.errors!.join('\n'), /"orders\|GET\|\/o": it was not added by an agent[\s\S]*"nope": it is not in the map/);
  assert.deepEqual(await all('a6'), ALL);
  await store.patchEntity('a6', 'endpoint', EP, [{ path: '/visibility', value: 'BFF_Only' }]);
  assert.match((await agent('a6', { remove: [{ kind: 'endpoint', key: EP }] })).errors!.join(), /edited by a person/);
  assert.equal((await agent('a6', { remove: [{ kind: 'outbound_call', key: CALL }] })).counts.outbound_call.removed, 1);
  await push('a6', root);
  assert.deepEqual(await keys('a6', 'outbound_call'), []);
});
