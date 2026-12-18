/**
 * Cryptography page views: the inventory rows and one asset in detail (key source, what it protects, related
 * assets, findings), built from the crypto fixture.
 */
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dataDir = mkdtempSync(path.join(tmpdir(), 'strataview-cryptoview-'));
process.env.STRATAVIEW_DATA_DIR = dataDir;
delete process.env.DATABASE_URL;

const { openDb } = await import('../src/db.ts');
const { Store } = await import('../src/store.ts');
const { ModelCache } = await import('../src/model.ts');
const { cryptoInventory, cryptoAssetDetail } = await import('../src/crypto-view.ts');

const ORG = 'crypto-view-test';
let db: Awaited<ReturnType<typeof openDb>>;
let cache: InstanceType<typeof ModelCache>;

const HS256 = 'auth-svc|algorithm|HS256|tokens.ts:9';
const SECRET = 'auth-svc|material|jwt-secret|.env:4';
const MD5 = 'orders-svc|algorithm|MD5|Etag.java:17';

before(async () => {
  db = await openDb();
  const store = new Store(db);
  cache = new ModelCache(store);
  const b = JSON.parse(readFileSync(path.join(here, 'fixtures/crypto-bundle.json'), 'utf8'));
  // Cite the JWT secret in the same file as the HS256 use, as a literal key next to its use would be.
  const secret = b.crypto_assets.find((a: any) => a.key === SECRET);
  secret.citations = [...(secret.citations ?? []), { file_path: 'auth/src/tokens.ts', line_start: 4, line_end: 4 }];
  const r = await store.ingest(ORG, b);
  assert.equal(r.errors, undefined);
});
after(async () => {
  await db.close();
  rmSync(dataDir, { recursive: true, force: true });
});

test('inventory has one row per asset with key source, binding and open findings', async () => {
  const m = await cache.get(ORG);
  const rows = cryptoInventory(m);
  assert.equal(rows.length, m.crypto.size);
  const hs = rows.find((r) => r.key === HS256)!;
  assert.equal(hs.bound_kind, 'endpoint');
  assert.equal(hs.bound_label, 'POST /login');
  assert.equal(hs.key_source, 'Hard-coded in source');
  const md5 = rows.find((r) => r.key === MD5)!;
  assert.equal(md5.key_source, 'No key');
  // Rows with open findings come first, worst first.
  const firstClean = rows.findIndex((r) => !r.findings);
  assert.ok(rows.slice(firstClean).every((r) => !r.findings));
  assert.ok(rows.filter((r) => r.findings).every((r) => r.worst));
});

test('detail: key fetched from material in the same file, bound endpoint, related assets, findings', async () => {
  const m = await cache.get(ORG);
  const d = cryptoAssetDetail(m, HS256)!;
  assert.equal(d.key_source.stored_in, 'literal');
  assert.equal(d.key_source.from, SECRET);
  assert.equal(d.protects?.kind, 'endpoint');
  assert.equal(d.protects?.label, 'POST /login');
  assert.deepEqual(d.related.map((x) => x.key), [SECRET]);
  assert.equal(d.purpose.value, d.asset.purpose ?? 'Unknown');
  for (const f of d.findings) assert.ok(f.ref.startsWith('SV-'));
});

test('detail: material carries its own store; hashes have no key; unknown key is not "no key"', async () => {
  const m = await cache.get(ORG);
  assert.equal(cryptoAssetDetail(m, SECRET)!.key_source.label, 'Hard-coded in source');
  assert.equal(cryptoAssetDetail(m, MD5)!.key_source.label, 'No key');
  const rsa = cryptoAssetDetail(m, 'auth-svc|algorithm|RSA-1024|keys.ts:3')!;
  assert.equal(rsa.key_source.label, 'Unknown');
  assert.equal(rsa.protects, null);
});

test('unknown key returns null', async () => {
  assert.equal(cryptoAssetDetail(await cache.get(ORG), 'nope'), null);
});
