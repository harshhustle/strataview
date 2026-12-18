/**
 * C1: crypto_asset ingest (add, re-ingest, diff, lock, judged precedence, full-mode removal) and the CycloneDX 1.6
 * CBOM export, validated against the official schema in test/schema/ (see test/schema/README.md).
 */
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dataDir = mkdtempSync(path.join(tmpdir(), 'strataview-cbom-'));
process.env.STRATAVIEW_DATA_DIR = dataDir;
delete process.env.DATABASE_URL;

const { openDb } = await import('../src/db.ts');
const { Store } = await import('../src/store.ts');
const { ModelCache } = await import('../src/model.ts');
const { toCycloneDx } = await import('../src/cbom.ts');

const ORG = 'cbom-test';
const fixture = () => JSON.parse(readFileSync(path.join(here, 'fixtures/crypto-bundle.json'), 'utf8'));
let db: Awaited<ReturnType<typeof openDb>>;
let store: InstanceType<typeof Store>;
let cache: InstanceType<typeof ModelCache>;

before(async () => {
  db = await openDb();
  store = new Store(db);
  cache = new ModelCache(store);
});
after(async () => {
  await db.close();
  rmSync(dataDir, { recursive: true, force: true });
});

const AES = 'orders-svc|algorithm|AES-128-ECB|OrderCrypto.java:42';
const MD5 = 'orders-svc|algorithm|MD5|Etag.java:17';

test('ingests crypto assets', async () => {
  const r = await store.ingest(ORG, fixture());
  assert.equal(r.errors, undefined);
  assert.equal(r.counts.crypto_asset.added, 7);
  const m = await cache.get(ORG);
  assert.equal(m.crypto.size, 7);
  assert.equal(m.services.get('auth-svc')!.crypto_keys.length, 5);
});

test('re-ingest of the same bundle changes nothing', async () => {
  const r = await store.ingest(ORG, fixture());
  assert.deepEqual(r.counts.crypto_asset, { added: 0, changed: 0, unchanged: 7, removed: 0 });
});

test('a changed field shows in the diff', async () => {
  const b = fixture();
  b.crypto_assets[0].key_size = 256;
  const r = await store.ingest(ORG, b, { dryRun: true });
  assert.equal(r.counts.crypto_asset.changed, 1);
  assert.deepEqual(r.diff.find((d) => d.key === AES), { kind: 'crypto_asset', key: AES, change: 'changed', fields: ['key_size'] });
});

test('a locked field survives a re-scan', async () => {
  await store.patchEntity(ORG, 'crypto_asset', AES, [{ path: '/purpose', value: 'non_security' }]);
  const r = await store.ingest(ORG, fixture());
  assert.ok(r.locked_skipped.some((s) => s.key === AES && s.path === '/purpose'));
  assert.equal((await cache.get(ORG)).crypto.get(AES).purpose, 'non_security');
});

test('an agent-judged asset is only gap-filled by a parser re-scan', async () => {
  const judged = { ...fixture().crypto_assets[1], purpose: 'integrity', source: 'llm', notes: 'ETag only' };
  await store.ingest(ORG, { source: { connector: 'mcp_agent' }, mode: 'partial', crypto_assets: [judged] });
  const b = fixture();
  b.crypto_assets[1].purpose = 'Unknown';
  b.crypto_assets[1].oid = '1.2.840.113549.2.5';
  await store.ingest(ORG, b);
  const a = (await cache.get(ORG)).crypto.get(MD5);
  assert.equal(a.purpose, 'integrity');
  assert.equal(a.source, 'llm');
  assert.equal(a.oid, '1.2.840.113549.2.5'); // gap filled
});

test('full mode removes a parser asset the scan no longer finds, but keeps a judged one', async () => {
  const b = fixture();
  b.crypto_assets = b.crypto_assets.filter((a: any) => a.key !== MD5 && a.key !== AES);
  const r = await store.ingest(ORG, b);
  assert.equal(r.counts.crypto_asset.removed, 1);
  const m = await cache.get(ORG);
  assert.equal(m.crypto.has(AES), false);
  assert.equal(m.crypto.has(MD5), true, 'MD5 was judged by the agent: not the parser\'s to remove');
  await store.ingest(ORG, fixture()); // restore for the export tests
});

test('rejects an asset without required fields', async () => {
  const r = await store.ingest(ORG, { source: { connector: 'rest_api' }, crypto_assets: [{ key: 'x' }] });
  assert.ok(r.errors?.length);
});

test('exports a CycloneDX 1.6 CBOM', async () => {
  const bom: any = toCycloneDx(await cache.get(ORG));
  assert.equal(bom.specVersion, '1.6');
  const assets = bom.components.filter((c: any) => c.type === 'cryptographic-asset');
  assert.equal(assets.length, 7);
  const aes = assets.find((c: any) => c['bom-ref'] === `crypto:${AES}`);
  assert.equal(aes.name, 'AES-128-ECB');
  assert.deepEqual(aes.cryptoProperties.algorithmProperties, {
    primitive: 'block-cipher', parameterSetIdentifier: '128', mode: 'ecb', padding: 'pkcs5', cryptoFunctions: ['encrypt', 'decrypt'],
  });
  assert.deepEqual(aes.evidence.occurrences, [{ location: 'orders/src/main/java/OrderCrypto.java', line: 42 }]);
  assert.ok(!JSON.stringify(bom).includes('Cipher.getInstance'), 'snippets are not exported');
  const rsa = assets.find((c: any) => c.name === 'RSA-1024');
  assert.equal(rsa.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel, 0);
  assert.equal(rsa.cryptoProperties.algorithmProperties.padding, 'other');
  assert.ok(rsa.properties.some((p: any) => p.name === 'strataview:padding' && p.value === 'PSS'));
  const hs = assets.find((c: any) => c['bom-ref'].includes('HS256'));
  assert.ok(hs.properties.some((p: any) => p.name === 'strataview:bound_to' && p.value === 'endpoint:auth-svc|POST|/login'));
  const tls = assets.find((c: any) => c.cryptoProperties.assetType === 'protocol');
  assert.deepEqual(tls.cryptoProperties.protocolProperties, { type: 'tls', version: '1.0', cipherSuites: [{ name: 'TLS_RSA_WITH_AES_128_CBC_SHA' }] });
  const lib = bom.dependencies.find((d: any) => d.ref === 'library:jsonwebtoken');
  assert.deepEqual(lib.provides, [hs['bom-ref']]);
  const refs = new Set(bom.components.map((c: any) => c['bom-ref']));
  for (const d of bom.dependencies) for (const r of [d.ref, ...(d.dependsOn ?? []), ...(d.provides ?? [])]) assert.ok(refs.has(r), `dangling ref ${r}`);

  const one: any = toCycloneDx(await cache.get(ORG), { service: 'orders-svc' });
  assert.equal(one.components.filter((c: any) => c.type === 'cryptographic-asset').length, 2);
});

test('the export is valid against the official CycloneDX 1.6 schema', async (t) => {
  const dir = path.join(here, 'schema');
  const files = ['bom-1.6.schema.json', 'spdx.schema.json', 'jsf-0.82.schema.json'];
  if (!files.every((f) => existsSync(path.join(dir, f)))) return t.skip('CycloneDX schemas not in test/schema (see README there)');
  const { default: Ajv } = await import('ajv' as any); // the 1.6 schemas are draft-07
  const { default: addFormats } = await import('ajv-formats' as any);
  const ajv = new Ajv({ strict: false, allErrors: true, validateFormats: true });
  addFormats(ajv);
  for (const f of ['iri-reference', 'idn-email']) ajv.addFormat(f, true); // not in ajv-formats; we never emit them
  const load = (f: string) => JSON.parse(readFileSync(path.join(dir, f), 'utf8'));
  ajv.addSchema(load('spdx.schema.json')); // registered under their $id, which bom-1.6 refers to
  ajv.addSchema(load('jsf-0.82.schema.json'));
  const validate = ajv.compile(load('bom-1.6.schema.json'));
  for (const bom of [toCycloneDx(await cache.get(ORG)), toCycloneDx(await cache.get(ORG), { service: 'auth-svc' })]) {
    const ok = validate(bom);
    assert.ok(ok, JSON.stringify(validate.errors?.slice(0, 5), null, 1));
  }
});
