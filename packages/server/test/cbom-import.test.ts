/**
 * C2: CBOM import. Real CBOMkit output (Keycloak, Kafka; see fixtures/cbom/README.md) is imported into services
 * of a scanned repo, re-imported (replacing the earlier import), and round-tripped through the 1.6 export.
 */
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dataDir = mkdtempSync(path.join(tmpdir(), 'strataview-cbom-import-'));
process.env.STRATAVIEW_DATA_DIR = dataDir;
delete process.env.DATABASE_URL;

const { openDb } = await import('../src/db.ts');
const { Store } = await import('../src/store.ts');
const { ModelCache } = await import('../src/model.ts');
const { toCycloneDx } = await import('../src/cbom.ts');
const { cbomToBundle } = await import('../src/cbom-import.ts');

const ORG = 'import-test';
const cbom = (name: string) => JSON.parse(readFileSync(path.join(here, 'fixtures/cbom', `${name}-cbom.json`), 'utf8'));
let db: Awaited<ReturnType<typeof openDb>>;
let store: InstanceType<typeof Store>;
let cache: InstanceType<typeof ModelCache>;

const KC_EP_FILE = 'services/src/main/java/org/keycloak/keys/GeneratedEcdsaKeyProvider.java';
// Keycloak's modules as services. saml-core is left out to exercise unmatched occurrences.
const kcModules = ['core', 'services', 'crypto/default', 'crypto/elytron', 'crypto/fips1402', 'saml-core-api', 'server-spi', 'server-spi-private', 'federation', 'quarkus', 'operator', 'adapters'];
const scanBundle = () => ({
  source: { connector: 'ci_cli', repo: 'keycloak' },
  mode: 'partial',
  services: [
    ...kcModules.map((d) => ({ name: `kc-${d.replace(/\//g, '-')}`, repo: 'keycloak', repo_path: d })),
    { name: 'kafka-clients', repo: 'kafka', repo_path: 'clients' },
    { name: 'kafka-metadata', repo: 'kafka', repo_path: 'metadata' },
  ],
  endpoints: [
    {
      key: 'kc-services|GET|/keys', service: 'kc-services', protocol: 'REST', method: 'GET', path: '/keys',
      handler: { file: KC_EP_FILE, symbol: 'GeneratedEcdsaKeyProvider.create', line_start: 50, line_end: 70 },
    },
  ],
});

before(async () => {
  db = await openDb();
  store = new Store(db);
  cache = new ModelCache(store);
  const r = await store.ingest(ORG, scanBundle());
  assert.equal(r.errors, undefined, JSON.stringify(r.errors));
});
after(async () => {
  await db.close();
  rmSync(dataDir, { recursive: true, force: true });
});

let kcAssets = 0;
test('Keycloak CBOM maps occurrences to module services, skips tests, binds and names key material', async () => {
  const { bundle, stats } = cbomToBundle(cbom('keycloak'), await cache.get(ORG), { repo: 'keycloak' });
  assert.equal(stats.tool, 'cbomkit');
  assert.ok(stats.skipped_test_occurrences >= 17, `test occurrences skipped: ${stats.skipped_test_occurrences}`);
  assert.ok(stats.unmatched.some((u) => u.location.startsWith('saml-core/')), 'saml-core is not a service: reported unmatched');
  assert.ok(stats.unmatched.every((u) => u.location.startsWith('saml-core/')), JSON.stringify(stats.unmatched));
  const assets = bundle.crypto_assets;
  assert.ok(assets.every((a: any) => !/testsuite|\/test\//.test(a.key)));
  assert.ok(assets.every((a: any) => !/@[0-9a-f-]{8,}/.test(a.name)), 'uuid suffixes stripped from names');
  const ec = assets.find((a: any) => a.key === `kc-services|algorithm|EC|${KC_EP_FILE}`);
  assert.ok(ec, 'EC in GeneratedEcdsaKeyProvider');
  assert.equal(ec.quantum_safe, false);
  assert.equal(ec.library, 'java.security');
  assert.deepEqual(ec.bound_to, { kind: 'endpoint', key: 'kc-services|GET|/keys' });
  assert.equal(ec.citations[0].line_start, 59);
  const material = assets.filter((a: any) => a.asset_type === 'related-crypto-material');
  assert.ok(material.length > 0 && material.some((a: any) => / \(\w+\)$/.test(a.name)), 'key material named after its algorithm');
  const r = await store.ingest(ORG, bundle);
  assert.equal(r.errors, undefined, JSON.stringify(r.errors));
  kcAssets = assets.length;
  assert.equal(r.counts.crypto_asset.added, kcAssets);
});

test('re-import of the same CBOM changes nothing; a smaller one removes what is gone', async () => {
  const again = cbomToBundle(cbom('keycloak'), await cache.get(ORG), { repo: 'keycloak' }).bundle;
  const r = await store.ingest(ORG, again);
  assert.deepEqual(r.counts.crypto_asset, { added: 0, changed: 0, unchanged: kcAssets, removed: 0 });
  const doc = cbom('keycloak');
  for (const c of doc.components) if (c.evidence?.occurrences) c.evidence.occurrences = c.evidence.occurrences.filter((o: any) => !o.location.startsWith('crypto/elytron/'));
  const smaller = cbomToBundle(doc, await cache.get(ORG), { repo: 'keycloak' }).bundle;
  const r2 = await store.ingest(ORG, smaller, { dryRun: true });
  assert.ok(r2.counts.crypto_asset.removed > 0);
  assert.ok(r2.diff.filter((d) => d.change === 'removed').every((d) => d.key.startsWith('kc-crypto-elytron|')));
});

test('an import does not touch another repo or a judged asset', async () => {
  const k = cbomToBundle(cbom('kafka'), await cache.get(ORG), { repo: 'kafka' });
  assert.equal(k.stats.unmatched.length, 0);
  assert.deepEqual([...new Set(k.bundle.crypto_assets.map((a: any) => a.service))].sort(), ['kafka-clients', 'kafka-metadata']);
  const r = await store.ingest(ORG, k.bundle);
  assert.equal(r.counts.crypto_asset.removed, 0, 'kafka import leaves keycloak assets alone');
  // An agent fills purpose on one imported asset; the next import keeps it.
  const m = await cache.get(ORG);
  const one = [...m.crypto.values()].find((a: any) => a.service === 'kafka-clients');
  assert.ok(one);
  await store.ingest(ORG, { source: { connector: 'mcp_agent' }, mode: 'partial', crypto_assets: [{ key: one.key, service: one.service, asset_type: one.asset_type, purpose: 'integrity', source: 'llm' }] });
  const r2 = await store.ingest(ORG, cbomToBundle(cbom('kafka'), await cache.get(ORG), { repo: 'kafka' }).bundle);
  assert.equal(r2.counts.crypto_asset.removed, 0);
  assert.equal((await cache.get(ORG)).crypto.get(one.key).purpose, 'integrity');
});

test('round trip: export then import keeps every asset and occurrence', async () => {
  const m = await cache.get(ORG);
  const exported = toCycloneDx(m, {});
  const exportedAssets = exported.components.filter((c: any) => c.type === 'cryptographic-asset');
  assert.equal(exportedAssets.length, m.crypto.size);
  const occ = (list: any[]) => list.reduce((n, c) => n + (c.evidence?.occurrences?.length ?? 0), 0);
  for (const repo of ['keycloak', 'kafka']) {
    const mine = [...m.crypto.values()].filter((a: any) => m.services.get(a.service)?.data.repo === repo);
    // Into the same services with no inventory yet, as a fresh org would be.
    const back = cbomToBundle(exported, { ...m, crypto: new Map() } as any, { repo, tool: 'roundtrip' });
    assert.equal(back.bundle.crypto_assets.length, mine.length, `${repo}: assets`);
    const citedHere = mine.reduce((n: number, a: any) => n + (a.citations?.length ?? 0), 0);
    assert.equal(occ(back.bundle.crypto_assets.map((a: any) => ({ evidence: { occurrences: a.citations } }))), citedHere, `${repo}: occurrences`);
    for (const a of back.bundle.crypto_assets) {
      const orig = mine.find((o: any) => o.service === a.service && o.citations?.[0]?.file_path === a.citations[0]?.file_path && o.asset_type === a.asset_type);
      assert.ok(orig, `${repo}: ${a.key} has a source asset`);
    }
  }
  assert.ok(occ(exportedAssets) > 0);
});

test('importing over assets another source already has only fills gaps', async () => {
  const m = await cache.get(ORG);
  const exported = toCycloneDx(m, {});
  const { bundle, stats } = cbomToBundle(exported, m, { repo: 'keycloak', tool: 'other-tool' });
  const mine = [...m.crypto.values()].filter((a: any) => m.services.get(a.service)?.data.repo === 'keycloak');
  assert.equal(stats.already_known, mine.length);
  for (const a of bundle.crypto_assets) {
    assert.equal(a.source, undefined, 'never takes the asset over');
    assert.equal(a.citations, undefined);
    const cur: any = m.crypto.get(a.key);
    for (const k of Object.keys(a)) if (!['key', 'service', 'asset_type', 'name'].includes(k) && typeof a[k] !== 'object') assert.ok(cur[k] == null || cur[k] === 'Unknown', `${a.key} ${k} was known`);
  }
  const r = await store.ingest(ORG, bundle);
  assert.equal(r.counts.crypto_asset.removed, 0);
  assert.equal(r.counts.crypto_asset.added, 0);
});

test('recognises cdxgen output by its metadata (real cdxgen 12.9.3 tools block)', async () => {
  const doc = {
    bomFormat: 'CycloneDX', specVersion: '1.6', version: 1,
    metadata: { tools: { components: [{ group: '@cyclonedx', name: 'cdxgen', version: '12.9.3', purl: 'pkg:npm/%40cyclonedx/cdxgen@12.9.3', type: 'application', 'bom-ref': 'pkg:npm/@cyclonedx/cdxgen@12.9.3' }] } },
    components: [{ type: 'library', name: 'express', version: '4.19.2' }],
  };
  const { bundle, stats } = cbomToBundle(doc, await cache.get(ORG), { repo: 'kafka' });
  assert.equal(stats.tool, 'cdxgen');
  assert.equal(bundle.crypto_assets.length, 0);
  assert.deepEqual(bundle.replace_import, { tool: 'cdxgen', repo: 'kafka' });
});
