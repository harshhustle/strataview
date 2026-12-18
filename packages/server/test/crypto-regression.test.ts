/**
 * C3 regression set for the crypto detectors and rules R15-R21.
 *  - Hand-labeled Node and Java apps (fixtures/crypto-node, fixtures/crypto-java): a line ending in
 *    `expect: R15, R21` (or a line above with `expect-next: R19`) must produce those findings, cited at that line;
 *    any other crypto finding is a false positive and fails the test.
 *  - OWASP Benchmark v1.2 (CWE-327 weak crypto, CWE-328 weak hash, CWE-330 weak random), scored against its
 *    expectedresults CSV when a checkout is at samples/BenchmarkJava (GPL-2.0, so not vendored; see README).
 */
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, cpSync, existsSync, mkdirSync, writeFileSync, readdirSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { generateKeyPairSync } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const tmp = mkdtempSync(path.join(tmpdir(), 'strataview-crypto-'));
process.env.STRATAVIEW_DATA_DIR = path.join(tmp, 'data');
delete process.env.DATABASE_URL;

const { openDb } = await import('../src/db.ts');
const { Store } = await import('../src/store.ts');
const { ModelCache } = await import('../src/model.ts');
const { scan } = await import('../../cli/src/scan.ts');
const { scanCrypto } = await import('../../cli/src/crypto.ts');
const { Ctx } = await import('../../cli/src/common.ts');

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
  rmSync(tmp, { recursive: true, force: true });
});

const CRYPTO_RULES = new Set(['R15', 'R16', 'R17', 'R18', 'R19', 'R20', 'R21']);

/** Expected findings from `expect:` / `expect-next:` comments: "file:line:rule". */
function expectations(root: string, files: string[]) {
  const out = new Set<string>();
  for (const f of files) {
    const lines = readFileSync(path.join(root, f), 'utf8').split('\n');
    lines.forEach((l, i) => {
      const m = /expect(-next)?:\s*(R\d\d(?:\s*,\s*R\d\d)*)/.exec(l);
      if (!m) return;
      for (const r of m[2].split(/\s*,\s*/)) out.add(`${f}:${i + 1 + (m[1] ? 1 : 0)}:${r}`);
    });
  }
  return out;
}
const walkRel = (root: string, dir = ''): string[] =>
  readdirSync(path.join(root, dir)).flatMap((e) => (statSync(path.join(root, dir, e)).isDirectory() ? walkRel(root, path.join(dir, e)) : [path.join(dir, e).split(path.sep).join('/')]));

async function runFixture(name: string, org: string, extra?: (root: string) => string[]) {
  const root = path.join(tmp, name);
  cpSync(path.join(here, 'fixtures', name), root, { recursive: true });
  const extraExpect = extra?.(root) ?? [];
  const { bundle } = await scan(root, name);
  const r = await store.ingest(org, bundle);
  assert.equal(r.errors, undefined, JSON.stringify(r.errors));
  const m = await cache.get(org);
  const got = new Map<string, any>();
  for (const f of m.findings.filter((f: any) => CRYPTO_RULES.has(f.rule))) for (const c of f.citations) got.set(`${c.file_path}:${c.line_start}:${f.rule}`, f);
  const want = new Set([...expectations(root, walkRel(root).filter((f) => /\.(js|java|properties|py|go|cs)$/.test(f))), ...extraExpect]);
  const missed = [...want].filter((k) => !got.has(k));
  // A finding is a false positive when none of its citations is expected.
  const fps = m.findings.filter((f: any) => CRYPTO_RULES.has(f.rule) && !f.citations.some((c: any) => want.has(`${c.file_path}:${c.line_start}:${f.rule}`)));
  return { m, bundle, want, missed, fps };
}

test('Node regression set: every labeled case found, no false positives', async () => {
  const { want, missed, fps, m, bundle } = await runFixture('crypto-node', 'reg-node', (root) => {
    // A private key file, generated here so no key-shaped file is committed.
    mkdirSync(path.join(root, 'keys'));
    writeFileSync(path.join(root, 'keys', 'server.key'), generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' }));
    return ['keys/server.key:1:R21'];
  });
  assert.ok(want.size >= 14, `labeled cases: ${want.size}`);
  assert.deepEqual(missed, [], `missed: ${missed.join(', ')}`);
  assert.deepEqual(fps.map((f: any) => `${f.rule} ${f.target_key}`), []);
  // Binding: the literal JWT key in POST /login is tied to that endpoint.
  const lit = bundle.crypto_assets.find((a: any) => a.material?.stored_in === 'literal' && a.citations[0].file_path === 'src/server.js');
  assert.deepEqual(lit?.bound_to, { kind: 'endpoint', key: 'crypto-node-fixture|POST|/login' });
  // ETag MD5 is non-security, so no finding; it is still in the inventory.
  assert.ok([...m.crypto.values()].some((a: any) => a.algorithm === 'MD5' && a.purpose === 'non_security'));
  // Snippets never carry the literal secret.
  assert.ok(!JSON.stringify(bundle.crypto_assets).includes('super-secret-signing-key'));
  assert.ok(!JSON.stringify(bundle.crypto_assets).includes('0123456789abcdef'));
});

test('Java regression set: every labeled case found, no false positives', async () => {
  const { want, missed, fps, bundle } = await runFixture('crypto-java', 'reg-java');
  assert.ok(want.size >= 15, `labeled cases: ${want.size}`);
  assert.deepEqual(missed, [], `missed: ${missed.join(', ')}`);
  assert.deepEqual(fps.map((f: any) => `${f.rule} ${f.target_key}`), []);
  const otp = bundle.crypto_assets.find((a: any) => a.algorithm === 'java.util.Random');
  assert.deepEqual(otp?.bound_to, { kind: 'endpoint', key: 'shop|POST|/api/otp' });
  assert.ok(!JSON.stringify(bundle.crypto_assets).includes('change-me-please'));
});

for (const [name, lang, min, random, bound] of [
  ['crypto-python', 'python', 14, 'python.random', 'Python'],
  ['crypto-go', 'go', 13, 'math/rand', 'Go'],
  ['crypto-csharp', 'csharp', 12, 'System.Random', 'C#'],
] as const) {
  test(`${bound} regression set: every labeled case found, no false positives, fixes in ${lang}`, async () => {
    const { want, missed, fps, m, bundle } = await runFixture(name, `reg-${lang}`);
    assert.ok(want.size >= min, `labeled cases: ${want.size}`);
    assert.deepEqual(missed, [], `missed: ${missed.join(', ')}`);
    assert.deepEqual(fps.map((f: any) => `${f.rule} ${f.target_key}`), []);
    // A weak generator only counts when it makes a secret; the jitter / shuffle uses are not in the inventory.
    assert.equal(bundle.crypto_assets.filter((a: any) => a.algorithm === random).length, 1);
    // ETag hashes are non-security: in the inventory, no finding.
    assert.ok([...m.crypto.values()].some((a: any) => /^(MD5|SHA-1)$/.test(a.algorithm) && a.purpose === 'non_security'));
    for (const f of m.findings.filter((f: any) => CRYPTO_RULES.has(f.rule))) {
      assert.equal(f.explanation.fix.lang, lang, `${f.id} fix is in ${lang}`);
      assert.ok(f.explanation.fix.snippet, f.id);
    }
    const text = JSON.stringify(bundle.crypto_assets);
    for (const secret of ['0123456789abcdef', 'hard-coded-jwt-secret', 'hardcoded-jwt-secret', 'this-is-a-hardcoded-signing-key', 'webhook-signing-key', '8bytekey', 'django-insecure']) assert.ok(!text.includes(secret), `snippet leaks ${secret}`);
  });
}

test('every crypto finding explains itself with a fix', async () => {
  const m = await cache.get('reg-java');
  for (const f of m.findings.filter((f: any) => CRYPTO_RULES.has(f.rule))) {
    assert.equal(f.bucket, 'cryptography');
    assert.ok(f.explanation.facts.length >= 2, f.id);
    assert.ok(f.explanation.scenario, f.id);
    assert.ok(f.explanation.fix.snippet, `${f.id} has a Spring fix snippet`);
  }
});

const BENCH = path.resolve(here, '../../../samples/BenchmarkJava');
test('OWASP Benchmark v1.2: weak crypto, weak hash, weak random', { skip: !existsSync(path.join(BENCH, 'expectedresults-1.2.csv')) && 'no checkout at samples/BenchmarkJava' }, async () => {
  const root = path.join(BENCH, 'src/main');
  const r = await scanCrypto(new Ctx(root, 'benchmark', null), [{ name: 'benchmark', repo_path: '.' }], [], []);
  const res = await store.ingest('bench', { source: { connector: 'ci_cli', repo: 'benchmark' }, mode: 'partial', services: [{ name: 'benchmark', repo: 'benchmark', repo_path: '.', language: 'Java' }], crypto_assets: r.crypto_assets });
  assert.equal(res.errors, undefined, JSON.stringify(res.errors?.slice(0, 3)));
  const m = await cache.get('bench');
  const flagged = new Map<string, Set<string>>(); // test case -> rules
  for (const f of m.findings) for (const c of f.citations) {
    const t = /BenchmarkTest\d{5}/.exec(c.file_path)?.[0];
    if (t) (flagged.get(t) ?? flagged.set(t, new Set()).get(t)!).add(f.rule);
  }
  const ruleFor: Record<string, string> = { crypto: 'R15', hash: 'R15', weakrand: 'R20' };
  const rows = readFileSync(path.join(BENCH, 'expectedresults-1.2.csv'), 'utf8').split('\n').map((l) => l.split(',')).filter((r) => r[1] in ruleFor);
  const score: Record<string, { tp: number; fn: number; fp: number; tn: number }> = {};
  for (const [t, cat, real] of rows) {
    const s = (score[cat] ??= { tp: 0, fn: 0, fp: 0, tn: 0 });
    const hit = flagged.get(t)?.has(ruleFor[cat]) ?? false;
    if (real === 'true') hit ? s.tp++ : s.fn++;
    else hit ? s.fp++ : s.tn++;
  }
  console.log('OWASP Benchmark', JSON.stringify(score));
  for (const [cat, s] of Object.entries(score)) {
    assert.equal(s.fn, 0, `${cat}: missed ${s.fn}`);
    assert.equal(s.fp, 0, `${cat}: false positives ${s.fp}`);
  }
});

test('agent enrichment: gaps list, judged purpose clears the gap and survives a rescan', async () => {
  const { cryptoGaps } = await import('../src/cbom.ts');
  let m = await cache.get('reg-java');
  const gaps = cryptoGaps(m, 'shop');
  const cbc = gaps.find((g) => g.algorithm === 'AES' && g.key.includes('AES-CBC'));
  assert.ok(cbc, JSON.stringify(gaps.map((g) => g.key)));
  assert.ok(cbc.missing.includes('purpose') && cbc.missing.includes('key_size'));
  assert.ok(cbc.locations[0].startsWith('src/main/java/com/example/shop/CryptoService.java:'));
  // Assets judged non-security need no binding; human-locked assets are never listed.
  assert.ok(!gaps.some((g) => g.purpose === 'non_security' && g.missing.includes('bound_to')));

  const before = m.findings.find((f: any) => f.rule === 'R15' && f.target_key === cbc.key);
  const cite = { repo: 'crypto-java', file_path: 'src/main/java/com/example/shop/CryptoService.java', line_start: 36, line_end: 38, snippet: 'cipher.init(Cipher.ENCRYPT_MODE, key, iv); // stores card number' };
  const r = await store.ingest('reg-java', { source: { connector: 'mcp_agent' }, mode: 'partial', crypto_assets: [{ key: cbc.key, service: 'shop', asset_type: 'algorithm', purpose: 'field_encryption', key_size: 128, source: 'llm', citations: [cite] }] });
  assert.equal(r.errors, undefined, JSON.stringify(r.errors));
  m = await cache.get('reg-java');
  const after = cryptoGaps(m, 'shop').find((g) => g.key === cbc.key);
  assert.ok(!after || (!after.missing.includes('purpose') && !after.missing.includes('key_size')));
  assert.equal(m.crypto.get(cbc.key)!.purpose, 'field_encryption');
  assert.ok(before && m.findings.some((f: any) => f.rule === 'R15' && f.target_key === cbc.key), 'static IV is still a finding');

  // A rescan of the same code fills nothing over the judged purpose.
  const { bundle } = await scan(path.join(tmp, 'crypto-java'), 'crypto-java');
  await store.ingest('reg-java', bundle);
  m = await cache.get('reg-java');
  assert.equal(m.crypto.get(cbc.key)!.purpose, 'field_encryption');
  assert.equal(m.crypto.get(cbc.key)!.source, 'llm');
});
