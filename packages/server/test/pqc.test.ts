/**
 * CBOM C5: certificate dates from the scanner, R23 (long-lived data behind quantum-vulnerable encryption), R24
 * (certificate expiry), the migration order, and the crypto shown on endpoint, data store and map views.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { DEFAULT_TAXONOMY } from '@strataview/schema';
import { buildModel } from '../src/model.ts';
import { assess, usageOf } from '../src/pqc.ts';
import { cryptoReasons } from '../src/rules.ts';
import { pqcMigration, endpointCrypto, datastoreCrypto, serviceCrypto } from '../src/crypto-view.ts';
import { scanCrypto } from '../../cli/src/crypto.ts';
import { Ctx } from '../../cli/src/common.ts';

const NOW = new Date('2026-12-22T00:00:00Z');
const cite = [{ file_path: 'a.ts', line_start: 1 }];
const ep = (path: string, fields: any[], visibility?: string) => ({ key: `s|POST|${path}`, service: 's', method: 'POST', path, request_schema: fields, ...(visibility ? { visibility } : {}) });
const asset = (key: string, a: any) => ({ key, service: 's', asset_type: 'algorithm', citations: cite, ...a });
const on = (p: string) => ({ kind: 'endpoint', key: `s|POST|${p}` });

function model(taxonomy: any = DEFAULT_TAXONOMY) {
  const rows: any[] = [
    { kind: 'service', data: { name: 's', repo: 'r' }, key: 's' },
    ...[ep('/person', [{ name: 'email' }], 'Public_Internet'), ep('/login', [{ name: 'password' }]), ep('/ping', [{ name: 'count' }])].map((d) => ({ kind: 'endpoint', key: d.key, data: d })),
    { kind: 'outbound_call', key: 'call1', data: { key: 'call1', service: 's', source_endpoint: 's|POST|/person', protocol: 'REST', method: 'POST', path: '/x', request_fields: [{ name: 'phone' }], citations: cite } },
    { kind: 'datastore', key: 'db', data: { key: 'db', service: 's', engine: 'MySQL', containers: [{ name: 'people', kind: 'table', fields: [{ name: 'email' }] }], access: [{ endpoint: 's|POST|/person', container: 'people', operation: 'write' }, { endpoint: 's|POST|/login', container: 'people', operation: 'read' }] } },
    ...[
      asset('rsa-person', { algorithm: 'RSA', primitive: 'pke', key_size: 3072, crypto_functions: ['encrypt'], purpose: 'field_encryption', bound_to: on('/person') }),
      asset('ecdh-call', { algorithm: 'ECDH', primitive: 'key-agree', bound_to: { kind: 'outbound_call', key: 'call1' } }),
      asset('rsa-login', { algorithm: 'RSA', primitive: 'pke', key_size: 3072, bound_to: on('/login') }),
      asset('rsa-ping', { algorithm: 'RSA', primitive: 'pke', key_size: 3072, bound_to: on('/ping') }),
      asset('rsa-loose', { algorithm: 'RSA', primitive: 'pke', key_size: 3072 }),
      asset('rsa-keygen', { algorithm: 'RSA', key_size: 3072, crypto_functions: ['keygen'], bound_to: on('/person') }),
      asset('rsa-weak', { algorithm: 'RSA', primitive: 'pke', key_size: 1024, bound_to: on('/person') }),
      asset('es256', { algorithm: 'ECDSA', primitive: 'signature', curve: 'P-256', purpose: 'token_signing', bound_to: on('/person') }),
      asset('aes', { algorithm: 'AES', primitive: 'ae', key_size: 256, purpose: 'field_encryption', bound_to: on('/person') }),
      asset('md5', { algorithm: 'MD5', primitive: 'hash', purpose: 'non_security' }),
    ].map((d) => ({ kind: 'crypto_asset', key: d.key, data: d })),
  ].map((r) => ({ locked_fields: [], ...r }));
  return buildModel('t', 1, taxonomy, rows as any, new Map());
}

test('migration order: long-lived encrypted data first, signatures last, unlinked encryption asked about', () => {
  const m = model();
  const wave = (k: string) => assess(m, m.crypto.get(k), NOW)?.wave;
  assert.equal(wave('rsa-person'), 'first');
  assert.equal(wave('ecdh-call'), 'first');
  assert.equal(wave('rsa-login'), 'next', 'a password is rotated before 2030');
  assert.equal(wave('rsa-ping'), 'next', 'no sensitive field');
  assert.equal(wave('rsa-loose'), 'unknown');
  assert.equal(wave('rsa-keygen'), 'unknown', 'key generation alone does not say what the key is for');
  assert.equal(wave('es256'), 'later');
  assert.equal(wave('aes'), undefined);
  assert.equal(wave('md5'), undefined);

  const p = pqcMigration(m, NOW);
  assert.deepEqual(p.counts, { first: 3, next: 2, unknown: 2, later: 1, safe: 1, not_assessed: 1 });
  assert.deepEqual(p.rows.map((r) => r.wave), ['first', 'first', 'first', 'next', 'next', 'unknown', 'unknown', 'later']);
  assert.equal(p.rows[0].sensitive_until, 2036);
  assert.equal(p.timeline.disallowed_after, 2035);
});

test('an org can say how long its data stays sensitive', () => {
  const short = model({ ...DEFAULT_TAXONOMY, data_lifetime_years: { PII: 1 } });
  assert.equal(assess(short, short.crypto.get('rsa-person'), NOW)?.wave, 'next');
  assert.ok(!short.findings.some((f) => f.rule === 'R23'));
  const long = model({ ...DEFAULT_TAXONOMY, data_lifetime_years: { Secret: 20 } });
  assert.equal(assess(long, long.crypto.get('rsa-login'), NOW)?.wave, 'first');
});

test('R23 fires only on long-lived encrypted data, and not where R16 already says the key is too short', () => {
  const m = model();
  const hits = m.findings.filter((f) => f.rule === 'R23');
  assert.deepEqual(hits.map((f) => f.target_key).sort(), ['ecdh-call', 'rsa-person']);
  assert.ok(hits.every((f) => f.explanation.scenario && f.explanation.facts.some((x) => x.text.includes('2030'))));
  assert.match(hits.find((f) => f.target_key === 'rsa-person')!.description, /email \(PII\)/);
  assert.ok(m.findings.some((f) => f.rule === 'R16' && f.target_key === 'rsa-weak'));
});

test('usage: a certificate and a signature authenticate, RSA alone says nothing', () => {
  assert.equal(usageOf({ asset_type: 'certificate', algorithm: 'RSA' }), 'authentication');
  assert.equal(usageOf({ algorithm: 'RSA' }), 'unknown');
  assert.equal(usageOf({ algorithm: 'RSA', purpose: 'token_signing' }), 'authentication');
});

test('R24: expired, expiring within 30 days, fine, no date', () => {
  const r = (not_after: any) => cryptoReasons({ asset_type: 'certificate', certificate: { not_after } }, NOW).R24?.reasons[0];
  assert.match(r('2026-12-01T00:00:00Z')!, /expired on 2026-12-01/);
  assert.match(r('2027-01-10T00:00:00Z')!, /in 19 days/);
  assert.match(r('2026-12-22T09:00:00Z')!, /less than a day/);
  assert.equal(r('2027-06-01T00:00:00Z'), undefined);
  assert.equal(r(null), undefined);
  assert.equal(r('soon'), undefined);
});

test('crypto on the endpoint, data store and map views', () => {
  const m = model();
  const e = endpointCrypto(m, 's|POST|/person');
  assert.deepEqual(e.map((x) => x.key).sort(), ['aes', 'ecdh-call', 'es256', 'rsa-keygen', 'rsa-person', 'rsa-weak']);
  assert.match(e.find((x) => x.key === 'ecdh-call')!.via!, /POST \/x/);
  // Only crypto that protects data, and only from endpoints that write.
  const d = datastoreCrypto(m, 'db').map((x) => x.key).sort();
  assert.deepEqual(d, ['aes', 'rsa-person']);
  const s = serviceCrypto(m, 's');
  assert.equal(s.assets, 10);
  assert.equal(s.migrate_first, 3);
  assert.ok(s.findings >= 3 && s.worst);
});

// Self-signed test certificates (no private keys): RSA-2048 to 2027-01-05 and P-256 to 2036.
const { RSA_PEM, EC_PEM } = await import('./fixtures/certs.ts');

test('scanner reads certificate names, dates and keys from PEM and DER', async () => {
  const root = mkdtempSync(path.join(tmpdir(), 'sv-cert-'));
  try {
    mkdirSync(path.join(root, 'certs'));
    const w = (f: string, d: string | Buffer) => writeFileSync(path.join(root, 'certs', f), d);
    w('chain.pem', `# comment\n${RSA_PEM}${EC_PEM}${RSA_PEM}`);
    w('api.der', Buffer.from(EC_PEM.replace(/-----[^-]+-----|\s/g, ''), 'base64'));
    w('junk.cer', Buffer.from([1, 2, 3]));
    w('broken.pem', '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n');
    w('bundle.crt', RSA_PEM.repeat(11));
    const { crypto_assets: xs } = await scanCrypto(new Ctx(root, 'r', 'sha'), [{ name: 's', repo_path: '.' }], [], []);
    const by = (f: string) => xs.filter((a: any) => a.citations[0].file_path === `certs/${f}`);
    const chain = by('chain.pem');
    assert.deepEqual(chain.map((a: any) => a.name), ['rsa.example.test', 'ec.example.test', 'rsa.example.test (2)']);
    assert.equal(chain[0].citations[0].line_start, 2);
    assert.deepEqual([chain[0].algorithm, chain[0].key_size, chain[0].quantum_safe], ['RSA', 2048, false]);
    assert.deepEqual([chain[1].algorithm, chain[1].curve], ['EC', 'prime256v1']);
    assert.match(chain[0].certificate.not_after, /^20\d\d-\d\d-\d\dT[\d:]+Z$/);
    assert.match(chain[0].certificate.subject, /CN=rsa\.example\.test/);
    assert.equal(by('api.der')[0].name, 'ec.example.test');
    assert.equal(by('junk.cer').length, 0);
    assert.equal(by('broken.pem')[0].certificate.not_after, null);
    assert.equal(by('bundle.crt').length, 1);
    assert.match(by('bundle.crt')[0].notes, /11 certificates/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
