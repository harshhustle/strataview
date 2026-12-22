/**
 * Read views of the crypto inventory for the web UI: one row per asset for the Cryptography page, and one asset in
 * detail with where its key comes from, what it protects (the bound endpoint, call or data store and the data
 * they carry), related assets and its findings. Derived from the model only; nothing here is stored.
 */
import type { Model } from './model.ts';
import { assetName } from './cbom.ts';
import { PQC_TIMELINE, assess, effectiveQuantumSafe, endpointOf, lifetimesOf, type Wave } from './pqc.ts';
import { protectsData } from './categories.ts';
import { isRead } from './tables.ts';

const SEV_RANK: Record<string, number> = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 };
const known = (v: unknown) => v != null && v !== '' && v !== 'Unknown';

/** Where key material lives, in words. */
export const STORED_IN: Record<string, string> = {
  literal: 'Hard-coded in source',
  repository_file: 'Key file committed to the repository',
  env: 'Environment variable',
  config: 'Configuration file',
  vault: 'Secrets vault',
  keystore: 'Keystore',
  kms: 'Key management service (KMS)',
  jwks: 'JWKS endpoint',
};
/** Stores that keep the key out of the code and the repository. */
const MANAGED = new Set(['env', 'vault', 'keystore', 'kms', 'jwks']);

/** What a purpose means, in a sentence. */
export const PURPOSE: Record<string, { label: string; text: string }> = {
  password_hash: { label: 'Password hashing', text: 'Hashes user passwords before they are stored, so a leaked table does not reveal them.' },
  token_signing: { label: 'Token signing', text: 'Signs the authentication tokens this service issues. Whoever holds the key can mint tokens every verifying service will accept.' },
  token_verification: { label: 'Token verification', text: 'Checks the signature of tokens presented to this service before trusting the caller.' },
  transport: { label: 'Transport security', text: 'Protects traffic in transit (TLS): confidentiality and the identity of the other side.' },
  field_encryption: { label: 'Data encryption', text: 'Encrypts data before it is stored or sent.' },
  integrity: { label: 'Integrity', text: 'Detects tampering with data (checksums, MACs or signatures).' },
  secret_generation: { label: 'Secret generation', text: 'Generates secrets, keys, tokens or nonces. Their strength depends on the random source.' },
  id_generation: { label: 'ID generation', text: 'Generates identifiers. Not a security use unless the IDs are guessable and act as secrets.' },
  non_security: { label: 'Not security', text: 'Used for something other than security, such as cache keys or ETags.' },
};

/** Primitives that use no secret key: nothing to fetch. */
const KEYLESS = new Set(['hash', 'xof', 'drbg']);

type KeySource = { stored_in: string; label: string; managed: boolean; from: string | null; note?: string } | null;

const files = (a: any) => new Set<string>((a.citations ?? []).map((c: any) => c.file_path).filter(Boolean));

/** The asset's own material, its JWT key, or key material cited in the same file of the same service. */
function keySource(m: Model, a: any): KeySource {
  const mk = (stored: string, from: string | null, note?: string): KeySource =>
    ({ stored_in: stored, label: STORED_IN[stored] ?? stored, managed: MANAGED.has(stored), from, ...(note ? { note } : {}) });
  if (known(a.material?.stored_in)) return mk(a.material.stored_in, null);
  if (known(a.jwt?.key_stored_in)) return mk(a.jwt.key_stored_in, null);
  if (a.asset_type === 'algorithm' && (KEYLESS.has(String(a.primitive)) || a.purpose === 'password_hash')) return null;
  const mine = files(a);
  for (const k of m.services.get(a.service)?.crypto_keys ?? []) {
    if (k === a.key) continue;
    const o = m.crypto.get(k);
    if (o?.asset_type !== 'related-crypto-material' || !known(o.material?.stored_in)) continue;
    if ([...files(o)].some((f) => mine.has(f))) return mk(o.material.stored_in, o.key, 'Key material cited in the same file');
  }
  return { stored_in: 'Unknown', label: 'Unknown', managed: false, from: null };
}

const needsKey = (a: any) => !(a.asset_type === 'algorithm' && (KEYLESS.has(String(a.primitive)) || a.purpose === 'password_hash'));

function bindingLabel(m: Model, b: { kind: string; key: string } | null | undefined): string | null {
  if (!b?.key) return null;
  if (b.kind === 'endpoint') { const e = m.endpoints.get(b.key); return e ? `${e.data.method} ${e.data.path}` : b.key; }
  if (b.kind === 'outbound_call') {
    const c = m.calls.get(b.key);
    const edge = m.edges.find((x) => x.call_key === b.key);
    const to = edge?.to_service ?? edge?.target_host ?? edge?.external_name ?? c?.host?.value ?? null;
    return c ? `${c.method ?? c.protocol} ${c.path ?? c.topic ?? c.url_template ?? ''}${to ? ` → ${to}` : ''}`.trim() : b.key;
  }
  if (b.kind === 'datastore') { const d = m.datastores.get(b.key); return d ? `${d.engine} · ${d.instance_name ?? 'default'}` : b.key; }
  return b.key;
}

function findingsOf(m: Model, key: string) {
  return m.findings.filter((f) => f.target_type === 'crypto_asset' && f.target_key === key);
}

/** One asset as a table row. */
function row(m: Model, a: any) {
    const fs = findingsOf(m, a.key);
    const open = fs.filter((f) => f.status === 'Open');
    const ks = keySource(m, a);
    const c0 = a.citations?.[0];
    return {
      key: a.key, service: a.service, name: assetName(a), asset_type: a.asset_type, primitive: a.primitive ?? null, algorithm: a.algorithm ?? null,
      key_size: a.key_size ?? null, mode: a.mode ?? null, curve: a.curve ?? null, library: a.library ?? null,
      purpose: a.purpose ?? 'Unknown', quantum_safe: effectiveQuantumSafe(a), source: a.source ?? 'parser',
      key_source: ks ? ks.label : needsKey(a) ? 'Unknown' : 'No key', key_managed: ks?.managed ?? null,
      bound_kind: a.bound_to?.kind ?? null, bound_label: bindingLabel(m, a.bound_to),
      location: c0 ? `${c0.file_path}:${c0.line_start}` : null,
      findings: open.length, worst: open.map((f) => f.severity).sort((x, y) => SEV_RANK[x] - SEV_RANK[y])[0] ?? null,
    };
}
type Row = ReturnType<typeof row>;
const worstFirst = (x: Row, y: Row) => (SEV_RANK[x.worst ?? ''] ?? 9) - (SEV_RANK[y.worst ?? ''] ?? 9) || x.service.localeCompare(y.service) || x.name.localeCompare(y.name);

/** One row per asset for the Cryptography page. */
export function cryptoInventory(m: Model) {
  return [...m.crypto.values()].map((a) => row(m, a)).sort(worstFirst);
}

/** Crypto used while handling an endpoint: bound to it, or to a call it makes. */
export function endpointCrypto(m: Model, key: string) {
  return [...m.crypto.values()].filter((a) => endpointOf(m, a)?.key === key)
    .map((a) => ({ ...row(m, a), via: a.bound_to.kind === 'outbound_call' ? bindingLabel(m, a.bound_to) : null })).sort(worstFirst);
}

/**
 * Crypto around a data store: bound to it, or encrypting or hashing data in an endpoint that writes to it (`via`).
 * The second kind is inferred: the scanner does not prove the encrypted value is what gets stored.
 */
export function datastoreCrypto(m: Model, key: string) {
  const d = m.datastores.get(key);
  const writers = new Set<string>((d?.access ?? []).filter((x: any) => !isRead(x.operation)).map((x: any) => x.endpoint));
  const out: (Row & { via: string | null })[] = [];
  for (const a of m.crypto.values()) {
    if (a.bound_to?.kind === 'datastore' && a.bound_to.key === key) { out.push({ ...row(m, a), via: null }); continue; }
    const ep = protectsData(a) ? endpointOf(m, a) : null;
    if (ep && writers.has(ep.key)) out.push({ ...row(m, a), via: `${ep.data.method} ${ep.data.path}` });
  }
  return out.sort(worstFirst);
}

/** Per service, for the map: how many assets, the worst open crypto finding, and how many to migrate first. */
export function serviceCrypto(m: Model, name: string) {
  const assets = (m.services.get(name)?.crypto_keys ?? []).map((k) => m.crypto.get(k)).filter(Boolean);
  const open = m.findings.filter((f) => f.service === name && f.bucket === 'cryptography' && f.status === 'Open');
  return {
    assets: assets.length, findings: open.length,
    worst: open.map((f) => f.severity).sort((x, y) => SEV_RANK[x] - SEV_RANK[y])[0] ?? null,
    critical: open.filter((f) => f.severity === 'Critical').length, high: open.filter((f) => f.severity === 'High').length,
    migrate_first: assets.filter((a) => assess(m, a)?.wave === 'first').length,
  };
}

const WAVES: Wave[] = ['first', 'next', 'unknown', 'later'];
const TAG_RANK: Record<string, number> = { Secret: 0, PCI: 1, PII: 2 };
/** Every quantum-vulnerable asset, in the order to migrate, with the reason for its place. */
export function pqcMigration(m: Model, now = new Date()) {
  const rows = [...m.crypto.values()].flatMap((a) => {
    const q = assess(m, a, now);
    if (!q) return [];
    const ep = endpointOf(m, a);
    return [{
      ...row(m, a), usage: q.usage, wave: q.wave, reason: q.reason, replacement: q.replacement, sensitive_until: q.sensitive_until,
      data: q.data?.slice(0, 12) ?? null, data_total: q.data?.length ?? 0,
      public: ['Public_Internet', 'Partner_External'].includes(ep?.visibility ?? ''),
    }];
  });
  const tag = (r: (typeof rows)[number]) => Math.min(9, ...(r.data ?? []).map((d) => TAG_RANK[d.tag] ?? 3));
  rows.sort((x, y) => WAVES.indexOf(x.wave) - WAVES.indexOf(y.wave) || (y.sensitive_until ?? 0) - (x.sensitive_until ?? 0) || Number(y.public) - Number(x.public) || tag(x) - tag(y) || x.service.localeCompare(y.service) || x.name.localeCompare(y.name));
  const all = [...m.crypto.values()].map(effectiveQuantumSafe);
  return {
    timeline: PQC_TIMELINE, lifetimes: lifetimesOf(m), rows,
    counts: { ...Object.fromEntries(WAVES.map((w) => [w, rows.filter((r) => r.wave === w).length])) as Record<Wave, number>, safe: all.filter((x) => x === true).length, not_assessed: all.filter((x) => x === 'Unknown').length },
  };
}

/** Fields of a schema tree, flattened, with their sensitivity. */
function sensitive(fields: any[] | undefined, out: { name: string; sensitivity: string }[] = [], prefix = '') {
  for (const f of fields ?? []) {
    const name = prefix ? `${prefix}.${f.name}` : f.name;
    if (f.sensitivity && !['Public', 'Internal'].includes(f.sensitivity)) out.push({ name, sensitivity: f.sensitivity });
    if (f.children) sensitive(f.children, out, name);
  }
  return out;
}

/** The endpoint, call or data store the asset is bound to, with the data that passes through it. */
function protects(m: Model, a: any) {
  const b = a.bound_to;
  if (!b?.key) return null;
  if (b.kind === 'endpoint') {
    const e = m.endpoints.get(b.key);
    if (!e) return { kind: b.kind, key: b.key, label: b.key, missing: true };
    const access = [...m.datastores.values()].flatMap((d) => (d.access ?? []).filter((x: any) => x.endpoint === e.key).map((x: any) => {
      const ct = (d.containers ?? []).find((c: any) => c.name === x.container);
      return { datastore: d.key, engine: d.engine, container: x.container, operation: x.operation, fields: ct?.fields ?? [] };
    }));
    return {
      kind: b.kind, key: b.key, label: `${e.data.method} ${e.data.path}`, visibility: e.visibility, exposure: e.exposure,
      request: e.data.request_schema ?? [], response: e.data.response_schema ?? [], access,
      sensitive: [...sensitive(e.data.request_schema).map((x) => ({ ...x, where: 'request' })), ...sensitive(e.data.response_schema).map((x) => ({ ...x, where: 'response' }))],
    };
  }
  if (b.kind === 'outbound_call') {
    const c = m.calls.get(b.key);
    if (!c) return { kind: b.kind, key: b.key, label: b.key, missing: true };
    const edge = m.edges.find((x) => x.call_key === b.key);
    return {
      kind: b.kind, key: b.key, label: bindingLabel(m, b), protocol: c.protocol, to_service: edge?.to_service ?? null, to_endpoint: edge?.to_endpoint ?? null,
      from_endpoint: c.source_endpoint ?? null, tls: c.tls ?? null, request: c.request_fields ?? [], response: c.response_fields ?? [],
      sensitive: [...sensitive(c.request_fields).map((x) => ({ ...x, where: 'request' })), ...sensitive(c.response_fields).map((x) => ({ ...x, where: 'response' }))],
    };
  }
  if (b.kind === 'datastore') {
    const d = m.datastores.get(b.key);
    if (!d) return { kind: b.kind, key: b.key, label: b.key, missing: true };
    return {
      kind: b.kind, key: b.key, label: bindingLabel(m, b), engine: d.engine, containers: (d.containers ?? []).map((c: any) => ({ name: c.name, kind: c.kind, fields: c.fields ?? [] })),
      sensitive: (d.containers ?? []).flatMap((c: any) => sensitive(c.fields).map((x) => ({ ...x, where: c.name }))),
    };
  }
  return { kind: b.kind, key: b.key, label: b.key };
}

/** Stored fields of the asset's service marked encrypted, with the algorithm named where the model knows it. */
function encryptedFields(m: Model, a: any) {
  const alg = String(a.algorithm ?? '').toUpperCase();
  const out: any[] = [];
  for (const dk of m.services.get(a.service)?.datastore_keys ?? []) {
    const d = m.datastores.get(dk);
    for (const c of d?.containers ?? [])
      for (const f of c.fields ?? []) {
        const enc = f.encryption;
        if (!enc?.is_encrypted) continue;
        const matches = !enc.algorithm || !alg || String(enc.algorithm).toUpperCase().includes(alg) || alg.includes(String(enc.algorithm).toUpperCase());
        if (!matches && a.purpose !== 'field_encryption') continue;
        out.push({ datastore: dk, engine: d.engine, container: c.name, field: f.name, sensitivity: f.sensitivity ?? null, algorithm: enc.algorithm ?? null, key_source: enc.key_source ?? null });
      }
  }
  return out;
}

/** Everything about one asset, for its page. */
export function cryptoAssetDetail(m: Model, key: string) {
  const a = m.crypto.get(key);
  if (!a) return null;
  const mine = files(a);
  const related = (m.services.get(a.service)?.crypto_keys ?? [])
    .filter((k) => k !== key && [...files(m.crypto.get(k))].some((f) => mine.has(f)))
    .map((k) => { const o = m.crypto.get(k); return { key: k, name: assetName(o), asset_type: o.asset_type, purpose: o.purpose ?? 'Unknown' }; });
  const ks = keySource(m, a);
  const svc = m.services.get(a.service);
  return {
    asset: { ...a, name: assetName(a), quantum_safe: effectiveQuantumSafe(a) },
    purpose: { value: a.purpose ?? 'Unknown', ...(PURPOSE[a.purpose] ?? { label: 'Unknown', text: 'Nobody has said yet what this is used for.' }) },
    key_source: ks ?? { stored_in: 'none', label: 'No key', managed: true, from: null, note: a.purpose === 'password_hash' ? 'Password hashing uses a per-password salt, not a secret key.' : 'A hash uses no secret key.' },
    protects: protects(m, a),
    encrypted_fields: encryptedFields(m, a),
    related,
    migration: assess(m, a),
    service: svc ? { name: svc.name, exposure: svc.endpoint_keys.some((k) => ['Public_Internet', 'Partner_External'].includes(m.endpoints.get(k)?.visibility ?? '')) ? 'has public endpoints' : 'internal only' } : null,
    findings: findingsOf(m, key).map((f) => ({ id: f.id, ref: f.ref, rule: f.rule, title: f.title, severity: f.severity, status: f.status, description: f.description })),
  };
}
