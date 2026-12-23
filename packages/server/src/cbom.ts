/**
 * CycloneDX 1.6 CBOM export. A projection of the model's crypto_asset entities:
 *  - one `application` component per service that has assets,
 *  - one `cryptographic-asset` component per asset, with `cryptoProperties` and `evidence.occurrences` from citations,
 *  - one `library` component per crypto library named by an asset,
 *  - `dependencies`: service dependsOn its assets and libraries; a library `provides` the assets that name it.
 * StrataView-only context (purpose, binding, source, quantum_safe, values outside the CycloneDX enums) goes into
 * namespaced `strataview:` properties so the document stays schema-valid.
 */
import { randomUUID } from 'node:crypto';
import type { Model } from './model.ts';

const VERSION = '0.2.0';

// CycloneDX 1.6 enumerations (bom-1.6.schema.json, cryptoProperties).
const ASSET_TYPES = ['algorithm', 'certificate', 'protocol', 'related-crypto-material'];
const PRIMITIVES = ['drbg', 'mac', 'block-cipher', 'stream-cipher', 'signature', 'hash', 'pke', 'xof', 'kdf', 'key-agree', 'kem', 'ae', 'combiner', 'other', 'unknown'];
const MODES = ['cbc', 'ecb', 'ccm', 'gcm', 'cfb', 'ofb', 'ctr', 'other', 'unknown'];
const PADDINGS = ['pkcs5', 'pkcs7', 'pkcs1v15', 'oaep', 'raw', 'other', 'unknown'];
const FUNCTIONS = ['generate', 'keygen', 'encrypt', 'decrypt', 'digest', 'tag', 'keyderive', 'sign', 'verify', 'encapsulate', 'decapsulate', 'other', 'unknown'];
const MATERIAL_TYPES = ['private-key', 'public-key', 'secret-key', 'key', 'ciphertext', 'signature', 'digest', 'initialization-vector', 'nonce', 'seed', 'salt', 'shared-secret', 'tag', 'additional-data', 'password', 'credential', 'token', 'other', 'unknown'];
const PROTOCOLS = ['tls', 'ssh', 'ipsec', 'ike', 'sstp', 'wpa', 'other', 'unknown'];

const ref = { service: (n: string) => `service:${n}`, asset: (k: string) => `crypto:${k}`, library: (n: string) => `library:${n}` };

/** Maps a free-form value onto a CycloneDX enum; values outside it become `other` and are kept as a property. */
function enumOf(v: unknown, allowed: string[], prop: string, props: { name: string; value: string }[]): string | undefined {
  if (v == null || v === '') return undefined;
  const s = String(v).trim();
  const n = s.toLowerCase().replace(/[\s_]+/g, '-');
  if (n === 'unknown') return 'unknown';
  if (allowed.includes(n)) return n;
  props.push({ name: `strataview:${prop}`, value: s });
  return 'other';
}

const iso = (v: unknown) => {
  if (v == null || v === '') return undefined;
  const d = new Date(String(v));
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString().replace(/\.000Z$/, 'Z');
};
const known = (v: unknown) => v != null && v !== '' && v !== 'Unknown';

/** Display name when the asset has none: "AES-128-ECB", "TLS 1.2", the certificate subject, "secret-key". */
export function assetName(a: any): string {
  if (a.name) return String(a.name);
  if (a.asset_type === 'protocol') return [String(a.protocol ?? 'protocol').toUpperCase(), a.version].filter(known).join(' ');
  if (a.asset_type === 'certificate') return a.certificate?.subject ?? 'certificate';
  if (a.asset_type === 'related-crypto-material') return a.material?.type ?? 'crypto-material';
  const parts = [a.algorithm ?? 'Unknown'];
  if (known(a.key_size) && !String(a.algorithm ?? '').includes(String(a.key_size))) parts.push(String(a.key_size));
  if (known(a.curve)) parts.push(a.curve);
  if (known(a.mode)) parts.push(String(a.mode).toUpperCase());
  return parts.join('-');
}

function assetComponent(m: Model, a: any) {
  const props: { name: string; value: string }[] = [];
  const cp: any = { assetType: enumOf(a.asset_type, ASSET_TYPES, 'asset_type', props) ?? 'algorithm' };
  if (cp.assetType === 'other' || cp.assetType === 'unknown') cp.assetType = 'algorithm'; // assetType has no other/unknown
  if (cp.assetType === 'algorithm') {
    const ap: any = {};
    const prim = enumOf(a.primitive, PRIMITIVES, 'primitive', props);
    if (prim) ap.primitive = prim;
    if (known(a.key_size)) ap.parameterSetIdentifier = String(a.key_size);
    if (known(a.curve)) ap.curve = String(a.curve);
    const mode = enumOf(a.mode, MODES, 'mode', props);
    if (mode) ap.mode = mode;
    const pad = enumOf(a.padding, PADDINGS, 'padding', props);
    if (pad) ap.padding = pad;
    const fns = (a.crypto_functions ?? []).map((f: string) => enumOf(f, FUNCTIONS, 'crypto_function', props)).filter(Boolean);
    if (fns.length) ap.cryptoFunctions = [...new Set(fns)];
    if (a.quantum_safe === false) ap.nistQuantumSecurityLevel = 0;
    if (Object.keys(ap).length) cp.algorithmProperties = ap;
  } else if (cp.assetType === 'certificate') {
    const c = a.certificate ?? {};
    const pp: any = {};
    if (c.subject) pp.subjectName = String(c.subject);
    if (c.issuer) pp.issuerName = String(c.issuer);
    if (iso(c.not_before)) pp.notValidBefore = iso(c.not_before);
    if (iso(c.not_after)) pp.notValidAfter = iso(c.not_after);
    if (c.format) pp.certificateFormat = String(c.format);
    if (c.signature_algorithm) props.push({ name: 'strataview:signature_algorithm', value: String(c.signature_algorithm) });
    if (Object.keys(pp).length) cp.certificateProperties = pp;
  } else if (cp.assetType === 'protocol') {
    const pp: any = {};
    const t = enumOf(a.protocol, PROTOCOLS, 'protocol', props);
    if (t) pp.type = t;
    if (known(a.version)) pp.version = String(a.version);
    if (a.cipher_suites?.length) pp.cipherSuites = a.cipher_suites.map((n: string) => ({ name: String(n) }));
    if (Object.keys(pp).length) cp.protocolProperties = pp;
  } else {
    const mt = a.material ?? {};
    const pp: any = {};
    const t = enumOf(mt.type, MATERIAL_TYPES, 'material_type', props);
    if (t) pp.type = t;
    if (known(mt.size)) pp.size = Number(mt.size);
    if (mt.format) pp.format = String(mt.format);
    if (mt.stored_in) props.push({ name: 'strataview:stored_in', value: String(mt.stored_in) });
    if (Object.keys(pp).length) cp.relatedCryptoMaterialProperties = pp;
  }
  if (a.oid) cp.oid = String(a.oid);

  if (known(a.algorithm) && (cp.assetType !== 'algorithm' || String(a.algorithm) !== assetName(a))) props.push({ name: 'strataview:algorithm', value: String(a.algorithm) });
  // Facts CycloneDX has no field for, so a re-import keeps what the rules need.
  for (const f of ['hash', 'iterations', 'cost', 'static_iv', 'certificate_validation', 'hostname_verification', 'notes'] as const)
    if (a[f] != null && a[f] !== '' && a[f] !== 'Unknown') props.push({ name: `strataview:${f}`, value: String(a[f]) });
  if (a.jwt) props.push({ name: 'strataview:jwt', value: JSON.stringify(a.jwt) });
  props.push({ name: 'strataview:service', value: a.service });
  props.push({ name: 'strataview:purpose', value: a.purpose ?? 'Unknown' });
  if (a.bound_to?.kind && a.bound_to?.key) props.push({ name: 'strataview:bound_to', value: `${a.bound_to.kind}:${a.bound_to.key}` });
  props.push({ name: 'strataview:quantum_safe', value: a.quantum_safe == null ? 'Unknown' : String(a.quantum_safe) });
  props.push({ name: 'strataview:source', value: a.source ?? 'parser' });
  if (a.library) props.push({ name: 'strataview:library', value: String(a.library) });

  // Occurrences: the path from the git root (scan path prefix + citation path) and line. Snippets are never exported:
  // they can hold key material.
  const svcData = m.services.get(a.service)?.data;
  const svcRepo = svcData?.repo;
  const occurrences = (a.citations ?? []).map((c: any) => {
    const repo = c.repo ?? svcRepo;
    // A repo scanned folder by folder has one prefix per service.
    const prefix = repo === svcRepo && svcData?.path_prefix !== undefined ? svcData.path_prefix : repo ? m.repos.get(repo)?.path_prefix : null;
    const o: any = { location: prefix ? `${prefix}/${c.file_path}` : c.file_path };
    if (Number.isInteger(c.line_start)) o.line = c.line_start;
    return o;
  });
  if (svcRepo) props.push({ name: 'strataview:repo', value: String(svcRepo) });

  const comp: any = { type: 'cryptographic-asset', 'bom-ref': ref.asset(a.key), name: assetName(a), cryptoProperties: cp };
  if (occurrences.length) comp.evidence = { occurrences };
  comp.properties = props;
  return comp;
}

export interface CbomOptions {
  service?: string;
}

export function toCycloneDx(m: Model, opts: CbomOptions = {}) {
  const assets = [...m.crypto.values()].filter((a) => !opts.service || a.service === opts.service).sort((a, b) => a.key.localeCompare(b.key));
  const svcNames = [...new Set(assets.map((a) => a.service))].sort();
  const libs = [...new Set(assets.map((a) => a.library).filter(Boolean))].sort() as string[];

  const components: any[] = [];
  for (const n of svcNames) {
    const s = m.services.get(n);
    const props = [
      s?.data.repo && { name: 'strataview:repo', value: String(s.data.repo) },
      s && { name: 'strataview:trust_boundary', value: s.trust_boundary },
      s && { name: 'strataview:domain', value: s.domain_cluster },
    ].filter(Boolean);
    components.push({ type: 'application', 'bom-ref': ref.service(n), name: n, ...(props.length ? { properties: props } : {}) });
  }
  for (const l of libs) components.push({ type: 'library', 'bom-ref': ref.library(l), name: l });
  for (const a of assets) components.push(assetComponent(m, a));

  const dependencies: any[] = [];
  for (const n of svcNames) {
    const mine = assets.filter((a) => a.service === n);
    dependencies.push({
      ref: ref.service(n),
      dependsOn: [...new Set([...mine.map((a) => a.library).filter(Boolean).map(ref.library), ...mine.map((a) => ref.asset(a.key))])],
    });
  }
  for (const l of libs) dependencies.push({ ref: ref.library(l), provides: assets.filter((a) => a.library === l).map((a) => ref.asset(a.key)) });

  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
      tools: { components: [{ type: 'application', name: 'StrataView', version: VERSION }] },
      properties: [{ name: 'strataview:org', value: m.org }, ...(opts.service ? [{ name: 'strataview:service_filter', value: opts.service }] : [])],
    },
    components,
    dependencies,
  };
}

/** Compact inventory rows for the API (one per asset). */
export function cryptoRows(m: Model, service?: string) {
  return [...m.crypto.values()]
    .filter((a) => !service || a.service === service)
    .map((a) => ({
      key: a.key, service: a.service, asset_type: a.asset_type, name: assetName(a), primitive: a.primitive ?? null, algorithm: a.algorithm ?? null,
      key_size: a.key_size ?? null, library: a.library ?? null, purpose: a.purpose ?? 'Unknown', bound_to: a.bound_to ?? null,
      quantum_safe: a.quantum_safe ?? 'Unknown', source: a.source ?? 'parser', citations: a.citations ?? [],
    }))
    .sort((a, b) => a.service.localeCompare(b.service) || a.key.localeCompare(b.key));
}

/** Primitives where a key size is a real fact (not hashes, KDFs or random generators). */
const KEYED = new Set(['block-cipher', 'stream-cipher', 'ae', 'pke', 'signature', 'mac', 'key-agree', 'kem']);
const unk = (v: unknown) => v == null || v === '' || v === 'Unknown';

/**
 * Crypto assets with facts an agent can judge from code: Unknown algorithm, key size (keyed primitives only),
 * purpose, or binding. Human-locked assets are left out; their gaps are a person's call.
 */
export function cryptoGaps(m: Model, service?: string) {
  const out: { key: string; service: string; missing: string[]; asset_type: string; primitive: string | null; algorithm: string | null; key_size: number | null;
    purpose: string; library: string | null; source: string; locations: string[] }[] = [];
  for (const a of m.crypto.values()) {
    if (service && a.service !== service) continue;
    if (a.source === 'human') continue;
    const missing: string[] = [];
    if (a.asset_type === 'algorithm' && unk(a.algorithm)) missing.push('algorithm');
    if (a.asset_type === 'algorithm' && KEYED.has(String(a.primitive)) && unk(a.key_size) && !/^(EC|ECDSA|ECDH|Ed25519|Ed448|X25519|X448)$/.test(String(a.algorithm)) && !a.curve) missing.push('key_size');
    if (unk(a.purpose)) missing.push('purpose');
    // A judged asset with no binding was looked at and left unbound (shared plumbing).
    if (!a.bound_to && a.purpose !== 'non_security' && a.source !== 'llm') missing.push('bound_to');
    if (!missing.length) continue;
    out.push({
      key: a.key, service: a.service, missing, asset_type: a.asset_type, primitive: a.primitive ?? null, algorithm: a.algorithm ?? null, key_size: a.key_size ?? null,
      purpose: a.purpose ?? 'Unknown', library: a.library ?? null, source: a.source ?? 'parser',
      locations: (a.citations ?? []).slice(0, 5).map((c: any) => `${c.file_path}:${c.line_start}`),
    });
  }
  // Purpose and algorithm drive the rules; list those first.
  const rank = (g: (typeof out)[number]) => (g.missing.includes('algorithm') ? 0 : g.missing.includes('purpose') ? 1 : g.missing.includes('key_size') ? 2 : 3);
  return out.sort((x, y) => rank(x) - rank(y) || x.key.localeCompare(y.key));
}
