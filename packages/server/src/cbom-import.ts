/**
 * CycloneDX CBOM import (CBOMkit / sonar-cryptography, cdxgen, SCANOSS crypto-finder, ...). Converts the
 * `cryptographic-asset` components of a 1.6 CBOM into crypto_assets of the services in one repo:
 *  - each occurrence's file (relative to the git root) is mapped to the service whose repo_path holds it;
 *  - one asset per component, service and file, so keys stay stable when lines move;
 *  - an occurrence inside a known outbound call site or endpoint handler sets bound_to;
 *  - key material named "key@<uuid>" is named after the algorithm it depends on.
 * Test code is skipped unless asked for. Unmatched occurrences are reported, not stored.
 */
import { parseAlgorithm, quantumSafe, guessPurpose, bindingIndex, isTestPath } from '@strataview/schema';
import type { Model } from './model.ts';

export interface ImportOptions {
  repo: string;
  tool?: string;
  includeTests?: boolean;
}
export interface ImportStats {
  tool: string;
  components: number;
  assets: number;
  occurrences: number;
  skipped_test_occurrences: number;
  /** Assets the model already had from another source: only their missing fields were sent. */
  already_known: number;
  unmatched: { name: string; location: string }[];
  no_location: string[];
  bound: number;
}

const stripRef = (n: string) => n.replace(/@[0-9a-f-]{8,}$/i, '');
const num = (v: unknown) => (v != null && /^\d+$/.test(String(v)) ? Number(v) : null);

function toolOf(cbom: any, fallback?: string): string {
  if (fallback) return fallback;
  const t = cbom.metadata?.tools;
  const names = [...(Array.isArray(t) ? t : []), ...(t?.components ?? []), ...(t?.services ?? [])].map((x: any) => String(x.name ?? '').toLowerCase());
  if (names.some((n) => n.includes('cdxgen'))) return 'cdxgen';
  if (names.some((n) => n.includes('crypto-finder') || n.includes('scanoss'))) return 'crypto-finder';
  if (names.some((n) => n.includes('cbomkit') || n.includes('sonar'))) return 'cbomkit';
  if ((cbom.metadata?.properties ?? []).some((p: any) => p.name === 'gitUrl')) return 'cbomkit';
  return names[0] || 'cbom';
}

/** Library from the API in an occurrence's context: "javax.crypto.Cipher#getInstance(...)" -> "javax.crypto". */
function libraryOf(ctx: string | undefined): string | null {
  if (!ctx) return null;
  const m = /^([a-z][\w]*(?:\.[a-z][\w]*)+)\.[A-Z]/.exec(ctx);
  if (m) return m[1].startsWith('org.bouncycastle') ? 'bouncycastle' : m[1];
  if (/^crypto\.|node:crypto/.test(ctx)) return 'node:crypto';
  return null;
}

export function cbomToBundle(cbom: any, m: Model, opts: ImportOptions) {
  const tool = toolOf(cbom, opts.tool);
  const stats: ImportStats = { tool, components: 0, assets: 0, occurrences: 0, skipped_test_occurrences: 0, already_known: 0, unmatched: [], no_location: [], bound: 0 };
  if (cbom?.bomFormat !== 'CycloneDX') throw Object.assign(new Error('not a CycloneDX document (bomFormat)'), { statusCode: 400 });
  const repoPrefix = m.repos.get(opts.repo)?.path_prefix ?? null;
  const commit = (cbom.metadata?.properties ?? []).find((p: any) => p.name === 'commit')?.value ?? null;
  const svcs = [...m.services.values()]
    .filter((s) => s.data.repo === opts.repo)
    .map((s) => {
      // Occurrences are paths from the git root; a service's own paths start at the folder it was scanned from.
      const prefix = String((s.data.path_prefix === undefined ? repoPrefix : s.data.path_prefix) ?? '').replace(/\/$/, '');
      const dir = String(s.data.repo_path ?? '.').replace(/^\.\/?/, '').replace(/\/$/, '');
      return { name: s.name, prefix, full: [prefix, dir].filter(Boolean).join('/') };
    })
    .sort((a, b) => b.full.length - a.full.length);
  if (!svcs.length) throw Object.assign(new Error(`no services of repo "${opts.repo}" in the model; scan and push the repo first`), { statusCode: 400 });
  const serviceFor = (file: string) => svcs.find((s) => !s.full || file === s.full || file.startsWith(`${s.full}/`)) ?? null;
  const svcSet = new Set(svcs.map((s) => s.name));
  const binder = bindingIndex(
    [...m.endpoints.values()].filter((e) => svcSet.has(e.service)).map((e) => e.data),
    [...m.calls.values()].filter((c) => svcSet.has(c.service)),
  );

  const comps: any[] = (cbom.components ?? []).flatMap(function flat(c: any): any[] { return [c, ...(c.components ?? []).flatMap(flat)]; });
  const byRef = new Map(comps.map((c) => [c['bom-ref'], c]));
  // Key material depends on the algorithm it is for; libraries `provide` assets.
  const algoOf = new Map<string, any>();
  const libOf = new Map<string, string>();
  for (const d of cbom.dependencies ?? []) {
    const from = byRef.get(d.ref);
    for (const r of d.dependsOn ?? []) {
      const to = byRef.get(r);
      if (from?.cryptoProperties?.assetType === 'related-crypto-material' && to?.cryptoProperties?.assetType === 'algorithm') algoOf.set(d.ref, to);
    }
    if (from?.type === 'library') for (const r of d.provides ?? []) libOf.set(r, from.name);
  }

  const assets = new Map<string, any>();
  for (const c of comps) {
    if (c.type !== 'cryptographic-asset' && c.type !== 'crypto-asset') continue;
    stats.components++;
    const cp = c.cryptoProperties ?? {};
    const type = cp.assetType ?? 'algorithm';
    const ap = cp.algorithmProperties ?? {};
    let rawName = stripRef(String(c.name ?? 'unknown'));
    const base: any = { asset_type: type, source: 'import', tool, oid: cp.oid ?? undefined };
    if (type === 'algorithm') {
      // "bcrypt (cost 4)", "JWT verify (HS256)": the parameters are in the name, the algorithm before them.
      const p = parseAlgorithm(rawName.replace(/ \([^)]*\)$/, ''))!;
      base.algorithm = p.algorithm;
      base.primitive = ap.primitive ?? p.primitive ?? undefined;
      base.mode = ap.mode ?? p.mode ?? undefined;
      base.padding = ap.padding ?? p.padding ?? undefined;
      base.curve = ap.curve ?? p.curve ?? undefined;
      if (p.hash) base.hash = p.hash;
      base.key_size = num(ap.parameterSetIdentifier) ?? p.key_size ?? undefined;
      if (base.primitive === 'hash' && base.key_size && /^SHA/.test(base.algorithm) && !/\d/.test(base.algorithm)) base.algorithm = `SHA-${base.key_size}`;
      if (base.primitive === 'hash') delete base.key_size; // digest length, not a key size
      if (ap.cryptoFunctions?.length) base.crypto_functions = ap.cryptoFunctions;
      base.quantum_safe = ap.nistQuantumSecurityLevel === 0 ? false : ap.nistQuantumSecurityLevel > 0 ? true : quantumSafe(base.algorithm, base.key_size) ?? 'Unknown';
    } else if (type === 'protocol') {
      const pp = cp.protocolProperties ?? {};
      base.protocol = pp.type ?? rawName.toLowerCase();
      base.version = pp.version ?? undefined;
      if (pp.cipherSuites?.length) base.cipher_suites = pp.cipherSuites.map((s: any) => s.name).filter(Boolean);
    } else if (type === 'certificate') {
      const pp = cp.certificateProperties ?? {};
      base.certificate = { subject: pp.subjectName ?? null, issuer: pp.issuerName ?? null, not_before: pp.notValidBefore ?? null, not_after: pp.notValidAfter ?? null, format: pp.certificateFormat ?? null };
    } else {
      const pp = cp.relatedCryptoMaterialProperties ?? {};
      const alg = algoOf.get(c['bom-ref']);
      base.material = { type: pp.type ?? rawName, size: num(pp.size), format: pp.format ?? null };
      if (alg) {
        const p = parseAlgorithm(stripRef(alg.name))!;
        base.algorithm = p.algorithm;
        if (!base.material.size && num(alg.cryptoProperties?.algorithmProperties?.parameterSetIdentifier)) base.material.size = num(alg.cryptoProperties.algorithmProperties.parameterSetIdentifier);
      }
      // "key@<uuid>" gets the algorithm it is for; a name that already says more (a re-imported export) is kept.
      if (base.algorithm) rawName = `${base.material.type} (${base.algorithm})`;
      else if (rawName === base.material.type) rawName = String(base.material.type);
      else {
        const m = / \(([\w-]+)\)$/.exec(rawName);
        if (m) base.algorithm = m[1];
      }
    }
    base.name = rawName;
    // StrataView's own export carries the facts CycloneDX has no field for.
    const sv = new Map<string, string>((c.properties ?? []).filter((p: any) => String(p.name).startsWith('strataview:')).map((p: any) => [String(p.name).slice(11), String(p.value)]));
    const bool = (v?: string) => (v === 'true' ? true : v === 'false' ? false : undefined);
    if (sv.get('hash')) base.hash = sv.get('hash');
    for (const f of ['iterations', 'cost'] as const) if (num(sv.get(f)) != null) base[f] = num(sv.get(f));
    for (const f of ['static_iv', 'certificate_validation', 'hostname_verification'] as const) if (bool(sv.get(f)) != null) base[f] = bool(sv.get(f));
    if (sv.get('notes')) base.notes = sv.get('notes');
    if (sv.get('jwt')) try { base.jwt = JSON.parse(sv.get('jwt')!); } catch { /* not ours */ }
    if (sv.get('stored_in') && base.material) base.material.stored_in = sv.get('stored_in');
    if (sv.get('algorithm')) base.algorithm = sv.get('algorithm');
    const svPurpose = sv.get('purpose') && sv.get('purpose') !== 'Unknown' ? sv.get('purpose') : null;
    const svBound = /^(endpoint|outbound_call|datastore):(.+)$/.exec(sv.get('bound_to') ?? '');
    const svLibrary = sv.get('library') ?? null;

    const occ: any[] = c.evidence?.occurrences ?? [];
    if (!occ.length) {
      // A keystore or certificate with no location: attach to the only service, else report it.
      if (svcs.length === 1) occ.push({ location: null });
      else { stats.no_location.push(rawName); continue; }
    }
    for (const o of occ) {
      stats.occurrences++;
      let file: string | null = o.location ? String(o.location).replace(/\\/g, '/').replace(/^\.\//, '') : null;
      const owner = file ? serviceFor(file) : svcs[0];
      if (file && owner?.prefix) file = file.slice(owner.prefix.length + 1);
      if (file && !opts.includeTests && isTestPath(file)) { stats.skipped_test_occurrences++; continue; }
      if (!owner) { stats.unmatched.push({ name: rawName, location: file! }); continue; }
      const service = owner.name;
      const key = `${service}|${type}|${rawName}|${file ?? 'no-location'}`;
      let a = assets.get(key);
      if (!a) {
        a = { key, service, ...JSON.parse(JSON.stringify(base)), citations: [] };
        const lib = svLibrary ?? libOf.get(c['bom-ref']) ?? libraryOf(o.additionalContext);
        if (lib) a.library = lib;
        a.purpose = svPurpose ?? guessPurpose({ primitive: a.primitive, asset_type: type, algorithm: a.algorithm, context: o.additionalContext ?? null, file });
        if (svBound) a.bound_to = { kind: svBound[1], key: svBound[2] };
        assets.set(key, a);
      }
      if (file && Number.isInteger(o.line)) {
        a.citations.push({ repo: opts.repo, commit_sha: commit, file_path: file, line_start: o.line, line_end: o.line, snippet: o.additionalContext ? String(o.additionalContext).slice(0, 200) : null });
        if (!a.bound_to) {
          const b = binder.bind(file, o.line);
          if (b) a.bound_to = b;
        }
      }
    }
  }
  // An asset the model already has from the scanner, an agent, a person or another tool is only gap-filled:
  // the import adds what is missing and never replaces a known value or takes the asset over.
  const unk = (v: unknown) => v == null || v === '' || v === 'Unknown' || (Array.isArray(v) && !v.length);
  const list: any[] = [];
  for (const a of assets.values()) {
    const cur: any = m.crypto.get(a.key);
    if (!cur || (cur.source === 'import' && cur.tool === tool)) { list.push(a); continue; }
    const fill: any = {};
    for (const [k, v] of Object.entries(a)) {
      if (['key', 'service', 'asset_type', 'name', 'source', 'tool', 'citations'].includes(k) || unk(v)) continue;
      if (v && typeof v === 'object' && !Array.isArray(v) && cur[k] && typeof cur[k] === 'object') {
        const sub = Object.fromEntries(Object.entries(v).filter(([sk, sv]) => !unk(sv) && unk(cur[k][sk])));
        if (Object.keys(sub).length) fill[k] = { ...cur[k], ...sub };
      } else if (unk(cur[k])) fill[k] = v;
    }
    if (Object.keys(fill).length) list.push({ key: a.key, service: a.service, asset_type: a.asset_type, name: cur.name ?? a.name, ...fill });
    stats.already_known++;
  }
  stats.assets = list.length;
  stats.bound = list.filter((a) => a.bound_to).length;
  stats.unmatched = stats.unmatched.slice(0, 50);
  return {
    bundle: {
      source: { connector: 'cbom_import', agent_name: tool, repo: opts.repo },
      mode: 'partial',
      crypto_assets: list,
      replace_import: { tool, repo: opts.repo },
    },
    stats,
  };
}
