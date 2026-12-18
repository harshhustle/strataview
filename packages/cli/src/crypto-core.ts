/**
 * Shared parts of the crypto detectors: the asset collector (keys, citations, binding), algorithm helpers and
 * snippet redaction. Each language's detector (crypto.ts for Java / Node, crypto-python.ts, crypto-go.ts,
 * crypto-csharp.ts) adds assets through a Collector.
 */
import { parseAlgorithm, quantumSafe, bindingIndex, algorithmName } from '@strataview/schema';
import type { Ctx, Node } from './common.ts';

export type Asset = Record<string, any>;

// ---------------------------------------------------------------- tree helpers
export function walk(n: Node, fn: (n: Node) => void) {
  fn(n);
  for (const c of n.namedChildren) walk(c, fn);
}
export function ancestor(n: Node, types: string[]): Node | null {
  for (let p = n.parent; p; p = p.parent) if (types.includes(p.type)) return p;
  return null;
}
export const lastSeg = (t: string) => t.replace(/<.*$/s, '').split('.').pop()!.trim();
export const unquote = (t: string) => t.slice(1, -1);

/** Replaces string literals that are not algorithm or protocol names, so snippets cannot leak keys. */
export function redact(text: string): string {
  return text.replace(/(["'`])((?:\\.|(?!\1)[^\\\n])*)\1/g, (all, _q, body: string) => {
    if (body.length < 6) return all;
    const p = parseAlgorithm(body);
    if (p?.primitive || /^(TLS|SSL|DTLS)v?[\d._]*(_method)?$/i.test(body) || /^(SHA1PRNG|NativePRNG|SunJCE|BC|BCFIPS|SUN|UTF-8)$/i.test(body)) return all;
    return '"<redacted>"';
  });
}

// ---------------------------------------------------------------- collector
export class Collector {
  assets = new Map<string, Asset>();
  constructor(public ctx: Ctx, private binder: ReturnType<typeof bindingIndex>) {}

  add(service: string, file: string, node: Node | { line: number; text?: string }, a: Asset, opts: { snippet?: boolean } = {}): Asset {
    const rel = this.ctx.rel(file);
    const name = a.name ?? (a.asset_type === 'algorithm' || !a.asset_type ? algorithmName(a) : a.asset_type);
    const type = a.asset_type ?? 'algorithm';
    const key = `${service}|${type}|${name}|${rel}`;
    const line = 'line' in node ? node.line : node.startPosition.row + 1;
    const lineEnd = 'line' in node ? node.line : Math.min(node.endPosition.row + 1, line + 5);
    const text = 'line' in node ? node.text : node.text;
    const cite = { repo: this.ctx.repo, commit_sha: this.ctx.sha, file_path: rel, line_start: line, line_end: lineEnd, snippet: opts.snippet === false || !text ? null : redact(text.split('\n').slice(0, 6).join('\n')).slice(0, 300) };
    let cur = this.assets.get(key);
    if (!cur) {
      cur = { key, service, asset_type: type, name, source: 'parser', citations: [] as any[] };
      for (const [k, v] of Object.entries(a)) if (v !== undefined && k !== 'name' && k !== 'asset_type') cur[k] = v;
      if (type === 'algorithm' && cur.quantum_safe === undefined) cur.quantum_safe = quantumSafe(cur.algorithm, cur.key_size) ?? 'Unknown';
      if (!cur.purpose) cur.purpose = 'Unknown';
      this.assets.set(key, cur);
    } else {
      // Same thing again in the file: keep the weakest settings seen.
      for (const k of ['static_iv'] as const) if (a[k]) cur[k] = true;
      for (const k of ['certificate_validation', 'hostname_verification'] as const) if (a[k] === false) cur[k] = false;
      if (a.iterations != null && (cur.iterations == null || a.iterations < cur.iterations)) cur.iterations = a.iterations;
      if (a.cost != null && (cur.cost == null || a.cost < cur.cost)) cur.cost = a.cost;
      if (a.jwt) cur.jwt = mergeJwt(cur.jwt, a.jwt);
      if (cur.purpose === 'Unknown' && a.purpose && a.purpose !== 'Unknown') cur.purpose = a.purpose;
    }
    if (!cur.citations.some((c: any) => c.line_start === line)) cur.citations.push(cite);
    if (!cur.bound_to) {
      const b = this.binder.bind(rel, line);
      if (b) cur.bound_to = b;
    }
    return cur;
  }
}
export function mergeJwt(a: any, b: any) {
  if (!a) return b;
  return {
    verifies: a.verifies === false || b.verifies === false ? false : a.verifies ?? b.verifies,
    algorithms: a.algorithms == null || b.algorithms == null ? null : [...new Set([...a.algorithms, ...b.algorithms])],
    accepts_none: !!(a.accepts_none || b.accepts_none),
    key_stored_in: a.key_stored_in === 'literal' || b.key_stored_in === 'literal' ? 'literal' : a.key_stored_in ?? b.key_stored_in,
  };
}

export const fromAlg = (raw: string | null, fallback: Partial<Asset> = {}): Asset => {
  if (!raw) return { algorithm: 'Unknown', ...fallback };
  const p = parseAlgorithm(raw)!;
  const a: Asset = { algorithm: p.algorithm, primitive: p.primitive ?? fallback.primitive ?? null, mode: p.mode, padding: p.padding, key_size: p.key_size, curve: p.curve };
  if (p.hash) a.hash = p.hash;
  for (const k of Object.keys(a)) if (a[k] == null) delete a[k];
  return { ...fallback, ...a };
};
export const tlsVersion = (s: string): string | null => {
  const t = s.replace(/_method$/i, '').replace(/_/g, '.').toUpperCase();
  if (/^SSL/.test(t)) return t.includes('3') ? 'SSL 3.0' : 'SSL';
  const m = /^TLSV?(1(\.[0-3])?)?$/.exec(t);
  if (!m) return null;
  return m[1] ? (m[1] === '1' ? '1.0' : m[1]) : null;
};

/** A literal secret-key asset (R21) at a node or line. */
export function literalKeyAsset(col: Collector, svc: string, file: string, at: Node | { line: number; text?: string }, algorithm: string | null | undefined, label: string, purpose = 'Unknown') {
  col.add(svc, file, at, { asset_type: 'related-crypto-material', name: `secret-key${algorithm ? ` (${algorithm})` : ''} literal`, algorithm: algorithm ?? undefined, material: { type: 'secret-key', size: null, format: null, stored_in: 'literal' }, purpose, notes: `${label} is a literal in source` }, { snippet: false });
}
/** A TLS protocol asset with the given weakness. */
export function tlsAsset(col: Collector, svc: string, file: string, at: Node | { line: number; text?: string }, extra: Asset) {
  const v = extra.version;
  return col.add(svc, file, at, { asset_type: 'protocol', name: v && v !== 'Unknown' ? `TLS ${v}`.replace('TLS SSL', 'SSL') : 'TLS', protocol: String(v ?? '').startsWith('SSL') ? 'ssl' : 'tls', version: 'Unknown', purpose: 'transport', ...extra });
}
