/**
 * Placeholders for the map: where calls go when they leave the services in the model.
 *
 *   unmapped  one per internal host that was not uploaded ("not in map")
 *   external  one per third-party host
 *   topic     one per topic or queue nobody in the map consumes. Usually it is consumed outside the map, so it is
 *             shown as a topic, never as a host. A topic whose name could not be resolved is an unknown target.
 *   clients   one per service that pushes to WebSocket clients the map does not hold (not a third party)
 *   unknown   one per calling service: a single shared node would join services that have nothing in common
 *
 * They are gaps, not services: the atlas returns them apart from `services` and `links`, so no total counts them.
 * Names come from scanned code, so ids are hex-escaped, control characters go, and credentials in hosts and URLs are cut.
 */
import type { Edge } from './linker.ts';
import { factValues, isSocketPush, resolveStr, splitUrl } from './linker.ts';
import type { Model } from './model.ts';
import { highestSensitivity } from './model.ts';

export type TargetKind = 'unmapped' | 'external' | 'topic' | 'clients' | 'unknown';
export interface OutsideTarget {
  id: string;
  kind: TargetKind;
  /** Host or topic; for clients and unknown, the calling service. */
  name: string;
  /** Calls that end here, and how many services make them. */
  calls: number;
  services: number;
  /** Set on the last node of a kind with too many targets: how many it stands for. */
  folded?: number;
}
/** Same shape as an atlas link, for identical calls made `calls` times. */
export interface OutsideLink {
  kind: 'call' | 'async';
  target_kind: TargetKind;
  from: string;
  to: string;
  to_name: string;
  from_ep: string | null;
  to_ep: null;
  /** The first of these calls, so a flow opened from this row can point at its step. Null when there is no row. */
  edge_key: string | null;
  from_label: string | null;
  to_label: string;
  identity: string;
  tls: boolean | null;
  sensitivity: string | null;
  status: Edge['status'];
  /** Why the call ends here: the last line of the linker's trace. */
  reason: string | null;
  citations: any[];
  calls: number;
  /** Set on the one link that stands for the calls of a pair that have no row of their own. */
  rest?: {
    /** Endpoints that make these calls: key, calls, sensitivity. The map can still draw their line. */
    eps: [string, number, string | null][];
    /** Targets inside a folded node without a row: how many, and the first of their names. */
    hosts: number;
    names: string[];
  };
}

const KIND_ORDER: TargetKind[] = ['unmapped', 'external', 'topic', 'clients', 'unknown'];
/** Limits that keep a large estate's payload and column in hand; what they cut is always counted. */
export const MAX_TARGETS = 120; // per kind; not for kinds with one target per service, which cannot be shared
export const MAX_ROWS = 40; // per service and target
export const MAX_ALL_ROWS = 4000; // whole map, about 2 MB
const MAX_NAMES = 200;
const PER_SERVICE = new Set<TargetKind>(['clients', 'unknown']);
const PUBLISH = /Produce|Publish/i;

const cut = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
/** Control and direction-changing characters can disguise a name. */
const plain = (s: unknown) => String(s ?? '').replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/g, '').trim();
/** A host without "user:password@" or "token@", or a query stuck to it. Up to the last @: a password may hold one. */
const bareHost = (h: string) => (/^[^:@?#]+(:\d+)?[?#]/.test(h) ? h.replace(/[?#].*$/s, '') : h.replace(/^.*@/s, ''));
/** Text that may quote a URL. Only what follows "//" is a host: in a topic such as "orders:created@v1" the @ is part of the name. */
const noSecrets = (s: string) => s.replace(/\/\/([^\s/]+)/g, (all, h: string) => (h.includes('@') ? `//${bareHost(h)}` : all));
const clean = (s: unknown, n: number) => cut(noSecrets(plain(s)), n);
/** A URL as written in the code, whose host may have no scheme before it. */
const cleanUrl = (u: string) => { const h = splitUrl(u).host; return h?.includes('@') ? u.replace(h, () => bareHost(h)) : u; };
/** Safe in DOM ids, CSS selectors and the map's "a>b" keys, and never throws (encodeURIComponent does on lone surrogates). */
const idOf = (kind: string, name: string) => `x:${kind}:${name.replace(/[^\w.-]/g, (c) => `~${c.charCodeAt(0).toString(16).padStart(4, '0')}`)}`;

/**
 * The host each call was written with, env and config values filled in as the linker does. An edge keeps only a short
 * name: for a cluster host the first label, without the namespace that tells two missing services apart.
 */
function hostReader(m: Model) {
  const { env, cfg } = factValues(m);
  return (e: Edge): string => {
    const c = m.calls.get(e.call_key);
    const v = c?.host?.value;
    const url = c?.url_template || (v ? (c.host.kind === 'env' ? `\${env:${v}${c.host.default ? `:${c.host.default}` : ''}}` : String(v)) : '');
    return plain(splitUrl(resolveStr(url, e.from_service, env, cfg, [])).host);
  };
}
/** "api.team-a" for api.team-a.svc.cluster.local; null for any other host. */
const clusterName = (host: string) => /^([^.]+\.[^.]+)\.svc(\.cluster\.local)?$/.exec(bareHost(host).toLowerCase().replace(/:\d+$/, ''))?.[1] ?? null;

interface Found { e: Edge; kind: TargetKind; name: string; host: string; cluster: string | null }
function targetOf(e: Edge, hostOf: (e: Edge) => string): Found {
  const own = { e, kind: 'unknown' as TargetKind, name: clean(e.from_service, 200), host: '', cluster: null };
  if (isSocketPush(e.protocol)) return { ...own, kind: 'clients' };
  if (PUBLISH.test(e.protocol)) {
    const topic = /^\{[^}]*\}$|\$\{/.test(e.path ?? '') ? '' : clean(e.path, 200);
    return topic ? { ...own, kind: 'topic', name: topic } : own;
  }
  const host = hostOf(e);
  if (e.status !== 'unmapped' && e.status !== 'external') return { ...own, host };
  const cluster = e.status === 'unmapped' ? clusterName(host) : null;
  const name = cut(cluster?.split('.')[0] ?? bareHost(plain(e.status === 'external' ? e.external_name ?? e.target_host : e.target_host)), 200);
  return name ? { e, kind: e.status, name, host, cluster } : { ...own, host };
}

/** The last line of the linker's trace, without credentials and with a cluster host's namespace. */
function reasonOf({ e, host, cluster }: Found): string | null {
  let s = plain(e.resolution.at(-1));
  if (cluster) s = s.replace(`"${plain(e.target_host)}"`, () => `"${cluster}"`);
  // The trace quotes this call's host, often without its scheme.
  if (host.includes('@')) s = s.replace(/[^\s"/]*@/g, '');
  // The card says the target is unknown; the linker's "is the caller itself" would contradict it.
  s = s.replace(/^host "([^"]*)" is the caller itself$/, 'the address is "$1", the caller\'s own machine: often a development default, so the real target is not known');
  return clean(s, 300) || null;
}

export function outsideTargets(m: Model): { targets: OutsideTarget[]; links: OutsideLink[] } {
  const hostOf = hostReader(m);
  const all = m.edges.filter((e) => !e.to_service).map((e) => targetOf(e, hostOf));
  // Same service name in two namespaces: two missing services. In one namespace, the short name is enough.
  const spaces = new Map<string, Set<string>>();
  for (const f of all) if (f.cluster) (spaces.get(f.name) ?? spaces.set(f.name, new Set()).get(f.name)!).add(f.cluster);
  const targets = new Map<string, OutsideTarget & { from: Set<string> }>();
  const found: (Found & { id: string })[] = [];
  for (const f of all) {
    const name = f.cluster && spaces.get(f.name)!.size > 1 ? f.cluster : f.name;
    const id = idOf(f.kind, name);
    const t = targets.get(id) ?? targets.set(id, { id, kind: f.kind, name, calls: 0, services: 0, from: new Set() }).get(id)!;
    t.calls++;
    t.from.add(f.e.from_service);
    found.push({ ...f, id, name });
  }

  // Most-called first; the tail of a very long kind becomes one node, whose links still name the real target.
  const out: OutsideTarget[] = [];
  const foldedInto = new Map<string, string>();
  for (const kind of KIND_ORDER) {
    const all = [...targets.values()].filter((t) => t.kind === kind).sort((a, b) => b.calls - a.calls || (a.name < b.name ? -1 : 1));
    const keep = all.length > MAX_TARGETS && !PER_SERVICE.has(kind) ? all.slice(0, MAX_TARGETS - 1) : all;
    const rest = all.slice(keep.length);
    for (const { from, ...t } of keep) out.push({ ...t, services: from.size });
    if (!rest.length) continue;
    const id = `x:more:${kind}`;
    for (const t of rest) foldedInto.set(t.id, id);
    out.push({ id, kind, name: `${rest.length} more`, calls: rest.reduce((n, t) => n + t.calls, 0), services: new Set(rest.flatMap((t) => [...t.from])).size, folded: rest.length });
  }

  const label = (k: string | null) => { const ep = k ? m.endpoints.get(k) : null; return ep ? `${ep.data.method} ${ep.data.path}` : null; };
  const pairs = new Map<string, Map<string, OutsideLink>>();
  for (const f of found) {
    const { e, id, kind, name } = f;
    const to = foldedInto.get(id) ?? id;
    // An unresolved call often has no path of its own: the URL as written in the code says the most.
    const what = kind === 'topic' ? `topic ${name}` : `${e.method ?? ''} ${e.path ?? (e.status === 'unresolved' ? cleanUrl(plain(m.calls.get(e.call_key)?.url_template)) : '')}`.trim();
    const l: OutsideLink = {
      kind: e.is_async ? 'async' : 'call', target_kind: kind, from: e.from_service, to, to_name: name, from_ep: e.from_endpoint, to_ep: null, edge_key: e.key,
      from_label: label(e.from_endpoint) ?? clientSide(m, e.from_service), to_label: clean(what, 240) || e.protocol,
      identity: e.auth?.identity_propagation ?? 'Unknown', tls: e.tls, sensitivity: e.highest_sensitivity, status: e.status,
      reason: reasonOf(f), citations: [], calls: 0,
    };
    const pk = JSON.stringify([l.from, to]);
    const rows = pairs.get(pk) ?? pairs.set(pk, new Map()).get(pk)!;
    const rk = JSON.stringify([l.kind, name, l.from_ep, l.to_label, l.identity, l.tls, l.sensitivity, l.reason]);
    const row = rows.get(rk) ?? rows.set(rk, l).get(rk)!;
    row.calls++;
    const c = e.citations?.[0];
    // The place in the code, without the snippet: this payload covers the whole organisation.
    if (c && row.citations.length < 3) row.citations.push({ repo: c.repo, commit_sha: c.commit_sha, file_path: c.file_path, line_start: c.line_start, line_end: c.line_end, ...(c.path_prefix ? { path_prefix: c.path_prefix } : {}) });
  }

  // Rows are shared out evenly: the highest limit per pair that keeps the whole map within budget.
  const sizes = [...pairs.values()].map((r) => r.size);
  let cap = MAX_ROWS;
  while (cap > 1 && sizes.reduce((n, x) => n + Math.min(x, cap), 0) > MAX_ALL_ROWS) cap--;
  const links: OutsideLink[] = [];
  let left = MAX_ALL_ROWS;
  for (const rows of pairs.values()) {
    // First a row for every target (a folded node has many), then for every calling endpoint, then the others.
    const names = new Set<string>(), eps = new Set<string | null>();
    const order: OutsideLink[][] = [[], [], []];
    for (const r of rows.values()) {
      order[!names.has(r.to_name) ? 0 : !eps.has(r.from_ep) ? 1 : 2].push(r);
      names.add(r.to_name);
      eps.add(r.from_ep);
    }
    const sorted = order.flat();
    const keep = sorted.slice(0, Math.min(cap, left));
    left -= keep.length;
    links.push(...keep, ...restOf(sorted.slice(keep.length), keep, out));
  }
  return { targets: out, links };
}

/** One link per traffic kind for the calls without a row, so every pair and every calling endpoint keeps its line. */
function restOf(cutRows: OutsideLink[], kept: OutsideLink[], targets: OutsideTarget[]): OutsideLink[] {
  const listed = new Set(kept.map((r) => r.to_name));
  return (['call', 'async'] as const).flatMap((kind) => {
    const rows = cutRows.filter((r) => r.kind === kind);
    if (!rows.length) return [];
    const worst = (a: string | null, b: string | null) => (a === b ? a : highestSensitivity([a, b].flatMap((s) => (s ? [{ name: '', sensitivity: s }] : [])) as any));
    const eps = new Map<string, [string, number, string | null]>();
    const names = new Set<string>();
    for (const r of rows) {
      if (r.from_ep) { const x = eps.get(r.from_ep); if (x) { x[1] += r.calls; x[2] = worst(x[2], r.sensitivity); } else eps.set(r.from_ep, [r.from_ep, r.calls, r.sensitivity]); }
      if (!listed.has(r.to_name)) names.add(r.to_name);
    }
    const folded = targets.find((t) => t.id === rows[0].to)?.folded;
    return [{
      ...rows[0], to_name: folded ? `${folded} more` : rows[0].to_name, from_ep: null, edge_key: null, from_label: null, to_label: '', identity: 'Unknown', tls: null,
      sensitivity: rows.reduce<string | null>((s, r) => worst(s, r.sensitivity), null), reason: rows.every((r) => r.reason === rows[0].reason) ? rows[0].reason : null, citations: [], calls: rows.reduce((n, r) => n + r.calls, 0),
      rest: { eps: [...eps.values()], hosts: folded ? names.size : 0, names: folded ? [...names].slice(0, MAX_NAMES) : [] },
    }];
  });
}

/** Caller label for a call with no endpoint behind it when the caller is a browser or mobile app (not a background job). */
export function clientSide(m: Model, service: string): string | null {
  const p = String(m.services.get(service)?.data?.runtime?.platform ?? '');
  return p === 'Browser' ? '(in the browser)' : p === 'Mobile' ? '(in the app)' : null;
}
