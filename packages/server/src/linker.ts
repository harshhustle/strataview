/**
 * Deterministic linker: outbound call -> target service -> target endpoint.
 *
 * Resolution strategies (each leaves a trace in `resolution`):
 *  1. env vars:      ${env:NAME[:default]} looked up in env_var facts (calling service, then facts of no service: those
 *                    of the caller's own scan folder first, then any), then default
 *  2. config keys:   ${cfg:key} looked up in config facts of the calling service
 *  3. hostnames:     service names, service aliases, compose_service facts, app_name facts
 *  4. topics:        publish topic == consumer endpoint topic, both resolved through env/config, shared constants
 *                    (constant facts, e.g. a Topics class in a library repo) and queue URLs / ARNs cut to their name
 *  5. manual:        manual facts map a hostname (or the host of a URL) to a service, and win over deployment facts. One
 *                    with a path ("https://api.acme.com/billing") covers the calls below that path only, the longest first
 *  6. path only:     a browser or mobile app's call whose host says nothing (a same-origin path such as "/api/users",
 *                    localhost, a base URL that could not be resolved) is matched on method and path against every
 *                    service's endpoints; it links only when one service matches. The same goes for a host listed in
 *                    the taxonomy's `internal_domains`, which someone declared to be the organisation's own, and for a
 *                    gateway under one (api.acme.com); billing.acme.com names a service, which is then missing. A public
 *                    host is never linked this way: probableOwnHosts reports it for a person or an agent to decide
 *  7. sockets:       a WebSocket or socket.io client call is matched on server path (or namespace) and event name, only
 *                    against WebSocket endpoints; a push to connected clients goes to the browser apps in the map that
 *                    hold that socket open and listen for the event
 *  8. gRPC:          the path of a call is its full method name, "/shop.v1.Quotes/GetQuote". When the address does not
 *                    lead to a service in the map (a placeholder, localhost, a name nothing answers to), the one
 *                    service that implements the method is the target. A host on a public domain stays a third party
 * Paths are compared segment by segment; {placeholders} match any segment. An endpoint path ending in "/**" (servlet
 * mapping "/x/*") takes everything below it, and one ending in "/*.do" every path with that extension.
 *
 * A host that matches no service is `unmapped` when it looks internal (bare name, cluster DNS, private IP, a
 * compose/app fact, a private-looking suffix or one of the taxonomy's `internal_domains`): the service exists but
 * was not uploaded. Only hosts on a public domain are `external`.
 */
import type { Model } from './model.ts';
import { highestSensitivity } from './model.ts';

export interface Edge {
  key: string;
  call_key: string;
  from_service: string;
  from_endpoint: string | null;
  step_order: number | null;
  to_service: string | null;
  to_endpoint: string | null;
  external_name: string | null;
  /** For `unmapped` (and `external`) edges: the name of the service the call goes to, from its host. */
  target_host: string | null;
  protocol: string;
  method: string | null;
  path: string | null;
  is_async: boolean;
  /** linked: endpoint found. service_only: service found, endpoint not. unmapped: an internal service that is not in
   * the model (not uploaded). external: a third party. unresolved: the target could not be worked out. */
  status: 'linked' | 'service_only' | 'unmapped' | 'external' | 'unresolved';
  confidence: 'High' | 'Medium' | 'Low';
  resolution: string[];
  crosses_trust_boundary: boolean;
  tls: boolean | null;
  auth: any;
  highest_sensitivity: string | null;
  citations: any[];
  /** Kinds of work the target does (crypto, auth…); set by categorize after linking. */
  categories?: string[];
  /** Runs only when a header, flag, config value or request field says so (from the call's citation). */
  condition?: any[];
}

const PUBLISH = /Produce|Publish/i;

export function normalizeHost(h: string): string {
  return h
    .toLowerCase()
    .replace(/\{[^}]*\}/g, '')
    .replace(/:\d+$/, '')
    .replace(/\.$/, '') // "api.example.com." is the same host
    .replace(/\.svc(\.cluster\.local)?$/, '')
    .replace(/\.(default|[a-z0-9-]+)\.svc$/, '')
    .trim();
}

/** The host in what a person typed for one: "https://api.acme.com/v1", "*.acme.com" and ".acme.com" are fine too. */
export const hostOf = (typed: string) => normalizeHost(typed.trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').replace(/[/?#].*$/, '').replace(/^.*@/, '')).replace(/^\*?\.+/, '');

/** Parts of a host name that say "the front door" or an environment, not which service answers. */
const GATEWAY_LABEL = /^(apis?|gateway|gw|www|web|app|public|edge|proxy|bff|backend|rest|v\d+|dev|development|test|qa|uat|int|stage|staging|sandbox|preview|preprod|prod|production|live)\d*$/;

/** Common generic TLDs; any two-letter label is taken as a country TLD. Anything else (prod, corp, lan, ...) is private. */
const PUBLIC_TLD = new Set('com net org io ai dev app cloud co biz info gov edu mil int xyz tech online site me tv us uk eu de fr in jp cn au ca'.split(' '));
const PRIVATE_SUFFIX = /\.(local|localdomain|internal|intranet|corp|lan|home|svc|cluster|consul|private)$/;
const PRIVATE_IP = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/;

/**
 * Where an unknown host points. Returns the target's name for an internal service that is not in the model,
 * 'external' for a public host, or 'unknown' for a placeholder or the caller itself (localhost).
 */
export function classifyHost(raw: string, internalDomains: string[], knownInternal: Set<string>): { kind: 'unmapped' | 'external' | 'unknown'; name: string; why: string; /** The internal domain it is in, when the host does not say which service answers there. */ domain?: string } {
  const host = raw.toLowerCase().replace(/:\d+$/, '').replace(/\.$/, '');
  if (/^\[?::1\]?(:\d+)?$/.test(raw.trim())) return { kind: 'unknown', name: '::1', why: 'host "::1" is the caller itself' };
  const h = normalizeHost(raw);
  if (!h || host.includes('{')) return { kind: 'unknown', name: h, why: `host is a placeholder in "${raw}"` };
  if (h === 'localhost' || /^127\./.test(h) || h === '0.0.0.0') return { kind: 'unknown', name: h, why: `host "${h}" is the caller itself` };
  const cluster = /\.svc(\.cluster\.local)?$/.test(host);
  const first = h.split('.')[0];
  if (cluster) return { kind: 'unmapped', name: first, why: `cluster service "${first}" is not in the map` };
  if (knownInternal.has(h)) return { kind: 'unmapped', name: h, why: `service "${h}" (named in deployment facts) is not in the map` };
  // The closest one: a host listed itself says more than its parent domain.
  const dom = internalDomains.map(hostOf).filter((d) => d && (h === d || h.endsWith(`.${d}`))).sort((a, b) => b.length - a.length)[0];
  if (dom) {
    const name = h === dom ? h : h.slice(0, -dom.length - 1);
    return { kind: 'unmapped', name, why: `"${h}" is in internal domain ${dom}; service not in the map`, ...(h === dom || name.split(/[.-]/).every((l) => GATEWAY_LABEL.test(l)) ? { domain: dom } : {}) };
  }
  if (/^\d+(\.\d+){3}$/.test(h)) return PRIVATE_IP.test(h) ? { kind: 'unmapped', name: h, why: `private address ${h} is not in the map` } : { kind: 'external', name: h, why: `external address ${h}` };
  if (!h.includes('.')) return { kind: 'unmapped', name: h, why: `service "${h}" is not in the map` };
  const tld = h.split('.').pop()!;
  if (PRIVATE_SUFFIX.test(h) || !(tld.length === 2 || PUBLIC_TLD.has(tld))) return { kind: 'unmapped', name: h, why: `internal host "${h}" is not in the map` };
  return { kind: 'external', name: h, why: `external host ${h}` };
}

export function splitUrl(u: string): { scheme: string | null; host: string | null; path: string } {
  const m = /^([a-z][a-z0-9+.-]*):\/\/([^/]*)(.*)$/i.exec(u);
  if (m) return { scheme: m[1].toLowerCase(), host: m[2], path: m[3] || '/' };
  if (u.startsWith('/')) return { scheme: null, host: null, path: u };
  const i = u.indexOf('/');
  return i < 0 ? { scheme: null, host: u, path: '/' } : { scheme: null, host: u.slice(0, i), path: u.slice(i) };
}

export function segs(p: string): string[] {
  return p.split('?')[0].split('/').filter(Boolean);
}
/** What a caller sends as the path. A SOAP endpoint's path is "<address> <operation>": the operation travels in the body. */
export const addressOf = (d: { protocol?: string | null; path: string }): string => (d.protocol === 'SOAP' ? d.path.split(' ')[0] : d.path);
/** Score how well a call path matches an endpoint path; -1 = no match. A wildcard scores just below the same match spelled out. */
export function pathScore(callPath: string, epPath: string): number {
  const a = segs(callPath);
  const b = segs(epPath);
  const last = b.at(-1);
  if (last && a.at(-1) !== last) {
    const under = (n: number) => pathScore(a.slice(0, n).join('/'), b.slice(0, -1).join('/'));
    if (last === '**') {
      const s = a.length < b.length - 1 ? -1 : under(b.length - 1);
      return s < 0 ? -1 : Math.max(0, s - 0.25);
    }
    if (/^\*\.\w+$/.test(last)) {
      const s = a.length >= b.length && a.at(-1)!.toLowerCase().endsWith(last.slice(1).toLowerCase()) ? under(b.length - 1) : -1;
      return s < 0 ? -1 : s + 2.5;
    }
  }
  if (a.length !== b.length) return -1;
  let score = 0;
  for (let i = 0; i < a.length; i++) {
    const wa = a[i].includes('{');
    const wb = b[i].includes('{');
    // exact literal 3 > param-to-param 2 > caller literal into endpoint param 1 > caller placeholder onto endpoint literal 0
    if (wa && wb) score += 2;
    else if (wb) score += 1;
    else if (wa) continue;
    else if (a[i].toLowerCase() !== b[i].toLowerCase()) return -1;
    else score += 3;
  }
  return score;
}

/** A browser or mobile app (runtime platform set by the React pack): its calls leave from the user's device. */
export const clientApp = (s: { data: any } | undefined) => /^(Browser|Mobile)$/.test(String(s?.data?.runtime?.platform ?? ''));

/** Request-like, two-way traffic over one connection. Its paths are "<server path or namespace>[ <event>]". */
export const isSocket = (protocol: string | null | undefined): boolean => protocol === 'WebSocket';
/** A message from the server to clients that are already connected, over a socket they opened. */
export const isSocketPush = (protocol: string | null | undefined): boolean => protocol === 'WebSocket_Publish';
/** `server` tells two servers on one path apart: "/ (port 8082)". */
export function socketParts(p: string | null | undefined): { path: string; event: string | null; server: string | null } {
  const [, at, server] = /^(.*?)(?: \(((?:port|server) \w+)\))?$/s.exec(p ?? '')!;
  const i = at.indexOf(' ');
  return i < 0 ? { path: at || '/', event: null, server: server ?? null } : { path: at.slice(0, i) || '/', event: at.slice(i + 1), server: server ?? null };
}
/** External name of an edge to clients the map does not hold. */
export const SOCKET_CLIENTS = 'WebSocket clients';

type Match = { key: string; service: string; how: string; exact: boolean; ties: number } | { tied: string[] } | null;
/**
 * WebSocket endpoint for a client's connection or message. Event names must be equal. Best first: the same path; a
 * server with no path set (accepts any); the end of a path when the base URL is unknown; for a plain connection, a
 * GET route on the same path, since a handshake is a GET request and not every framework's sockets are recognised.
 */
export function matchSocket(m: Model, c: any, callPath: string, service: string | null, baseKnown: boolean, host: string | null = null): Match {
  const want = socketParts(callPath);
  const port = /:(\d+)$/.exec(host ?? '')?.[1];
  const hits: { key: string; service: string; rank: number; score: number; how: string }[] = [];
  for (const ep of m.endpoints.values()) {
    if (service ? ep.service !== service : ep.service === c.service || clientApp(m.services.get(ep.service))) continue;
    const d = ep.data;
    if (!isSocket(d.protocol)) {
      const score = !want.event && segs(want.path).length && (d.method === 'GET' || d.method === 'ANY') ? pathScore(want.path, addressOf(d)) : -1;
      if (score >= 3) hits.push({ key: ep.key, service: ep.service, rank: 4, score, how: `matched ${d.method} ${d.path} (a WebSocket handshake is a GET request)` });
      continue;
    }
    const have = socketParts(d.path);
    if (have.event !== want.event && !(have.event === '*' && want.event)) continue;
    // A named port settles which of two servers on one path is meant.
    const onPort = port && have.server?.startsWith('port ') ? have.server === `port ${port}` : null;
    if (onPort === false) continue;
    const any = (have.event === '*' ? -1 : 0) + (onPort ? 1 : 0);
    const score = pathScore(want.path, have.path);
    const tail = segs(want.path);
    if (score >= 0) hits.push({ key: ep.key, service: ep.service, rank: 0, score: score + any, how: `matched ${d.path}` });
    else if (d.any_path) hits.push({ key: ep.key, service: ep.service, rank: 2, score: any, how: `matched ${d.path} (the server sets no path, so it accepts any)` });
    else if (!baseKnown && tail.length && segs(have.path).length > tail.length && pathScore(tail.join('/'), segs(have.path).slice(-tail.length).join('/')) >= 3) hits.push({ key: ep.key, service: ep.service, rank: 1, score: any, how: `matched the end of ${d.path} (base URL unknown)` });
  }
  if (!hits.length) return null;
  hits.sort((x, y) => x.rank - y.rank || y.score - x.score);
  const top = hits.filter((h) => h.rank === hits[0].rank && h.score === hits[0].score);
  const services = [...new Set(top.map((h) => h.service))];
  if (services.length > 1) return { tied: services };
  return { key: top[0].key, service: top[0].service, how: top[0].how, exact: top[0].rank === 0, ties: top.length - 1 };
}

/**
 * Endpoint for a client app's call from its method and path alone. Tried in order: the whole path; when the base URL
 * is unknown (it may hold a prefix), the end of an endpoint's path; the path without a leading "/api" (a proxy that
 * strips it). At least one literal segment must match. Several services matching equally well is no answer. A call to
 * the app's own origin goes to its own API routes first (Next.js).
 */
export function matchByPath(m: Model, c: any, callPath: string, baseKnown: boolean, sameOrigin = false): Match {
  const want = segs(callPath);
  if (!want.length) return null;
  const hits: { key: string; service: string; rank: number; score: number; how: string }[] = [];
  for (const ep of m.endpoints.values()) {
    const method = ep.data.method;
    const own = ep.service === c.service;
    if (method === 'N/A' || (own ? !sameOrigin : clientApp(m.services.get(ep.service)))) continue;
    if (c.method && method && c.method !== method && method !== 'ANY') continue;
    const have = segs(addressOf(ep.data));
    const tries: [number, string[], string[], string][] = [[own ? -1 : 0, want, have, `matched ${ep.data.path}`]];
    if (own) tries.length = 1;
    else if (!baseKnown && have.length > want.length) tries.push([1, want, have.slice(-want.length), `matched the end of ${ep.data.path} (base URL unknown)`]);
    if (!own && want.length > 1 && /^api$/i.test(want[0])) tries.push([2, want.slice(1), have, `matched ${ep.data.path} without the /${want[0]} prefix`]);
    for (const [rank, a, b, how] of tries) {
      const score = pathScore(a.join('/'), b.join('/'));
      if (score < 2.5) continue; // one literal segment, or a wildcard's literal part
      hits.push({ key: ep.key, service: ep.service, rank, score, how });
      break;
    }
  }
  if (!hits.length) return null;
  hits.sort((x, y) => x.rank - y.rank || y.score - x.score);
  const top = hits.filter((h) => h.rank === hits[0].rank && h.score === hits[0].score);
  const services = [...new Set(top.map((h) => h.service))];
  if (services.length > 1) return { tied: services };
  return { key: top[0].key, service: top[0].service, how: top[0].how, exact: top[0].rank <= 0, ties: top.length - 1 };
}

export const isRpc = (protocol: string | null | undefined): boolean => /^gRPC$/i.test(protocol ?? '');
/** "dns:///quotes:50051", "static://quotes:50051": how to find the host, not a part of it. */
const bareTarget = (a: string) => a.replace(/^(?:dns|passthrough|xds|discovery|kubernetes|consul|ipv4)(?::\/\/[^/]*\/|:(?!\/\/))/i, '').replace(/^(?:static|direct|kubernetes|k8s|consul|discovery):\/\//i, '');
/** Services that implement a gRPC method. The package has to agree, unless one side was read without its .proto file. */
export function matchRpc(m: Model, c: any, callPath: string, service: string | null = null): Match {
  const parts = (p: string) => { const [full = '', method = ''] = segs(p); return { full, method, name: full.split('.').pop()!, pkg: full.includes('.') }; };
  const want = parts(callPath);
  if (!want.method) return null;
  const hits = [...m.endpoints.values()].flatMap((ep) => {
    if (!isRpc(ep.data.protocol) || (service ? ep.service !== service : ep.service === c.service)) return [];
    const have = parts(ep.data.path);
    if (have.method !== want.method || have.name !== want.name || (have.full !== want.full && have.pkg && want.pkg)) return [];
    return [{ key: ep.key, service: ep.service, exact: have.full === want.full }];
  });
  const top = hits.some((h) => h.exact) ? hits.filter((h) => h.exact) : hits;
  if (!top.length) return null;
  const services = [...new Set(top.map((h) => h.service))];
  if (services.length > 1) return { tied: services };
  return { key: top[0].key, service: top[0].service, how: `implements ${callPath.slice(1)}${top[0].exact ? '' : ' (package name not known on both sides)'}`, exact: top[0].exact, ties: top.length - 1 };
}

/** Paths every other service has: a match on one says nothing about who answers. */
const genericPath = (p: string) => /^\/(api\/)?(v\d+\/)?(actuator\/)?(health\w*|healthz|livez?|liveness|readyz?|readiness|alive|ping|pong|status|heartbeat|metrics|info|version|favicon\.ico|robots\.txt)?(\/(live|ready|liveness|readiness))?\/?$/i.test(p.split('?')[0]);

export interface OwnHost {
  host: string;
  service: string;
  /** Client apps that call the host. */
  apps: string[];
  /** Distinct calls (method and path) to the host, paths like /health left out; and how many are endpoints of the service. */
  calls: number;
  matched: number;
  evidence: { call: string; endpoint: string; app: string; call_key: string; citations: any[] }[];
  summary: string;
  /** Either one links the calls. */
  fix: { internal_domain: string; manual_fact: { key: string; kind: 'manual'; scope: null; name: string; value: string } };
}
const OWN_HOST_MIN = 3;
/**
 * Public hosts that are probably the organisation's own API: calls of its browser and mobile apps match endpoints of
 * one service there, method and path alike. Only reported, never linked: a wrong link would hide data that really goes
 * to a third party. The bar:
 *  - a call matches when the method is known and equal and the paths are the same segment for segment, a {placeholder}
 *    only against a {placeholder}, with a literal in it; "/", /health and the like do not count;
 *  - three distinct calls on at least two paths: one or two shared paths (POST /login, GET /users) are common between
 *    unrelated APIs, three with their methods on one service hardly ever;
 *  - at least half of the calls to the host match, so that a large third-party API that happens to share a few does not;
 *  - no other service matches a call this one does not, and none matches all the same calls.
 */
export function probableOwnHosts(m: Model): OwnHost[] {
  const shape = (p: string) => segs(p).map((s) => (s.includes('{') ? '{}' : s.toLowerCase()));
  const usable = (method: string | null | undefined, p: string | null | undefined): p is string => !!method && !/^(ANY|N\/A)$/i.test(method) && !!p && !p.includes('*') && !genericPath(p) && shape(p).some((s) => s !== '{}');
  const id = (method: string, p: string) => `${method.toUpperCase()} /${shape(p).join('/')}`;
  const eps = new Map<string, Map<string, string>>(); // "GET /users/{}" -> service -> endpoint key
  for (const ep of m.endpoints.values()) {
    if (!usable(ep.data.method, ep.data.path) || clientApp(m.services.get(ep.service)) || /Consumer|WebSocket|SOAP|gRPC/i.test(ep.data.protocol ?? '')) continue;
    const k = id(ep.data.method, ep.data.path);
    (eps.get(k) ?? eps.set(k, new Map()).get(k)!).set(ep.service, ep.key);
  }
  const hosts = new Map<string, { calls: Map<string, Edge>; apps: Set<string> }>();
  for (const e of m.edges) {
    if (e.status !== 'external' || !e.target_host || isSocket(e.protocol) || isSocketPush(e.protocol) || !clientApp(m.services.get(e.from_service))) continue;
    const x = hosts.get(e.target_host) ?? hosts.set(e.target_host, { calls: new Map(), apps: new Set() }).get(e.target_host)!;
    x.apps.add(e.from_service);
    if (e.path && !genericPath(e.path)) {
      const k = usable(e.method, e.path) ? id(e.method!, e.path) : `? ${e.method} ${e.path}`;
      if (!x.calls.has(k)) x.calls.set(k, e);
    }
  }
  const out: OwnHost[] = [];
  for (const [host, { calls, apps }] of hosts) {
    const by = new Map<string, string[]>(); // service -> calls it has an endpoint for
    for (const k of calls.keys()) for (const svc of eps.get(k)?.keys() ?? []) by.set(svc, [...(by.get(svc) ?? []), k]);
    const [best, ...rest] = [...by].sort((a, b) => b[1].length - a[1].length);
    if (!best || best[1].length < OWN_HOST_MIN || new Set(best[1].map((k) => k.slice(k.indexOf(' ')))).size < 2 || best[1].length * 2 < calls.size) continue;
    if (rest.some(([, ks]) => ks.length === best[1].length || ks.some((k) => !best[1].includes(k)))) continue;
    const service = best[0];
    out.push({
      host, service, apps: [...apps].sort(), calls: calls.size, matched: best[1].length,
      evidence: best[1].map((k) => { const e = calls.get(k)!; return { call: `${e.method} ${e.path}`, endpoint: eps.get(k)!.get(service)!, app: e.from_service, call_key: e.call_key, citations: e.citations }; }),
      summary: `${host} is probably your own API: ${best[1].length} of ${calls.size} distinct calls of ${[...apps].sort().join(', ')} match endpoints of ${service} on method and path, but it is on a public domain and so counts as a third party. If it is yours, add ${host} to internal_domains in the taxonomy, or map it to ${service} with a manual fact.`,
      fix: { internal_domain: host, manual_fact: { key: `manual||${host}`, kind: 'manual', scope: null, name: host, value: service } },
    });
  }
  return out.sort((a, b) => b.matched - a.matched || a.host.localeCompare(b.host));
}

export function link(m: Model): Edge[] {
  const hostIdx = new Map<string, { svc: string; how: string }>();
  for (const s of m.services.values()) hostIdx.set(s.name.toLowerCase(), { svc: s.name, how: 'service name' });
  // A service's own name beats another's alias.
  for (const s of m.services.values())
    for (const a of s.data.aliases ?? []) if (!hostIdx.has(normalizeHost(a))) hostIdx.set(normalizeHost(a), { svc: s.name, how: 'service alias' });
  const { env, cfg } = factValues(m);
  /** Manual facts for part of a host only, longest path first. */
  const pathIdx: { host: string; at: string[]; svc: string; name: string }[] = [];
  // What a person or an agent mapped by hand comes last, so it wins.
  for (const manual of [false, true])
    for (const f of m.facts)
      if ((manual ? f.kind === 'manual' : f.kind === 'compose_service' || f.kind === 'app_name') && f.name && f.value && m.services.has(f.value)) {
        const at = manual ? segs(splitUrl(String(f.name).trim().replace(/[?#].*$/, '')).path.replace(/\/\*+$/, '')) : [];
        if (at.length) pathIdx.push({ host: hostOf(String(f.name)), at, svc: f.value, name: String(f.name) });
        else hostIdx.set(manual ? hostOf(String(f.name)) : normalizeHost(f.name), { svc: f.value, how: `${f.kind} fact` });
      }
  pathIdx.sort((a, b) => b.at.length - a.at.length);
  const consts = new Map<string, Set<string>>(); // constant name (qualified and bare), and "service|name" for one in a service's folder -> values
  for (const f of m.facts)
    if (f.kind === 'constant' && f.value != null)
      for (const n of new Set<string>([f.name, String(f.name).split('.').pop()!]))
        for (const k of f.scope ? [n, `${f.scope}|${n}`] : [n]) (consts.get(k) ?? consts.set(k, new Set()).get(k)!).add(String(f.value));
  const topicOf = (raw: string, scope: string, trace: string[]) => resolveTopic(raw, scope, env, cfg, consts, trace);
  // Hosts named by deployment facts whose service was not uploaded: still internal.
  const knownInternal = new Set<string>();
  for (const f of m.facts) if ((f.kind === 'compose_service' || f.kind === 'app_name') && f.name) knownInternal.add(normalizeHost(String(f.name)));
  const internalDomains = ((m.taxonomy as any)?.internal_domains ?? []) as string[];
  const consumers = new Map<string, string[]>();
  const patterns: { re: RegExp; glob: string; key: string }[] = []; // pattern subscriptions (Redis PSUBSCRIBE, PatternTopic)
  for (const ep of m.endpoints.values())
    if (/Consumer/i.test(ep.data.protocol)) {
      const t = topicOf(ep.data.path, ep.service, []);
      if (ep.data.topic_pattern) patterns.push({ re: globRe(t), glob: t, key: ep.key });
      else consumers.set(t, [...(consumers.get(t) ?? []), ep.key]);
    }

  const edges: Edge[] = [];
  /** Pushes wait until every connection is linked: the connections say who is listening. */
  const pushes: ((status: Edge['status'], extra: Partial<Edge>) => Edge)[] = [];
  for (const c of m.calls.values()) {
    const from = m.services.get(c.service)!;
    const base = (status: Edge['status'], extra: Partial<Edge>): Edge => {
      const to = extra.to_service ? m.services.get(extra.to_service) : null;
      const target = extra.to_endpoint ? m.endpoints.get(extra.to_endpoint) : null;
      return {
        key: `${c.key}->${extra.to_endpoint ?? extra.to_service ?? extra.external_name ?? extra.target_host ?? '?'}`,
        call_key: c.key,
        from_service: c.service,
        from_endpoint: c.source_endpoint ?? null,
        step_order: c.step_order ?? null,
        to_service: null,
        to_endpoint: null,
        external_name: null,
        target_host: null,
        protocol: c.protocol,
        method: c.method ?? null,
        path: c.path ?? null,
        is_async: c.is_async ?? PUBLISH.test(c.protocol),
        status,
        confidence: 'Low',
        resolution: [],
        crosses_trust_boundary: to ? to.trust_boundary !== from.trust_boundary : status === 'external',
        tls: c.tls ?? null,
        auth: c.auth ?? null,
        highest_sensitivity:
          highestSensitivity([...(c.request_fields ?? []), ...(c.response_fields ?? []), ...(target?.data.request_schema ?? []), ...(target?.data.response_schema ?? [])]),
        citations: c.citations ?? [],
        ...extra,
      };
    };

    if (isSocketPush(c.protocol)) {
      pushes.push((status, extra) => base(status, { path: c.topic ?? c.path ?? null, ...extra }));
      continue;
    }
    // Topics
    if (PUBLISH.test(c.protocol)) {
      const trace: string[] = [];
      const topic = topicOf(c.topic ?? c.path ?? '', c.service, trace);
      const subs = [...(consumers.get(topic) ?? []), ...patterns.filter((p) => p.re.test(topic)).map((p) => p.key)];
      if (!subs.length) {
        edges.push(base('unresolved', { path: topic, resolution: [...trace, /^\{[^}]*\}$|\$\{/.test(topic) ? `topic name "${topic}" could not be resolved (unknown constant or config key)` : `no consumer found for topic "${topic}"`] }));
        continue;
      }
      for (const k of subs) {
        const ep = m.endpoints.get(k)!;
        const glob = patterns.find((p) => p.key === k)?.glob;
        edges.push(base('linked', { to_service: ep.service, to_endpoint: k, confidence: glob ? 'Medium' : 'High', path: topic, resolution: [...trace, glob ? `topic "${topic}" matches pattern subscription "${glob}" of ${ep.service}` : `topic "${topic}" consumed by ${ep.service}`] }));
      }
      continue;
    }

    const trace: string[] = [];
    let url = c.url_template ?? '';
    if (!url && c.host?.value) url = (c.host.kind === 'env' ? `\${env:${c.host.value}${c.host.default ? ':' + c.host.default : ''}}` : c.host.value) + (c.path ?? '');
    url = resolveStr(url, c.service, env, cfg, trace);
    const rpc = isRpc(c.protocol);
    if (rpc) {
      // The address may come from the environment, in any form a channel accepts.
      const at = bareTarget(url.replace(/^grpcs?:\/\//i, ''));
      const web = /^(https?):\/\//i.exec(at)?.[1].toLowerCase();
      url = `${web === 'https' || (!web && /^grpcs:/i.test(url)) ? 'grpcs' : 'grpc'}://${at.replace(/^https?:\/\//i, '').replace(/([^/])\/{2,}/g, '$1/')}`;
    }
    const { scheme, host: rawHost, path } = splitUrl(url);
    // user:password@host: the credentials are not part of the host, and must not reach target names or traces.
    const host = scheme && rawHost ? rawHost.replace(/^.*@/, '') : rawHost;
    const tls = c.tls ?? (scheme === 'https' || scheme === 'grpcs' || scheme === 'wss' ? true : scheme === 'http' || scheme === 'ws' ? false : null);
    /** Strategy 6. Returns true when it settled the call (linked, or tied between services). */
    const pathOnly = (why: string, baseKnown: boolean): boolean => {
      if (!clientApp(from)) return false;
      const r = isSocket(c.protocol) ? matchSocket(m, c, path, null, baseKnown, host) : matchByPath(m, c, path, baseKnown, !host);
      if (!r) return false;
      if ('tied' in r) {
        edges.push(base('unresolved', { path, resolution: [...trace, why, `${c.method ?? ''} ${path} matches endpoints of ${r.tied.join(', ')} equally well; a manual fact or the app's base URL would settle it`] }));
        return true;
      }
      trace.push(why, `${c.method ?? ''} ${path} ${r.how} of ${r.service}${r.ties ? ` (${r.ties} other equal matches)` : ''}`);
      edges.push(base('linked', { tls: (scheme === 'https' || scheme === 'wss') && host && classifyHost(host, [], new Set()).kind !== 'unknown' ? true : null, path, to_service: r.service, to_endpoint: r.key, confidence: r.exact && !r.ties ? 'Medium' : 'Low', resolution: trace }));
      return true;
    };
    /** Strategy 8. Returns true when it settled the call. */
    const byMethod = (why: string): boolean => {
      const r = rpc ? matchRpc(m, c, path) : null;
      if (!r) return false;
      if ('tied' in r) edges.push(base('unresolved', { tls, path, resolution: [...trace, why, `${path.slice(1)} is implemented by ${r.tied.join(', ')}; the address, or a manual fact, would settle it`] }));
      else edges.push(base('linked', { tls, path, to_service: r.service, to_endpoint: r.key, confidence: r.exact ? 'Medium' : 'Low', resolution: [...trace, why, `${r.service} is the only service that ${r.how}`] }));
      return true;
    };
    if (rpc && (!host || /[{}]/.test(host)) && byMethod(`address could not be resolved from "${c.url_template ?? ''}"`)) continue;
    if (!host || host.includes('${')) {
      if (pathOnly(host ? `base URL could not be resolved from "${c.url_template ?? ''}"` : `"${path}" has no host: a same-origin call from ${from.data.runtime?.platform === 'Mobile' ? 'a mobile' : 'a browser'} app`, !host)) continue;
      edges.push(base('unresolved', { tls, resolution: [...trace, clientApp(from) && !host ? `no endpoint in the map matches ${c.method ?? ''} ${path}` : `host could not be resolved from "${c.url_template ?? ''}"`] }));
      continue;
    }
    const h = normalizeHost(host);
    const parts = segs(path);
    const below = pathIdx.find((x) => x.host === h && x.at.every((s, i) => s.includes('{') ? i < parts.length : s.toLowerCase() === parts[i]?.toLowerCase()));
    const hit = below ? { svc: below.svc, how: `manual fact for ${below.name}` } : hostIdx.get(h) ?? hostIdx.get(h.split('.')[0]);
    if (!hit) {
      const t = classifyHost(host, internalDomains, knownInternal);
      if (t.kind !== 'external' && byMethod(t.why)) continue;
      if (t.kind === 'unknown' && pathOnly(t.why, !host.includes('{'))) continue;
      // The organisation's own domain, but which service answers there is only in its gateway or DNS. A path every service has proves nothing.
      if (t.domain && !genericPath(path) && pathOnly(`"${h}" is in internal domain ${t.domain}`, true)) continue;
      if (t.kind === 'external') edges.push(base('external', { tls, path, external_name: t.name, target_host: t.name, confidence: 'Medium', resolution: [...trace, t.why] }));
      else if (t.kind === 'unmapped') edges.push(base('unmapped', { tls, path, target_host: t.name, confidence: 'Medium', resolution: [...trace, t.why] }));
      else edges.push(base('unresolved', { tls, resolution: [...trace, t.why] }));
      continue;
    }
    trace.push(`host "${h}" -> ${hit.svc} (${hit.how})`);
    const target = m.services.get(hit.svc)!;
    if (isSocket(c.protocol)) {
      const r = matchSocket(m, c, path, hit.svc, true, host);
      if (r && 'key' in r) edges.push(base('linked', { tls, path, to_service: hit.svc, to_endpoint: r.key, confidence: r.exact && !r.ties ? 'High' : 'Medium', resolution: [...trace, `${path} ${r.how}`] }));
      else edges.push(base('service_only', { tls, path, to_service: hit.svc, confidence: 'Medium', resolution: [...trace, `no WebSocket endpoint of ${hit.svc} matches ${path}`] }));
      continue;
    }
    if (rpc) {
      const r = matchRpc(m, c, path, hit.svc);
      if (r && 'key' in r) edges.push(base('linked', { tls, path, to_service: hit.svc, to_endpoint: r.key, confidence: r.exact ? 'High' : 'Medium', resolution: [...trace, `${hit.svc} ${r.how}`] }));
      else edges.push(base('service_only', { tls, path, to_service: hit.svc, confidence: 'Medium', resolution: [...trace, `no gRPC method of ${hit.svc} in the map is ${path.slice(1)}`] }));
      continue;
    }
    let best: { k: string; s: number } | null = null;
    let ties = 0;
    // A gateway that sends /billing to one service often strips that part.
    const stripped = below ? `/${parts.slice(below.at.length).join('/')}` : null;
    let short = false;
    for (const p of stripped ? [path, stripped] : [path]) {
      if (best) break;
      short = p !== path;
      for (const k of target.endpoint_keys) {
        const ep = m.endpoints.get(k)!;
        if (c.method && ep.data.method && ep.data.method !== 'N/A' && c.method !== ep.data.method && ep.data.method !== 'ANY') continue;
        const s = pathScore(p, addressOf(ep.data));
        if (s < 0) continue;
        if (!best || s > best.s) {
          best = { k, s };
          ties = 0;
        } else if (s === best.s) ties++;
      }
    }
    if (best) {
      trace.push(`${c.method ?? ''} ${path} matched ${m.endpoints.get(best.k)!.data.path}${short ? ` without /${below!.at.join('/')}` : ''}${ties ? ` (${ties} other equal matches)` : ''}`);
      edges.push(base('linked', { tls, path, to_service: hit.svc, to_endpoint: best.k, confidence: ties || short ? 'Medium' : 'High', resolution: trace }));
    } else {
      trace.push(`no endpoint of ${hit.svc} matches ${c.method ?? ''} ${path}`);
      edges.push(base('service_only', { tls, path, to_service: hit.svc, confidence: 'Medium', resolution: trace }));
    }
  }
  const open = edges.filter((e) => isSocket(e.protocol) && e.to_service && Array.isArray(m.calls.get(e.call_key)?.listens));
  for (const make of pushes) {
    const probe = make('external', { external_name: SOCKET_CLIENTS, target_host: SOCKET_CLIENTS, confidence: 'Medium' });
    const want = socketParts(probe.path);
    const apps = new Map<string, Edge>();
    for (const e of open) {
      const at = socketParts(e.to_endpoint ? m.endpoints.get(e.to_endpoint)!.data.path : e.path);
      const heard = m.calls.get(e.call_key).listens as string[];
      if (e.to_service === probe.from_service && !apps.has(e.from_service) && pathScore(at.path, want.path) >= 0 && (!want.event || heard.includes(want.event) || heard.includes('*'))) apps.set(e.from_service, e);
    }
    if (!apps.size) edges.push({ ...probe, resolution: [`sent to clients connected to ${want.path}; no app in the map ${want.event ? `listens for "${want.event}" there` : 'opens that socket'}`] });
    // The app has no endpoint of its own to link to: it receives this over the connection it opened.
    for (const [app, e] of apps) edges.push(make('service_only', { to_service: app, tls: e.tls, confidence: e.confidence, resolution: [`${app} is connected to ${want.path}${want.event ? ` and listens for "${want.event}"` : ''}`] }));
  }
  return edges;
}

/**
 * A topic or queue name as both ends know it: config placeholders substituted, a bare {CONSTANT} looked up in
 * constant facts (the caller's own constant first, else the name must have one value), and SQS queue URLs / SNS-SQS ARNs cut to the queue or topic name.
 */
export function resolveTopic(raw: string, scope: string, env: Map<string, string>, cfg: Map<string, string>, consts: Map<string, Set<string>>, trace: string[]): string {
  let t = resolveStr(raw.trim(), scope, env, cfg, trace);
  t = t.replace(/^\{([\w.]+)\}$/, (all, n: string) => {
    const bare = n.split('.').pop()!;
    const own = [consts.get(`${scope}|${n}`), consts.get(`${scope}|${bare}`)].find((x) => x?.size === 1);
    const vs = own ?? consts.get(n) ?? consts.get(bare);
    if (vs?.size !== 1) return all;
    const v = [...vs][0];
    trace.push(`constant ${n} = ${v}`);
    return v;
  });
  t = resolveStr(t, scope, env, cfg, trace);
  const url = /^https?:\/\/sqs[.\w-]*amazonaws\.com(?:\.cn)?\/\d+\/([^/?#]+)/i.exec(t) ?? /^https?:\/\/[^/]+\/(?:\d+|queue)\/([^/?#]+)$/i.exec(t);
  if (url) return url[1];
  const arn = /^arn:aws[\w-]*:(?:sns|sqs):[^:]*:[^:]*:([^:]+)$/.exec(t);
  return arn ? arn[1] : t;
}

/** Redis-style glob (* ? [abc]) as an anchored regex. */
export function globRe(g: string): RegExp {
  let r = '';
  for (let i = 0; i < g.length; i++) {
    const c = g[i];
    if (c === '*') r += '.*';
    else if (c === '?') r += '.';
    else if (c === '[') {
      const j = g.indexOf(']', i + 1);
      if (j > i) {
        r += `[${g.slice(i + 1, j).replace(/\\/g, '\\\\')}]`;
        i = j;
      } else r += '\\[';
    } else if (c === '\\' && i + 1 < g.length) r += g[++i].replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    else r += c.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${r}$`);
}

/**
 * Env and config values as "service|NAME", or "|NAME" for facts of no service. Two scan folders can set the same
 * variable differently outside every service: each service then gets the value of its own folder.
 */
export function factValues(m: Model): { env: Map<string, string>; cfg: Map<string, string> } {
  const env = new Map<string, string>();
  const cfg = new Map<string, string>();
  const at = (d: any) => `${d.repo}\u0000${d.path_prefix ?? ''}`;
  const folders = new Map<string, { to: Map<string, string>; name: string; value: string }[]>();
  for (const f of m.facts) {
    const to = f.value == null ? null : f.kind === 'env_var' ? env : f.kind === 'config' ? cfg : null;
    if (!to) continue;
    to.set(`${f.scope ?? ''}|${f.name}`, f.value);
    if (!f.scope && f.repo) (folders.get(at(f)) ?? folders.set(at(f), []).get(at(f))!).push({ to, name: f.name, value: f.value });
  }
  if (folders.size > 1)
    for (const s of m.services.values()) {
      const own = new Set<string>(); // set here, so a later file of the folder wins as it does globally
      for (const { to, name, value } of folders.get(at(s.data)) ?? []) {
        const k = `${s.name}|${name}`;
        if (to.has(k) && !own.has(k)) continue;
        to.set(k, value);
        own.add(k);
      }
    }
  return { env, cfg };
}

/** Substitutes ${env:NAME[:default]} and ${cfg:key[:default]} placeholders. */
export function resolveStr(s: string, scope: string, env: Map<string, string>, cfg: Map<string, string>, trace: string[]): string {
  for (let i = 0; i < 5 && s.includes('${'); i++) {
    s = s.replace(/\$\{(env|cfg):([^}:]+)(?::([^}]*))?\}/g, (all, kind, name, def) => {
      const m = kind === 'env' ? env : cfg;
      const v = m.get(`${scope}|${name}`) ?? m.get(`|${name}`);
      if (v != null) {
        trace.push(`${kind} ${name} = ${v}`);
        return v;
      }
      if (def != null && def !== '') {
        trace.push(`${kind} ${name} unset, default ${def}`);
        return def;
      }
      return all;
    });
  }
  return s;
}
