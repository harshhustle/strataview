/**
 * Deterministic linker: outbound call -> target service -> target endpoint.
 *
 * Resolution strategies (each leaves a trace in `resolution`):
 *  1. env vars:      ${env:NAME[:default]} looked up in env_var facts (scope = calling service, then global), then default
 *  2. config keys:   ${cfg:key} looked up in config facts of the calling service
 *  3. hostnames:     service names, service aliases, compose_service facts, app_name facts
 *  4. topics:        publish topic == consumer endpoint topic, both resolved through env/config, shared constants
 *                    (constant facts, e.g. a Topics class in a library repo) and queue URLs / ARNs cut to their name
 *  5. manual:        manual facts map a hostname (or url prefix) to a service
 * Paths are compared segment by segment; {placeholders} match any segment.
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
    .replace(/\.svc(\.cluster\.local)?$/, '')
    .replace(/\.(default|[a-z0-9-]+)\.svc$/, '')
    .trim();
}

/** Common generic TLDs; any two-letter label is taken as a country TLD. Anything else (prod, corp, lan, ...) is private. */
const PUBLIC_TLD = new Set('com net org io ai dev app cloud co biz info gov edu mil int xyz tech online site me tv us uk eu de fr in jp cn au ca'.split(' '));
const PRIVATE_SUFFIX = /\.(local|localdomain|internal|intranet|corp|lan|home|svc|cluster|consul|private)$/;
const PRIVATE_IP = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/;

/**
 * Where an unknown host points. Returns the target's name for an internal service that is not in the model,
 * 'external' for a public host, or 'unknown' for a placeholder or the caller itself (localhost).
 */
export function classifyHost(raw: string, internalDomains: string[], knownInternal: Set<string>): { kind: 'unmapped' | 'external' | 'unknown'; name: string; why: string } {
  const host = raw.toLowerCase().replace(/:\d+$/, '');
  const h = normalizeHost(raw);
  if (!h || host.includes('{')) return { kind: 'unknown', name: h, why: `host is a placeholder in "${raw}"` };
  if (h === 'localhost' || /^127\./.test(h) || h === '0.0.0.0') return { kind: 'unknown', name: h, why: `host "${h}" is the caller itself` };
  const cluster = /\.svc(\.cluster\.local)?$/.test(host);
  const first = h.split('.')[0];
  if (cluster) return { kind: 'unmapped', name: first, why: `cluster service "${first}" is not in the map` };
  if (knownInternal.has(h)) return { kind: 'unmapped', name: h, why: `service "${h}" (named in deployment facts) is not in the map` };
  const dom = internalDomains.map((d) => d.toLowerCase().replace(/^\.+/, '')).find((d) => h === d || h.endsWith(`.${d}`));
  if (dom) {
    const name = h === dom ? h : h.slice(0, -dom.length - 1);
    return { kind: 'unmapped', name, why: `"${h}" is in internal domain ${dom}; service not in the map` };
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
/** Score how well a call path matches an endpoint path; -1 = no match. */
export function pathScore(callPath: string, epPath: string): number {
  const a = segs(callPath);
  const b = segs(epPath);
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

export function link(m: Model): Edge[] {
  const hostIdx = new Map<string, { svc: string; how: string }>();
  for (const s of m.services.values()) {
    hostIdx.set(s.name.toLowerCase(), { svc: s.name, how: 'service name' });
    for (const a of s.data.aliases ?? []) hostIdx.set(normalizeHost(a), { svc: s.name, how: 'service alias' });
  }
  const env = new Map<string, string>(); // "scope|NAME" -> value
  const cfg = new Map<string, string>();
  for (const f of m.facts) {
    if (f.kind === 'env_var' && f.value != null) env.set(`${f.scope ?? ''}|${f.name}`, f.value);
    else if (f.kind === 'config' && f.value != null) cfg.set(`${f.scope ?? ''}|${f.name}`, f.value);
    else if ((f.kind === 'compose_service' || f.kind === 'app_name' || f.kind === 'manual') && f.value && m.services.has(f.value))
      hostIdx.set(normalizeHost(f.name), { svc: f.value, how: `${f.kind} fact` });
  }
  const consts = new Map<string, Set<string>>(); // constant name (qualified and bare) -> values
  for (const f of m.facts)
    if (f.kind === 'constant' && f.value != null)
      for (const n of new Set([f.name, String(f.name).split('.').pop()])) (consts.get(n) ?? consts.set(n, new Set()).get(n)!).add(String(f.value));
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
    const { scheme, host, path } = splitUrl(url);
    const tls = c.tls ?? (scheme === 'https' || scheme === 'grpcs' ? true : scheme === 'http' ? false : null);
    if (!host || host.includes('${')) {
      edges.push(base('unresolved', { tls, resolution: [...trace, `host could not be resolved from "${c.url_template ?? ''}"`] }));
      continue;
    }
    const h = normalizeHost(host);
    const hit = hostIdx.get(h) ?? hostIdx.get(h.split('.')[0]);
    if (!hit) {
      const t = classifyHost(host, internalDomains, knownInternal);
      if (t.kind === 'external') edges.push(base('external', { tls, path, external_name: t.name, target_host: t.name, confidence: 'Medium', resolution: [...trace, t.why] }));
      else if (t.kind === 'unmapped') edges.push(base('unmapped', { tls, path, target_host: t.name, confidence: 'Medium', resolution: [...trace, t.why] }));
      else edges.push(base('unresolved', { tls, resolution: [...trace, t.why] }));
      continue;
    }
    trace.push(`host "${h}" -> ${hit.svc} (${hit.how})`);
    const target = m.services.get(hit.svc)!;
    let best: { k: string; s: number } | null = null;
    let ties = 0;
    for (const k of target.endpoint_keys) {
      const ep = m.endpoints.get(k)!;
      if (c.method && ep.data.method && ep.data.method !== 'N/A' && c.method !== ep.data.method && ep.data.method !== 'ANY') continue;
      const s = pathScore(path, ep.data.path);
      if (s < 0) continue;
      if (!best || s > best.s) {
        best = { k, s };
        ties = 0;
      } else if (s === best.s) ties++;
    }
    if (best) {
      trace.push(`${c.method ?? ''} ${path} matched ${m.endpoints.get(best.k)!.data.path}${ties ? ` (${ties} other equal matches)` : ''}`);
      edges.push(base('linked', { tls, path, to_service: hit.svc, to_endpoint: best.k, confidence: ties ? 'Medium' : 'High', resolution: trace }));
    } else {
      trace.push(`no endpoint of ${hit.svc} matches ${c.method ?? ''} ${path}`);
      edges.push(base('service_only', { tls, path, to_service: hit.svc, confidence: 'Medium', resolution: trace }));
    }
  }
  return edges;
}

/**
 * A topic or queue name as both ends know it: config placeholders substituted, a bare {CONSTANT} looked up in
 * constant facts (only when the name has one value), and SQS queue URLs / SNS-SQS ARNs cut to the queue or topic name.
 */
export function resolveTopic(raw: string, scope: string, env: Map<string, string>, cfg: Map<string, string>, consts: Map<string, Set<string>>, trace: string[]): string {
  let t = resolveStr(raw.trim(), scope, env, cfg, trace);
  t = t.replace(/^\{([\w.]+)\}$/, (all, n: string) => {
    const vs = consts.get(n) ?? consts.get(n.split('.').pop()!);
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
