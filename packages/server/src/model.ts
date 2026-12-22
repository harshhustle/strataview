/**
 * In-memory org model: built from stored entities, then enriched (taxonomy
 * assignment, sensitivity dictionary, derived visibility), linked, and audited.
 * Rebuilt lazily whenever the store version changes. At ~10k endpoints this is
 * a few milliseconds and keeps every query simple.
 */
import { SENSITIVITY_RANK, type Field, type Taxonomy } from '@strataview/schema';
import type { Store, EntityRow, GroupingEntry, RepoRow } from './store.ts';

export type GroupSource = 'human' | 'llm' | 'bundle' | 'rule' | 'heuristic';
import { link, type Edge } from './linker.ts';
import { runRules, type Finding } from './rules.ts';
import { categorize } from './categories.ts';
import { buildTables, type Table } from './tables.ts';

export interface Svc {
  name: string;
  data: any;
  trust_boundary: string;
  boundary_rank: number;
  consumer_type: string;
  domain_cluster: string;
  /** Architecture tier for the map: Frontend, Gateway / BFF, Backend (explicit `tier` wins; else heuristic). */
  tier: string;
  /** Where domain_cluster / tier came from: human > llm (org-wide grouping) > bundle > rule > heuristic. */
  domain_source: GroupSource;
  tier_source: GroupSource;
  grouping_rationale: string | null;
  lifecycle_status: string;
  endpoint_keys: string[];
  datastore_keys: string[];
  crypto_keys: string[];
  /** Kinds of work (crypto, auth, notification…), from the taxonomy's service_categories. */
  categories: string[];
  locked_fields: string[];
}
export interface Ep {
  key: string;
  service: string;
  data: any;
  visibility: string;
  exposure: string | null; // e.g. "via ts-gateway-service route /api/v1/orderservice/**"
  categories: string[];
  /** Its handler (or a call it makes) encrypts, decrypts or hashes data with a crypto asset bound to it. */
  crypto_local?: boolean;
  locked_fields: string[];
}
export interface Model {
  org: string;
  version: number;
  taxonomy: Taxonomy;
  services: Map<string, Svc>;
  endpoints: Map<string, Ep>;
  calls: Map<string, any>;
  datastores: Map<string, any>;
  /** Cryptographic assets (CBOM), keyed by entity key. */
  crypto: Map<string, any>;
  facts: any[];
  edges: Edge[];
  edgesByEndpoint: Map<string, Edge[]>; // outgoing, keyed by source endpoint
  inboundByEndpoint: Map<string, Edge[]>;
  inboundByService: Map<string, Edge[]>;
  /** Writers and readers of each table across services, keyed by engine|container. */
  tables: Map<string, Table>;
  findings: Finding[];
  /** Per repo: remote, tracked branch and the commit the model was last scanned at. */
  repos: Map<string, RepoRow>;
  builtAt: string;
}

const snake = (s: string) => s.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();

export function makeTagger(t: Taxonomy) {
  const dict = (t.sensitivity_dictionary ?? []).map((d) => ({ re: new RegExp(d.pattern, 'i'), tag: d.tag }));
  return (name: string): string | null => {
    const n = snake(name);
    for (const d of dict) if (d.re.test(n)) return d.tag;
    return null;
  };
}
export function tagFields(fields: Field[] | undefined, tag: (n: string) => string | null) {
  for (const f of fields ?? []) {
    if (!f.sensitivity) {
      const t = tag(f.name);
      if (t) f.sensitivity = t;
    }
    if (f.children) tagFields(f.children, tag);
  }
}
/** Entry points started by a message or a schedule rather than a request. */
export const isTriggered = (protocol: string | null | undefined): boolean => /Consumer|Scheduled/i.test(protocol ?? '');

export function highestSensitivity(fields: Field[] | undefined): string | null {
  let best: string | null = null;
  const walk = (fs?: Field[]) =>
    fs?.forEach((f) => {
      if (f.sensitivity && (SENSITIVITY_RANK[f.sensitivity] ?? 1) > (best ? SENSITIVITY_RANK[best] ?? 1 : -1)) best = f.sensitivity;
      walk(f.children);
    });
  walk(fields);
  return best;
}
export function sensitiveFields(fields: Field[] | undefined, tags: string[], prefix = ''): { path: string; tag: string }[] {
  const out: { path: string; tag: string }[] = [];
  for (const f of fields ?? []) {
    const p = prefix ? `${prefix}.${f.name}` : f.name;
    if (f.sensitivity && tags.includes(f.sensitivity)) out.push({ path: p, tag: f.sensitivity });
    out.push(...sensitiveFields(f.children, tags, p));
  }
  return out;
}

/** Ant-style pattern match used for gateway routes: ** = any depth, * = one segment. */
export function antMatch(pattern: string, path: string): boolean {
  const re = '^' + pattern.replace(/[.+?^$()|[\]\\]/g, '\\$&').replace(/\*\*/g, '\u0000').replace(/\*/g, '[^/]*').replace(/\{[^}]+\}/g, '[^/]+').replace(/\u0000/g, '.*') + '$';
  return new RegExp(re).test(path) || (pattern.endsWith('/**') && path === pattern.slice(0, -3));
}

const nameTokens = (name: string) =>
  name.toLowerCase().replace(/^(ts|svc|ms)[-_]/, '').replace(/[-_](service|svc|api|server|app)$/, '').split(/[-_]/).map((t) => t.replace(/\d+$/, '')).filter(Boolean);
const cap = (t: string) => t.charAt(0).toUpperCase() + t.slice(1);
function defaultDomain(name: string): string {
  return cap(nameTokens(name)[0] ?? name);
}

/**
 * Domain from naming across the estate: a service joins the first of its name tokens that also leads another
 * service's name (ts-wait-order -> Order, ts-inside-payment -> Payment, ts-station-food -> Station), else its own
 * first token. Trailing digits are dropped (travel2 -> Travel).
 */
function deriveDomains(names: string[]): Map<string, string> {
  const leads = new Map<string, number>();
  for (const n of names) { const t = nameTokens(n)[0]; if (t) leads.set(t, (leads.get(t) ?? 0) + 1); }
  const out = new Map<string, string>();
  for (const n of names) {
    const toks = nameTokens(n);
    const own = toks[0];
    const pick = (own && (leads.get(own) ?? 0) > 1) ? own : toks.find((t) => t !== own && leads.has(t)) ?? own;
    out.set(n, cap(pick ?? n));
  }
  return out;
}

const FRONTEND_FW = /nginx|static|react|angular|vue|next|nuxt|svelte|httpd/i;
function heuristicTier(s: Svc): string {
  const n = s.name.toLowerCase();
  const fw = String(s.data.framework ?? '');
  if (/(^|[-_])(ui|web|webapp|frontend|front-end|dashboard|portal|spa|site)([-_]|$)/.test(n) || (FRONTEND_FW.test(fw) && !/gateway/i.test(n))) return 'Frontend';
  if (s.consumer_type === 'Gateway' || /gateway|zuul|envoy|kong|traefik/i.test(fw) || /(^|[-_])(gateway|bff|edge|proxy)([-_]|$)/.test(n)) return 'Gateway / BFF';
  return 'Backend';
}

export function buildModel(org: string, version: number, taxonomy: Taxonomy, rows: EntityRow[], triage: Map<string, any>, grouping: Map<string, GroupingEntry> = new Map(), repos: RepoRow[] = []): Model {
  const tag = makeTagger(taxonomy);
  const rank = new Map(taxonomy.trust_boundaries.map((b) => [b.id, b.rank]));
  const rules = (taxonomy.assignment_rules ?? []).map((r) => ({ ...r, re: new RegExp(r.pattern, 'i') }));
  const services = new Map<string, Svc>();
  const endpoints = new Map<string, Ep>();
  const calls = new Map<string, any>();
  const datastores = new Map<string, any>();
  const crypto = new Map<string, any>();
  const facts: any[] = [];

  const ensureSvc = (name: string, data: any = { name }, locked: string[] = []) => {
    let s = services.get(name);
    if (!s) {
      const r = rules.find((x) => x.re.test(name));
      const tb = data.trust_boundary ?? r?.trust_boundary ?? 'Internal_Core';
      s = {
        name,
        data,
        trust_boundary: tb,
        boundary_rank: rank.get(tb) ?? 3,
        consumer_type: data.consumer_type ?? r?.consumer_type ?? 'Internal_Service',
        domain_cluster: data.domain_cluster ?? r?.domain_cluster ?? defaultDomain(name),
        tier: 'Backend',
        domain_source: 'heuristic',
        tier_source: 'heuristic',
        grouping_rationale: null,
        lifecycle_status: data.lifecycle_status ?? 'ACTIVE',
        endpoint_keys: [],
        datastore_keys: [],
        crypto_keys: [],
        locked_fields: locked,
        categories: [],
      };
      services.set(name, s);
    }
    return s;
  };

  for (const r of rows) if (r.kind === 'service') ensureSvc(r.key, structuredClone(r.data), r.locked_fields);
  for (const r of rows) {
    const d = structuredClone(r.data);
    if (r.kind === 'endpoint') {
      tagFields(d.request_schema, tag);
      tagFields(d.response_schema, tag);
      endpoints.set(r.key, { key: r.key, service: d.service, data: d, visibility: d.visibility ?? 'Internal_Mesh', exposure: null, locked_fields: r.locked_fields, categories: [] });
      ensureSvc(d.service)!.endpoint_keys.push(r.key);
    } else if (r.kind === 'outbound_call') {
      tagFields(d.request_fields, tag);
      tagFields(d.response_fields, tag);
      calls.set(r.key, d);
      ensureSvc(d.service);
    } else if (r.kind === 'datastore') {
      for (const c of d.containers ?? []) tagFields(c.fields, tag);
      datastores.set(r.key, d);
      ensureSvc(d.service)!.datastore_keys.push(r.key);
    } else if (r.kind === 'routing_fact') facts.push(d);
    else if (r.kind === 'crypto_asset') {
      crypto.set(r.key, d);
      ensureSvc(d.service)!.crypto_keys.push(r.key);
    }
  }
  // Grouping precedence per field: stored grouping (human, then llm) > bundle value > taxonomy rule > naming heuristic.
  const derived = deriveDomains([...services.keys()]);
  for (const s of services.values()) {
    const rule = rules.find((x) => x.re.test(s.name));
    const g = grouping.get(s.name);
    if (g?.human?.domain) [s.domain_cluster, s.domain_source] = [g.human.domain, 'human'];
    else if (g?.llm?.domain) [s.domain_cluster, s.domain_source] = [g.llm.domain, 'llm'];
    else if (s.data.domain_cluster) [s.domain_cluster, s.domain_source] = [s.data.domain_cluster, 'bundle'];
    else if (rule?.domain_cluster) [s.domain_cluster, s.domain_source] = [rule.domain_cluster, 'rule'];
    else [s.domain_cluster, s.domain_source] = [derived.get(s.name)!, 'heuristic'];
    if (g?.human?.tier) [s.tier, s.tier_source] = [g.human.tier, 'human'];
    else if (g?.llm?.tier) [s.tier, s.tier_source] = [g.llm.tier, 'llm'];
    else if (s.data.tier) [s.tier, s.tier_source] = [s.data.tier, 'bundle'];
    else if (rule?.tier) [s.tier, s.tier_source] = [rule.tier, 'rule'];
    else [s.tier, s.tier_source] = [heuristicTier(s), 'heuristic'];
    s.grouping_rationale = g?.human?.rationale ?? g?.llm?.rationale ?? null;
  }

  // Derived visibility: explicit value wins; else exposure through an edge-zone gateway route; else the service's own zone.
  const hostToService = new Map<string, string>();
  for (const s of services.values()) {
    hostToService.set(s.name.toLowerCase(), s.name);
    for (const a of s.data.aliases ?? []) hostToService.set(String(a).toLowerCase(), s.name);
  }
  const gatewayRoutes = facts
    .filter((f) => f.kind === 'gateway_route' && f.scope && services.get(f.scope))
    .map((f) => ({ f, target: hostToService.get(String(f.value ?? '').toLowerCase().replace(/^\w+:\/\//, '').split(/[:/]/)[0]) }))
    .filter((x) => x.target);
  for (const ep of endpoints.values()) {
    if (ep.data.visibility) continue;
    const svc = services.get(ep.service)!;
    // Triggered from inside (a message or a schedule), not by a request: no network exposure to derive.
    if (isTriggered(ep.data.protocol)) continue;
    if (svc.boundary_rank <= 1) {
      ep.visibility = 'Public_Internet';
      ep.exposure = `service is in ${svc.trust_boundary}`;
      continue;
    }
    const gw = gatewayRoutes.find((g) => g.target === ep.service && antMatch(g.f.name, ep.data.path));
    if (gw) {
      const gsvc = services.get(gw.f.scope)!;
      ep.visibility = gsvc.boundary_rank <= 1 ? 'Public_Internet' : 'Internal_Mesh';
      ep.exposure = `via ${gw.f.scope} route ${gw.f.name}`;
    }
  }

  const model: Model = {
    org, version, taxonomy, services, endpoints, calls, datastores, crypto, facts,
    edges: [], edgesByEndpoint: new Map(), inboundByEndpoint: new Map(), inboundByService: new Map(), tables: new Map(),
    findings: [], repos: new Map(repos.map((r) => [r.repo, r])), builtAt: new Date().toISOString(),
  };
  model.edges = link(model);
  // Conditions sit on the call, or on the execution step that makes it.
  const stepCond = new Map<string, any[]>();
  for (const ep of endpoints.values()) for (const st of ep.data.execution_steps ?? []) if (st.condition?.length && st.target_ref) stepCond.set(st.target_ref, st.condition);
  for (const e of model.edges) {
    const cond = model.calls.get(e.call_key)?.condition ?? stepCond.get(e.call_key);
    if (cond?.length) e.condition = cond;
    if (e.from_endpoint) push(model.edgesByEndpoint, e.from_endpoint, e);
    if (e.to_endpoint) push(model.inboundByEndpoint, e.to_endpoint, e);
    if (e.to_service) push(model.inboundByService, e.to_service, e);
  }
  categorize(model);
  model.tables = buildTables(model);
  model.findings = runRules(model, triage);
  return model;
}

function push<K, V>(m: Map<K, V[]>, k: K, v: V) {
  const a = m.get(k);
  if (a) a.push(v);
  else m.set(k, [v]);
}

export class ModelCache {
  private cache = new Map<string, Model>();
  constructor(private store: Store) {}
  async get(org: string): Promise<Model> {
    const v = this.store.versionOf(org);
    const hit = this.cache.get(org);
    // Certificate expiry and migration dates move with the calendar, so a model lasts one day at most.
    if (hit && hit.version === v && hit.builtAt.slice(0, 10) === new Date().toISOString().slice(0, 10)) return hit;
    const [tax, rows, triage, grouping, repos] = await Promise.all([
      this.store.getTaxonomy(org), this.store.loadEntities(org), this.store.triage(org), this.store.getGrouping(org), this.store.listRepos(org),
    ]);
    const m = buildModel(org, v, tax, rows, triage, grouping, repos);
    const refs = await this.store.findingRefs(org, m.findings.map((f) => ({ id: f.id, group_key: `${f.rule}|${f.service}` })));
    for (const f of m.findings) {
      const r = refs.get(f.id)!;
      f.group_ref = `SV-${r.group}`;
      f.ref = `SV-${r.group}-${r.item}`;
    }
    this.cache.set(org, m);
    return m;
  }
}
