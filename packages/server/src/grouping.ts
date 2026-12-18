/**
 * Org-wide grouping (tier + domain per service) for LLM agents and humans.
 * An agent reads the whole estate in one compact table, proposes groupings in one pass,
 * and the server validates them (unknown services, reserved tiers, near-duplicate domain names)
 * before anything is stored. Human and agent choices are stored side by side; a human value wins per field.
 */
import { TIERS, DOMAIN_COLORS } from '@strataview/schema';
import type { Model, GroupSource } from './model.ts';
import type { Store } from './store.ts';

const SRC: Record<GroupSource, string> = { human: 'H', llm: 'L', bundle: 'B', rule: 'R', heuristic: '~' };
export const TIER_HELP: Record<string, string> = {
  Frontend: 'serves UI to browsers or apps (SPA, web server, mobile backend-for-UI assets)',
  'Gateway / BFF': 'edge entry points: API gateways, backend-for-frontend, edge proxies',
  Backend: 'business services called by gateways or other services',
  Workers: 'mostly consume queues, schedules or batches; few or no HTTP callers',
  Platform: 'shared infrastructure services: auth/identity, config, notification, audit, feature flags',
};

/** Static path prefixes, e.g. /api/v1/orderservice/order/{id} -> /api/v1/orderservice; shortened until there are at most 4. */
function prefixes(paths: string[]): string[] {
  const segs = paths.map((p) => p.split('/').filter((x) => x && !x.startsWith('{') && !x.startsWith(':')));
  for (let depth = 3; depth >= 1; depth--) {
    const out = uniq(segs.map((s) => '/' + s.slice(0, depth).join('/')));
    if (out.length <= 4 || depth === 1) return out;
  }
  return [];
}
const uniq = <T>(a: T[]) => [...new Set(a)];
const norm = (d: string) => d.toLowerCase().replace(/[^a-z0-9]/g, '').replace(/(ment|ing|s)$/, '');

/** Opening depth per domain (only those not at the default 1). */
export function depthMap(m: Model): Record<string, number> {
  const out: Record<string, number> = {};
  for (const [d, v] of Object.entries(m.taxonomy.domain_settings ?? {})) if (v?.depth && v.depth > 1) out[d] = v.depth;
  return out;
}

/** Colour a person chose per domain (domains without one are coloured automatically). */
export function colorMap(m: Model): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [d, v] of Object.entries(m.taxonomy.domain_settings ?? {})) if (v?.color) out[d] = v.color;
  return out;
}

/** Drop empty entries so a domain with no settings left has no row. */
const tidy = (ds: Record<string, any>, d: string) => { if (ds[d] && ds[d].depth == null && !ds[d].color) delete ds[d]; };

/** Set or clear (null / '') a domain's colour on the map. People only; it never changes grouping. */
export async function setDomainColor(store: Store, org: string, domain: string, color: string | null) {
  if (!domain) return { error: 'domain required' };
  if (color && !(DOMAIN_COLORS as readonly string[]).includes(color)) return { error: `color must be one of ${DOMAIN_COLORS.join(', ')}` };
  const t = await store.getTaxonomy(org);
  const ds = { ...(t.domain_settings ?? {}) };
  ds[domain] = { ...ds[domain] };
  if (color) ds[domain].color = color;
  else delete ds[domain].color;
  tidy(ds, domain);
  await store.setTaxonomy(org, { ...t, domain_settings: ds });
  return { ok: true, domain, color: color || null };
}

/**
 * Set a domain's opening depth on the map (1-4). A person's choice wins: an agent write over a depth a person set is
 * skipped (returns kept_human). A person's 1 is stored so agents leave it alone; an agent's 1 just removes the entry.
 */
export async function setDomainDepth(store: Store, org: string, domain: string, depth: number, by: 'human' | 'llm' = 'human') {
  if (!domain || !Number.isInteger(depth) || depth < 0 || depth > 4) return { error: 'domain and depth 1-4 (0 hands back to the agent) required' };
  const t = await store.getTaxonomy(org);
  const ds = { ...(t.domain_settings ?? {}) };
  // Depth and its author are dropped together; a colour on the same domain stays.
  const dropDepth = () => { const { depth: _d, by: _b, ...rest } = ds[domain] ?? {}; ds[domain] = rest; tidy(ds, domain); };
  if (depth === 0) {
    // Hand back: drop the setting so an agent may decide it again.
    dropDepth();
    await store.setTaxonomy(org, { ...t, domain_settings: ds });
    return { ok: true, domain, depth: 1 };
  }
  if (by === 'llm' && ds[domain]?.by === 'human') return { ok: false, kept_human: true, domain, depth: ds[domain].depth ?? 1 };
  if (depth === 1 && by === 'llm') dropDepth();
  else ds[domain] = { ...ds[domain], depth, by };
  await store.setTaxonomy(org, { ...t, domain_settings: ds });
  return { ok: true, domain, depth };
}

export function domainsInUse(m: Model) {
  const c = new Map<string, { n: number; src: Set<string> }>();
  for (const s of m.services.values()) {
    const e = c.get(s.domain_cluster) ?? { n: 0, src: new Set() };
    e.n++;
    e.src.add(SRC[s.domain_source]);
    c.set(s.domain_cluster, e);
  }
  return [...c].sort((a, b) => b[1].n - a[1].n).map(([d, e]) => [d, e.n, [...e.src].join('')]);
}

export function groupingContext(m: Model, a: { offset?: number; limit?: number; only?: string }) {
  const out = new Map<string, Set<string>>();
  const inn = new Map<string, Set<string>>();
  for (const e of m.edges) {
    if (!e.to_service || e.to_service === e.from_service) continue;
    (out.get(e.from_service) ?? out.set(e.from_service, new Set()).get(e.from_service)!).add(e.to_service);
    (inn.get(e.to_service) ?? inn.set(e.to_service, new Set()).get(e.to_service)!).add(e.from_service);
  }
  // Gateway routes count as calls too: they are how the edge reaches a service.
  for (const f of m.facts) {
    if (f.kind !== 'gateway_route' || !f.scope) continue;
    const host = String(f.value ?? '').replace(/^\w+:\/\//, '').split(/[:/]/)[0].toLowerCase();
    const t = [...m.services.keys()].find((n) => n.toLowerCase() === host);
    if (t && t !== f.scope) {
      (out.get(f.scope) ?? out.set(f.scope, new Set()).get(f.scope)!).add(t);
      (inn.get(t) ?? inn.set(t, new Set()).get(t)!).add(f.scope);
    }
  }
  let names = [...m.services.keys()].sort();
  if (a.only === 'unassigned') names = names.filter((n) => { const s = m.services.get(n)!; return s.domain_source === 'heuristic' || s.tier_source === 'heuristic'; });
  const off = a.offset ?? 0;
  const lim = Math.min(a.limit ?? 200, 500);
  const cap = (xs: string[], k = 8) => (xs.length > k ? [...xs.slice(0, k), `+${xs.length - k}`] : xs);
  return {
    instructions:
      'Group the WHOLE estate in one pass with strataview_set_grouping (dry_run first). Domain = business capability (Order, Payment, Identity), not team, repo or technology; 3-15 services per domain is typical, merge singletons into the closest capability. Reuse names in domains_in_use when they fit. Tier = architecture layer (tiers). Optional depths: [{domain, depth 2-4}] keeps big or rarely inspected domains collapsed on the map until zoomed in (domain_depth shows current). src column: domain/tier source, H human (never changed by you), L llm, B repo bundle, R taxonomy rule, ~ name heuristic (the ones to fix).',
    tiers: Object.entries(TIER_HELP),
    domains_in_use: domainsInUse(m),
    domain_depth: depthMap(m),
    domains_columns: ['domain', 'services', 'sources'],
    services_total: m.services.size,
    returned: Math.max(0, Math.min(lim, names.length - off)),
    next_offset: off + lim < names.length ? off + lim : null,
    services_columns: ['name', 'repo', 'framework', 'tier', 'domain', 'src', 'path_prefixes', 'calls', 'called_by', 'stores', 'async_consumer', 'rationale'],
    services: names.slice(off, off + lim).map((n) => {
      const s = m.services.get(n)!;
      const eps = s.endpoint_keys.map((k) => m.endpoints.get(k)!.data);
      return [
        n, s.data.repo ?? null, s.data.framework ?? null, s.tier, s.domain_cluster, SRC[s.domain_source] + SRC[s.tier_source],
        cap(prefixes(eps.filter((d) => d.path).map((d) => d.path)), 4),
        cap([...(out.get(n) ?? [])].sort()),
        cap([...(inn.get(n) ?? [])].sort()),
        uniq(s.datastore_keys.map((k) => m.datastores.get(k)?.engine).filter(Boolean)),
        eps.some((d) => /Consumer|Scheduled/i.test(d.protocol ?? '')),
        s.grouping_rationale,
      ];
    }),
  };
}

export interface Assignment { service: string; tier?: string | null; domain?: string | null; rationale?: string | null; clear?: boolean; clear_fields?: ('tier' | 'domain')[] }

const cleanDomain = (d: string) => {
  const t = d.trim().replace(/\s+/g, ' ');
  return t === t.toLowerCase() ? t.replace(/\b\w/g, (c) => c.toUpperCase()) : t;
};

export async function setGrouping(
  m: Model, store: Store, org: string,
  a: { assignments?: Assignment[]; renames?: { from: string; to: string }[]; depths?: { domain: string; depth: number }[]; dry_run?: boolean; label?: string },
  source: 'llm' | 'human',
) {
  const errors: string[] = [];
  const warnings: string[] = [];
  const stored = await store.getGrouping(org);
  const byService = new Map<string, Assignment>();

  // Renames / merges of a whole domain expand into per-service assignments.
  for (const r of a.renames ?? []) {
    if (!r.from || !r.to) { errors.push('rename needs from and to'); continue; }
    const hit = [...m.services.values()].filter((s) => s.domain_cluster === r.from);
    if (!hit.length) errors.push(`rename: no services in domain "${r.from}"`);
    for (const s of hit) byService.set(s.name, { service: s.name, domain: r.to, rationale: `renamed from ${r.from}` });
  }
  for (const x of a.assignments ?? []) {
    if (!x?.service || !m.services.has(x.service)) { errors.push(`unknown service "${x?.service}"`); continue; }
    if (!x.clear && !x.tier && !x.domain && !x.clear_fields?.length) { errors.push(`${x.service}: give tier and/or domain (or clear: true)`); continue; }
    byService.set(x.service, { ...byService.get(x.service), ...x });
  }

  const rows: Assignment[] = [];
  for (const x of byService.values()) {
    if (x.clear) { rows.push(x); continue; }
    const row: Assignment = { service: x.service, rationale: x.rationale?.slice(0, 300) ?? null };
    const cf = (x.clear_fields ?? []).filter((f) => f === 'tier' || f === 'domain');
    if (cf.length) row.clear_fields = cf;
    if (x.domain != null) {
      const d = cleanDomain(String(x.domain));
      if (!d || d.length > 40) { errors.push(`${x.service}: domain must be 1-40 chars`); continue; }
      row.domain = d;
    }
    if (x.tier != null) {
      const t = String(x.tier).trim();
      const known = TIERS.find((k) => k.toLowerCase() === t.toLowerCase());
      if (/^data$/i.test(t)) { errors.push(`${x.service}: tier "Data" is reserved for data stores`); continue; }
      if (!t || t.length > 30) { errors.push(`${x.service}: tier must be 1-30 chars`); continue; }
      if (!known) warnings.push(`new tier "${t}" (accepted; drawn between Backend and Data). Known: ${TIERS.join(', ')}`);
      row.tier = known ?? t;
    }
    rows.push(row);
  }

  // Simulate the result to report changes and catch near-duplicate names before writing.
  const after = new Map([...m.services.values()].map((s) => [s.name, { tier: s.tier, domain: s.domain_cluster }]));
  // Per field: a human value wins; an agent value applies only where no human value is set.
  const changes: [string, string, string, string][] = [];
  const keptHuman: string[] = [];
  for (const r of rows) {
    const cur = after.get(r.service)!;
    const svc = m.services.get(r.service)!;
    const st = stored.get(r.service) ?? {};
    const next = { ...cur };
    for (const f of ['tier', 'domain'] as const) {
      const curSrc = f === 'tier' ? svc.tier_source : svc.domain_source;
      if (r.clear || (r.clear_fields?.includes(f) && !r[f])) {
        // Clearing a source only matters for the fields that source currently decides.
        if (curSrc !== source) continue;
        const fallback = source === 'human' ? st.llm?.[f] : null;
        next[f] = fallback ?? `(${source === 'human' ? 'agent/repo value or name guess' : 'repo value or name guess'})`;
        continue;
      }
      const v = r[f];
      if (!v) continue;
      if (source === 'llm' && st.human?.[f]) { keptHuman.push(`${r.service} ${f}`); continue; }
      next[f] = v;
    }
    if (next.domain !== cur.domain) changes.push([r.service, 'domain', cur.domain, next.domain]);
    if (next.tier !== cur.tier) changes.push([r.service, 'tier', cur.tier, next.tier]);
    after.set(r.service, next);
  }
  const counts = new Map<string, number>();
  for (const v of after.values()) counts.set(v.domain, (counts.get(v.domain) ?? 0) + 1);
  const seen = new Map<string, string>();
  for (const d of counts.keys()) {
    const k = norm(d);
    if (seen.has(k)) warnings.push(`near-duplicate domains "${seen.get(k)}" and "${d}": pick one name`);
    else seen.set(k, d);
  }
  const singles = [...counts].filter(([, n]) => n === 1).map(([d]) => d);
  if (singles.length > Math.max(3, counts.size / 3)) warnings.push(`${singles.length} single-service domains (${singles.slice(0, 8).join(', ')}${singles.length > 8 ? ', …' : ''}): consider merging into broader capabilities`);

  const tiers: Record<string, number> = {};
  for (const v of after.values()) tiers[v.tier] = (tiers[v.tier] ?? 0) + 1;
  const result = { tiers, domains: [...counts].sort((x, y) => y[1] - x[1]) };

  // Opening depth per domain (map setting): how far you zoom in before the group shows its services.
  const ds = m.taxonomy.domain_settings ?? {};
  const depthRows: { domain: string; depth: number }[] = [];
  const depthChanges: [string, number, number][] = [];
  for (const x of a.depths ?? []) {
    const d = cleanDomain(String(x?.domain ?? ''));
    const n = Number(x?.depth);
    if (!d || !Number.isInteger(n) || n < 1 || n > 4) { errors.push(`depth: "${x?.domain}" needs a domain and depth 1-4`); continue; }
    if (!counts.has(d)) { errors.push(`depth: no domain "${d}" (after this change). In use: ${[...counts.keys()].join(', ')}`); continue; }
    if (source === 'llm' && ds[d]?.by === 'human') { keptHuman.push(`${d} depth`); continue; }
    const cur = ds[d]?.depth ?? 1;
    if (cur !== n) depthChanges.push([d, cur, n]);
    depthRows.push({ domain: d, depth: n });
  }

  if (errors.length || a.dry_run) {
    return { dry_run: !!a.dry_run, written: 0, would_change: changes.length + depthChanges.length, changes: changes.slice(0, 80), depth_changes: depthChanges, kept_human: keptHuman, errors, warnings: [...new Set(warnings)], result };
  }
  // Undo restores this source's previous stored values exactly (per field).
  const undo = rows.map((r) => {
    const prev = stored.get(r.service)?.[source];
    if (!prev) return { service: r.service, clear: true };
    const u: Assignment = { service: r.service };
    const cf: ('tier' | 'domain')[] = [];
    for (const f of ['tier', 'domain'] as const) {
      if (prev[f]) u[f] = prev[f];
      else if (r[f] || r.clear) cf.push(f);
    }
    if (cf.length) u.clear_fields = cf;
    return u;
  });
  const w = rows.length ? await store.setGrouping(org, rows as any, source, a.label) : { written: 0 };
  // A renamed domain keeps its map settings (opening depth, colour) where the new name has none of its own.
  for (const r of a.renames ?? []) {
    const to = cleanDomain(r.to);
    const from = ds[r.from];
    if (!from || to === r.from) continue;
    if (from.depth != null && ds[to]?.depth == null && !depthRows.some((x) => x.domain === to)) await setDomainDepth(store, org, to, from.depth, from.by ?? source);
    if (from.color && !ds[to]?.color) await setDomainColor(store, org, to, from.color);
  }
  for (const x of depthRows) await setDomainDepth(store, org, x.domain, x.depth, source);
  return { dry_run: false, undo: { assignments: undo }, written: w.written, changed: changes.length + depthChanges.length, changes: changes.slice(0, 80), depth_changes: depthChanges, kept_human: keptHuman, errors, warnings: [...new Set(warnings)], result };
}
