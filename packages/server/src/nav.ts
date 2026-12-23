/**
 * Read-only navigation over the org model for coding agents doing general (non-security) work:
 * find where a route is handled, who calls it, what it calls and where a data store is used.
 * Every row carries a code location so the agent can open the file at the right line instead of
 * searching the estate. Rows are compact column arrays to keep agent context small.
 */
import type { Model } from './model.ts';
import { addressOf, pathScore } from './linker.ts';
import { buildFlow } from './flows.ts';
import { trackedBranch } from './store.ts';

/**
 * What an agent must check out to read the code the model describes: the repo's remote, the branch that feeds the
 * live model and the exact commit of its latest full scan. Citation file paths are relative to path_prefix inside
 * the git repo. null when nothing is known about the repo. `prefix` picks one scan folder of a repo that is scanned
 * folder by folder (a service's own path_prefix); without it, the folder scanned last.
 */
export function checkout(m: Model, repo: string | null | undefined, prefix?: string | null) {
  if (!repo) return null;
  const r = m.repos.get(repo);
  if (!r) return { repo, note: 'no scan with git details yet; rescan with the current CLI to record remote, branch and commit' };
  const tracked = trackedBranch(r);
  const scan = prefix === undefined ? undefined : m.scans.find((s) => s.repo === repo && (s.path_prefix ?? null) === prefix);
  // The repo row describes the latest scan, of whichever folder.
  const latest = !scan || (r.path_prefix ?? null) === prefix;
  const branch = scan?.branch ?? r.last_branch;
  const notes: string[] = [];
  if (branch && tracked && branch !== tracked) notes.push(`latest scan came from "${branch}", not the tracked branch "${tracked}"`);
  if (latest && r.last_dirty) notes.push('latest scan had uncommitted changes; some cited lines may not exist at this commit');
  return {
    repo,
    remote_url: r.remote_url,
    tracked_branch: tracked,
    model_commit: scan?.commit_sha ?? r.last_commit,
    model_branch: branch,
    path_prefix: prefix === undefined ? r.path_prefix : prefix,
    scanned_at: scan?.scanned_at ?? r.scanned_at,
    ...(notes.length ? { note: notes.join('; ') } : {}),
  };
}
/**
 * Checkout details for each repo the given services live in, by repo name. When they come from several scan folders of
 * one repo, there is one entry per folder ("repo (folder)") that lists its services.
 */
export function checkouts(m: Model, services: Iterable<string>) {
  const byRepo = new Map<string, Map<string | null | undefined, string[]>>();
  for (const sv of new Set(services)) {
    const d = m.services.get(sv)?.data;
    if (!d?.repo) continue;
    const folders = byRepo.get(d.repo) ?? byRepo.set(d.repo, new Map()).get(d.repo)!;
    folders.set(d.path_prefix, [...(folders.get(d.path_prefix) ?? []), sv]);
  }
  const out: Record<string, any> = {};
  for (const [repo, folders] of byRepo)
    for (const [prefix, names] of folders)
      if (folders.size === 1) out[repo] = checkout(m, repo, prefix);
      else out[`${repo} (${prefix ?? 'repo root'})`] = { ...checkout(m, repo, prefix), services: names };
  return out;
}

/** "repo@sha7:file:line" from a citation, or null. */
export function loc(c: any): string | null {
  if (!c?.file_path) return null;
  const repo = c.repo ? `${c.repo}${c.commit_sha ? `@${String(c.commit_sha).slice(0, 7)}` : ''}:` : '';
  return `${repo}${c.file_path}:${c.line_start}${c.line_end && c.line_end !== c.line_start ? `-${c.line_end}` : ''}`;
}

/** Best code location for an endpoint: its first citation, else handler file#symbol. */
export function epLoc(m: Model, key: string): string | null {
  const d = m.endpoints.get(key)?.data;
  if (!d) return null;
  const c = loc(d.citations?.[0]);
  if (c) return d.handler?.symbol ? `${c} (${d.handler.symbol})` : c;
  if (d.handler?.file) return `${d.handler.file}${d.handler.symbol ? `#${d.handler.symbol}` : ''}`;
  return null;
}

const lc = (s: unknown) => String(s ?? '').toLowerCase();

export interface FindEndpointsArgs {
  path?: string;
  method?: string;
  service?: string;
  text?: string;
  limit?: number;
}

/**
 * Endpoints matching a route (concrete like /api/v1/orders/42 or templated), a method, a service, and/or free text
 * over path, handler symbol and file. Route matches are ranked by how literally they match.
 */
export function findEndpoints(m: Model, a: FindEndpointsArgs) {
  if (!a.path && !a.method && !a.service && !a.text) return { error: 'give at least one of path, method, service, text' };
  const rows: { score: number; key: string }[] = [];
  for (const ep of m.endpoints.values()) {
    const d = ep.data;
    if (a.service && ep.service !== a.service) continue;
    if (a.method && lc(d.method) !== lc(a.method)) continue;
    let score = 0;
    if (a.path) {
      const exact = pathScore(a.path, addressOf(d));
      if (exact >= 0) score += 100 + exact;
      else if (lc(d.path).includes(lc(a.path)) || (ep.exposure && lc(ep.exposure).includes(lc(a.path)))) score += 10;
      else if (segs2(a.path).length > 1 && suffixMatch(a.path, addressOf(d))) score += 50; // gateway prefix stripped or added
      else continue;
    }
    if (a.text) {
      const hay = lc(`${d.path} ${d.handler?.symbol ?? ''} ${d.handler?.file ?? ''} ${d.citations?.[0]?.file_path ?? ''}`);
      if (!hay.includes(lc(a.text))) continue;
      score += 1;
    }
    rows.push({ score, key: ep.key });
  }
  rows.sort((x, y) => y.score - x.score || x.key.localeCompare(y.key));
  const lim = Math.min(a.limit ?? 25, 200);
  const shown = rows.slice(0, lim);
  return {
    total: rows.length,
    checkouts: checkouts(m, shown.map(({ key }) => m.endpoints.get(key)!.service)),
    columns: ['key', 'service', 'method', 'path', 'location', 'exposure'],
    rows: shown.map(({ key }) => {
      const ep = m.endpoints.get(key)!;
      return [key, ep.service, ep.data.method, ep.data.path, epLoc(m, key), ep.exposure ?? ep.visibility];
    }),
  };
}

const segs2 = (p: string) => p.split('?')[0].split('/').filter(Boolean);
/** True when one path is the other with leading segments removed (e.g. a gateway prefix). */
function suffixMatch(a: string, b: string): boolean {
  const [x, y] = [segs2(a), segs2(b)];
  const [long, short] = x.length >= y.length ? [x, y] : [y, x];
  if (short.length < 2) return false;
  const tail = long.slice(long.length - short.length);
  return pathScore('/' + tail.join('/'), '/' + short.join('/')) >= 0 || pathScore('/' + short.join('/'), '/' + tail.join('/')) >= 0;
}

/**
 * Neighbourhood of one endpoint: where it is handled, its execution steps, the calls it makes (and where they land),
 * who calls it, and which data store containers it reads or writes. Each row has a code location.
 */
export function endpointContext(m: Model, key: string) {
  const ep = m.endpoints.get(key);
  if (!ep) return { error: `unknown endpoint ${key}; find keys with strataview_find_endpoints` };
  const d = ep.data;
  const callees = (m.edgesByEndpoint.get(key) ?? []).map((e) => [
    e.step_order,
    e.protocol,
    `${e.method ?? ''} ${e.path ?? ''}`.trim(),
    e.to_endpoint ?? e.to_service ?? e.target_host ?? e.external_name ?? null,
    e.status,
    loc(e.citations?.[0]) ?? loc(m.calls.get(e.call_key)?.citations?.[0]),
    e.to_endpoint ? epLoc(m, e.to_endpoint) : null,
  ]);
  const callers = (m.inboundByEndpoint.get(key) ?? []).map((e) => [
    e.from_endpoint ?? `${e.from_service} (background)`,
    e.from_service,
    e.confidence,
    loc(e.citations?.[0]) ?? loc(m.calls.get(e.call_key)?.citations?.[0]),
  ]);
  const data: any[] = [];
  for (const ds of m.datastores.values())
    for (const x of ds.access ?? [])
      if (x.endpoint === key) {
        const c = ds.containers?.find((k: any) => k.name === x.container);
        data.push([ds.key, ds.engine, x.container, x.operation, loc(c?.citations?.[0]) ?? loc(ds.citations?.[0])]);
      }
  for (const s of d.execution_steps ?? [])
    if ((s.target_type === 'datastore' || s.step_type === 'DB_Query') && s.target_ref && !data.some((r) => `${r[0]}#${r[2]}` === s.target_ref)) {
      const [dsKey, container] = String(s.target_ref).split('#');
      data.push([dsKey, m.datastores.get(dsKey)?.engine ?? null, container ?? null, s.operation ?? null, loc(s.citation)]);
    }
  const svc = m.services.get(ep.service);
  return {
    key,
    service: ep.service,
    repo: svc?.data.repo ?? null,
    checkout: checkout(m, svc?.data.repo, svc?.data.path_prefix),
    method: d.method,
    path: d.path,
    protocol: d.protocol ?? 'REST',
    location: epLoc(m, key),
    exposure: ep.exposure ?? ep.visibility,
    request_fields: (d.request_schema ?? []).map((f: any) => f.name),
    response_fields: (d.response_schema ?? []).map((f: any) => f.name),
    steps_columns: ['order', 'type', 'target', 'summary', 'location'],
    steps: (d.execution_steps ?? []).map((s: any) => [s.step_order, s.step_type, s.target_ref ?? null, s.summary ?? null, loc(s.citation)]),
    calls_columns: ['order', 'protocol', 'request', 'target', 'status', 'call_site', 'target_location'],
    calls: callees,
    callers_columns: ['caller', 'service', 'confidence', 'call_site'],
    callers,
    data_columns: ['datastore', 'engine', 'container', 'operation', 'location'],
    data,
  };
}

/** Compact end-to-end flow from an entry endpoint: one row per hop with its code location. */
export function flowOutline(m: Model, key: string, maxDepth = 10) {
  if (!m.endpoints.has(key)) return { error: `unknown endpoint ${key}; find keys with strataview_find_endpoints` };
  const f = buildFlow(m, key, Math.min(maxDepth, 20));
  const idx = new Map(f.hops.map((h, i) => [h.id, i]));
  return {
    entry: key,
    summary: f.summary,
    checkouts: checkouts(m, f.hops.map((h) => h.service)),
    columns: ['#', 'parent', 'depth', 'kind', 'service', 'operation', 'location', 'notes'],
    hops: f.hops.map((h, i) => [
      i,
      h.parent ? idx.get(h.parent) ?? null : null,
      h.depth,
      h.kind,
      h.service,
      h.title,
      h.endpoint_key
        ? epLoc(m, h.endpoint_key)
        : h.datastore_key
          ? loc(m.datastores.get(h.datastore_key)?.containers?.find((c: any) => c.name === h.container)?.citations?.[0]) ?? loc(m.datastores.get(h.datastore_key)?.citations?.[0])
          : null,
      notes(h, maxDepth),
    ]),
    data_protection: f.data_protection.map((t) => ({ field: t.field, sensitivity: t.sensitivity, verdict: t.verdict, steps: t.steps.map((s) => `#${idx.get(s.hop)} ${s.carried} ${s.state}${s.via ? ` via ${s.via}` : ''}`) })),
  };
}

/** Categories, conditions and table handoffs of a hop in one short string (null when it has none). */
function notes(h: any, maxDepth: number): string | null {
  const n: string[] = [];
  if (h.categories?.length) n.push(`[${h.categories.join(', ')}]`);
  if (h.condition?.length) n.push(h.condition.map((c: any) => c.label).join(' and '));
  if (h.handoff?.length) n.push(`${h.handoff[0].direction === 'read_by' ? 'read by' : 'written by'} ${h.handoff.slice(0, 4).map((x: any) => x.endpoint).join(', ')}${h.handoff.length > 4 ? '…' : ''}`);
  if (h.note) n.push(h.note);
  if (h.truncated) n.push(`${h.truncated} more step(s) past depth ${maxDepth}`);
  return n.length ? n.join('; ') : null;
}

/**
 * Where data lives and who touches it: data store containers matching a name (table/collection), a field name,
 * an engine or an owning service, with every endpoint that reads or writes them.
 */
export function dataUsage(m: Model, a: { container?: string; field?: string; engine?: string; service?: string; limit?: number }) {
  if (!a.container && !a.field && !a.engine && !a.service) return { error: 'give at least one of container, field, engine, service' };
  const rows: any[] = [];
  for (const ds of m.datastores.values()) {
    if (a.engine && lc(ds.engine) !== lc(a.engine)) continue;
    if (a.service && ds.service !== a.service && !(ds.shared_with ?? []).includes(a.service)) continue;
    for (const c of ds.containers ?? [{ name: '*', fields: [] }]) {
      if (a.container && !lc(c.name).includes(lc(a.container))) continue;
      const fields = (c.fields ?? []).map((f: any) => f.name);
      if (a.field && !fields.some((f: string) => lc(f).includes(lc(a.field)))) continue;
      const users = (ds.access ?? []).filter((x: any) => x.container === c.name || c.name === '*').map((x: any) => `${x.operation} ${x.endpoint}`);
      rows.push([ds.key, ds.engine, ds.service, ds.shared_with ?? [], c.name, a.field ? fields.filter((f: string) => lc(f).includes(lc(a.field))) : fields.length, users, loc(c.citations?.[0]) ?? loc(ds.citations?.[0])]);
    }
  }
  const shown = rows.slice(0, Math.min(a.limit ?? 50, 300));
  return {
    total: rows.length,
    checkouts: checkouts(m, shown.map((r) => r[2])),
    columns: ['datastore', 'engine', 'owner', 'shared_with', 'container', a.field ? 'matching_fields' : 'field_count', 'accessed_by', 'location'],
    rows: shown,
  };
}
