/**
 * Ingest, merge, field locks and revisions.
 *
 * Merge rules (per entity, per top-level field):
 *  - Locked JSON-pointer paths (set by humans) are never overwritten.
 *  - A judged sub-object carrying `source` (parser < llm < human) is not overwritten
 *    by an incoming object of lower precedence. A re-scan therefore never erases
 *    an agent's or architect's richer answer.
 *  - An incoming empty array does not erase a non-empty one.
 *  - mode "full": entities of the bundle's services that are absent from the bundle are marked removed.
 */
import { TypeCompiler } from '@sinclair/typebox/compiler';
import { IngestBundle, DEFAULT_TAXONOMY, type Taxonomy } from '@strataview/schema';
import type { Db } from './db.ts';

const checker = TypeCompiler.Compile(IngestBundle);
export const KINDS = ['service', 'endpoint', 'outbound_call', 'datastore', 'routing_fact'] as const;
export type Kind = (typeof KINDS)[number];
const BUNDLE_FIELD: Record<Kind, string> = {
  service: 'services',
  endpoint: 'endpoints',
  outbound_call: 'outbound_calls',
  datastore: 'datastores',
  routing_fact: 'routing_facts',
};
const PREC: Record<string, number> = { parser: 0, llm: 1, human: 2 };

export interface EntityRow {
  kind: Kind;
  key: string;
  service: string | null;
  data: any;
  locked_fields: string[];
  status: string;
}

export interface IngestResult {
  run_id: number | null;
  dry_run: boolean;
  counts: Record<string, { added: number; changed: number; unchanged: number; removed: number }>;
  locked_skipped: { kind: string; key: string; path: string }[];
  diff: { kind: string; key: string; change: 'added' | 'changed' | 'removed'; fields?: string[] }[];
  errors?: string[];
}

export function validateBundle(b: unknown): string[] {
  if (checker.Check(b)) return [];
  return [...checker.Errors(b)].slice(0, 20).map((e) => `${e.path || '/'}: ${e.message}`);
}

function keyOf(kind: Kind, d: any): string {
  return kind === 'service' ? d.name : d.key;
}
function serviceOf(kind: Kind, d: any): string | null {
  return kind === 'service' ? d.name : kind === 'routing_fact' ? d.scope ?? null : d.service ?? null;
}

const getPtr = (o: any, ptr: string) => ptr.split('/').filter(Boolean).reduce((a, k) => (a == null ? a : a[k]), o);
function setPtr(o: any, ptr: string, v: any) {
  const parts = ptr.split('/').filter(Boolean);
  let cur = o;
  for (let i = 0; i < parts.length - 1; i++) {
    if (cur[parts[i]] == null || typeof cur[parts[i]] !== 'object') cur[parts[i]] = {};
    cur = cur[parts[i]];
  }
  if (v === undefined) delete cur[parts[parts.length - 1]];
  else cur[parts[parts.length - 1]] = v;
}

export function mergeEntity(existing: any, incoming: any, locked: string[], skipped: string[]): any {
  const out = { ...existing };
  for (const [k, v] of Object.entries(incoming)) {
    const old = existing[k];
    if (old && v && typeof old === 'object' && typeof v === 'object' && !Array.isArray(v)) {
      const po = PREC[old.source] ?? -1;
      const pn = PREC[(v as any).source] ?? -1;
      if (po > pn) {
        if (locked.some((p) => p === `/${k}` || p.startsWith(`/${k}/`))) skipped.push(`/${k}`);
        continue;
      }
    }
    if (Array.isArray(v) && v.length === 0 && Array.isArray(old) && old.length > 0) continue;
    out[k] = v;
  }
  for (const p of locked) {
    const before = getPtr(existing, p);
    const after = getPtr(out, p);
    if (JSON.stringify(before) !== JSON.stringify(after)) {
      skipped.push(p);
      setPtr(out, p, structuredClone(before));
    }
  }
  return out;
}

function changedFields(a: any, b: any): string[] {
  const keys = new Set([...Object.keys(a ?? {}), ...Object.keys(b ?? {})]);
  return [...keys].filter((k) => JSON.stringify(a?.[k]) !== JSON.stringify(b?.[k]));
}

export class Store {
  constructor(private db: Db) {}
  private version = new Map<string, number>();

  /** Increments on every write; the model cache keys on it. */
  versionOf(org: string) {
    return this.version.get(org) ?? 0;
  }
  private bump(org: string) {
    this.version.set(org, this.versionOf(org) + 1);
  }

  async ensureOrg(org: string, name?: string): Promise<void> {
    await this.db.query(`INSERT INTO orgs(id, name, taxonomy) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`, [
      org,
      name ?? org,
      JSON.stringify(DEFAULT_TAXONOMY),
    ]);
  }
  async listOrgs() {
    return this.db.query<{ id: string; name: string }>(`SELECT id, name FROM orgs ORDER BY id`);
  }
  async getTaxonomy(org: string): Promise<Taxonomy> {
    const r = await this.db.query(`SELECT taxonomy FROM orgs WHERE id=$1`, [org]);
    return (r[0]?.taxonomy as Taxonomy) ?? DEFAULT_TAXONOMY;
  }
  async setTaxonomy(org: string, t: Taxonomy) {
    await this.ensureOrg(org);
    await this.db.query(`UPDATE orgs SET taxonomy=$2 WHERE id=$1`, [org, JSON.stringify(t)]);
    this.bump(org);
  }

  async loadEntities(org: string, includeRemoved = false): Promise<EntityRow[]> {
    return this.db.query<EntityRow>(
      `SELECT kind, key, service, data, locked_fields, status FROM entities WHERE org_id=$1 ${includeRemoved ? '' : `AND status='active'`}`,
      [org],
    );
  }

  async ingest(org: string, bundle: any, opts: { dryRun?: boolean } = {}): Promise<IngestResult> {
    const errors = validateBundle(bundle);
    const result: IngestResult = { run_id: null, dry_run: !!opts.dryRun, counts: {}, locked_skipped: [], diff: [] };
    if (errors.length) return { ...result, errors };
    await this.ensureOrg(org);

    const existingRows = await this.db.query<EntityRow>(
      `SELECT kind, key, service, data, locked_fields, status FROM entities WHERE org_id=$1`,
      [org],
    );
    const existing = new Map(existingRows.map((r) => [`${r.kind}\u0000${r.key}`, r]));
    const writes: { kind: Kind; key: string; service: string | null; data: any; status: string; isNew: boolean }[] = [];
    const seen = new Set<string>();

    for (const kind of KINDS) {
      const c = (result.counts[kind] = { added: 0, changed: 0, unchanged: 0, removed: 0 });
      for (const item of (bundle[BUNDLE_FIELD[kind]] ?? []) as any[]) {
        const key = keyOf(kind, item);
        const id = `${kind}\u0000${key}`;
        if (seen.has(id)) continue;
        seen.add(id);
        const prev = existing.get(id);
        if (!prev) {
          c.added++;
          result.diff.push({ kind, key, change: 'added' });
          writes.push({ kind, key, service: serviceOf(kind, item), data: item, status: 'active', isNew: true });
          continue;
        }
        const skipped: string[] = [];
        const merged = mergeEntity(prev.status === 'active' ? prev.data : {}, item, prev.locked_fields ?? [], skipped);
        skipped.forEach((p) => result.locked_skipped.push({ kind, key, path: p }));
        const fields = changedFields(prev.data, merged);
        if (fields.length || prev.status !== 'active') {
          c.changed++;
          result.diff.push({ kind, key, change: 'changed', fields });
          writes.push({ kind, key, service: serviceOf(kind, merged), data: merged, status: 'active', isNew: false });
        } else c.unchanged++;
      }
    }

    if (bundle.mode === 'full') {
      const svcs = new Set<string>((bundle.services ?? []).map((s: any) => s.name));
      for (const r of existingRows) {
        if (r.status !== 'active' || r.kind === 'service' || !r.service || !svcs.has(r.service)) continue;
        if (seen.has(`${r.kind}\u0000${r.key}`)) continue;
        result.counts[r.kind].removed++;
        result.diff.push({ kind: r.kind, key: r.key, change: 'removed' });
        writes.push({ kind: r.kind, key: r.key, service: r.service, data: r.data, status: 'removed', isNew: false });
      }
    }

    if (opts.dryRun) return result;

    const s = bundle.source ?? {};
    const summary = Object.fromEntries(Object.entries(result.counts).filter(([, v]) => v.added + v.changed + v.removed > 0));
    const run = await this.db.query<{ id: number }>(
      `INSERT INTO runs(org_id, connector, agent_name, agent_version, repo, commit_sha, mode, summary, diff)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id`,
      [org, s.connector ?? 'rest_api', s.agent_name ?? null, s.agent_version ?? null, s.repo ?? null, s.commit_sha ?? null,
        bundle.mode ?? 'partial', JSON.stringify(summary), JSON.stringify(result.diff.slice(0, 5000))],
    );
    const runId = run[0].id;
    result.run_id = runId;
    for (const w of writes) {
      await this.db.query(
        `INSERT INTO entities(org_id, kind, key, service, data, status, first_run, last_run, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$7, now())
         ON CONFLICT (org_id, kind, key) DO UPDATE SET service=$4, data=$5, status=$6, last_run=$7, updated_at=now()`,
        [org, w.kind, w.key, w.service, JSON.stringify(w.data), w.status, runId],
      );
    }
    this.bump(org);
    return result;
  }

  /** Human edit: sets values at JSON pointers and locks them against future ingests. */
  async patchEntity(org: string, kind: Kind, key: string, changes: { path: string; value: any; lock?: boolean }[]) {
    const rows = await this.db.query<EntityRow>(`SELECT * FROM entities WHERE org_id=$1 AND kind=$2 AND key=$3`, [org, kind, key]);
    if (!rows[0]) throw Object.assign(new Error('not found'), { statusCode: 404 });
    const data = structuredClone(rows[0].data);
    const locks = new Set<string>(rows[0].locked_fields ?? []);
    for (const ch of changes) {
      setPtr(data, ch.path, ch.value);
      if (ch.lock !== false) locks.add(ch.path);
      else locks.delete(ch.path);
    }
    await this.db.query(`UPDATE entities SET data=$4, locked_fields=$5, updated_at=now() WHERE org_id=$1 AND kind=$2 AND key=$3`, [
      org, kind, key, JSON.stringify(data), JSON.stringify([...locks]),
    ]);
    this.bump(org);
    return { data, locked_fields: [...locks] };
  }

  async listRuns(org: string, limit = 50) {
    return this.db.query(
      `SELECT id, connector, agent_name, repo, commit_sha, mode, summary, created_at FROM runs WHERE org_id=$1 ORDER BY id DESC LIMIT $2`,
      [org, limit],
    );
  }
  async getRun(org: string, id: number) {
    return (await this.db.query(`SELECT * FROM runs WHERE org_id=$1 AND id=$2`, [org, id]))[0];
  }

  async triage(org: string) {
    const rows = await this.db.query<{ finding_id: string; status: string; note: string }>(
      `SELECT finding_id, status, note FROM finding_triage WHERE org_id=$1`,
      [org],
    );
    return new Map(rows.map((r) => [r.finding_id, r]));
  }
  async setTriage(org: string, findingId: string, status: string, note?: string) {
    await this.db.query(
      `INSERT INTO finding_triage(org_id, finding_id, status, note) VALUES ($1,$2,$3,$4)
       ON CONFLICT (org_id, finding_id) DO UPDATE SET status=$3, note=$4, updated_at=now()`,
      [org, findingId, status, note ?? null],
    );
    this.bump(org);
  }

  async getGrouping(org: string): Promise<Map<string, GroupingEntry>> {
    const rows = await this.db.query<GroupingRow>(`SELECT service, source, tier, domain, rationale, updated_at FROM grouping_choices WHERE org_id=$1`, [org]);
    const m = new Map<string, GroupingEntry>();
    for (const r of rows) {
      const e = m.get(r.service) ?? {};
      e[r.source] = r;
      m.set(r.service, e);
    }
    return m;
  }
  /**
   * Writes one source's grouping rows. A null tier/domain keeps that source's stored value;
   * `clear: true` deletes that source's row (a human clear hands the service back to the agent's choice).
   */
  async setGrouping(org: string, rows: { service: string; tier?: string | null; domain?: string | null; rationale?: string | null; clear?: boolean; clear_fields?: string[] }[], source: 'llm' | 'human', label?: string) {
    await this.ensureOrg(org);
    for (const r of rows) {
      if (r.clear) {
        await this.db.query(`DELETE FROM grouping_choices WHERE org_id=$1 AND service=$2 AND source=$3`, [org, r.service, source]);
        continue;
      }
      if (r.clear_fields?.length) {
        const ct = r.clear_fields.includes('tier') && !r.tier;
        const cd = r.clear_fields.includes('domain') && !r.domain;
        await this.db.query(
          `UPDATE grouping_choices SET tier = CASE WHEN $4 THEN NULL ELSE tier END, domain = CASE WHEN $5 THEN NULL ELSE domain END
           WHERE org_id=$1 AND service=$2 AND source=$3`, [org, r.service, source, ct, cd]);
        await this.db.query(`DELETE FROM grouping_choices WHERE org_id=$1 AND service=$2 AND source=$3 AND tier IS NULL AND domain IS NULL`, [org, r.service, source]);
        if (!r.tier && !r.domain) continue;
      }
      await this.db.query(
        `INSERT INTO grouping_choices(org_id, service, source, tier, domain, rationale, run_label) VALUES ($1,$2,$3,$4,$5,$6,$7)
         ON CONFLICT (org_id, service, source) DO UPDATE SET tier=COALESCE($4, grouping_choices.tier), domain=COALESCE($5, grouping_choices.domain),
           rationale=COALESCE($6, grouping_choices.rationale), run_label=$7, updated_at=now()`,
        [org, r.service, source, r.tier ?? null, r.domain ?? null, r.rationale ?? null, label ?? null],
      );
    }
    if (rows.length) this.bump(org);
    return { written: rows.length };
  }
}

export interface GroupingRow { service: string; tier: string | null; domain: string | null; source: 'llm' | 'human'; rationale: string | null; updated_at?: string }
export type GroupingEntry = { human?: GroupingRow; llm?: GroupingRow };
