/**
 * Ingest, merge, field locks and revisions.
 *
 * Merge rules (per entity, per top-level field):
 *  - Locked JSON-pointer paths (set by humans) are never overwritten.
 *  - A judged sub-object carrying `source` (parser < llm < human) is not overwritten
 *    by an incoming object of lower precedence. A re-scan therefore never erases
 *    an agent's or architect's richer answer.
 *  - An incoming empty array does not erase a non-empty one.
 *  - An entity with a top-level `source` (crypto_asset) is judged as a whole: an incoming entity of lower
 *    precedence only fills fields that are empty or "Unknown".
 *  - mode "full": entities of the bundle's services that are absent from the bundle are marked removed. Services the
 *    bundle does not list stay, so folders of one repo pushed one by one (each with its own source.path_prefix) add up.
 */
import { TypeCompiler } from '@sinclair/typebox/compiler';
import { IngestBundle, DEFAULT_TAXONOMY, type Taxonomy } from '@strataview/schema';
import type { Db } from './db.ts';
import { applyChanges, type StaleFact } from './stale.ts';

const checker = TypeCompiler.Compile(IngestBundle);
export const KINDS = ['service', 'endpoint', 'outbound_call', 'datastore', 'routing_fact', 'crypto_asset'] as const;
export type Kind = (typeof KINDS)[number];
const BUNDLE_FIELD: Record<Kind, string> = {
  service: 'services',
  endpoint: 'endpoints',
  outbound_call: 'outbound_calls',
  datastore: 'datastores',
  routing_fact: 'routing_facts',
  crypto_asset: 'crypto_assets',
};
const PREC: Record<string, number> = { parser: 0, import: 0, llm: 1, human: 2 };
const isEmpty = (v: any) => v == null || v === 'Unknown' || (Array.isArray(v) && v.length === 0);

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
  /** Non-blocking problems, e.g. a dirty scan or citations from another commit than the model's. */
  warnings?: string[];
  /** With `changes`: entities whose citations moved to the new commit, and judged facts whose cited code changed. */
  entities_reanchored?: number;
  stale_added?: number;
  /** Stale facts this bundle re-judged and so cleared. */
  stale_cleared?: number;
}

export interface RepoRow {
  repo: string;
  remote_url: string | null;
  default_branch: string | null;
  tracked_branch: string | null;
  strict_commits: boolean;
  last_branch: string | null;
  last_commit: string | null;
  last_dirty: boolean | null;
  path_prefix: string | null;
  last_run: number | null;
  scanned_at: string | null;
}
/** The latest full scan of one folder of a repo: a monorepo scanned folder by folder has one per path_prefix. */
export interface RepoScan { repo: string; path_prefix: string | null; commit_sha: string | null; branch: string | null; run: number; scanned_at: string; report: any }
/** The branch that feeds the live model: a person's choice, else the remote's default, else the first one scanned. */
export const trackedBranch = (r: Pick<RepoRow, 'tracked_branch' | 'default_branch' | 'last_branch'> | undefined) =>
  r ? r.tracked_branch ?? r.default_branch ?? r.last_branch : null;

/** Every citation in a bundle entity, with the repo it belongs to when the citation names one. */
function citationsIn(o: any, out: any[] = []): any[] {
  if (Array.isArray(o)) o.forEach((x) => citationsIn(x, out));
  else if (o && typeof o === 'object') {
    if (typeof o.file_path === 'string' && 'line_start' in o) out.push(o);
    for (const v of Object.values(o)) if (v && typeof v === 'object') citationsIn(v, out);
  }
  return out;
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

/** JSON with object keys sorted: JSONB stores keys in its own order, so plain JSON.stringify comparisons see changes that aren't there. */
export const canon = (v: any): string =>
  JSON.stringify(v, (_k, x) => (x && typeof x === 'object' && !Array.isArray(x) ? Object.fromEntries(Object.keys(x).sort().map((k) => [k, x[k]])) : x));
const sameSha = (a: string, b: string) => a === b || a.startsWith(b) || b.startsWith(a);
/** Whether an entity's data was pushed from the bundle's scan folder. Data from before path_prefix was recorded counts as such. */
const samePrefix = (data: any, src: any) => data?.path_prefix === undefined || src?.path_prefix === undefined || (data.path_prefix ?? null) === (src.path_prefix ?? null);
/** Path of a service's folder from the git root. */
const gitPath = (prefix: string | null | undefined, repoPath: string | null | undefined) => [prefix, repoPath].filter((p) => p && p !== '.').join('/');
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
  // Whole-entity judgment: a parser/import re-scan of an asset an agent or person judged only fills its gaps.
  const outranked = typeof existing.source === 'string' && (PREC[existing.source] ?? -1) > (PREC[typeof incoming.source === 'string' ? incoming.source : ''] ?? -1);
  for (const [k, v] of Object.entries(incoming)) {
    if (outranked) {
      if (k !== 'source' && isEmpty(existing[k]) && !isEmpty(v)) out[k] = v;
      continue;
    }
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
    if (canon(before) !== canon(after)) {
      skipped.push(p);
      setPtr(out, p, structuredClone(before));
    }
  }
  return out;
}

function changedFields(a: any, b: any): string[] {
  const keys = new Set([...Object.keys(a ?? {}), ...Object.keys(b ?? {})]);
  return [...keys].filter((k) => canon(a?.[k]) !== canon(b?.[k]));
}

export class Store {
  constructor(private db: Db) {}
  get database() { return this.db; }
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

  async listRepos(org: string): Promise<RepoRow[]> {
    return this.db.query<RepoRow>(
      `SELECT repo, remote_url, default_branch, tracked_branch, strict_commits, last_branch, last_commit, last_dirty, path_prefix, last_run, scanned_at
       FROM repos WHERE org_id=$1 ORDER BY repo`,
      [org],
    );
  }
  /** Latest full scan of every (repo, path_prefix), with what that scan could not read. */
  async listScans(org: string): Promise<RepoScan[]> {
    return this.db.query<RepoScan>(
      `SELECT DISTINCT ON (repo, COALESCE(summary->'scan'->>'path_prefix', ''))
         repo, summary->'scan'->>'path_prefix' AS path_prefix, commit_sha, summary->'scan'->>'branch' AS branch, id AS run, created_at AS scanned_at, summary->'scan'->'report' AS report
       FROM runs WHERE org_id=$1 AND mode='full' AND repo IS NOT NULL AND summary->'scan' IS NOT NULL
       ORDER BY repo, COALESCE(summary->'scan'->>'path_prefix', ''), id DESC`,
      [org],
    );
  }
  /** Human settings for a repo: the branch that feeds the live model (null = automatic) and whether off-commit citations are rejected. */
  async setRepoSettings(org: string, repo: string, b: { tracked_branch?: string | null; strict_commits?: boolean }) {
    await this.ensureOrg(org);
    await this.db.query(`INSERT INTO repos(org_id, repo) VALUES ($1,$2) ON CONFLICT DO NOTHING`, [org, repo]);
    if ('tracked_branch' in b) await this.db.query(`UPDATE repos SET tracked_branch=$3 WHERE org_id=$1 AND repo=$2`, [org, repo, b.tracked_branch || null]);
    if (b.strict_commits != null) await this.db.query(`UPDATE repos SET strict_commits=$3 WHERE org_id=$1 AND repo=$2`, [org, repo, !!b.strict_commits]);
    this.bump(org);
    return (await this.listRepos(org)).find((r) => r.repo === repo);
  }

  /**
   * Branch and commit checks before an ingest. A bundle that names its branch must come from the repo's tracked
   * branch (other branches belong in a what-if review, not the live model) unless allowUntrackedBranch. Partial
   * bundles (agent enrichment) whose citations point at another commit than the repo's latest full scan get a
   * warning, or are rejected when the repo has strict_commits.
   */
  private async checkProvenance(org: string, bundle: any, existingRows: EntityRow[], opts: { allowUntrackedBranch?: boolean }) {
    const errors: string[] = [];
    const warnings: string[] = [];
    const s = bundle.source ?? {};
    const repos = new Map((await this.listRepos(org)).map((r) => [r.repo, r]));
    if (s.repo && s.branch) {
      const tracked = trackedBranch(repos.get(s.repo)) ?? s.default_branch ?? null;
      if (tracked && s.branch !== tracked && !opts.allowUntrackedBranch)
        errors.push(
          `branch "${s.branch}" is not the tracked branch "${tracked}" of repo "${s.repo}", so it would overwrite the live model. ` +
            `Scan "${tracked}" instead, set another tracked branch (PUT /repos), or push with allow_untracked_branch=true.`,
        );
    }
    if (s.dirty) warnings.push(`repo "${s.repo ?? '?'}" was scanned with uncommitted changes; cited lines may not match commit ${String(s.commit_sha ?? '?').slice(0, 7)}`);
    if (bundle.mode !== 'full') {
      const svcRepo = new Map(existingRows.filter((r) => r.kind === 'service').map((r) => [r.key, r.data?.repo as string | undefined]));
      const svcPrefix = new Map(existingRows.filter((r) => r.kind === 'service').map((r) => [r.key, r.data?.path_prefix as string | null | undefined]));
      const scans = new Map((await this.listScans(org)).map((x) => [`${x.repo}\u0000${x.path_prefix ?? ''}`, x.commit_sha]));
      /** Commit the model of a service is at: that of its own folder's last scan, else the repo's. */
      const commitOf = (repo: string, svc: string | null) => scans.get(`${repo}\u0000${svcPrefix.get(svc ?? '') ?? ''}`) ?? repos.get(repo)?.last_commit;
      for (const s2 of bundle.services ?? []) if (s2.repo) svcRepo.set(s2.name, s2.repo);
      const off = new Map<string, { repo: string; at: string; shas: Map<string, number> }>(); // per repo and model commit: cited commit -> count
      for (const kind of KINDS)
        for (const item of (bundle[BUNDLE_FIELD[kind]] ?? []) as any[]) {
          const entityRepo = svcRepo.get(serviceOf(kind, item) ?? '') ?? s.repo;
          for (const c of citationsIn(item)) {
            const repo = c.repo ?? entityRepo;
            const at = repo ? commitOf(repo, serviceOf(kind, item)) : null;
            if (!repo || !at || !c.commit_sha || c.commit_sha === at || at.startsWith(c.commit_sha) || c.commit_sha.startsWith(at)) continue;
            const id = `${repo}\u0000${at}`;
            const m = off.get(id) ?? off.set(id, { repo, at, shas: new Map() }).get(id)!;
            m.shas.set(c.commit_sha, (m.shas.get(c.commit_sha) ?? 0) + 1);
          }
        }
      for (const { repo, at, shas } of off.values()) {
        const r = repos.get(repo)!;
        const msg = `repo "${repo}": the model is at ${at.slice(0, 7)} (branch ${r.last_branch ?? '?'}), but ${[...shas]
          .map(([sha, n]) => `${n} citation${n > 1 ? 's use' : ' uses'} ${sha.slice(0, 7)}`)
          .join(', ')}. Check out ${at.slice(0, 7)} and re-read, or rescan the tracked branch first.`;
        (r.strict_commits ? errors : warnings).push(msg);
      }
    }
    return { errors, warnings };
  }

  /** After a successful ingest: remember where the repo's code came from; a full scan also moves its model commit. */
  private async recordRepo(org: string, bundle: any, runId: number) {
    const s = bundle.source ?? {};
    if (!s.repo || !(s.commit_sha || s.remote_url || s.branch)) return;
    await this.db.query(`INSERT INTO repos(org_id, repo) VALUES ($1,$2) ON CONFLICT DO NOTHING`, [org, s.repo]);
    await this.db.query(
      // With no remote default branch known, the first branch a full scan comes from becomes the default.
      `UPDATE repos SET remote_url=COALESCE($3, remote_url), default_branch=COALESCE($4, default_branch, $6), path_prefix=COALESCE($5, path_prefix)
       WHERE org_id=$1 AND repo=$2`,
      [org, s.repo, s.remote_url ?? null, s.default_branch ?? null, s.path_prefix ?? null, bundle.mode === 'full' ? s.branch ?? null : null],
    );
    // COALESCE keeps the prefix for bundles that do not name one; a scan of the repo root says null and means it.
    if (bundle.mode === 'full' && s.path_prefix === null) await this.db.query(`UPDATE repos SET path_prefix=NULL WHERE org_id=$1 AND repo=$2`, [org, s.repo]);
    if (bundle.mode === 'full' && s.commit_sha)
      await this.db.query(
        `UPDATE repos SET last_branch=$3, last_commit=$4, last_dirty=$5, last_run=$6, scanned_at=now() WHERE org_id=$1 AND repo=$2`,
        [org, s.repo, s.branch ?? null, s.commit_sha, s.dirty ?? null, runId],
      );
  }

  async ingest(org: string, bundle: any, opts: { dryRun?: boolean; allowUntrackedBranch?: boolean } = {}): Promise<IngestResult> {
    const errors = validateBundle(bundle);
    const result: IngestResult = { run_id: null, dry_run: !!opts.dryRun, counts: {}, locked_skipped: [], diff: [] };
    if (errors.length) return { ...result, errors };
    await this.ensureOrg(org);

    const existingRows = await this.db.query<EntityRow>(
      `SELECT kind, key, service, data, locked_fields, status FROM entities WHERE org_id=$1`,
      [org],
    );
    const prov = await this.checkProvenance(org, bundle, existingRows, opts);
    if (prov.warnings.length) result.warnings = prov.warnings;
    if (prov.errors.length) return { ...result, errors: prov.errors };
    const existing = new Map(existingRows.map((r) => [`${r.kind}\u0000${r.key}`, r]));
    const writes: { kind: Kind; key: string; service: string | null; data: any; status: string; isNew: boolean }[] = [];
    const seen = new Set<string>();

    // A diff since the model's commit: move still-valid citations to the new commit, collect judged facts whose code changed.
    const original = new Map<string, any>();
    let stale: StaleFact[] = [];
    const src = bundle.source ?? {};
    if (bundle.changes && src.repo) {
      const scanned = (await this.listScans(org)).find((r) => r.repo === src.repo && (r.path_prefix ?? null) === (src.path_prefix ?? null));
      const at = scanned?.commit_sha ?? (await this.listRepos(org)).find((r) => r.repo === src.repo)?.last_commit;
      if (at && !sameSha(at, bundle.changes.base_commit))
        (result.warnings ??= []).push(
          `changes start at ${bundle.changes.base_commit.slice(0, 7)} but the model of "${src.repo}" is at ${at.slice(0, 7)}; citations made at ${at.slice(0, 7)} were not checked. Use scan --since model.`,
        );
      const svcRepo = new Map(existingRows.filter((r) => r.kind === 'service').map((r) => [r.key, r.data?.repo as string | undefined]));
      // File paths are relative to the scan folder: the same path under another prefix is another file.
      const svcData = new Map(existingRows.filter((x) => x.kind === 'service').map((x) => [x.key, x.data]));
      const mine = existingRows.filter((x) => samePrefix(x.service ? svcData.get(x.service) : x.data, src));
      const r = applyChanges(mine, bundle.changes, src.repo, svcRepo);
      stale = r.stale;
      for (const [id, data] of r.updated) {
        const row = existing.get(id)!;
        original.set(id, row.data);
        row.data = data;
      }
      result.stale_added = stale.length;
    }

    // Services this bundle names without having read their code (declared in .strataview.yml, or in a framework no pack
    // understands): what agents and people entered there is all there is, so a full push must not clear it. What an
    // earlier scan extracted itself does go: that code is no longer there.
    const filled = new Set<string>(
      (bundle.services ?? []).filter((s: any) => s.coverage?.status === 'unknown').map((s: any) => s.name as string)
        .filter((n: string) => !['endpoints', 'outbound_calls', 'datastores'].some((k) => (bundle[k] ?? []).some((x: any) => x.service === n))),
    );
    const entered = new Set<string>(); // entities of those services that no scan created
    const measured = new Set<string>(); // of those, services whose stored coverage counts what a scan extracted
    if (filled.size) {
      const rows = await this.db.query<{ kind: Kind; key: string; service: string; connector: string | null }>(
        `SELECT e.kind, e.key, e.service, r.connector FROM entities e LEFT JOIN runs r ON r.id=e.first_run
         WHERE e.org_id=$1 AND e.status='active' AND e.kind IN ('endpoint','outbound_call','datastore') AND e.service=ANY($2)`,
        [org, [...filled]],
      );
      for (const r of rows) {
        if (r.connector !== 'ci_cli') entered.add(`${r.kind}\u0000${r.key}`);
        else if (r.kind === 'endpoint') measured.add(r.service);
      }
    }
    const hasEntered = new Set(existingRows.filter((r) => r.kind === 'endpoint' && entered.has(`endpoint\u0000${r.key}`)).map((r) => r.service));
    for (const s of bundle.services ?? []) {
      const prev = existing.get(`service\u0000${s.name}`);
      if (prev?.status !== 'active' || !src.repo || prev.data?.repo !== src.repo || samePrefix(prev.data, src)) continue;
      const [was, now] = [gitPath(prev.data.path_prefix, prev.data.repo_path), gitPath(src.path_prefix, s.repo_path)];
      if (was !== now)
        (result.warnings ??= []).push(`service "${s.name}" of repo "${src.repo}" was pushed from ${was || 'the repo root'} and now comes from ${now || 'the repo root'}: this push replaces it. If they are two services, name them apart (scan --service-prefix, or .strataview.yml).`);
    }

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
        const keepCoverage = kind === 'service' && hasEntered.has(key) && !measured.has(key) && prev.status === 'active' && prev.data?.coverage?.expected_endpoints > 0;
        const merged = mergeEntity(prev.status === 'active' ? prev.data : {}, keepCoverage ? { ...item, coverage: prev.data.coverage } : item, prev.locked_fields ?? [], skipped);
        skipped.forEach((p) => result.locked_skipped.push({ kind, key, path: p }));
        const fields = changedFields(original.get(id) ?? prev.data, merged);
        if (fields.length || prev.status !== 'active') {
          c.changed++;
          result.diff.push({ kind, key, change: 'changed', fields });
          writes.push({ kind, key, service: serviceOf(kind, merged), data: merged, status: 'active', isNew: false });
        } else c.unchanged++;
      }
    }

    if (bundle.mode === 'full') {
      const svcs = new Set<string>((bundle.services ?? []).map((s: any) => s.name));
      // An incremental scan cannot list a service whose whole folder was deleted: remove it and everything it owns.
      const gone = new Set<string>();
      const deletedDirs: string[] = (bundle.changes?.deleted_dirs ?? []).map((d: string) => d.replace(/\/$/, ''));
      if (deletedDirs.length && src.repo)
        for (const r of existingRows) {
          if (r.kind !== 'service' || r.status !== 'active' || r.data?.repo !== src.repo || svcs.has(r.key) || !samePrefix(r.data, src)) continue;
          const dir = String(r.data?.repo_path ?? '.').replace(/\/$/, '');
          if (dir !== '.' && deletedDirs.some((d) => dir === d || dir.startsWith(`${d}/`))) gone.add(r.key);
        }
      // A service the scanner now gives another name: the old entry of the same folder goes, unless someone worked on it.
      const byPath = new Map<string, any[]>();
      for (const s of bundle.services ?? []) byPath.set(s.repo_path ?? '.', [...(byPath.get(s.repo_path ?? '.') ?? []), s]);
      if (src.connector === 'ci_cli' && src.repo) {
        const grouped = new Set((await this.db.query<{ service: string }>(`SELECT DISTINCT service FROM grouping_choices WHERE org_id=$1`, [org])).map((r) => r.service));
        for (const r of existingRows) {
          if (r.kind !== 'service' || r.status !== 'active' || r.data?.repo !== src.repo || svcs.has(r.key) || !samePrefix(r.data, src)) continue;
          // Without git the scan folder is unknown: the service at "." may be that of any folder pushed before.
          if (!src.commit_sha) {
            const now = byPath.get(r.data?.repo_path ?? '.')?.find((s) => s.renamed_from === r.key);
            if (now) (result.warnings ??= []).push(`service "${now.name}" was called "${r.key}" before; if the "${r.key}" on the map is the same service, it is now there twice. It is kept because this scan has no git information to tell its folder from another one.`);
            continue;
          }
          const here = byPath.get(r.data?.repo_path ?? '.') ?? [];
          // The old name among the aliases proves it; else the scanner must have made the entry and see one service there now.
          const now = here.find((s) => s.renamed_from === r.key || s.aliases?.includes(r.key)) ?? (here.length === 1 && r.data?.detected_by ? here[0] : null);
          if (!now) continue;
          const judged = grouped.has(r.key) || existingRows.some((x) => x.service === r.key && x.status === 'active' && (x.locked_fields?.length || /"source":"(llm|human)"/.test(JSON.stringify(x.data))));
          if (judged) (result.warnings ??= []).push(`service "${r.key}" is now called "${now.name}". The old entry stays on the map because an agent or a person edited it. To keep that work, declare the old name for ${r.data?.repo_path ?? '.'} in .strataview.yml.`);
          else gone.add(r.key);
        }
      }
      const bundleFacts = new Set((bundle.routing_facts ?? []).map((f: any) => `${f.kind}\u0000${f.name}\u0000${f.citations?.[0]?.file_path}`));
      /** A scanner fact of no service of its scan that this scan of the same folder no longer has, or now gives to a service. */
      const factGone = (r: EntityRow) => {
        if (src.connector !== 'ci_cli' || !src.repo || r.kind !== 'routing_fact' || r.locked_fields?.length) return false;
        if (r.data?.path_prefix !== undefined) return r.data.repo === src.repo && samePrefix(r.data, src);
        if (r.service) return false;
        const c = r.data?.citations?.[0];
        return /^(env_var|constant|compose_service)$/.test(r.data?.kind) && c?.repo === src.repo && bundleFacts.has(`${r.data.kind}\u0000${r.data.name}\u0000${c.file_path}`);
      };
      for (const r of existingRows) {
        if (r.status === 'active' && factGone(r) && !seen.has(`${r.kind}\u0000${r.key}`)) {
          result.counts[r.kind].removed++;
          result.diff.push({ kind: r.kind, key: r.key, change: 'removed' });
          writes.push({ kind: r.kind, key: r.key, service: r.service, data: r.data, status: 'removed', isNew: false });
          continue;
        }
        if (r.kind === 'service' && gone.has(r.key)) {
          result.counts.service.removed++;
          result.diff.push({ kind: 'service', key: r.key, change: 'removed' });
          writes.push({ kind: 'service', key: r.key, service: r.key, data: r.data, status: 'removed', isNew: false });
        }
        if (r.status !== 'active' || r.kind === 'service' || !r.service || !(svcs.has(r.service) || gone.has(r.service))) continue;
        if (seen.has(`${r.kind}\u0000${r.key}`)) continue;
        if (entered.has(`${r.kind}\u0000${r.key}`)) continue;
        // A compose file in one folder may set variables of a service another folder holds: that folder's scan leaves them.
        if (r.kind === 'routing_fact' && !samePrefix(r.data, src)) continue;
        // Crypto assets from an import, an agent or a person are not the parser's to remove (replace_import and stale facts cover them).
        if (r.kind === 'crypto_asset' && r.data?.source && r.data.source !== 'parser') continue;
        result.counts[r.kind].removed++;
        result.diff.push({ kind: r.kind, key: r.key, change: 'removed' });
        writes.push({ kind: r.kind, key: r.key, service: r.service, data: r.data, status: 'removed', isNew: false });
      }
    }

    // An incremental scan sends facts that name all its services but only the changed services themselves.
    if (bundle.changes && Array.isArray(src.service_names)) {
      const have = new Set([...existingRows.filter((r) => r.kind === 'service' && r.status === 'active').map((r) => r.key), ...(bundle.services ?? []).map((s: any) => s.name)]);
      const lost = src.service_names.filter((n: string) => !have.has(n));
      if (lost.length)
        (result.warnings ??= []).push(`${lost.map((n: string) => `"${n}"`).join(', ')} ${lost.length === 1 ? 'is' : 'are'} not in the map under ${lost.length === 1 ? 'that name' : 'those names'}, so links to ${lost.length === 1 ? 'it' : 'them'} may be missing. If names changed (e.g. --service-prefix), run a full scan.`);
    }

    // A CBOM import replaces that tool's earlier import for the repo.
    const ri = bundle.replace_import;
    if (ri?.tool && ri?.repo) {
      const svcRepo = new Map(existingRows.filter((r) => r.kind === 'service').map((r) => [r.key, r.data?.repo as string | undefined]));
      for (const r of existingRows) {
        if (r.kind !== 'crypto_asset' || r.status !== 'active' || r.data?.source !== 'import' || r.data?.tool !== ri.tool) continue;
        if (svcRepo.get(r.service ?? '') !== ri.repo || seen.has(`${r.kind}\u0000${r.key}`)) continue;
        result.counts.crypto_asset.removed++;
        result.diff.push({ kind: r.kind, key: r.key, change: 'removed' });
        writes.push({ kind: r.kind, key: r.key, service: r.service, data: r.data, status: 'removed', isNew: false });
      }
    }

    // Entities the bundle did not mention but whose citations moved.
    const written = new Set(writes.map((w) => `${w.kind}\u0000${w.key}`));
    for (const id of original.keys()) {
      if (written.has(id)) continue;
      const r = existing.get(id)!;
      writes.push({ kind: r.kind, key: r.key, service: r.service, data: r.data, status: 'active', isNew: false });
    }
    if (bundle.changes) result.entities_reanchored = original.size;

    // Stale facts this bundle re-judges: an agent or person sending a value at a stale fact's pointer clears it.
    const openStale = await this.db.query<{ kind: string; key: string; pointer: string }>(`SELECT kind, key, pointer FROM stale_facts WHERE org_id=$1`, [org]);
    const clear: typeof openStale = [];
    if (src.connector !== 'ci_cli') {
      const incoming = new Map<string, any>();
      for (const kind of KINDS) for (const item of (bundle[BUNDLE_FIELD[kind]] ?? []) as any[]) incoming.set(`${kind}\u0000${keyOf(kind, item)}`, item);
      for (const st of openStale) {
        const item = incoming.get(`${st.kind}\u0000${st.key}`);
        if (item && getPtr(item, st.pointer) !== undefined) clear.push(st);
      }
    }
    const removedIds = new Set(writes.filter((w) => w.status === 'removed').map((w) => `${w.kind}\u0000${w.key}`));
    for (const st of openStale) if (removedIds.has(`${st.kind}\u0000${st.key}`)) clear.push(st);
    result.stale_cleared = clear.length || undefined;

    if (opts.dryRun) return result;

    const s = bundle.source ?? {};
    const summary: Record<string, any> = Object.fromEntries(Object.entries(result.counts).filter(([, v]) => v.added + v.changed + v.removed > 0));
    // Kept per run: which folder was scanned, and what the scan could not read.
    if (bundle.mode === 'full' && s.connector === 'ci_cli' && s.repo) summary.scan = { path_prefix: s.path_prefix ?? null, branch: s.branch ?? null, report: s.scan_report ?? null };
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
         ON CONFLICT (org_id, kind, key) DO UPDATE SET service=$4, data=$5, status=$6, last_run=$7, updated_at=now(),
           first_run=CASE WHEN entities.status='removed' AND $6='active' THEN $7 ELSE entities.first_run END`,
        [org, w.kind, w.key, w.service, JSON.stringify(w.data), w.status, runId],
      );
    }
    for (const st of clear) await this.db.query(`DELETE FROM stale_facts WHERE org_id=$1 AND kind=$2 AND key=$3 AND pointer=$4`, [org, st.kind, st.key, st.pointer]);
    for (const st of stale.filter((x) => !removedIds.has(`${x.kind}\u0000${x.key}`)))
      await this.db.query(
        `INSERT INTO stale_facts(org_id, kind, key, pointer, service, source, reason, file, line_start, line_end, snippet, base_commit, head_commit, run_id)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
         ON CONFLICT (org_id, kind, key, pointer) DO UPDATE SET reason=$7, file=$8, line_start=$9, line_end=$10, snippet=$11, base_commit=$12, head_commit=$13, run_id=$14, created_at=now()`,
        [org, st.kind, st.key, st.pointer, st.service, st.source, st.reason, st.file, st.line_start, st.line_end, st.snippet,
          bundle.changes.base_commit, bundle.changes.head_commit, runId],
      );
    await this.recordRepo(org, bundle, runId);
    this.bump(org);
    return result;
  }

  /** Judged facts whose cited code changed since they were judged, oldest first. */
  async listStale(org: string, service?: string, limit = 200) {
    return this.db.query(
      `SELECT kind, key, service, pointer, source, reason, file, line_start, line_end, snippet, base_commit, head_commit, created_at
       FROM stale_facts WHERE org_id=$1 ${service ? 'AND service=$3' : ''} ORDER BY created_at, kind, key LIMIT $2`,
      service ? [org, limit, service] : [org, limit],
    );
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
    // A person editing at or inside a stale fact has re-judged it.
    for (const st of await this.db.query<{ pointer: string }>(`SELECT pointer FROM stale_facts WHERE org_id=$1 AND kind=$2 AND key=$3`, [org, kind, key]))
      if (changes.some((ch) => ch.path === st.pointer || ch.path.startsWith(st.pointer + '/') || st.pointer.startsWith(ch.path + '/')))
        await this.db.query(`DELETE FROM stale_facts WHERE org_id=$1 AND kind=$2 AND key=$3 AND pointer=$4`, [org, kind, key, st.pointer]);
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

  /**
   * SV ids for findings: one group number per rule + service, one item number per occurrence in it. New groups
   * and items are numbered in the order given (worst first), after the highest number already used.
   */
  async findingRefs(org: string, findings: { id: string; group_key: string }[]): Promise<Map<string, { group: number; item: number }>> {
    const groups = new Map(
      (await this.db.query<{ group_key: string; seq: number }>(`SELECT group_key, seq FROM finding_groups WHERE org_id=$1`, [org])).map((r) => [r.group_key, Number(r.seq)]),
    );
    const refs = new Map(
      (await this.db.query<{ finding_id: string; group_key: string; item: number }>(`SELECT finding_id, group_key, item FROM finding_refs WHERE org_id=$1`, [org])).map((r) => [r.finding_id, r]),
    );
    let nextGroup = Math.max(0, ...groups.values()) + 1;
    const nextItem = new Map<string, number>();
    for (const r of refs.values()) nextItem.set(r.group_key, Math.max(nextItem.get(r.group_key) ?? 1, Number(r.item) + 1));
    const newGroups: [string, number][] = [];
    const newRefs: [string, string, number][] = [];
    for (const f of findings) {
      if (!groups.has(f.group_key)) { groups.set(f.group_key, nextGroup); newGroups.push([f.group_key, nextGroup++]); }
      if (refs.has(f.id)) continue;
      const item = nextItem.get(f.group_key) ?? 1;
      nextItem.set(f.group_key, item + 1);
      refs.set(f.id, { finding_id: f.id, group_key: f.group_key, item });
      newRefs.push([f.id, f.group_key, item]);
    }
    const insert = async (sql: string, cols: number, rows: unknown[][]) => {
      for (let i = 0; i < rows.length; i += 200) {
        const chunk = rows.slice(i, i + 200);
        const values = chunk.map((_, r) => `($1,${Array.from({ length: cols }, (_, c) => `$${2 + r * cols + c}`).join(',')})`).join(',');
        await this.db.query(`${sql} VALUES ${values} ON CONFLICT DO NOTHING`, [org, ...chunk.flat()]);
      }
    };
    await insert(`INSERT INTO finding_groups(org_id, group_key, seq)`, 2, newGroups);
    await insert(`INSERT INTO finding_refs(org_id, finding_id, group_key, item)`, 3, newRefs);
    const out = new Map<string, { group: number; item: number }>();
    for (const f of findings) {
      const r = refs.get(f.id)!;
      out.set(f.id, { group: groups.get(r.group_key)!, item: Number(r.item) });
    }
    return out;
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
