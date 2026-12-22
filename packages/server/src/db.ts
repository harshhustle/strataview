/**
 * Database access. Uses real PostgreSQL when DATABASE_URL is set (docker compose),
 * otherwise embedded PGlite (Postgres compiled to WASM) stored in ./data/pglite,
 * so development needs no Docker.
 */
import { mkdirSync } from 'node:fs';
import path from 'node:path';

export interface Db {
  query<T = any>(sql: string, params?: unknown[]): Promise<T[]>;
  close(): Promise<void>;
  /** A pg-Pool-shaped handle for Kysely's PostgresDialect (Better Auth's database). */
  pool: PoolLike;
}

/** The slice of pg.Pool that Kysely's PostgresDialect uses. */
export interface PoolLike {
  connect(): Promise<{ query(sql: string, params: unknown[]): Promise<{ command?: string; rowCount: number | null; rows: any[] }>; release(): void }>;
  end(): Promise<void>;
}

const MIGRATIONS = [
  `CREATE TABLE IF NOT EXISTS orgs (
     id TEXT PRIMARY KEY,
     name TEXT NOT NULL,
     taxonomy JSONB NOT NULL,
     created_at TIMESTAMPTZ NOT NULL DEFAULT now()
   )`,
  `CREATE TABLE IF NOT EXISTS runs (
     id SERIAL PRIMARY KEY,
     org_id TEXT NOT NULL REFERENCES orgs(id),
     connector TEXT NOT NULL,
     agent_name TEXT,
     agent_version TEXT,
     repo TEXT,
     commit_sha TEXT,
     mode TEXT NOT NULL,
     summary JSONB NOT NULL,
     diff JSONB NOT NULL,
     created_at TIMESTAMPTZ NOT NULL DEFAULT now()
   )`,
  // One generic table for all ingested entity kinds; the graph is derived in memory.
  `CREATE TABLE IF NOT EXISTS entities (
     org_id TEXT NOT NULL REFERENCES orgs(id),
     kind TEXT NOT NULL,
     key TEXT NOT NULL,
     service TEXT,
     data JSONB NOT NULL,
     locked_fields JSONB NOT NULL DEFAULT '[]',
     status TEXT NOT NULL DEFAULT 'active',
     first_run INT,
     last_run INT,
     updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
     PRIMARY KEY (org_id, kind, key)
   )`,
  `CREATE INDEX IF NOT EXISTS entities_service ON entities(org_id, service)`,
  `CREATE TABLE IF NOT EXISTS finding_triage (
     org_id TEXT NOT NULL REFERENCES orgs(id),
     finding_id TEXT NOT NULL,
     status TEXT NOT NULL,
     note TEXT,
     updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
     PRIMARY KEY (org_id, finding_id)
   )`,
  // Stable, human-readable finding ids: SV-<group> for a rule in a service, SV-<group>-<item> for one occurrence.
  // Assigned the first time a finding appears and never reused, so ids survive re-scans.
  `CREATE TABLE IF NOT EXISTS finding_groups (
     org_id TEXT NOT NULL REFERENCES orgs(id),
     group_key TEXT NOT NULL,
     seq INT NOT NULL,
     PRIMARY KEY (org_id, group_key),
     UNIQUE (org_id, seq)
   )`,
  `CREATE TABLE IF NOT EXISTS finding_refs (
     org_id TEXT NOT NULL REFERENCES orgs(id),
     finding_id TEXT NOT NULL,
     group_key TEXT NOT NULL,
     item INT NOT NULL,
     PRIMARY KEY (org_id, finding_id)
   )`,
  // Org-wide grouping decisions (tier + domain per service). source 'human' always wins over 'llm'.
  `CREATE TABLE IF NOT EXISTS groupings (
     org_id TEXT NOT NULL REFERENCES orgs(id),
     service TEXT NOT NULL,
     tier TEXT,
     domain TEXT,
     source TEXT NOT NULL,
     rationale TEXT,
     run_label TEXT,
     updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
     PRIMARY KEY (org_id, service)
   )`,
  // One row per (service, source) so a human choice sits beside the agent's: handing back restores the agent's,
  // and a human value locks only the field it sets.
  `CREATE TABLE IF NOT EXISTS grouping_choices (
     org_id TEXT NOT NULL REFERENCES orgs(id),
     service TEXT NOT NULL,
     source TEXT NOT NULL,
     tier TEXT,
     domain TEXT,
     rationale TEXT,
     run_label TEXT,
     updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
     PRIMARY KEY (org_id, service, source)
   )`,
  `INSERT INTO grouping_choices(org_id, service, source, tier, domain, rationale, run_label, updated_at)
     SELECT org_id, service, source, tier, domain, rationale, run_label, updated_at FROM groupings
     ON CONFLICT DO NOTHING`,
  // One-time move: empty the legacy table, or every restart would copy cleared rows back.
  `DELETE FROM groupings`,
  // Never used: personal access tokens live in Better Auth's apikey table.
  `DROP TABLE IF EXISTS api_tokens`,
  // Who may use which org. Keyed by email so an admin can invite someone before they first sign in.
  // org_id '*' means every org. role: admin | editor | viewer.
  `CREATE TABLE IF NOT EXISTS memberships (
     email TEXT NOT NULL,
     org_id TEXT NOT NULL,
     role TEXT NOT NULL,
     added_by TEXT,
     created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
     PRIMARY KEY (email, org_id)
   )`,
  // Where each repo's code comes from and which branch feeds the live model. tracked_branch is a person's override;
  // without it the remote's default branch, then the first branch scanned, is tracked. last_* is the latest full scan.
  `CREATE TABLE IF NOT EXISTS repos (
     org_id TEXT NOT NULL REFERENCES orgs(id),
     repo TEXT NOT NULL,
     remote_url TEXT,
     default_branch TEXT,
     tracked_branch TEXT,
     strict_commits BOOLEAN NOT NULL DEFAULT false,
     last_branch TEXT,
     last_commit TEXT,
     last_dirty BOOLEAN,
     path_prefix TEXT,
     last_run INT,
     scanned_at TIMESTAMPTZ,
     PRIMARY KEY (org_id, repo)
   )`,
  // Judged facts (llm/human) whose cited code changed in a scanned diff; cleared when someone re-judges the fact.
  `CREATE TABLE IF NOT EXISTS stale_facts (
     org_id TEXT NOT NULL REFERENCES orgs(id),
     kind TEXT NOT NULL,
     key TEXT NOT NULL,
     pointer TEXT NOT NULL,
     service TEXT,
     source TEXT NOT NULL,
     reason TEXT NOT NULL,
     file TEXT,
     line_start INT,
     line_end INT,
     snippet TEXT,
     base_commit TEXT,
     head_commit TEXT,
     run_id INT,
     created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
     PRIMARY KEY (org_id, kind, key, pointer)
   )`,
  // Threat model: a person's decision per threat (keyed by the stable threat id), threats people or agents added,
  // and signed-off snapshots. status_then is the computed status at decision time, to notice when it changes.
  `CREATE TABLE IF NOT EXISTS threat_decisions (
     org_id TEXT NOT NULL REFERENCES orgs(id),
     threat_id TEXT NOT NULL,
     status TEXT NOT NULL,
     rationale TEXT NOT NULL,
     owner TEXT,
     due TEXT,
     status_then TEXT NOT NULL,
     decided_by TEXT NOT NULL,
     decided_at TIMESTAMPTZ NOT NULL DEFAULT now(),
     PRIMARY KEY (org_id, threat_id)
   )`,
  `CREATE TABLE IF NOT EXISTS custom_threats (
     id SERIAL PRIMARY KEY,
     org_id TEXT NOT NULL REFERENCES orgs(id),
     target_kind TEXT NOT NULL,
     target_key TEXT NOT NULL,
     stride TEXT NOT NULL,
     title TEXT NOT NULL,
     threat TEXT NOT NULL,
     mitigation TEXT NOT NULL,
     severity TEXT NOT NULL,
     citations JSONB NOT NULL DEFAULT '[]',
     source TEXT NOT NULL,
     confirmed BOOLEAN NOT NULL,
     created_by TEXT NOT NULL,
     created_at TIMESTAMPTZ NOT NULL DEFAULT now()
   )`,
  `CREATE TABLE IF NOT EXISTS threat_signoffs (
     id SERIAL PRIMARY KEY,
     org_id TEXT NOT NULL REFERENCES orgs(id),
     scope TEXT NOT NULL,
     key TEXT NOT NULL,
     reviewer TEXT NOT NULL,
     note TEXT,
     snapshot JSONB NOT NULL,
     created_at TIMESTAMPTZ NOT NULL DEFAULT now()
   )`,
  `CREATE INDEX IF NOT EXISTS threat_signoffs_scope ON threat_signoffs(org_id, scope, key)`,
];

export async function openDb(): Promise<Db> {
  let db: Db;
  if (process.env.DATABASE_URL) {
    const pg = await import('pg');
    const pool = new pg.default.Pool({ connectionString: process.env.DATABASE_URL });
    db = {
      query: async (sql, params) => (await pool.query(sql, params as any[])).rows,
      close: () => pool.end(),
      pool: pool as unknown as PoolLike,
    };
  } else {
    const { PGlite } = await import('@electric-sql/pglite');
    const dir = path.resolve(process.env.STRATAVIEW_DATA_DIR ?? 'data', 'pglite');
    mkdirSync(dir, { recursive: true });
    const lite = new PGlite(dir);
    // PGlite has one connection, so every Kysely "client" is that connection.
    const client = {
      query: async (sql: string, params: unknown[]) => {
        const r = await lite.query(sql, params as any[]);
        return { command: sql.trimStart().split(/\s/, 1)[0].toUpperCase(), rowCount: r.affectedRows ?? r.rows.length, rows: r.rows as any[] };
      },
      release() {},
    };
    db = {
      query: async (sql, params) => (await lite.query(sql, params as any[])).rows as any[],
      close: () => lite.close(),
      pool: { connect: async () => client, end: async () => {} },
    };
  }
  for (const m of MIGRATIONS) await db.query(m);
  return db;
}
