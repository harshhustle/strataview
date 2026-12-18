/**
 * Who writes and who reads each table (collection, key pattern, bucket…), across services. Two services that use a
 * table of the same name in the same engine are one table here: that is how data handed off through a database shows
 * up (one service writes change_set, another reads it). Each data store entity the table came from is listed, so a
 * reader can tell a real shared table from two unrelated tables that share a name.
 */
import type { Model } from './model.ts';

export interface TableUse { service: string; endpoint: string; operation: string; datastore: string; condition?: any[] }
export interface Table {
  key: string;
  engine: string;
  container: string;
  datastores: string[];
  services: string[];
  writers: TableUse[];
  readers: TableUse[];
  /** Sensitive fields recorded on the table in any of its data stores, with whether each is field-encrypted. */
  sensitive_fields: { name: string; sensitivity: string; encrypted: boolean }[];
}

const READ = /^(read|select|get|find|query|scan|load|fetch|count|exists|lookup|search|list|hget|smembers|lrange|keys|subscribe)/i;
export const isRead = (op: string | null | undefined) => READ.test(String(op ?? ''));
export const tableKey = (engine: string, container: string) => `${engine}|${String(container).toLowerCase()}`;

export function buildTables(m: Model): Map<string, Table> {
  const out = new Map<string, Table>();
  const get = (engine: string, container: string) => {
    const k = tableKey(engine, container);
    let t = out.get(k);
    if (!t) out.set(k, (t = { key: k, engine, container, datastores: [], services: [], writers: [], readers: [], sensitive_fields: [] }));
    return t;
  };
  // Conditions sit on execution steps: index them by endpoint + target.
  const cond = new Map<string, any[]>();
  for (const e of m.endpoints.values())
    for (const s of e.data.execution_steps ?? []) if (s.condition?.length && s.target_type === 'datastore') cond.set(`${e.key}@${s.target_ref}@${s.operation}`, s.condition);
  for (const ds of m.datastores.values()) {
    for (const c of ds.containers ?? []) {
      if (!c.name) continue;
      const t = get(ds.engine, c.name);
      if (!t.datastores.includes(ds.key)) t.datastores.push(ds.key);
      for (const f of c.fields ?? [])
        if (['PII', 'PCI', 'Secret'].includes(f.sensitivity) && !t.sensitive_fields.some((x) => x.name === f.name))
          t.sensitive_fields.push({ name: f.name, sensitivity: f.sensitivity, encrypted: !!f.encryption?.is_encrypted });
    }
    for (const a of ds.access ?? []) {
      if (!a.container || a.container === '*') continue;
      const t = get(ds.engine, a.container);
      if (!t.datastores.includes(ds.key)) t.datastores.push(ds.key);
      const service = m.endpoints.get(a.endpoint)?.service ?? ds.service;
      const c = cond.get(`${a.endpoint}@${ds.key}#${a.container}@${a.operation}`);
      const use: TableUse = { service, endpoint: a.endpoint, operation: a.operation, datastore: ds.key, ...(c ? { condition: c } : {}) };
      const list = isRead(a.operation) ? t.readers : t.writers;
      if (!list.some((u) => u.endpoint === use.endpoint && u.operation === use.operation)) list.push(use);
    }
  }
  for (const t of out.values()) t.services = [...new Set([...t.writers, ...t.readers].map((u) => u.service).concat(t.datastores.map((k) => m.datastores.get(k)?.service).filter(Boolean)))].sort();
  return out;
}

/** The table a datastore hop (`dsKey`, `container`) belongs to. */
export const tableOf = (m: Model, dsKey: string, container: string) => {
  const ds = m.datastores.get(dsKey);
  return ds ? m.tables.get(tableKey(ds.engine, container)) ?? null : null;
};

/** Rows for the API and MCP: one per table, filtered. */
export function tableRows(m: Model, a: { container?: string; service?: string; engine?: string; shared_only?: boolean; limit?: number } = {}) {
  const lc = (s: string) => s.toLowerCase();
  const rows = [...m.tables.values()].filter((t) =>
    (!a.container || lc(t.container).includes(lc(a.container))) &&
    (!a.engine || lc(t.engine) === lc(a.engine)) &&
    (!a.service || t.services.includes(a.service)) &&
    (!a.shared_only || new Set([...t.writers, ...t.readers].map((u) => u.service)).size > 1));
  rows.sort((x, y) => y.services.length - x.services.length || x.container.localeCompare(y.container));
  return { total: rows.length, tables: rows.slice(0, Math.min(a.limit ?? 200, 1000)) };
}
