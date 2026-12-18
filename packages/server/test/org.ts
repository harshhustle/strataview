/** Test helper: scans each repo of a fixture directory separately and builds one model from all of them. */
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { mkdtempSync, cpSync, rmSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { DEFAULT_TAXONOMY } from '@strataview/schema';
import { buildModel } from '../src/model.ts';

const here = path.dirname(fileURLToPath(import.meta.url));
const { scan } = await import('../../cli/src/scan.ts');

/** Scans every repo of a fixture on its own (as separate pushes would) and builds one model from all of them. */
export async function org(fixture: string) {
  // Fixtures live under test/, which the scanners skip; scan a copy.
  const tmp = mkdtempSync(path.join(tmpdir(), 'sv-async-'));
  const rows: any[] = [];
  const bundles: any[] = [];
  try {
    for (const repo of readdirSync(path.join(here, 'fixtures', fixture))) {
      const root = path.join(tmp, repo);
      cpSync(path.join(here, 'fixtures', fixture, repo), root, { recursive: true });
      const { bundle } = await scan(root, repo);
      bundles.push(bundle);
      for (const s of bundle.services) rows.push({ kind: 'service', key: s.name, data: s, locked_fields: [] });
      for (const e of bundle.endpoints) rows.push({ kind: 'endpoint', key: e.key, data: e, locked_fields: [] });
      for (const c of bundle.outbound_calls) rows.push({ kind: 'outbound_call', key: c.key, data: c, locked_fields: [] });
      for (const d of bundle.datastores) rows.push({ kind: 'datastore', key: d.key, data: d, locked_fields: [] });
      for (const f of bundle.routing_facts) rows.push({ kind: 'routing_fact', key: f.key, data: f, locked_fields: [] });
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
  const m = buildModel('t', 1, DEFAULT_TAXONOMY, rows, new Map());
  const ep = (key: string) => {
    const e = m.endpoints.get(key);
    assert.ok(e, `endpoint ${key}; have ${[...m.endpoints.keys()].join(', ')}`);
    return e!;
  };
  /** Edges leaving an endpoint, as "protocol topic -> target endpoint (status)". */
  const out = (key: string) => (m.edgesByEndpoint.get(key) ?? []).map((e) => `${e.protocol} ${e.path || m.calls.get(e.call_key)?.url_template || ''} -> ${e.to_endpoint ?? e.status}`).sort();
  return { m, ep, out, bundles };
}

