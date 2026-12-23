/** Test helper: writes a small source tree to a temp folder, hands its path to `f`, and removes it. */
import path from 'node:path';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { DEFAULT_TAXONOMY } from '@strataview/schema';
import { buildModel } from '../src/model.ts';

export type Tree = Record<string, string | object>;
export function writeTree(root: string, tree: Tree) {
  for (const [f, text] of Object.entries(tree)) {
    mkdirSync(path.dirname(path.join(root, f)), { recursive: true });
    writeFileSync(path.join(root, f), typeof text === 'string' ? text : JSON.stringify(text));
  }
}
export async function withTree<T>(tree: Tree, f: (root: string) => T | Promise<T>): Promise<T> {
  const root = mkdtempSync(path.join(tmpdir(), 'sv-scan-'));
  try {
    writeTree(root, tree);
    return await f(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}
export function modelOf(...bundles: any[]) {
  const rows: any[] = [];
  const kinds = { services: 'service', endpoints: 'endpoint', outbound_calls: 'outbound_call', datastores: 'datastore', routing_facts: 'routing_fact', crypto_assets: 'crypto_asset' };
  for (const b of bundles) for (const [k, kind] of Object.entries(kinds)) for (const x of b[k] ?? []) rows.push({ kind, key: kind === 'service' ? x.name : x.key, data: x, locked_fields: [] });
  return buildModel('t', 1, DEFAULT_TAXONOMY, rows, new Map());
}
/** An Express service: package.json and an app with one route (and more code, if given). */
export const express = (dir: string, name: string, route: string, body = ''): Tree => ({
  [`${dir}/package.json`]: { name, dependencies: { express: '4', axios: '1' } },
  [`${dir}/index.js`]: `const express = require('express');\nconst axios = require('axios');\nconst app = express();\napp.get('${route}', async (req, res) => {\n  ${body}\n  res.json({});\n});\napp.listen(3000);\n`,
});
