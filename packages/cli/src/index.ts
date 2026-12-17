#!/usr/bin/env node
/**
 * strataview CLI
 *   strataview scan <repoDir> [--out file.json] [--repo name]   deterministic skeleton (an ingest bundle)
 *   strataview push <file.json> [--server url] [--org id] [--token t] [--dry-run]
 */
import { writeFileSync, readFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { execSync } from 'node:child_process';
import { Ctx } from './common.ts';
import { scanJava } from './java.ts';
import { scanNode } from './node.ts';
import { scanCompose, scanDotEnv, scanNginx, findNginxServices } from './infra.ts';

function arg(name: string, def?: string) {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? process.argv[i + 1] : def;
}
const flag = (name: string) => process.argv.includes(`--${name}`);

export async function scan(root: string, repoName?: string) {
  root = path.resolve(root);
  let sha: string | null = null;
  try {
    sha = execSync('git rev-parse HEAD', { cwd: root, stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim();
  } catch {
    /* not a git repo */
  }
  const repo = repoName ?? path.basename(root);
  const ctx = new Ctx(root, repo, sha);
  const t0 = Date.now();
  const bundle: any = { source: { connector: 'ci_cli', agent_name: 'strataview-cli', agent_version: '0.1.0', repo, commit_sha: sha }, mode: 'full', services: [], endpoints: [], outbound_calls: [], datastores: [], routing_facts: [] };
  const stats: Record<string, any> = {};
  const merge = (r: any) => {
    if (!r) return;
    for (const k of ['services', 'endpoints', 'outbound_calls', 'datastores', 'routing_facts']) bundle[k].push(...(r[k] ?? []));
    Object.assign(stats, r.stats ?? {});
  };
  merge(await scanJava(ctx));
  merge(await scanNode(ctx, new Set(bundle.services.map((s: any) => path.resolve(root, s.repo_path)))));

  // nginx-based edge services (e.g. a UI container that proxies /api to a gateway)
  const known = new Set<string>(bundle.services.map((s: any) => s.name));
  for (const n of findNginxServices(root)) {
    const owner = bundle.services.find((s: any) => path.resolve(root, s.repo_path) === n.dir);
    const name = owner?.name ?? n.name;
    if (!owner && !known.has(name)) {
      bundle.services.push({ name, repo, repo_path: ctx.rel(n.dir) || '.', language: 'Config', framework: 'nginx', consumer_type: 'Gateway', aliases: [name], coverage: { expected_endpoints: 0, extracted_endpoints: 0 }, citations: [ctx.citeLine(n.file, 1)] });
      known.add(name);
    }
    bundle.routing_facts.push(...scanNginx(ctx, n.file, name));
  }
  bundle.routing_facts.push(...scanCompose(ctx, known));
  bundle.routing_facts.push(...scanDotEnv(ctx, root, null));
  // de-duplicate facts by key
  bundle.routing_facts = [...new Map(bundle.routing_facts.map((f: any) => [f.key, f])).values()];
  stats.ms = Date.now() - t0;
  stats.services = bundle.services.length;
  stats.endpoints = bundle.endpoints.length;
  stats.outbound_calls = bundle.outbound_calls.length;
  stats.datastores = bundle.datastores.length;
  stats.routing_facts = bundle.routing_facts.length;
  return { bundle, stats };
}

async function push(file: string) {
  const server = arg('server', process.env.STRATAVIEW_URL ?? 'http://127.0.0.1:4319')!;
  const org = arg('org', process.env.STRATAVIEW_ORG ?? 'default')!;
  const token = arg('token', process.env.STRATAVIEW_TOKEN);
  const body = readFileSync(file, 'utf8');
  const res = await fetch(`${server}/api/v1/orgs/${encodeURIComponent(org)}/ingest${flag('dry-run') ? '?dry_run=true' : ''}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body,
  });
  if (res.status === 401 || res.status === 403) {
    console.error(`${res.status}: ${(await res.text()).slice(0, 300)}\nCreate a personal access token under Tokens in the web app (editor role on "${org}") and pass --token or set STRATAVIEW_TOKEN.`);
    process.exit(1);
  }
  const json: any = await res.json();
  delete json.diff;
  console.log(JSON.stringify(json, null, 1));
  if (!res.ok) process.exit(1);
}

const [cmd, target] = process.argv.slice(2);
if (cmd === 'scan' && target) {
  const { bundle, stats } = await scan(target, arg('repo'));
  const out = arg('out') ?? path.join(path.resolve(target), '.strataview', 'skeleton.json');
  mkdirSync(path.dirname(out), { recursive: true });
  writeFileSync(out, JSON.stringify(bundle, null, 1));
  console.log(JSON.stringify({ out, ...stats }));
} else if (cmd === 'push' && target) await push(target);
else {
  console.log('usage:\n  strataview scan <repoDir> [--out file.json] [--repo name]\n  strataview push <file.json> [--server url] [--org id] [--token t] [--dry-run]');
  process.exit(cmd ? 1 : 0);
}
