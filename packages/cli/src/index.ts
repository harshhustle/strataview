#!/usr/bin/env node
/**
 * strataview CLI
 *   strataview scan <repoDir> [--out file.json] [--repo name] [--branch name] [--since <commit>|model]   deterministic skeleton (an ingest bundle)
 *   strataview push <file.json> [--server url] [--org id] [--token t] [--dry-run] [--allow-other-branch]
 *   strataview cbom [--out cbom.json] [--service name] [--server url] [--org id] [--token t]           CycloneDX 1.6 CBOM export
 */
import { writeFileSync, readFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { execSync } from 'node:child_process';
import { Ctx } from './common.ts';
import { gitChanges, changedServices } from './diff.ts';
import { scanJava } from './java.ts';
import { scanNode } from './node.ts';
import { scanCompose, scanDotEnv, scanNginx, findNginxServices } from './infra.ts';

function arg(name: string, def?: string) {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? process.argv[i + 1] : def;
}
const flag = (name: string) => process.argv.includes(`--${name}`);

const git = (cwd: string, args: string): string | null => {
  try {
    return execSync(`git ${args}`, { cwd, stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim() || null;
  } catch {
    return null;
  }
};

/**
 * Where the scanned code came from: commit, branch (CI env vars when HEAD is detached), the origin remote without
 * credentials, the remote's default branch, whether the working tree has uncommitted changes, and the scan root's
 * folder inside the git repo (citation file paths are relative to the scan root, so prefix + file_path is the path
 * from the git root).
 */
export function gitInfo(root: string, branchOverride?: string) {
  const commit_sha = git(root, 'rev-parse HEAD');
  if (!commit_sha) return { commit_sha: null, branch: branchOverride ?? null, remote_url: null, default_branch: null, dirty: null, path_prefix: null };
  const head = git(root, 'rev-parse --abbrev-ref HEAD');
  const env = process.env;
  const branch = branchOverride ?? (head && head !== 'HEAD' ? head : env.GITHUB_HEAD_REF || env.GITHUB_REF_NAME || env.CI_COMMIT_REF_NAME || env.BRANCH_NAME || env.BUILD_SOURCEBRANCHNAME || null);
  const remote = git(root, 'remote get-url origin');
  const remote_url = remote ? remote.replace(/^(\w+:\/\/)[^@/]+@/, '$1') : null; // drop user:token@
  const def = git(root, 'symbolic-ref --short refs/remotes/origin/HEAD');
  return {
    commit_sha,
    branch,
    remote_url,
    default_branch: def ? def.replace(/^origin\//, '') : null,
    dirty: (git(root, 'status --porcelain --untracked-files=no') ?? '') !== '',
    path_prefix: (git(root, 'rev-parse --show-prefix') ?? '').replace(/\/$/, '') || null,
  };
}

export async function scan(root: string, repoName?: string, branchName?: string, since?: string) {
  root = path.resolve(root);
  const g = gitInfo(root, branchName);
  const sha = g.commit_sha;
  const repo = repoName ?? path.basename(root);
  const ctx = new Ctx(root, repo, sha);
  const t0 = Date.now();
  const bundle: any = {
    source: { connector: 'ci_cli', agent_name: 'strataview-cli', agent_version: '0.2.0', repo, ...g },
    mode: 'full', services: [], endpoints: [], outbound_calls: [], datastores: [], routing_facts: [],
  };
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
  // Incremental: keep only services with committed changes since `since` (a full-mode bundle replaces just those),
  // and send the changed files and hunk ranges so the server can mark judged facts stale and shift cited lines.
  if (since) {
    if (!g.commit_sha) throw new Error('--since needs a git repository');
    const changes = gitChanges(root, since);
    const touched = changedServices(bundle.services, changes);
    for (const k of ['services', 'endpoints', 'outbound_calls', 'datastores'])
      bundle[k] = bundle[k].filter((x: any) => touched.has(k === 'services' ? x.name : x.service));
    bundle.changes = changes;
    stats.changed_files = changes.files.length;
    stats.rescanned_services = touched.size;
  }
  stats.ms = Date.now() - t0;
  stats.services = bundle.services.length;
  stats.endpoints = bundle.endpoints.length;
  stats.outbound_calls = bundle.outbound_calls.length;
  stats.datastores = bundle.datastores.length;
  stats.routing_facts = bundle.routing_facts.length;
  return { bundle, stats };
}

const serverOpts = () => ({
  server: arg('server', process.env.STRATAVIEW_URL ?? 'http://127.0.0.1:4319')!,
  org: arg('org', process.env.STRATAVIEW_ORG ?? 'default')!,
  token: arg('token', process.env.STRATAVIEW_TOKEN),
});

/** `--since model`: the commit the server's model of this repo was last scanned at. */
async function modelCommit(repo: string): Promise<string> {
  const { server, org, token } = serverOpts();
  const res = await fetch(`${server}/api/v1/orgs/${encodeURIComponent(org)}/repos`, { headers: token ? { authorization: `Bearer ${token}` } : {} });
  if (!res.ok) throw new Error(`--since model: GET /repos returned ${res.status}; pass --server, --org and --token, or give a commit`);
  const r = ((await res.json()) as any[]).find((x) => x.repo === repo);
  if (!r?.last_commit) throw new Error(`--since model: the server has no scanned commit for repo "${repo}"; run a full scan first`);
  return r.last_commit;
}

async function push(file: string) {
  const { server, org, token } = serverOpts();
  const body = readFileSync(file, 'utf8');
  const q = new URLSearchParams();
  if (flag('dry-run')) q.set('dry_run', 'true');
  if (flag('allow-other-branch')) q.set('allow_untracked_branch', 'true');
  const res = await fetch(`${server}/api/v1/orgs/${encodeURIComponent(org)}/ingest${q.size ? `?${q}` : ''}`, {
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

async function cbom() {
  const { server, org, token } = serverOpts();
  const q = new URLSearchParams({ format: 'cyclonedx-1.6' });
  const svc = arg('service');
  if (svc) q.set('service', svc);
  const res = await fetch(`${server}/api/v1/orgs/${encodeURIComponent(org)}/cbom?${q}`, { headers: token ? { authorization: `Bearer ${token}` } : {} });
  const text = await res.text();
  if (!res.ok) {
    console.error(`${res.status}: ${text.slice(0, 300)}`);
    process.exit(1);
  }
  const out = arg('out');
  if (!out) return void process.stdout.write(text + '\n');
  mkdirSync(path.dirname(path.resolve(out)), { recursive: true });
  writeFileSync(out, JSON.stringify(JSON.parse(text), null, 1));
  const bom = JSON.parse(text);
  const assets = bom.components.filter((c: any) => c.type === 'cryptographic-asset').length;
  console.log(JSON.stringify({ out, spec: bom.specVersion, services: bom.components.filter((c: any) => c.type === 'application').length, assets }));
}

const [cmd, target] = process.argv.slice(2);
if (cmd === 'scan' && target) {
  let since = arg('since');
  if (since === 'model') since = await modelCommit(arg('repo') ?? path.basename(path.resolve(target)));
  const { bundle, stats } = await scan(target, arg('repo'), arg('branch'), since);
  const out = arg('out') ?? path.join(path.resolve(target), '.strataview', 'skeleton.json');
  mkdirSync(path.dirname(out), { recursive: true });
  writeFileSync(out, JSON.stringify(bundle, null, 1));
  const s = bundle.source;
  if (s.dirty) console.error(`warning: ${target} has uncommitted changes; citations point at ${String(s.commit_sha).slice(0, 7)} but the scanned files differ from it`);
  if (s.commit_sha && !s.branch) console.error('warning: detached HEAD and no CI branch variable; pass --branch so the server can check it against the tracked branch');
  console.log(JSON.stringify({ out, branch: s.branch, commit: s.commit_sha, ...stats }));
} else if (cmd === 'push' && target) await push(target);
else if (cmd === 'cbom') await cbom();
else {
  console.log('usage:\n  strataview scan <repoDir> [--out file.json] [--repo name] [--branch name] [--since <commit>|model]\n  strataview push <file.json> [--server url] [--org id] [--token t] [--dry-run] [--allow-other-branch]\n  strataview cbom [--out cbom.json] [--service name] [--server url] [--org id] [--token t]');
  process.exit(cmd ? 1 : 0);
}
