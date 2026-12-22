/** The scan: Java, Node, Python, Go and C# services, endpoints, calls and datastores, infrastructure routing facts, and crypto assets. */
import path from 'node:path';
import { execSync } from 'node:child_process';
import { Ctx } from './common.ts';
import { gitChanges, changedServices } from './diff.ts';
import { scanJava } from './java.ts';
import { scanNode } from './node.ts';
import { scanPython } from './python.ts';
import { scanGo } from './golang.ts';
import { scanCSharp } from './csharp.ts';
import { scanCrypto } from './crypto.ts';
import { scanControls } from './controls.ts';
import { scanCompose, scanDotEnv, scanNginx, findNginxServices } from './infra.ts';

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
    source: { connector: 'ci_cli', agent_name: 'strataview-cli', agent_version: '0.4.0', repo, ...g },
    mode: 'full', services: [], endpoints: [], outbound_calls: [], datastores: [], routing_facts: [], crypto_assets: [],
  };
  const stats: Record<string, any> = {};
  const merge = (r: any) => {
    if (!r) return;
    for (const k of ['services', 'endpoints', 'outbound_calls', 'datastores', 'routing_facts', 'crypto_assets']) bundle[k].push(...(r[k] ?? []));
    Object.assign(stats, r.stats ?? {});
  };
  const java = await scanJava(ctx);
  merge(java);
  const node = await scanNode(ctx, new Set(bundle.services.map((s: any) => path.resolve(root, s.repo_path))));
  merge(node);
  const taken = () => new Set<string>(bundle.services.map((s: any) => path.resolve(root, s.repo_path)));
  const py = await scanPython(ctx, taken());
  merge(py);
  const go = await scanGo(ctx, taken());
  merge(go);
  const cs = await scanCSharp(ctx, taken());
  merge(cs);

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
  // Cryptography (CBOM): detectors run over every service folder once endpoints and calls are known, so uses bind.
  merge(await scanCrypto(ctx, bundle.services, bundle.endpoints, bundle.outbound_calls, {
    reach: {
      methods: [java, node, py, go, cs].flatMap((p) => p?.reach.methods ?? []),
      beans: java?.reach.beans ?? [],
      type_uses: java?.reach.type_uses ?? {},
    },
    // Folders whose code belongs to a service without sitting under it (C# class libraries a web project references).
    extraDirs: cs?.library_dirs ?? [],
  }));
  scanControls(ctx, bundle.services);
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
    for (const k of ['services', 'endpoints', 'outbound_calls', 'datastores', 'crypto_assets'])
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
  stats.crypto_assets = bundle.crypto_assets.length;
  return { bundle, stats };
}
