/** The scan: services (found by the language packs or declared in .strataview.yml), endpoints, calls, datastores, routing facts, crypto assets, and a report of what no pack could read. */
import path from 'node:path';
import { createHash } from 'node:crypto';
import { execSync } from 'node:child_process';
import type { Reach } from '@strataview/schema';
import { Ctx, exists, read, withoutFolders } from './common.ts';
import { gitChanges, changedServices } from './diff.ts';
import { scanJava } from './java.ts';
import { scanNode } from './node.ts';
import { scanPython } from './python.ts';
import { scanGo } from './golang.ts';
import { scanCSharp } from './csharp.ts';
import { scanReact } from './react.ts';
import { scanCrypto } from './crypto.ts';
import { scanControls } from './controls.ts';
import { scanCompose, scanDotEnv, scanNginx, findNginxServices, attachFacts } from './infra.ts';
import { MANIFEST_FILES, loadManifest, normalizePrefix, dropIgnored, under, ScanError, type Manifest } from './manifest.ts';
import { renameServices, assertUniqueNames, configKeys, dropGenericAliases, duplicateNames, isGeneric, manifestName } from './naming.ts';
import { reportSkipped, reportFacts, explainFolders, hasSources, mainLanguage, type Considered } from './unsupported.ts';

export { ScanError };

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

export interface ScanOptions {
  /** Put before every service name; wins over service_prefix in .strataview.yml. */
  servicePrefix?: string;
  /** Path of the scanned folder inside its repo; wins over path_prefix in .strataview.yml, which wins over what git says. */
  pathPrefix?: string;
  /** With `since`: how the model's scan of this folder was set up. A different setup makes this scan send every service. */
  modelConfig?: ScanConfig | null;
  /** Also list every folder considered and why it was or was not a service. Name clashes are reported, not thrown. */
  explain?: boolean;
}

/** What decides service names and what is left out: services a scan with another setup produced cannot be told apart from removed ones. */
export interface ScanConfig { service_prefix: string; /** Hash of .strataview.yml, null without one. */ manifest: string | null }

const unixText = (t: string | null) => (t ?? '').replace(/\r/g, '').trim(); // a Windows checkout may differ in line ends only
const manifestText = (root: string) => unixText(MANIFEST_FILES.map((n) => path.join(root, n)).filter(exists).map(read)[0] ?? null);

/** Which folder of the repo a scan covers, and who said so; `source` null: nobody did, so the server cannot tell it from other folders. */
export function scanFolder(root: string, optPrefix?: string, git = gitInfo(root), manifest = loadManifest(root)): { path_prefix: string | null; source: 'option' | 'manifest' | 'git' | null } {
  if (optPrefix != null) return { path_prefix: normalizePrefix(optPrefix, '--path-prefix'), source: 'option' };
  if (manifest.path_prefix !== undefined) return { path_prefix: manifest.path_prefix, source: 'manifest' };
  return { path_prefix: git.path_prefix, source: git.commit_sha ? 'git' : null };
}

/**
 * Applies .strataview.yml to what the packs found: declared values win, a declared folder no pack claimed becomes a
 * service of its own (unless all its code is one service further down, which then is the one meant). Returns those
 * services and the final name of every service whose name changes (declared name, else the package manifest's name for
 * a generic folder name, then the prefix).
 */
function planServices(ctx: Ctx, bundle: any, manifest: Manifest, prefix: string) {
  const declaredOnly = new Set<any>();
  const names = new Map<any, string>();
  const dirOf = (s: any) => path.resolve(ctx.root, s.repo_path ?? '.');
  for (const s of bundle.services) {
    const by = s.citations?.[0]?.file_path;
    s.detected_by ??= by ? path.posix.basename(by) : 'language pack';
  }
  for (const d of manifest.services) {
    const over = { framework: d.framework, tier: d.tier, language: d.language, trust_boundary: d.trust_boundary, consumer_type: d.consumer_type, domain_cluster: d.domain };
    const given = Object.fromEntries(Object.entries(over).filter(([, v]) => v));
    // Two .csproj files can share a folder: the declaration then only fits the one that carries its name.
    const here = bundle.services.filter((s: any) => dirOf(s) === d.dir);
    // Services further down that no declaration of their own covers.
    const inner = here.length ? [] : bundle.services.filter((s: any) => {
      const p = s.repo_path ?? '.';
      return under(p, d.path) && !declaredOnly.has(s) && !manifest.services.some((o) => o !== d && under(o.path, d.path) && under(p, o.path));
    });
    const hit = here.find((s: any) => s.name === d.name) ?? here[0] ?? (inner.length === 1 && !hasSources(ctx, d.dir, dirOf(inner[0])) ? inner[0] : undefined);
    if (hit) {
      names.set(hit, d.name);
      Object.assign(hit, given);
      continue;
    }
    // Unknown values are left out, so what an agent filled in survives the next scan.
    const language = d.language ?? mainLanguage(ctx, d.dir);
    const shell = {
      name: d.name, repo: ctx.repo, repo_path: d.path, ...(language ? { language } : {}), ...given, aliases: [d.name, path.basename(d.dir)].filter((v, i, a) => a.indexOf(v) === i),
      detected_by: path.basename(manifest.file!), citations: [ctx.citeLine(manifest.file!, d.line, `name: ${d.name}, path: ${d.path}`)],
    };
    bundle.services.push(shell);
    declaredOnly.add(shell);
  }
  for (const s of bundle.services) {
    // Some packs already use the declared name for a declared folder.
    const own = manifest.services.some((d) => d.dir === dirOf(s) && d.name === s.name) ? path.basename(dirOf(s)) : s.name;
    s.code_name = (isGeneric(own) ? manifestName(dirOf(s), s.language) : null) ?? own;
    let name = names.get(s) ?? s.name;
    if (!names.has(s) && !declaredOnly.has(s) && isGeneric(name)) name = manifestName(dirOf(s), s.language) ?? name;
    if (prefix && !name.startsWith(prefix)) {
      // Compose files and other repos know it without the prefix.
      if (name !== s.name && !s.aliases?.includes(name)) s.aliases = [...(s.aliases ?? []), name];
      name = prefix + name;
    }
    if (name === s.name) names.delete(s);
    else names.set(s, name);
  }
  return { declaredOnly, names };
}

export async function scan(root: string, repoName?: string, branchName?: string, since?: string, opts: ScanOptions = {}) {
  root = path.resolve(root);
  const manifest = loadManifest(root);
  return withoutFolders(manifest.ignore.map((d) => path.join(root, d)), () => scanTree(root, manifest, repoName, branchName, since, opts));
}

async function scanTree(root: string, manifest: Manifest, repoName: string | undefined, branchName: string | undefined, since: string | undefined, opts: ScanOptions) {
  const prefix = opts.servicePrefix ?? manifest.service_prefix;
  if (/[|#]/.test(prefix)) throw new ScanError('a service prefix cannot contain "|" or "#"');
  const g = gitInfo(root, branchName);
  const folder = scanFolder(root, opts.pathPrefix, g, manifest);
  g.path_prefix = folder.path_prefix;
  // Left out when nobody named the folder: null would claim it is the repo root.
  const owner = folder.source ? folder.path_prefix : undefined;
  const text = manifestText(root);
  const config: ScanConfig = { service_prefix: prefix, manifest: text ? createHash('sha256').update(text).digest('hex').slice(0, 16) : null };
  const sha = g.commit_sha;
  const repo = repoName ?? path.basename(root);
  const ctx = new Ctx(root, repo, sha);
  ctx.declared = manifest.services.map(({ name, dir, framework, tier, language }) => ({ name, dir, framework, tier, language }));
  const t0 = Date.now();
  const bundle: any = {
    source: { connector: 'ci_cli', agent_name: 'strataview-cli', agent_version: '0.4.4', repo, ...g, path_prefix_source: folder.source, scan_config: config },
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
  // Browser and mobile apps: package.json folders no server pack claimed.
  const react: { reach?: Pick<Reach, 'methods'> } | null = await scanReact(ctx, taken());
  merge(react);

  // nginx-based edge services (e.g. a UI container that proxies /api to a gateway)
  for (const n of findNginxServices(root)) {
    const known = bundle.services.find((s: any) => path.resolve(root, s.repo_path) === n.dir);
    const name = known?.name ?? n.name;
    // A name another folder has too is no reason to skip this one: assertUniqueNames reports both.
    if (!known)
      bundle.services.push({ name, repo, repo_path: ctx.rel(n.dir) || '.', language: 'Config', framework: 'nginx', consumer_type: 'Gateway', aliases: [name], coverage: { expected_endpoints: 0, extracted_endpoints: 0 }, detected_by: 'nginx.conf', citations: [ctx.citeLine(n.file, 1)] });
    bundle.routing_facts.push(...scanNginx(ctx, n.file, name));
  }
  dropIgnored(bundle, manifest.ignore);
  const reach = {
    methods: [java, node, py, go, cs, react].flatMap((p) => p?.reach?.methods ?? []),
    beans: java?.reach.beans ?? [],
    type_uses: java?.reach.type_uses ?? {},
  };
  const libraryDirs = [...(java?.library_dirs ?? []), ...(cs?.library_dirs ?? [])];
  // Names are final before crypto, controls and compose run, so those attach to the right name from the start.
  const { declaredOnly, names } = planServices(ctx, bundle, manifest, prefix);
  renameServices(bundle, names, reach, libraryDirs, (s) => configKeys(path.resolve(root, s.repo_path ?? '.')));
  if (!opts.explain) assertUniqueNames(bundle.services);
  // Cryptography (CBOM): detectors run over every service folder once endpoints and calls are known, so uses bind.
  merge(await scanCrypto(ctx, bundle.services, bundle.endpoints, bundle.outbound_calls, {
    reach,
    // Folders whose code belongs to a service without sitting under it (library jars of a war, C# class libraries a web project references).
    extraDirs: libraryDirs,
  }));
  scanControls(ctx, bundle.services);
  bundle.routing_facts.push(...scanCompose(ctx, bundle.services));
  bundle.routing_facts.push(...scanDotEnv(ctx, root, null));
  dropIgnored(bundle, manifest.ignore);
  const facts = attachFacts(bundle, { repo, path_prefix: owner });
  dropGenericAliases(bundle);
  // de-duplicate facts by key
  bundle.routing_facts = [...new Map(bundle.routing_facts.map((f: any) => [f.key, f])).values()];
  const report = await reportSkipped(ctx, bundle, { ignore: manifest.ignore, declaredOnly, extraDirs: libraryDirs.map((l) => l.dir), openRoutes: node?.open_routes });
  reportFacts(report, facts);
  report.lines.push(...manifest.warnings);
  if (opts.explain) report.lines.push(...duplicateNames(bundle.services).map((d) => `error: ${d}; a scan stops here until .strataview.yml names them apart`));
  bundle.source.scan_report = report;
  // Which push owns a service: scans of other folders of the same repo leave it alone.
  for (const s of bundle.services) if (owner !== undefined) s.path_prefix = owner;
  const folders: Considered[] = opts.explain ? explainFolders(ctx, bundle.services, manifest.ignore, libraryDirs) : [];
  // Incremental: keep only services with committed changes since `since` (a full-mode bundle replaces just those),
  // and send the changed files and hunk ranges so the server can mark judged facts stale and shift cited lines.
  if (since) {
    if (!g.commit_sha) throw new Error('--since needs a git repository');
    const changes = gitChanges(root, since);
    // Facts are sent for every service and name them, so after a change of .strataview.yml, which can rename any of
    // them or leave them out, all count as changed. A --service-prefix leaves no trace in git: `scan --since model` passes
    // the setup of the model's scan, and the server refuses a partial scan with another one.
    const was = opts.modelConfig;
    const why = was && was.service_prefix !== prefix ? `the service prefix changed from "${was.service_prefix}" to "${prefix}"`
      : (was && was.manifest !== config.manifest) || MANIFEST_FILES.some((n) => unixText(git(root, `show "${changes.base_commit}:./${n}"`)) !== unixText(exists(path.join(root, n)) ? read(path.join(root, n)) : null)) ? '.strataview.yml changed' : null;
    if (why) {
      bundle.source.complete = true;
      stats.all_services_because = why;
    }
    const touched = why ? new Set<string>(bundle.services.map((s: any) => s.name)) : changedServices(bundle.services, changes);
    bundle.source.service_names = bundle.services.map((s: any) => s.name);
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
  stats.unsupported_files = report.unsupported.reduce((n, r) => n + r.files, 0);
  stats.files_outside_services = report.outside.files;
  stats.facts_unattached = facts.unattached;
  stats.facts_dropped = facts.dropped;
  stats.facts_other_containers = facts.other;
  return { bundle, stats, report, folders };
}
