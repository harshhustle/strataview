#!/usr/bin/env node
/**
 * strataview CLI
 *   strataview scan <repoDir> [--out file.json] [--repo name] [--branch name] [--since <commit>|model]   deterministic skeleton (an ingest bundle)
 *       [--service-prefix <p>]   put before every service name (also service_prefix in .strataview.yml)
 *       [--path-prefix <p>]      this folder's path inside the repo (also path_prefix in .strataview.yml; default: what git says)
 *       [--explain | --dry-run]  write nothing; list every folder considered and why it is or is not a service
 *   strataview push <file.json> [--server url] [--org id] [--token t] [--dry-run] [--allow-other-branch]
 *   strataview import-cbom <cbom.json> --repo name [--tool t] [--include-tests] [--dry-run] [--out bundle.json]   CycloneDX CBOM -> crypto_assets
 *   strataview cbom [--out cbom.json] [--service name] [--server url] [--org id] [--token t]           CycloneDX 1.6 CBOM export
 */
import { writeFileSync, readFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { scan, scanFolder, ScanError, type ScanConfig } from './scan.ts';

function arg(name: string, def?: string) {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? process.argv[i + 1] : def;
}
const flag = (name: string) => process.argv.includes(`--${name}`);

const serverOpts = () => ({
  server: arg('server', process.env.STRATAVIEW_URL ?? 'http://127.0.0.1:4319')!,
  org: arg('org', process.env.STRATAVIEW_ORG ?? 'default')!,
  token: arg('token', process.env.STRATAVIEW_TOKEN),
});

/** `--since model`: the commit the server's model of this repo, scanned from this folder, is at, and how that scan was set up. */
async function modelScan(repo: string, dir: string, pathPrefix?: string): Promise<{ commit: string; config: ScanConfig | null }> {
  const { server, org, token } = serverOpts();
  const res = await fetch(`${server}/api/v1/orgs/${encodeURIComponent(org)}/repos`, { headers: token ? { authorization: `Bearer ${token}` } : {} });
  if (!res.ok) throw new Error(`--since model: GET /repos returned ${res.status}; pass --server, --org and --token, or give a commit`);
  const r = ((await res.json()) as any[]).find((x) => x.repo === repo);
  // Folders of a monorepo are scanned at different commits: another folder's last scan says nothing about this one.
  if (r?.scans?.length) {
    const prefix = scanFolder(path.resolve(dir), pathPrefix).path_prefix;
    const mine = r.scans.find((s: any) => (s.path_prefix ?? null) === prefix);
    if (mine?.commit_sha) return { commit: mine.commit_sha, config: mine.config ?? null };
    throw new Error(`--since model: folder "${prefix ?? '.'}" of repo "${repo}" was never scanned; run a full scan of it first`);
  }
  if (!r?.last_commit) throw new Error(`--since model: the server has no scanned commit for repo "${repo}"; run a full scan first`);
  return { commit: r.last_commit, config: null };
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
  for (const w of json.warnings ?? []) console.error(`warning: ${w}`);
  for (const h of json.probably_own_api ?? []) console.error(`note: ${h.summary}`);
  if (!res.ok) process.exit(1);
}

async function importCbom(file: string) {
  const { server, org, token } = serverOpts();
  const repo = arg('repo');
  if (!repo) {
    console.error('--repo is required: the repo name the services were scanned under (see GET /repos)');
    process.exit(1);
  }
  const q = new URLSearchParams({ repo });
  if (arg('tool')) q.set('tool', arg('tool')!);
  if (flag('include-tests')) q.set('include_tests', 'true');
  if (flag('dry-run')) q.set('dry_run', 'true');
  const out = arg('out');
  if (out) q.set('convert_only', 'true');
  const res = await fetch(`${server}/api/v1/orgs/${encodeURIComponent(org)}/cbom/import?${q}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: readFileSync(file, 'utf8'),
  });
  const json: any = await res.json();
  if (out && res.ok) {
    writeFileSync(out, JSON.stringify(json.bundle, null, 1));
    console.log(JSON.stringify({ out, ...json.stats }, null, 1));
  } else {
    delete json.diff;
    console.log(JSON.stringify(json, null, 1));
  }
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

async function runScan(target: string) {
  const explain = flag('explain') || flag('dry-run');
  const servicePrefix = arg('service-prefix');
  if (flag('service-prefix') && (!servicePrefix || servicePrefix.startsWith('--'))) throw new ScanError('--service-prefix needs a value');
  const pathPrefix = arg('path-prefix');
  if (flag('path-prefix') && (!pathPrefix || pathPrefix.startsWith('--'))) throw new ScanError('--path-prefix needs a value ("." for the repo root)');
  let since = arg('since');
  let modelConfig: ScanConfig | null = null;
  if (since === 'model') ({ commit: since, config: modelConfig } = await modelScan(arg('repo') ?? path.basename(path.resolve(target)), target, pathPrefix));
  const { bundle, stats, report, folders } = await scan(target, arg('repo'), arg('branch'), since, { servicePrefix, pathPrefix, modelConfig, explain });
  if (explain) {
    for (const f of folders) console.log(f.service ? `service  ${f.path}  ${f.service} (${f.framework ?? 'framework unknown'}): ${f.reason}` : `passed   ${f.path}  ${f.reason}`);
    if (!folders.length) console.log('no folder with a build file was found');
    for (const l of report.lines) console.log(`note     ${l}`);
    return;
  }
  const out = arg('out') ?? path.join(path.resolve(target), '.strataview', 'skeleton.json');
  mkdirSync(path.dirname(out), { recursive: true });
  writeFileSync(out, JSON.stringify(bundle, null, 1));
  const s = bundle.source;
  if (s.dirty) console.error(`warning: ${target} has uncommitted changes; citations point at ${String(s.commit_sha).slice(0, 7)} but the scanned files differ from it`);
  if (s.commit_sha && !s.branch) console.error('warning: detached HEAD and no CI branch variable; pass --branch so the server can check it against the tracked branch');
  if (stats.all_services_because) console.error(`note: ${stats.all_services_because} since the model's scan, so this scan sends every service, not only the changed ones`);
  if (!s.path_prefix_source) console.error('note: no git information: if you push this repo folder by folder, name each folder with --path-prefix (or path_prefix in .strataview.yml), so the server can tell them apart');
  for (const l of report.lines) console.error(`note: ${l}`);
  console.log(JSON.stringify({ out, branch: s.branch, commit: s.commit_sha, ...stats }));
}

// Flags without a value may stand before the folder or file: "scan --explain ./repo".
const [cmd, target] = process.argv.slice(2).filter((a) => !['--explain', '--dry-run'].includes(a));
if (cmd === 'scan' && target && !target.startsWith('--'))
  await runScan(target).catch((e) => {
    if (!(e instanceof ScanError)) throw e;
    console.error(e.message);
    process.exit(1);
  });
else if (cmd === 'push' && target) await push(target);
else if (cmd === 'cbom') await cbom();
else if (cmd === 'import-cbom' && target) await importCbom(target);
else {
  console.log('usage:\n  strataview scan <repoDir> [--out file.json] [--repo name] [--branch name] [--since <commit>|model] [--service-prefix <p>] [--path-prefix <p>] [--explain | --dry-run]\n  strataview push <file.json> [--server url] [--org id] [--token t] [--dry-run] [--allow-other-branch]\n  strataview import-cbom <cbom.json> --repo name [--tool t] [--include-tests] [--dry-run] [--out bundle.json]\n  strataview cbom [--out cbom.json] [--service name] [--server url] [--org id] [--token t]');
  process.exit(cmd ? 1 : 0);
}
