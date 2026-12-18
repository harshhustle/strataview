#!/usr/bin/env node
/**
 * strataview CLI
 *   strataview scan <repoDir> [--out file.json] [--repo name] [--branch name] [--since <commit>|model]   deterministic skeleton (an ingest bundle)
 *   strataview push <file.json> [--server url] [--org id] [--token t] [--dry-run] [--allow-other-branch]
 *   strataview import-cbom <cbom.json> --repo name [--tool t] [--include-tests] [--dry-run] [--out bundle.json]   CycloneDX CBOM -> crypto_assets
 *   strataview cbom [--out cbom.json] [--service name] [--server url] [--org id] [--token t]           CycloneDX 1.6 CBOM export
 */
import { writeFileSync, readFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { scan } from './scan.ts';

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
else if (cmd === 'import-cbom' && target) await importCbom(target);
else {
  console.log('usage:\n  strataview scan <repoDir> [--out file.json] [--repo name] [--branch name] [--since <commit>|model]\n  strataview push <file.json> [--server url] [--org id] [--token t] [--dry-run] [--allow-other-branch]\n  strataview import-cbom <cbom.json> --repo name [--tool t] [--include-tests] [--dry-run] [--out bundle.json]\n  strataview cbom [--out cbom.json] [--service name] [--server url] [--org id] [--token t]');
  process.exit(cmd ? 1 : 0);
}
