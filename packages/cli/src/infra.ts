/**
 * Repo-level routing facts: docker-compose services and environment, .env files,
 * nginx proxy routes. These feed the server-side linker.
 */
import path from 'node:path';
import YAML from 'yaml';
import { Ctx, read, walkFiles, type Citation } from './common.ts';

export interface Fact {
  key: string;
  kind: string;
  scope: string | null;
  name: string;
  value: string | null;
  citations: Citation[];
  /** Belongs to no service of the scan: the cited file is in none (shared library, repo root), or its compose container is none. */
  unattached?: boolean;
  /** A copy for the whole org of a value in this service's .env, because another service of the repo reads it too. */
  shared_from?: string;
  /** Facts that belong to no service of the scan carry where they came from, so a later scan of the same folder can retire them. */
  repo?: string | null;
  path_prefix?: string | null;
}

const lineOf = (text: string, needle: string) => {
  const i = text.indexOf(needle);
  return i < 0 ? 1 : text.slice(0, i).split('\n').length;
};

/** Service a compose name or image stands for: its name, else an alias only one service has (its name before a rename). */
function composeIndex(services: { name: string; aliases?: string[] }[]) {
  const names = new Set(services.map((s) => s.name));
  const alias = new Map<string, string | null>();
  for (const s of services) for (const a of new Set(s.aliases ?? [])) alias.set(a, alias.has(a) ? null : s.name);
  return (n: string) => (names.has(n) ? n : alias.get(n) ?? null);
}

export function scanCompose(ctx: Ctx, services: { name: string; aliases?: string[] }[]): Fact[] {
  const facts: Fact[] = [];
  const serviceFor = composeIndex(services);
  const files = walkFiles(ctx.root, (f) => /(^|[\\/])(docker-)?compose[\w.-]*\.ya?ml$/i.test(f));
  for (const f of files) {
    let doc: any;
    const text = read(f);
    try {
      doc = YAML.parse(text);
    } catch {
      continue;
    }
    for (const [name, def] of Object.entries<any>(doc?.services ?? {})) {
      if (!def) continue;
      const image = String(def.image ?? '').split('/').pop()?.split(':')[0] ?? '';
      const svc = serviceFor(name) ?? serviceFor(image);
      const cite = ctx.citeLine(f, lineOf(text, `${name}:`), `${name}: image ${def.image ?? ''}`);
      if (svc) {
        facts.push({ key: `compose_service|${ctx.rel(f)}|${name}`, kind: 'compose_service', scope: null, name, value: svc, citations: [cite] });
        if (def.container_name) facts.push({ key: `compose_service|${ctx.rel(f)}|${def.container_name}`, kind: 'compose_service', scope: null, name: def.container_name, value: svc, citations: [cite] });
        if (def.hostname) facts.push({ key: `compose_service|${ctx.rel(f)}|${def.hostname}`, kind: 'compose_service', scope: null, name: def.hostname, value: svc, citations: [cite] });
      }
      const env = Array.isArray(def.environment)
        ? Object.fromEntries(def.environment.map((e: string) => [String(e).split('=')[0], String(e).split('=').slice(1).join('=')]))
        : def.environment ?? {};
      for (const [k, v] of Object.entries(env)) {
        facts.push({ key: `env_var|${svc ?? name}|${k}|${ctx.rel(f)}`, kind: 'env_var', scope: svc ?? name, name: k, value: v == null ? null : String(v), citations: [ctx.citeLine(f, lineOf(text, `${k}`), `${k}=${v}`)] });
      }
    }
  }
  return facts;
}

export function scanDotEnv(ctx: Ctx, dir: string, scope: string | null): Fact[] {
  const facts: Fact[] = [];
  for (const f of walkFiles(dir, (f) => /[\\/]\.env(\.[\w-]+)?$/.test(f) && !/example|sample|template/i.test(f))) {
    read(f)
      .split(/\r?\n/)
      .forEach((line, i) => {
        const m = /^\s*(?:export\s+)?([A-Z_][A-Z0-9_]*)\s*=\s*(.*)$/.exec(line);
        if (!m) return;
        const v = m[2].replace(/^['"]|['"]$/g, '');
        // Never ship secret values: keep only the fact that a value exists.
        const secret = /PASS|SECRET|TOKEN|KEY|CREDENTIAL/i.test(m[1]);
        facts.push({ key: `env_var|${scope ?? ''}|${m[1]}|${ctx.rel(f)}`, kind: 'env_var', scope, name: m[1], value: secret ? '<redacted>' : v, citations: [ctx.citeLine(f, i + 1, secret ? `${m[1]}=<redacted>` : line)] });
      });
  }
  return facts;
}

/** nginx `location /x { proxy_pass http://host:port; }` -> gateway_route facts. */
export function scanNginx(ctx: Ctx, file: string, scope: string): Fact[] {
  const text = read(file);
  const facts: Fact[] = [];
  const re = /location\s+(?:=\s*|\^~\s*)?([^\s{]+)\s*\{([^}]*)\}/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text))) {
    const pass = /proxy_pass\s+([^;\s]+)/.exec(m[2]);
    if (!pass) continue;
    const loc = m[1].startsWith('/') ? (m[1].endsWith('/') ? `${m[1]}**` : `${m[1]}/**`) : m[1];
    const line = text.slice(0, m.index).split('\n').length;
    facts.push({ key: `gateway_route|${scope}|${loc}`, kind: 'gateway_route', scope, name: loc, value: pass[1], citations: [ctx.citeLine(file, line, m[0].replace(/\s+/g, ' ').slice(0, 200))] });
  }
  return facts;
}

/** Folders with an nginx.conf. When several are called "nginx" or "conf", the parent folder tells them apart. */
export function findNginxServices(root: string, ignored: (dir: string) => boolean = () => false): { dir: string; name: string; file: string }[] {
  const found = walkFiles(root, (f) => /[\\/]nginx\.conf$/.test(f)).map((file) => ({ dir: path.dirname(file), name: path.basename(path.dirname(file)), file })).filter((n) => !ignored(n.dir));
  const count = new Map<string, number>();
  for (const n of found) count.set(n.name, (count.get(n.name) ?? 0) + 1);
  return found.map((n) => (count.get(n.name)! > 1 && n.dir !== root && path.dirname(n.dir) !== root && /^(nginx|conf|config|docker|deploy)$/i.test(n.name) ? { ...n, name: `${path.basename(path.dirname(n.dir))}-${n.name}` } : n));
}

/**
 * Gives facts without a scope to the service whose folder holds the cited file, and flags the rest as unattached.
 * With no service in the scan, .env and config values are dropped: they describe nobody. Constants stay either way,
 * because the linker resolves topic names from library code across repos.
 */
export function attachFacts(bundle: any, src: { repo: string | null; path_prefix: string | null }) {
  const stats = { attached: 0, unattached: 0, dropped: 0, other: 0, containers: [] as string[] };
  let facts: Fact[] = bundle.routing_facts;
  const services: any[] = bundle.services;
  if (!services.length) {
    facts = facts.filter((f) => f.scope || !/^(env_var|config)$/.test(f.kind));
    stats.dropped = bundle.routing_facts.length - facts.length;
  }
  const dirs = services.map((s) => ({ name: s.name as string, dir: (s.repo_path ?? '.') as string })).sort((a, b) => b.dir.length - a.dir.length);
  const ownerOf = (file: string | undefined) => (file ? dirs.find((d) => d.dir === '.' || file.startsWith(`${d.dir}/`))?.name ?? null : null);
  // Deployment values (compose) already scoped to a service win over its .env, as they did when .env was global.
  const deployed = new Set(facts.filter((f) => f.kind === 'env_var' && f.scope).map((f) => `${f.scope}|${f.name}`));
  const fromEnvFile: Fact[] = [];
  for (const f of facts) {
    if (f.scope || !/^(env_var|config|constant)$/.test(f.kind)) continue;
    const owner = ownerOf(f.citations[0]?.file_path);
    if (!owner) {
      f.unattached = true;
      stats.unattached++;
      continue;
    }
    if (f.kind === 'env_var' && deployed.has(`${owner}|${f.name}`)) continue;
    f.key = `${f.kind}|${owner}|${f.key.slice(f.kind.length + 1).replace(/^\|/, '')}`;
    f.scope = owner;
    stats.attached++;
    if (f.kind === 'env_var') fromEnvFile.push(f);
  }
  // The linker looks a variable up under the calling service, then globally. A service that read another folder's
  // .env through the global scope keeps that value, as long as the .env files agree on it.
  const readers = new Map<string, Set<string>>();
  const note = (svc: string | null | undefined, x: any) => {
    if (!svc) return;
    for (const m of JSON.stringify(x).matchAll(/\$\{env:([^}:]+)/g)) (readers.get(m[1]) ?? readers.set(m[1], new Set()).get(m[1])!).add(svc);
  };
  for (const c of bundle.outbound_calls) {
    note(c.service, [c.url_template, c.topic, c.path, c.host]);
    if (c.host?.kind === 'env' && c.host.value) note(c.service, `\${env:${c.host.value}}`);
  }
  for (const e of bundle.endpoints) note(e.service, e.path);
  for (const f of facts) if (f.kind === 'config') note(f.scope, f.value);
  const has = new Set(facts.filter((f) => f.kind === 'env_var').map((f) => `${f.scope ?? ''}|${f.name}`));
  const values = new Map<string, Fact[]>();
  // Variants of one service (.env, .env.production) are one opinion: its shortest file name, the plain .env, speaks for it.
  for (const f of [...fromEnvFile].sort((a, b) => a.citations[0].file_path.length - b.citations[0].file_path.length))
    if (f.value != null && f.value !== '<redacted>' && !values.get(f.name)?.some((x) => x.scope === f.scope)) values.set(f.name, [...(values.get(f.name) ?? []), f]);
  for (const [name, fs] of values) {
    if (has.has(`|${name}`) || new Set(fs.map((f) => f.value)).size > 1) continue;
    if (![...(readers.get(name) ?? [])].some((s) => !has.has(`${s}|${name}`))) continue;
    const f = fs[0];
    facts.push({ ...f, key: `env_var||${name}|${f.citations[0].file_path}`, scope: null, shared_from: f.scope! });
  }
  const names = new Set(services.map((s) => s.name));
  for (const f of facts) {
    if (f.scope && names.has(f.scope)) continue;
    // Compose settings of a container that is not a service here: a database, or a service of another repo.
    if (f.scope) {
      f.unattached = true;
      stats.other++;
      if (!stats.containers.includes(f.scope)) stats.containers.push(f.scope);
    }
    Object.assign(f, { repo: src.repo, path_prefix: src.path_prefix });
    // The key holds a path from the scan folder at most: without the prefix, a/.env and b/.env would be one fact.
    if (src.path_prefix) f.key += `|${src.path_prefix}`;
  }
  bundle.routing_facts = facts;
  return stats;
}
