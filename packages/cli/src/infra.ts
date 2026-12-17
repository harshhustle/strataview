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
}

const lineOf = (text: string, needle: string) => {
  const i = text.indexOf(needle);
  return i < 0 ? 1 : text.slice(0, i).split('\n').length;
};

export function scanCompose(ctx: Ctx, serviceNames: Set<string>): Fact[] {
  const facts: Fact[] = [];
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
      const svc = serviceNames.has(name) ? name : serviceNames.has(image) ? image : null;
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

export function findNginxServices(root: string): { dir: string; name: string; file: string }[] {
  return walkFiles(root, (f) => /[\\/]nginx\.conf$/.test(f)).map((file) => ({ dir: path.dirname(file), name: path.basename(path.dirname(file)), file }));
}
