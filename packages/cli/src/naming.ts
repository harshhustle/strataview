/**
 * Service names: a generic folder name ("api", "server") gives way to the name in the package manifest next to it,
 * a person's declaration and --service-prefix apply on top, and one routine carries a new name through every key and
 * reference in the bundle.
 *
 * Keys the packs build around a service name:
 *   "<svc>|GET|/path", "<svc>|<engine>|<instance>", "<svc>|<file>:<line>"  the name leads
 *   "<file>:<line>@<svc>" or "<file>:<line>@<endpoint key>", maybe with "#..." after it  calls
 *   "<kind>|<svc>|..."  routing facts
 */
import path from 'node:path';
import { readdirSync } from 'node:fs';
import type { Reach } from '@strataview/schema';
import YAML from 'yaml';
import { exists, flatten, parseProperties, read, walkFiles } from './common.ts';
import { ScanError } from './manifest.ts';

const GENERIC = new Set('node nodejs app apps application src source server backend back-end api apis rest web website webapp client frontend front-end fe be service services svc main www ui core project code repo java python go golang dotnet cmd'.split(' '));
export const isGeneric = (n: string) => GENERIC.has(n.toLowerCase());

/** Manifest name -> service name: the last segment, or the last two when the last is generic itself (@acme/api -> acme-api). */
function shortName(full: string): string | null {
  const parts = full.replace(/^@/, '').split('/').filter((p) => p && !/^v\d+$/.test(p));
  const last = parts.at(-1);
  if (!last) return null;
  if (!isGeneric(last)) return last;
  const prev = parts.at(-2);
  return prev && !isGeneric(prev) && !prev.includes('.') ? `${prev}-${last}` : null;
}

const MANIFESTS: { lang: RegExp; name: (dir: string) => string | null }[] = [
  { lang: /java|kotlin/i, name: (d) => {
    const f = path.join(d, 'pom.xml');
    if (!exists(f)) return null;
    // The project's own artifactId, not its parent's or a dependency's.
    const own = read(f).replace(/<!--[\s\S]*?-->/g, '').replace(/<(parent|dependencies|dependencyManagement|build|profiles|reporting)>[\s\S]*?<\/\1>/g, '');
    return /<artifactId>\s*([^<$]+?)\s*<\/artifactId>/.exec(own)?.[1] ?? null;
  } },
  { lang: /script/i, name: (d) => {
    const f = path.join(d, 'package.json');
    try {
      const n = exists(f) ? JSON.parse(read(f)).name : null;
      return typeof n === 'string' ? n : null;
    } catch {
      return null;
    }
  } },
  { lang: /^c#$/i, name: (d) => {
    const proj = readdirSync(d).filter((f) => f.endsWith('.csproj'));
    if (proj.length !== 1) return null;
    return /<AssemblyName>\s*([^<$]+?)\s*<\/AssemblyName>/.exec(read(path.join(d, proj[0])))?.[1] ?? proj[0].replace(/\.csproj$/, '');
  } },
  { lang: /^go$/i, name: (d) => (exists(path.join(d, 'go.mod')) ? /^module\s+"?([^\s"]+)/m.exec(read(path.join(d, 'go.mod')))?.[1] ?? null : null) },
  { lang: /python/i, name: (d) => {
    const f = path.join(d, 'pyproject.toml');
    if (!exists(f)) return null;
    const section = /^\[(?:project|tool\.poetry)\]\s*$([\s\S]*?)(?=^\[|$(?![\s\S]))/m.exec(read(f))?.[1] ?? '';
    return /^name\s*=\s*["']([^"']+)["']/m.exec(section)?.[1] ?? null;
  } },
];

/** The name a manifest in the service's folder gives it, its own language's manifest first; null when none says more. */
export function manifestName(dir: string, language?: string | null): string | null {
  for (const m of [...MANIFESTS].sort((a, b) => Number(b.lang.test(language ?? '')) - Number(a.lang.test(language ?? '')))) {
    const full = m.name(dir);
    const n = full ? shortName(full) : null;
    if (n && !isGeneric(n) && !/[|#\s]/.test(n)) return n;
  }
  return null;
}

const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const uniq = (a: any[]) => a.filter((v, i) => v && a.indexOf(v) === i);

/** A key or reference with the service name in it, under the new name. Text that does not hold the name is returned as it is. */
export function renameKey(key: string, from: string, to: string): string {
  if (key.startsWith(`${from}|`)) return to + key.slice(from.length);
  const m = new RegExp(`^(.*?:\\d+[^@]*@)${esc(from)}(?=[|#]|$)`).exec(key);
  return m ? m[1] + to + key.slice(m[0].length) : key;
}

/** Keys of the Spring config files under a service folder: config facts carry no citation to tell their service by. */
export function configKeys(dir: string): Set<string> {
  const keys = new Set<string>();
  for (const f of walkFiles(dir, (p) => /[\\/]src[\\/]main[\\/]resources[\\/](application|bootstrap)\.(properties|ya?ml)$/.test(p))) {
    try {
      const docs = f.endsWith('.properties') ? [parseProperties(read(f))] : YAML.parseAllDocuments(read(f)).map((d) => flatten(d.toJSON()));
      for (const d of docs) for (const k of Object.keys(d)) keys.add(k);
    } catch {
      /* malformed YAML: the Java pack skips it too */
    }
  }
  return keys;
}

/**
 * Renames services through the whole bundle, the call-chain reach data and the C# library folders, in place.
 * `renames` is keyed by service object, not by name: two folders called "api" arrive under one name, and each entity
 * then goes to the service whose folder holds its cited code. `configOf` reads the config keys of a service's folder.
 */
export function renameServices(bundle: any, renames: Map<any, string>, reach?: Reach | null, libraryDirs: { name: string; dir: string }[] = [], configOf?: (svc: any) => Set<string>) {
  const byName = new Map<string, { svc: any; dir: string; to: string }[]>();
  for (const svc of bundle.services) {
    const c = { svc, dir: svc.repo_path ?? '.', to: renames.get(svc) ?? svc.name };
    byName.set(svc.name, [...(byName.get(svc.name) ?? []), c]);
  }
  for (const [n, cs] of byName) if (cs.every((c) => c.to === n)) byName.delete(n);
  if (!byName.size) return;
  const inDir = (file: string, dir: string) => dir === '.' || file.startsWith(`${dir}/`);
  /**
   * New name for each entity of one list, in order. Without a usable citation the entity follows the one before it
   * (packs emit service by service), and a key seen twice means the next service has started. `among` narrows the
   * choice to the services that can hold the entity.
   */
  const resolver = () => {
    const at = new Map<string, number>();
    const seen = new Set<string>();
    return (name: string | null | undefined, key: string, files: (string | null | undefined)[], among?: (svc: any) => boolean): string | null => {
      const cs = name ? byName.get(name) : undefined;
      if (!cs) return null;
      if (cs.length === 1) return cs[0].to;
      let i = -1;
      for (const f of files) {
        if (!f) continue;
        cs.forEach((c, k) => { if (inDir(f, c.dir) && (i < 0 || c.dir.length > cs[i].dir.length)) i = k; });
        if (i >= 0) break;
      }
      if (i < 0) {
        let can = cs.map((_, k) => k).filter((k) => !among || among(cs[k].svc));
        if (!can.length) can = cs.map((_, k) => k);
        const from = at.get(name!) ?? 0;
        i = can.find((k) => k >= from && !seen.has(`${k}\u0000${key}`)) ?? can.at(-1)!;
      }
      at.set(name!, i);
      seen.add(`${i}\u0000${key}`);
      return cs[i].to;
    };
  };
  const files = (x: any) => [x.handler?.file, ...(x.citations ?? []).map((c: any) => c.file_path), ...(x.containers ?? []).flatMap((c: any) => (c.citations ?? []).map((y: any) => y.file_path))];
  const own = (list: any[] | undefined, more: (x: any, rk: (k: string) => string) => void) => {
    const to = resolver();
    for (const x of list ?? []) {
      const from = x.service;
      const nw = to(from, x.key, files(x));
      if (nw == null || nw === from) continue;
      const rk = (k: string) => renameKey(k, from, nw);
      x.service = nw;
      x.key = rk(x.key);
      more(x, rk);
    }
  };
  const only = (n: string) => { const cs = byName.get(n); return cs?.length === 1 ? cs[0].to : n; };

  own(bundle.endpoints, (e, rk) => { for (const s of e.execution_steps ?? []) if (s.target_ref) s.target_ref = rk(s.target_ref); });
  own(bundle.outbound_calls, (c, rk) => { if (c.source_endpoint) c.source_endpoint = rk(c.source_endpoint); });
  own(bundle.datastores, (d, rk) => { for (const a of d.access ?? []) a.endpoint = rk(a.endpoint); });
  own(bundle.crypto_assets, (a, rk) => { if (a.bound_to?.key) a.bound_to.key = rk(a.bound_to.key); });
  for (const d of bundle.datastores ?? []) if (d.shared_with) d.shared_with = d.shared_with.map(only);

  const factTo = resolver();
  const configs = new Map<any, Set<string>>();
  const holds = (name: string) => (svc: any) => (configs.get(svc) ?? configs.set(svc, configOf!(svc)).get(svc)!).has(name);
  for (const f of bundle.routing_facts ?? []) {
    const nw = factTo(f.scope, f.key, files(f), configOf && f.kind === 'config' ? holds(f.name) : undefined);
    if (nw != null && nw !== f.scope) {
      const lead = `${f.kind}|${f.scope}|`;
      if (f.key.startsWith(lead)) f.key = `${f.kind}|${nw}|${f.key.slice(lead.length)}`;
      f.scope = nw;
    }
    if ((f.kind === 'compose_service' || f.kind === 'app_name' || f.kind === 'manual') && f.value) f.value = only(f.value);
  }

  if (reach) {
    const anyKey = (k: string, file: string | null): string => {
      for (const [n, cs] of byName) {
        if (!k.startsWith(`${n}|`)) continue;
        const c = cs.length === 1 ? cs[0] : cs.filter((x) => file && inDir(file, x.dir)).sort((a, b) => b.dir.length - a.dir.length)[0];
        return c ? renameKey(k, n, c.to) : k;
      }
      return k;
    };
    for (const m of reach.methods) m.endpoints = m.endpoints.map((k) => anyKey(k, m.file));
    for (const b of reach.beans) b.type = anyKey(b.type, b.file);
    // Uses recorded under a name two services share cannot be told apart: no binding is better than a wrong one.
    const shared = [...byName].filter(([, cs]) => cs.length > 1).map(([n]) => `${n}|`);
    reach.type_uses = Object.fromEntries(Object.entries(reach.type_uses).filter(([t]) => !shared.some((n) => t.startsWith(n))).map(([t, eps]) => [anyKey(t, null), eps.map((k) => anyKey(k, null))]));
  }
  for (const l of libraryDirs) l.name = only(l.name);

  for (const [from, cs] of byName)
    for (const c of cs) {
      if (c.to === from) continue;
      c.svc.name = c.to;
      c.svc.aliases = uniq([c.to, ...(c.svc.aliases ?? []), from]);
      c.svc.renamed_from = from;
    }
  // An alias several services answer to ("api") names none of them: the linker would send calls to whichever came last.
  const count = new Map<string, number>();
  for (const s of bundle.services) for (const a of new Set<string>([s.name, ...(s.aliases ?? [])])) count.set(a, (count.get(a) ?? 0) + 1);
  for (const s of bundle.services) if (s.renamed_from) s.aliases = s.aliases.filter((a: string) => a === s.name || count.get(a) === 1);
}

/**
 * A folder name such as "api" says little outside its own scan, and as an alias it would draw every other repo's calls
 * to that host. It stays only where this scan calls it; compose files name their services in facts of their own.
 */
export function dropGenericAliases(bundle: any) {
  let text: string | null = null;
  for (const s of bundle.services) {
    const old = [s.renamed_from, path.posix.basename(s.repo_path ?? '.')];
    s.aliases = s.aliases?.filter((a: string) => {
      if (a === s.name || !isGeneric(a) || !old.includes(a)) return true;
      // URLs, and bare hosts such as API_HOST=api; a value under "...name" is a label, not a host.
      text ??= JSON.stringify([bundle.outbound_calls.map((c: any) => [c.url_template, c.host?.value]), bundle.routing_facts.filter((f: any) => /^(env_var|config|gateway_route)$/.test(f.kind) && !/name$/i.test(f.name)).map((f: any) => f.value)]);
      return new RegExp(`//${esc(a)}(?=[:/"?])|"${esc(a)}(:\\d+)?"`, 'i').test(text);
    });
  }
}

/** Services that ended up under one name: their entities would overwrite each other. */
export function duplicateNames(services: any[]): string[] {
  const m = new Map<string, any[]>();
  for (const s of services) m.set(s.name, [...(m.get(s.name) ?? []), s]);
  return [...m].filter(([, l]) => l.length > 1).map(([n, l]) => `${l.length} services are named "${n}": ${l.map((s) => s.repo_path ?? '.').join(', ')}`);
}
export function assertUniqueNames(services: any[]) {
  const dup = duplicateNames(services);
  if (dup.length) throw new ScanError(`${dup.join('\n')}\nGive each its own name in .strataview.yml at the scan root:\n  services:\n    - name: <name>\n      path: <folder>`);
}
