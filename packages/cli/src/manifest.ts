/**
 * .strataview.yml at the scan root: services a person declares, a prefix for every service name, folders to leave out.
 *
 *   service_prefix: shop-
 *   path_prefix: teams/shop      where this folder sits in its repo, when git cannot tell
 *   ignore: [legacy/old-admin]
 *   services:
 *     - { name: orders, path: services/orders/api, tier: Backend, domain: Order }
 *
 * A mistake in the file stops the scan: a typo that was skipped silently would drop a service from the map.
 */
import path from 'node:path';
import { realpathSync, statSync } from 'node:fs';
import YAML from 'yaml';
import { exists, read, type Declared } from './common.ts';

/** A problem the person running the scan has to fix; the CLI prints the message without a stack trace. */
export class ScanError extends Error {}

export interface DeclaredService extends Declared {
  path: string; // relative to the scan root, "." for the root itself
  trust_boundary?: string;
  consumer_type?: string;
  domain?: string;
  line: number;
}
export interface Manifest { file: string | null; services: DeclaredService[]; service_prefix: string; /** As written, normalised; null = the repo root; undefined = not set. */ path_prefix?: string | null; ignore: string[]; warnings: string[] }

export const MANIFEST_FILES = ['.strataview.yml', '.strataview.yaml'];
const TOP = ['services', 'service_prefix', 'path_prefix', 'ignore'];
const FIELDS = ['name', 'path', 'framework', 'tier', 'language', 'trust_boundary', 'consumer_type', 'domain'];

/** A scan folder's path inside its repo: forward slashes, no "./" or trailing "/"; null for the repo root. */
export function normalizePrefix(v: string, where: string): string | null {
  const parts = v.trim().replace(/\\/g, '/').split('/').filter((p) => p && p !== '.');
  if (/^(\/|[A-Za-z]:)/.test(v.trim().replace(/\\/g, '/')) || parts.includes('..')) throw new ScanError(`${where}: "${v}" must be a path inside the repo, relative to its root`);
  return parts.join('/') || null;
}

export function loadManifest(root: string): Manifest {
  const out: Manifest = { file: null, services: [], service_prefix: '', ignore: [], warnings: [] };
  const file = MANIFEST_FILES.map((n) => path.join(root, n)).find(exists);
  if (!file) return out;
  out.file = file;
  const base = path.basename(file);
  const text = read(file);
  const lines = new YAML.LineCounter();
  const parsed = YAML.parseDocument(text, { lineCounter: lines });
  if (parsed.errors.length) throw new ScanError(`${base} is not valid YAML: ${parsed.errors[0].message}`);
  const doc = parsed.toJS();
  if (doc == null) return out;
  const errors: string[] = [];
  const isMap = (v: any) => v && typeof v === 'object' && !Array.isArray(v);
  if (!isMap(doc)) throw new ScanError(`${base}: expected a map with ${TOP.join(', ')}`);
  for (const k of Object.keys(doc)) if (!TOP.includes(k)) errors.push(`unknown key "${k}" (known: ${TOP.join(', ')})`);
  /** The path relative to the scan root with forward slashes, or null (and an error) when it leaves the root. */
  const inside = (v: string, where: string): string | null => {
    const r = path.relative(root, path.resolve(root, v));
    if (r === '..' || r.startsWith(`..${path.sep}`) || path.isAbsolute(r)) {
      errors.push(`${where}: "${v}" is outside the scan root`);
      return null;
    }
    // Windows and macOS find "Services/Orders" for services/orders; the packs report the name on disk.
    let real = r;
    try {
      real = path.relative(realpathSync.native(root), realpathSync.native(path.resolve(root, v)));
    } catch {
      /* does not exist: reported by the caller */
    }
    return (real.toLowerCase() === r.toLowerCase() ? real : r).split(path.sep).join('/') || '.';
  };

  if (doc.service_prefix != null) {
    if (typeof doc.service_prefix === 'string') out.service_prefix = doc.service_prefix;
    else errors.push('service_prefix must be text');
  }
  if (doc.path_prefix != null) {
    if (typeof doc.path_prefix !== 'string') errors.push('path_prefix must be text');
    else
      try {
        out.path_prefix = normalizePrefix(doc.path_prefix, 'path_prefix');
      } catch (e: any) {
        errors.push(e.message);
      }
  }
  if (doc.ignore != null && !Array.isArray(doc.ignore)) errors.push('ignore must be a list of paths');
  for (const [i, v] of (Array.isArray(doc.ignore) ? doc.ignore : []).entries()) {
    if (typeof v !== 'string' || !v) {
      errors.push(`ignore[${i}] must be a path`);
      continue;
    }
    const p = inside(v, `ignore[${i}]`);
    if (p === '.') errors.push(`ignore[${i}]: "${v}" is the scan root itself`);
    else if (p) {
      // Not an error: an ignored folder is often generated and missing from a clean checkout.
      if (!exists(path.join(root, p))) out.warnings.push(`${base}: ignore[${i}]: path "${v}" does not exist`);
      out.ignore.push(p);
    }
  }
  if (doc.services != null && !Array.isArray(doc.services)) errors.push('services must be a list');
  for (const [i, s] of (Array.isArray(doc.services) ? doc.services : []).entries()) {
    const where = `services[${i}]${isMap(s) && s.name ? ` (${s.name})` : ''}`;
    if (!isMap(s)) {
      errors.push(`${where} must be a map with name and path`);
      continue;
    }
    for (const [k, v] of Object.entries(s)) {
      if (!FIELDS.includes(k)) errors.push(`${where}: unknown key "${k}" (known: ${FIELDS.join(', ')})`);
      else if (v != null && typeof v !== 'string') errors.push(`${where}: ${k} must be text`);
    }
    const missing = ['name', 'path'].filter((k) => !s[k]);
    if (missing.length) errors.push(`${where}: ${missing.join(' and ')} missing`);
    if (typeof s.name !== 'string' || typeof s.path !== 'string' || missing.length) continue;
    // Entity keys join the service name with "|" and "#".
    if (/[|#]/.test(s.name)) errors.push(`${where}: a name cannot contain "|" or "#"`);
    const p = inside(s.path, where);
    if (!p) continue;
    const dir = path.resolve(root, p);
    if (!exists(dir)) errors.push(`${where}: path "${s.path}" does not exist`);
    else if (!statSync(dir).isDirectory()) errors.push(`${where}: path "${s.path}" is a file, not a folder`);
    const hidden = out.ignore.find((d) => under(p, d));
    if (hidden) errors.push(`${where}: path "${s.path}" is inside the ignored folder "${hidden}"`);
    const same = out.services.find((x) => x.name === s.name || x.path === p);
    if (same) errors.push(`${where}: ${same.path === p ? `path "${s.path}"` : `name "${s.name}"`} is already declared`);
    const at = (parsed.getIn(['services', i], true) as any)?.range?.[0];
    const opt = Object.fromEntries(FIELDS.slice(2).filter((k) => s[k]).map((k) => [k, s[k]]));
    out.services.push({ name: s.name, path: p, dir, ...opt, line: at != null ? lines.linePos(at).line : 1 });
  }
  if (errors.length) throw new ScanError(`${base}:\n${errors.map((e) => `  - ${e}`).join('\n')}`);
  return out;
}

export const under = (p: string, dir: string) => dir === '.' || p === dir || p.startsWith(`${dir}/`);

/**
 * walkFiles never enters an ignored folder; this is the net under it, for a pack that reached a file there by a path it
 * was told (an import, a project reference). Drops what came out of ignored folders: services there with everything they own, and entities of other
 * services whose code sits there (with the steps and accesses that point at them).
 */
export function dropIgnored(bundle: any, ignore: string[]) {
  if (!ignore.length) return;
  const hit = (p: string | null | undefined) => p != null && ignore.some((d) => under(p, d));
  const cited = (x: any) => hit(x.handler?.file ?? x.citations?.[0]?.file_path);
  const gone = new Set<string>(bundle.services.filter((s: any) => hit(s.repo_path)).map((s: any) => s.name));
  const kept = new Set<string>(bundle.services.filter((s: any) => !hit(s.repo_path)).map((s: any) => s.name));
  // A name used both inside and outside an ignored folder: only the citation tells the entities apart.
  const out = (x: any) => (gone.has(x.service) && !kept.has(x.service)) || cited(x);
  bundle.services = bundle.services.filter((s: any) => !hit(s.repo_path));
  const eps = new Map<string, number>();
  const dead = new Set<string>();
  bundle.endpoints = bundle.endpoints.filter((e: any) => {
    if (!out(e)) return true;
    dead.add(e.key);
    eps.set(e.service, (eps.get(e.service) ?? 0) + 1);
    return false;
  });
  for (const e of bundle.endpoints) dead.delete(e.key);
  const calls = new Set<string>();
  bundle.outbound_calls = bundle.outbound_calls.filter((c: any) => {
    if (!out(c) && !dead.has(c.source_endpoint)) return true;
    calls.add(c.key);
    return false;
  });
  for (const e of bundle.endpoints) if (e.execution_steps) e.execution_steps = e.execution_steps.filter((s: any) => !hit(s.citation?.file_path) && !(s.target_type === 'outbound_call' && calls.has(s.target_ref)));
  bundle.datastores = bundle.datastores.filter((d: any) => !out(d));
  for (const d of bundle.datastores) {
    d.access = (d.access ?? []).filter((a: any) => !dead.has(a.endpoint));
    d.containers = (d.containers ?? []).filter((c: any) => !cited(c));
  }
  bundle.crypto_assets = bundle.crypto_assets.filter((a: any) => !out(a));
  bundle.routing_facts = bundle.routing_facts.filter((f: any) => !(f.scope && gone.has(f.scope) && !kept.has(f.scope)) && !cited(f));
  for (const s of bundle.services) {
    const n = eps.get(s.name);
    if (n && s.coverage) s.coverage = { ...s.coverage, expected_endpoints: Math.max(0, s.coverage.expected_endpoints - n), extracted_endpoints: Math.max(0, s.coverage.extracted_endpoints - n) };
  }
}
