/**
 * Browser app pack: React (Vite, Create React App, Next.js) and React Native.
 *
 *  - services: package.json directories that ship a React app (tier Frontend, runtime Browser or Mobile)
 *  - outbound calls: fetch, axios and ky (instances made with create / extend carry their baseURL), SWR keys,
 *    RTK Query endpoints and GraphQL clients; local wrappers such as request(path, opts) or api.get(path) are
 *    followed to the places that call them
 *  - sockets: new WebSocket(url), socket.io-client (each emit is a call to "<namespace> <event>"), SignalR hub
 *    connections, and EventSource streams; a connection lists the events the app listens for
 *  - Next.js: API routes become endpoints of the app (read by the Node pack), and calls made on the server are marked
 *    runs_on "server"
 *  - a React app that shares its package.json with a server becomes a service of its own when it has its own folder
 *  - URLs: template strings, constants and config objects across ES modules; import.meta.env.X and process.env.X
 *    become ${env:X}
 *  - identity: an Authorization header, a request interceptor that sets one, or cookies sent with the request
 *
 * A browser app has no endpoints of its own (Next.js API routes aside), so its calls have no source_endpoint. A same-origin path such as
 * "/api/users" names no host: the server-side linker matches those on path.
 */
import path from 'node:path';
import { Ctx, parserFor, read, walkFiles, exists, type Node } from './common.ts';
import { descend, argsOf, strVal, scanNode, clientRoot, declaredFor, isBrowserCode, nearest, nodeServiceName, socketUrl } from './node.ts';

const HTTP_PKGS = new Set(['pkg:axios', 'pkg:ky', 'pkg:redaxios']);
const VERBS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options']);
const FN = new Set(['arrow_function', 'function_expression', 'function', 'function_declaration', 'generator_function_declaration', 'method_definition']);
const EXT = ['', '.ts', '.tsx', '.js', '.jsx', '.mjs', '/index.ts', '/index.tsx', '/index.js', '/index.jsx'];
/** A parameter with one of these names holds a whole path, not one segment of it. */
const CARRIER = /^(path|url|uri|endpoint|route|resource|api|href|input)$/i;
const AUTH = /authorization|bearer|withCredentials\s*:\s*true|credentials\s*:\s*['"]include|x-api-key|x-auth-token/i;
const GRAPHQL_CTORS = new Set(['ApolloClient', 'HttpLink', 'BatchHttpLink', 'GraphQLClient']);
const SKIP_FILE = /\.min\.js$|\.d\.ts$|\.(spec|test|stories|story)\.[jt]sx?$|[\\/](test|tests|__tests__|__mocks__|mocks|spec|e2e|cypress|playwright|stories)[\\/]/;
const SKIP_DIR = /[\\/](public|static|test|tests|__tests__|__mocks__|e2e|cypress|playwright|android|ios|docs|scripts)$/;

interface Mod {
  file: string;
  root: Node;
  imports: Map<string, { from: string; name: string }>; // local name -> source ("pkg:x" or a file) and exported name
  decls: Map<string, Node[]>;
  functions: Map<string, Node>;
  exports: Map<string, Node>;
  reexports: Map<string, { from: string; name: string }>;
  stars: string[];
}
type Ref = { node: Node; mod: Mod };
/** Wrapper parameters while its body is read: parameter name -> "{@index}". */
type Env = Map<string, string> | null;
interface Http { url: string; method: string; opts: number | null; body: Node | null; auth: boolean; protocol?: string; /** Sockets: events the app listens for, and fields it sends. */ listens?: string[]; fields?: { name: string }[]; /** Wrapper parameter sent as the body. */ bodyArg?: number | null }
interface Wrapper extends Http { params: (string | null)[] }

const depOf = (pkg: any) => ['next', 'expo', 'react-native', 'react-dom'].find((d) => d in { ...pkg.devDependencies, ...pkg.dependencies });
/** What kind of app a package.json is, or null for a server, a CLI or a component library. */
function appKind(pkg: any, dir: string): { framework: string; platform: string } | null {
  const all = { ...pkg.devDependencies, ...pkg.dependencies };
  if ('react-native' in all || 'expo' in all) return { framework: 'React Native', platform: 'Mobile' };
  if ('next' in all) return { framework: 'Next.js', platform: 'Browser' };
  if (!('react-dom' in all)) return null;
  // react-dom only as a dev or peer dependency, with no page to mount on: a component library.
  if ('react-dom' in (pkg.dependencies ?? {}) || 'react-scripts' in all || exists(path.join(dir, 'index.html')) || exists(path.join(dir, 'public', 'index.html'))) return { framework: 'React', platform: 'Browser' };
  return null;
}

export async function scanReact(ctx: Ctx, taken: Set<string>) {
  const apps: { dir: string; pkg: any; pkgFile: string; name: string; own: boolean; because: string; kind: { framework: string; platform: string } }[] = [];
  for (const f of walkFiles(ctx.root, (f) => f.endsWith('package.json'))) {
    const dir = path.dirname(f);
    try {
      const pkg = JSON.parse(read(f));
      const kind = appKind(pkg, dir) ?? (taken.has(dir) && 'react-dom' in { ...pkg.devDependencies, ...pkg.dependencies } ? { framework: 'React', platform: 'Browser' } : null);
      const because = `package.json depends on ${depOf(pkg)}`;
      // A server pack owns this folder: the React code in it is an app of its own when it has a folder of its own.
      const dirIn = taken.has(dir) ? (kind?.platform === 'Browser' ? clientRoot(dir, pkg, [...taken].filter((d) => d !== dir)) : null) : dir;
      if (!kind || !dirIn || taken.has(dirIn)) continue;
      const base = nodeServiceName(ctx, dir, pkg);
      const declared = ctx.declared.find((d) => d.dir === dirIn)?.name;
      apps.push({ dir: dirIn, pkg, pkgFile: f, own: dirIn === dir, name: declared ?? (dirIn === dir ? base : `${base}-${path.basename(dirIn) === 'src' ? 'web' : path.basename(dirIn)}`), because: dirIn === dir ? because : `${because}, and React code in ${path.basename(dirIn)}/`, kind });
    } catch {
      /* unreadable package.json */
    }
  }
  for (const d of declaredFor(ctx, new Set([...taken, ...apps.map((a) => a.dir)]), 'js', /^(node|java ?script|type ?script|js|ts|react)/i)) {
    const f = nearest(ctx, d.dir, 'package.json');
    const pkg = f && isBrowserCode(d.dir) ? JSON.parse(read(f)) : null;
    if (pkg && depOf(pkg)) apps.push({ dir: d.dir, pkg, pkgFile: f!, own: false, name: d.name, because: 'declared in .strataview.yml', kind: appKind(pkg, path.dirname(f!)) ?? { framework: 'React', platform: 'Browser' } });
  }
  if (!apps.length) return null;
  const tsParser = await parserFor('typescript');
  const tsxParser = await parserFor('tsx');
  const out = { services: [] as any[], endpoints: [] as any[], outbound_calls: [] as any[], datastores: [] as any[], reach: { methods: [] as any[] }, stats: { react_apps: 0, react_files: 0, react_calls: 0 } as Record<string, number> };
  const nested = [...taken, ...apps.map((a) => a.dir)];

  for (const { dir, pkg, pkgFile, name: svc, own, because, kind } of apps) {
    const others = nested.filter((d) => d !== dir && d.startsWith(dir + path.sep));
    const files = walkFiles(dir, (f) => /\.(m|c)?[jt]sx?$/.test(f) && !SKIP_FILE.test(f), (d) => others.includes(d) || SKIP_DIR.test(d));
    const fileSet = new Set(files);
    const mods = new Map<string, Mod>();
    for (const f of files) {
      try {
        // JSX is common in plain .js files; only .ts needs the grammar where <T>x is a cast.
        mods.set(f, indexModule(f, (/\.[cm]?ts$/.test(f) ? tsParser : tsxParser).parse(read(f)).rootNode, dir, fileSet));
      } catch {
        /* unparsable file */
      }
    }
    out.stats.react_files += mods.size;
    const all = { ...pkg.devDependencies, ...pkg.dependencies };
    const service: any = {
      name: svc, repo: ctx.repo, repo_path: ctx.rel(dir) || '.', language: 'typescript' in all || exists(path.join(path.dirname(pkgFile), 'tsconfig.json')) ? 'TypeScript' : 'JavaScript',
      framework: kind.framework, tier: 'Frontend', consumer_type: 'External_Facing', detected_by: because,
      aliases: (own ? [svc, path.basename(dir), String(pkg.name ?? '')] : [svc]).filter((v, i, a) => v && a.indexOf(v) === i),
      runtime: { platform: kind.platform, port: null }, secret_management: [],
      coverage: { expected_endpoints: 0, extracted_endpoints: 0 },
      citations: [ctx.citeLine(pkgFile, 1)],
    };
    out.services.push(service);
    out.stats.react_apps++;

    const id = (n: Node, m: Mod) => `${m.file}:${n.startIndex}`;
    const paramCache = new Map<string, { names: (string | null)[]; bound: Set<string> }>();
    /** Positional parameter names (null for a destructured one) and every name the parameters bind. */
    const paramsOf = (fn: Node, m: Mod) => {
      const k = id(fn, m);
      let p = paramCache.get(k);
      if (!p) {
        const list = fn.childForFieldName('parameters');
        const single = fn.childForFieldName('parameter');
        const names: (string | null)[] = [];
        const bound = new Set<string>();
        for (const c of list?.namedChildren ?? (single ? [single] : [])) {
          let t: Node | null = c;
          if (t.type === 'required_parameter' || t.type === 'optional_parameter') t = t.childForFieldName('pattern');
          if (t?.type === 'assignment_pattern') t = t.childForFieldName('left');
          names.push(t?.type === 'identifier' ? t.text : null);
          if (t?.type === 'identifier') bound.add(t.text);
          else if (t) for (const ty of ['identifier', 'shorthand_property_identifier_pattern']) for (const x of descend(t, ty)) bound.add(x.text);
        }
        paramCache.set(k, (p = { names, bound }));
      }
      return p;
    };
    /** True when the name at `n` is a parameter of a function around it: its value is only known per call. */
    const isParam = (n: Node, m: Mod) => {
      for (let p = n.parent; p; p = p.parent) if (FN.has(p.type) && paramsOf(p, m).bound.has(n.text)) return true;
      return false;
    };

    // ---------------- references across modules ----------------

    const exported = (m: Mod | undefined, name: string, depth: number): Ref | null => {
      if (!m || depth > 8) return null;
      const own = m.exports.get(name);
      if (own) return resolve(own, m, depth + 1);
      const re = m.reexports.get(name);
      if (re) return exported(mods.get(re.from), re.name, depth + 1);
      for (const s of m.stars) {
        const r = exported(mods.get(s), name, depth + 1);
        if (r) return r;
      }
      return null;
    };
    /** The value an expression refers to: a name or property access followed to its declaration, else the expression. */
    function resolve(expr: Node, m: Mod, depth = 0): Ref | null {
      const e = unwrap(expr);
      if (depth > 8) return null;
      if (e.type === 'identifier' || e.type === 'shorthand_property_identifier') {
        if (isParam(e, m)) return null;
        const local = lastDecl(m, e.text, e);
        if (local) return local.startIndex <= e.startIndex && local.endIndex >= e.endIndex ? null : resolve(local, m, depth + 1);
        const fn = m.functions.get(e.text);
        if (fn) return { node: fn, mod: m };
        const imp = m.imports.get(e.text);
        return imp && imp.name !== '*' ? exported(mods.get(imp.from), imp.name, depth + 1) : null;
      }
      if (e.type === 'member_expression') {
        const obj = unwrap(e.childForFieldName('object')!);
        const p = e.childForFieldName('property')!.text;
        const ns = obj.type === 'identifier' && !isParam(obj, m) ? m.imports.get(obj.text) : null;
        if (ns?.name === '*') return exported(mods.get(ns.from), p, depth + 1);
        const o = resolve(obj, m, depth + 1);
        const v = o && o.node.type === 'object' ? member(o.node, p) : null;
        return v ? resolve(v, o!.mod, depth + 1) : null;
      }
      return { node: e, mod: m };
    }

    // ---------------- HTTP clients ----------------

    /** An axios / ky import ("pkg") or an instance made from one with create / extend (keyed by that call). */
    function client(expr: Node, m: Mod, depth = 0): { key: string; cfg: Node | null; mod: Mod } | null {
      const e = unwrap(expr);
      if (depth > 4) return null;
      if (e.type === 'identifier' && !isParam(e, m) && !lastDecl(m, e.text, e) && HTTP_PKGS.has(m.imports.get(e.text)?.from ?? '')) return { key: 'pkg', cfg: null, mod: m };
      const r = e.type === 'identifier' || e.type === 'member_expression' ? resolve(e, m) : { node: e, mod: m };
      if (r?.node.type !== 'call_expression') return null;
      const f = unwrap(r.node.childForFieldName('function')!);
      if (f.type !== 'member_expression' || !/^(create|extend)$/.test(f.childForFieldName('property')!.text) || !client(f.childForFieldName('object')!, r.mod, depth + 1)) return null;
      const cfg = argsOf(r.node)[0];
      return { key: id(r.node, r.mod), cfg: cfg?.type === 'object' ? cfg : null, mod: r.mod };
    }
    // `api.defaults.baseURL = ...` and request interceptors that add credentials, per client.
    const lateBase = new Map<string, { node: Node; mod: Mod }>();
    const authClients = new Set<string>();
    for (const m of mods.values()) {
      for (const a of descend(m.root, 'assignment_expression')) {
        const left = a.childForFieldName('left')!;
        if (left.type !== 'member_expression' || !/\.defaults\.baseURL$/.test(left.text)) continue;
        const c = client(left.childForFieldName('object')!.childForFieldName('object')!, m);
        if (c) lateBase.set(c.key, { node: a.childForFieldName('right')!, mod: m });
      }
      for (const call of descend(m.root, 'call_expression')) {
        const f = call.childForFieldName('function')!;
        if (f.type !== 'member_expression' || !/\.interceptors\.request\.use$/.test(f.text) || !/authorization|bearer|token|api-?key/i.test(call.text)) continue;
        const c = client(f.childForFieldName('object')!.childForFieldName('object')!.childForFieldName('object')!, m);
        if (c) authClients.add(c.key);
      }
    }
    const clientInfo = (c: { key: string; cfg: Node | null; mod: Mod }) => {
      const late = lateBase.get(c.key);
      const b = c.cfg ? member(c.cfg, 'baseURL') ?? member(c.cfg, 'prefixUrl') ?? member(c.cfg, 'baseUrl') : null;
      return { base: late ? ev(late.node, late.mod, null) : b ? ev(b, c.mod, null) : '', auth: authClients.has(c.key) || (!!c.cfg && AUTH.test(c.cfg.text)) };
    };

    // ---------------- URL expressions ----------------

    function ev(n: Node | null | undefined, m: Mod, env: Env, depth = 0): string {
      if (!n || depth > 10) return '{expr}';
      n = unwrap(n);
      switch (n.type) {
        case 'string':
          return strVal(n) ?? '';
        case 'template_string': {
          let s = '';
          let pos = n.startIndex + 1;
          for (const sub of n.namedChildren.filter((c) => c.type === 'template_substitution')) {
            s += n.text.slice(pos - n.startIndex, sub.startIndex - n.startIndex) + ev(sub.namedChildren[0], m, env, depth + 1);
            pos = sub.endIndex;
          }
          return s + n.text.slice(pos - n.startIndex, -1);
        }
        case 'binary_expression': {
          const op = n.childForFieldName('operator')?.text;
          const l = ev(n.childForFieldName('left'), m, env, depth + 1);
          if (op === '+') return l + ev(n.childForFieldName('right'), m, env, depth + 1);
          if (op === '||' || op === '??') {
            const r = ev(n.childForFieldName('right'), m, env, depth + 1);
            const e = /^\$\{env:([^}:]+)\}$/.exec(l);
            if (e) return /[{}]/.test(r) ? l : `\${env:${e[1]}:${r}}`;
            return !l || /^\{[^@][^}]*\}$/.test(l) ? r : l;
          }
          return '{expr}';
        }
        case 'ternary_expression': {
          const a = ev(n.childForFieldName('consequence'), m, env, depth + 1);
          const b = ev(n.childForFieldName('alternative'), m, env, depth + 1);
          return /^\{[^}]*\}$/.test(a) && !/^\{[^}]*\}$/.test(b) ? b : a;
        }
        case 'identifier':
        case 'shorthand_property_identifier': {
          const bound = env?.get(n.text);
          if (bound) return bound;
          if (n.text === 'undefined') return '';
          const r = resolve(n, m, depth);
          return r && r.node !== n && !FN.has(r.node.type) ? ev(r.node, r.mod, env && r.mod === m ? env : null, depth + 1) : `{${n.text}}`;
        }
        case 'subscript_expression': {
          const e = /^(?:process\.env|import\.meta\.env)\[['"](\w+)['"]\]$/.exec(n.text);
          return e ? `\${env:${e[1]}}` : '{expr}';
        }
        case 'member_expression': {
          const t = n.text.replace(/\s+|\?/g, '');
          const e = /^(?:process\.env|import\.meta\.env)\.(\w+)$/.exec(t);
          if (e) return e[1] === 'BASE_URL' || e[1] === 'PUBLIC_URL' ? '' : `\${env:${e[1]}}`;
          // The page's own origin: what is left is a same-origin path.
          if (/^((window|document|self|globalThis)\.)?(location\.)?origin$/.test(t)) return '';
          if (/^((window|document)\.)?location\.protocol$/.test(t)) return 'http:';
          if (/^((window|document)\.)?location\.host(name)?$/.test(t)) return 'localhost';
          const r = resolve(n, m, depth);
          return r && !FN.has(r.node.type) ? ev(r.node, r.mod, null, depth + 1) : `{${n.childForFieldName('property')!.text}}`;
        }
        case 'call_expression': {
          const f = unwrap(n.childForFieldName('function')!);
          const args = argsOf(n);
          if (/^(String|encodeURI|encodeURIComponent)$/.test(f.text) && args[0]) return ev(args[0], m, env, depth + 1);
          if (f.type === 'member_expression' && /^(toString|trim|replace|replaceAll|toLowerCase|concat)$/.test(f.childForFieldName('property')!.text)) {
            const base = ev(f.childForFieldName('object'), m, env, depth + 1);
            return f.childForFieldName('property')!.text === 'concat' ? base + args.map((a) => ev(a, m, env, depth + 1)).join('') : base;
          }
          // A local helper that returns the value, e.g. getBaseUrl().
          const r = f.type === 'identifier' || f.type === 'member_expression' ? resolve(f, m, depth) : null;
          const ret = r && FN.has(r.node.type) ? returned(r.node) : null;
          return ret ? ev(ret, r!.mod, null, depth + 1) : `{${(f.type === 'member_expression' ? f.childForFieldName('property')!.text : f.text).replace(/\W/g, '').slice(0, 30) || 'expr'}}`;
        }
        case 'new_expression': {
          const args = argsOf(n);
          if (n.childForFieldName('constructor')?.text === 'URL' && args[0]) return args[1] ? join(ev(args[1], m, env, depth + 1), ev(args[0], m, env, depth + 1)) : ev(args[0], m, env, depth + 1);
          return '{expr}';
        }
        default:
          return '{expr}';
      }
    }

    // ---------------- calls ----------------

    const wrappers = new Map<string, Wrapper>();
    const marker = (s: string) => { const x = /^\{@(\d+)\}$/.exec(s); return x ? Number(x[1]) : null; };

    /** Method, body and credentials from an options object; a wrapper parameter passed as (or spread into) the options. */
    function options(h: Http, node: Node | undefined, m: Mod, env: Env, withUrl = false) {
      if (!node) return h;
      const o = unwrap(node);
      const whole = o.type === 'identifier' ? marker(env?.get(o.text) ?? '') : null;
      if (whole != null) h.opts = whole;
      const r = o.type === 'object' ? { node: o, mod: m } : o.type === 'identifier' ? resolve(o, m) : null;
      if (r?.node.type !== 'object') return h;
      const obj = r.node;
      const inEnv = r.mod === m ? env : null;
      for (const s of obj.namedChildren) if (s.type === 'spread_element') { const i = marker(env?.get(s.namedChildren[0]?.text ?? '') ?? ''); if (i != null) h.opts = i; }
      const method = member(obj, 'method');
      if (method) { const v = ev(method, r.mod, inEnv); h.method = marker(v) != null ? v : /^[A-Za-z]+$/.test(v) ? v.toUpperCase() : h.method; }
      const url = withUrl ? member(obj, 'url') : null;
      if (url) h.url = ev(url, r.mod, inEnv);
      h.body = member(obj, 'body') ?? member(obj, 'data') ?? member(obj, 'json') ?? h.body;
      if (AUTH.test(obj.text)) h.auth = true;
      return h;
    }

    /** The HTTP request a call expression makes, or null. Inside a wrapper, notes which parameter is the body. */
    function httpAt(call: Node, m: Mod, env: Env): Http | null {
      const h = request(call, m, env);
      if (!h || !env || !h.body) return h;
      // The first parameter named in the body expression: `body`, JSON.stringify(body), body === undefined ? undefined : ...
      const b = unwrap(h.body);
      const named = [b, ...descend(b, 'identifier'), ...descend(b, 'shorthand_property_identifier')].find((x) => env.has(x.text));
      h.bodyArg = named ? marker(env.get(named.text)!) : null;
      return h;
    }
    function request(call: Node, m: Mod, env: Env): Http | null {
      const fn = unwrap(call.childForFieldName('function')!);
      const args = argsOf(call);
      if (!args.length) return null;
      const h: Http = { url: '', method: 'GET', opts: null, body: null, auth: false };
      if (/^((window|globalThis|self)\.)?fetch$/.test(fn.text) && !m.functions.has('fetch') && !m.imports.has('fetch')) {
        h.url = ev(args[0], m, env);
        return options(h, args[1], m, env);
      }
      if (fn.type === 'identifier') {
        const imp = m.imports.get(fn.text);
        if (imp && /^pkg:swr(\/|$)/.test(imp.from) && /^useSWR(Immutable)?$/.test(fn.text)) {
          const k = unwrap(args[0]);
          if (k.type !== 'string' && k.type !== 'template_string' && k.type !== 'identifier' && k.type !== 'binary_expression') return null;
          h.url = ev(k, m, env);
          return /^(\/|https?:|\$\{env:)/.test(h.url) ? h : null;
        }
        const c = client(fn, m);
        if (c) {
          // axios(config) / axios(url, config) / ky(url, options)
          const info = clientInfo(c);
          h.auth = info.auth;
          const a0 = unwrap(args[0]);
          if (a0.type === 'object') {
            options(h, a0, m, env, true);
            const own = member(a0, 'baseURL');
            h.url = join(own ? ev(own, m, env) : info.base, h.url || '{url}');
          } else {
            h.url = join(info.base, ev(a0, m, env));
            options(h, args[1], m, env);
          }
          return h;
        }
      }
      if (fn.type === 'member_expression') {
        const p = fn.childForFieldName('property')!.text;
        const c = VERBS.has(p) || p === 'request' ? client(fn.childForFieldName('object')!, m) : null;
        if (c) {
          const info = clientInfo(c);
          h.auth = info.auth;
          if (p === 'request') {
            options(h, args[0], m, env, true);
            h.url = join(info.base, h.url || '{url}');
            return h;
          }
          h.url = join(info.base, ev(args[0], m, env));
          const sends = p === 'post' || p === 'put' || p === 'patch';
          // axios: (url, data, config); ky and friends: (url, { json })
          const second = args[1] ? unwrap(args[1]) : null;
          const kyStyle = second?.type === 'object' && !!(member(second, 'json') ?? member(second, 'searchParams') ?? member(second, 'headers'));
          if (kyStyle || !sends) options(h, args[1], m, env);
          else { h.body = second; options(h, args[2], m, env); h.body = second ?? h.body; }
          h.method = p.toUpperCase();
          return h;
        }
      }
      // A local wrapper around one of the above.
      if (fn.type !== 'identifier' && fn.type !== 'member_expression') return null;
      const target = resolve(fn, m);
      const w = target && FN.has(target.node.type) ? wrappers.get(id(target.node, target.mod)) : null;
      if (!w) return null;
      h.url = w.url.replace(/\{@(\d+)\}/g, (_a, i) => (args[+i] ? ev(args[+i], m, env) : `{${w.params[+i] ?? 'arg'}}`));
      h.auth = w.auth;
      const mi = marker(w.method);
      if (mi == null) h.method = w.method;
      else if (args[mi]) { const v = ev(args[mi], m, env); h.method = marker(v) != null ? v : /^[A-Za-z]+$/.test(v) ? v.toUpperCase() : 'GET'; }
      else if (w.bodyArg != null && args[w.bodyArg]) h.method = 'POST'; // method left to its default, with a body
      if (w.bodyArg != null && args[w.bodyArg]) h.body = args[w.bodyArg];
      if (w.opts != null) options(h, args[w.opts], m, env);
      return h;
    }

    /** True when a wrapper parameter carries the path: `${BASE}${path}`, "/api" + path, or a parameter named like one. */
    const carries = (url: string, params: (string | null)[]) => {
      const u = url.replace(/[?#].*$/s, '');
      for (const x of u.matchAll(/\{@(\d+)\}/g)) {
        const prev = x.index ? u[x.index - 1] : '';
        if (prev === '/' ? CARRIER.test(params[+x[1]] ?? '') : !/[-_.=]/.test(prev)) return true;
      }
      return false;
    };
    // Wrappers, innermost first: request(path) around fetch, then get(path) around request, and so on.
    const fns: Ref[] = [];
    for (const m of mods.values()) for (const t of FN) for (const node of descend(m.root, t)) fns.push({ node, mod: m });
    const inner = new Set<string>();
    for (let pass = 0; pass < 3; pass++) {
      let found = false;
      for (const f of fns) {
        const k = id(f.node, f.mod);
        const params = paramsOf(f.node, f.mod).names;
        if (wrappers.has(k) || !params.some(Boolean)) continue;
        const env = new Map<string, string>();
        params.forEach((p, i) => p && env.set(p, `{@${i}}`));
        for (const call of callsIn(f.node.childForFieldName('body') ?? f.node)) {
          const h = httpAt(call, f.mod, env);
          if (!h || !carries(h.url, params)) continue;
          wrappers.set(k, { ...h, params });
          inner.add(id(call, f.mod));
          found = true;
          break;
        }
      }
      if (!found) break;
    }

    const seen = new Set<string>();
    const server = kind.framework === 'Next.js' ? serverSide(mods, dir) : null;
    const isServer = (m: Mod, at: Node) => {
      if (!server || server.files.has(m.file)) return !!server;
      for (let p: Node | null = at; p; p = p.parent) if (/^(getServerSideProps|getStaticProps|getStaticPaths)$/.test((FN.has(p.type) ? p.childForFieldName('name') ?? p.parent?.childForFieldName('name') : null)?.text ?? '')) return true;
      return false;
    };
    const emit = (m: Mod, at: Node, h: Http) => {
      if (server?.routes.has(m.file)) return; // an API route: the Node pack walks it from its endpoint
      const socket = h.protocol === 'WebSocket';
      const url = socket ? h.url : clean(h.url);
      // Nothing but placeholders: the URL is built somewhere this pack cannot follow.
      if (!socket && !/[a-z]/i.test(url.replace(/\$\{env:[^}:]*|\{[^}]*\}/g, ''))) return;
      const cite = ctx.cite(m.file, at);
      const key = `${cite.file_path}:${cite.line_start}@${svc}`;
      if (seen.has(`${key}|${h.method}|${url}`)) return;
      seen.add(`${key}|${h.method}|${url}`);
      const n = [...seen].filter((s) => s.startsWith(`${key}|`)).length;
      let body = h.body ? unwrap(h.body) : null;
      if (body?.type === 'call_expression' && /^JSON\.stringify$/.test(body.childForFieldName('function')!.text)) body = argsOf(body)[0] ? unwrap(argsOf(body)[0]) : null;
      if (body && body.type !== 'object') { const r = resolve(body, m); body = r?.node.type === 'object' ? r.node : null; }
      const fields = (body?.namedChildren ?? []).filter((p) => p.type === 'pair' || p.type === 'shorthand_property_identifier').map((p) => ({ name: (p.childForFieldName('key') ?? p).text.replace(/['"]/g, '') }));
      out.outbound_calls.push({
        key: n > 1 ? `${key}#${n}` : key, service: svc, source_endpoint: null, protocol: h.protocol ?? 'REST', method: marker(h.method) != null ? 'GET' : h.method, url_template: url,
        auth: { identity_propagation: h.auth ? 'forwarded_user_token' : 'Unknown', source: 'parser' }, request_fields: h.fields ?? fields, citations: [cite],
        ...(h.listens ? { listens: h.listens } : {}), ...(isServer(m, at) ? { runs_on: 'server' } : {}),
      });
      out.stats.react_calls++;
    };

    // ---------------- sockets ----------------

    type Conn = { kind: 'io' | 'ws' | 'hub'; node: Node; mod: Mod; url: string; auth: boolean; listens: Set<string>; fields: Map<string, { name: string }> };
    const conns = new Map<string, Conn>();
    const connect = (kind: Conn['kind'], node: Node, m: Mod, url: Node | undefined, text: string) =>
      conns.set(id(node, m), { kind, node, mod: m, url: socketUrl(url && unwrap(url).type !== 'object' ? ev(url, m, null) : ''), auth: AUTH.test(text) || /\bauth\s*:|token/i.test(text), listens: new Set(), fields: new Map() });
    for (const m of mods.values()) {
      for (const nx of descend(m.root, 'new_expression')) {
        const ctor = nx.childForFieldName('constructor')?.text ?? '';
        const a = argsOf(nx);
        if (/^((window|globalThis|self)\.)?WebSocket$|^ReconnectingWebSocket$/.test(ctor) && !/^[/\\]|:/.test((m.imports.get(ctor)?.from ?? '').replace(/^pkg:/, '')) && a[0]) connect('ws', nx, m, a[0], nx.text);
      }
      for (const c of descend(m.root, 'call_expression')) {
        const f = c.childForFieldName('function')!;
        const from = m.imports.get(f.text)?.from ?? '';
        const a = argsOf(c);
        if (from === 'pkg:socket.io-client') connect('io', c, m, a[0], c.text);
        else if (from === 'pkg:react-use-websocket' && a[0]) connect('ws', c, m, a[0], c.text);
        else if (f.type === 'member_expression' && f.childForFieldName('property')!.text === 'withUrl' && a[0] && /HubConnectionBuilder/.test(f.text)) connect('hub', c, m, a[0], c.text);
      }
    }
    /** The connection an expression holds. A ref, context value or prop that cannot be followed is it when the app has just one. */
    const connOf = (expr: Node, m: Mod, kinds: string): Conn | null => {
      const e = unwrap(expr);
      const obj = e.type === 'member_expression' && e.childForFieldName('property')!.text === 'current' ? unwrap(e.childForFieldName('object')!) : e;
      const r = resolve(obj, m);
      const hit = r ? [r.node, ...descend(r.node, 'call_expression'), ...descend(r.node, 'new_expression')].map((n) => conns.get(id(n, r.mod))).find(Boolean) : null;
      if (hit && !FN.has(r!.node.type)) return kinds.includes(hit.kind) ? hit : null;
      const all = [...conns.values()].filter((c) => kinds.includes(c.kind));
      return all.length === 1 && /sock|^io$|^ws$|connection|hub/i.test(obj.text) ? all[0] : null;
    };
    const payload = (args: Node[], m: Mod) => args.flatMap((a) => {
      let n: Node | undefined = unwrap(a);
      if (n.type === 'call_expression' && n.childForFieldName('function')!.text === 'JSON.stringify') n = argsOf(n)[0] && unwrap(argsOf(n)[0]);
      if (n?.type === 'identifier') { const r = resolve(n, m); if (r?.node.type !== 'object') return FN.has(r?.node.type ?? '') ? [] : [{ name: n.text }]; n = r.node; }
      return (n?.type === 'object' ? n.namedChildren : []).filter((p) => p.type === 'pair' || p.type === 'shorthand_property_identifier').map((p) => ({ name: (p.childForFieldName('key') ?? p).text.replace(/['"]/g, '') }));
    });
    const sent: { m: Mod; at: Node; c: Conn; event: string; fields: { name: string }[] }[] = [];
    if (conns.size) for (const m of mods.values()) for (const call of descend(m.root, 'call_expression')) {
      const f = unwrap(call.childForFieldName('function')!);
      const args = argsOf(call);
      if (f.type !== 'member_expression' || !args.length) continue;
      const p = f.childForFieldName('property')!.text;
      const obj = f.childForFieldName('object')!;
      if (/^(on|once)$/.test(p) && args[1]) connOf(obj, m, 'io hub')?.listens.add(ev(args[0], m, null));
      else if (/^(emit|emitWithAck|invoke|send)$/.test(p)) {
        // socket.volatile.emit, socket.timeout(5000).emit
        const chain = /^(volatile|compressed)$/.test(obj.childForFieldName('property')?.text ?? '') ? obj.childForFieldName('object')! : obj.type === 'call_expression' && /\.timeout$/.test(obj.childForFieldName('function')!.text) ? obj.childForFieldName('function')!.childForFieldName('object')! : obj;
        const c = connOf(chain, m, p === 'invoke' ? 'hub' : p === 'send' ? 'ws hub io' : 'io');
        if (!c) continue;
        if (c.kind === 'ws') for (const x of payload(args, m)) c.fields.set(x.name, x);
        else if (c.kind === 'io' && p === 'send') sent.push({ m, at: call, c, event: 'message', fields: payload(args, m) });
        else sent.push({ m, at: call, c, event: ev(args[0], m, null), fields: payload(args.slice(1), m) });
      }
    }
    for (const c of conns.values()) emit(c.mod, c.node, { url: c.url, method: 'WS', opts: null, body: null, auth: c.auth, protocol: 'WebSocket', listens: c.kind === 'ws' ? ['*'] : [...c.listens].filter((x) => !/^(connect|disconnect|connect_error|error|close)$/.test(x)), fields: [...c.fields.values()] });
    for (const s of sent) emit(s.m, s.at, { url: socketUrl(s.c.url, s.event), method: 'WS', opts: null, body: null, auth: s.c.auth, protocol: 'WebSocket', fields: s.fields });

    for (const m of mods.values()) {
      for (const call of descend(m.root, 'call_expression')) {
        if (inner.has(id(call, m))) continue;
        const fnText = call.childForFieldName('function')!.text;
        const args = argsOf(call);
        // RTK Query: createApi({ baseQuery: fetchBaseQuery({ baseUrl }), endpoints: (b) => ({ x: b.query({ query }) }) })
        if (/(^|\.)createApi$/.test(fnText) && args[0]?.type === 'object') {
          const bq = member(args[0], 'baseQuery');
          const bqCfg = bq?.type === 'call_expression' && /fetchBaseQuery$/.test(bq.childForFieldName('function')!.text) ? argsOf(bq)[0] : null;
          const base = bqCfg?.type === 'object' && member(bqCfg, 'baseUrl') ? ev(member(bqCfg, 'baseUrl'), m, null) : '';
          const auth = !!bq && AUTH.test(bq.text);
          const eps = member(args[0], 'endpoints');
          for (const c of eps ? descend(eps, 'call_expression') : []) {
            const f = c.childForFieldName('function')!;
            const cfg = argsOf(c)[0];
            if (f.type !== 'member_expression' || !/^(query|mutation|infiniteQuery)$/.test(f.childForFieldName('property')!.text) || cfg?.type !== 'object') continue;
            const q = member(cfg, 'query');
            const ret = q && FN.has(q.type) ? returned(q) : null;
            if (!ret) continue;
            const h: Http = { url: '', method: 'GET', opts: null, body: null, auth };
            const r = unwrap(ret);
            if (r.type === 'object') options(h, r, m, null, true);
            else h.url = ev(r, m, null);
            h.url = join(base, h.url);
            emit(m, c, h);
          }
          continue;
        }
        // GraphQL over HTTP: createHttpLink({ uri }), urql createClient({ url })
        if (/^(createHttpLink|createUploadLink)$/.test(fnText) || (/^(createClient|cacheExchange)$/.test(fnText) && /urql/.test(m.imports.get(fnText)?.from ?? ''))) {
          const u = args[0]?.type === 'object' ? member(args[0], 'uri') ?? member(args[0], 'url') : null;
          if (u) emit(m, call, { url: ev(u, m, null), method: 'POST', opts: null, body: null, auth: AUTH.test(args[0].text), protocol: 'GraphQL' });
          continue;
        }
        const h = httpAt(call, m, null);
        if (h) emit(m, call, h);
      }
      for (const nx of descend(m.root, 'new_expression')) {
        const ctor = nx.childForFieldName('constructor')?.text ?? '';
        const a = argsOf(nx)[0];
        // Server-sent events: a GET request that stays open.
        if (/^((window|globalThis|self)\.)?EventSource(Polyfill)?$/.test(ctor) && a) emit(m, nx, { url: ev(a, m, null), method: 'GET', opts: null, body: null, auth: AUTH.test(nx.text), protocol: 'SSE' });
        if (!GRAPHQL_CTORS.has(ctor)) continue;
        const u = a?.type === 'object' ? member(a, 'uri') ?? member(a, 'url') : a;
        if (u) emit(m, nx, { url: ev(u, m, null), method: 'POST', opts: null, body: null, auth: !!a && AUTH.test(a.text), protocol: 'GraphQL' });
      }
    }

    if (!server?.routes.size) continue;
    const api = await scanNode(ctx, new Set(), { dir, name: svc });
    if (!api) continue;
    out.endpoints.push(...api.endpoints);
    out.datastores.push(...api.datastores);
    out.reach.methods.push(...api.reach.methods);
    // A helper the routes call was already read from its endpoint, which says more than the file-level call.
    const line = (c: any) => `${c.citations[0].file_path}:${c.citations[0].line_start}`;
    const read_ = new Set(api.outbound_calls.map(line));
    out.outbound_calls = out.outbound_calls.filter((c) => c.service !== svc || c.runs_on !== 'server' || !read_.has(line(c)));
    out.outbound_calls.push(...api.outbound_calls.map((c: any) => ({ ...c, runs_on: 'server' })));
    service.coverage = api.services[0]?.coverage ?? service.coverage;
  }
  return out;
}

// ---------------- module indexing ----------------

function indexModule(file: string, root: Node, dir: string, files: Set<string>): Mod {
  const m: Mod = { file, root, imports: new Map(), decls: new Map(), functions: new Map(), exports: new Map(), reexports: new Map(), stars: [] };
  const source = (n: Node) => {
    const src = strVal(n.childForFieldName('source'));
    return src == null ? null : resolveImport(file, src, dir, files);
  };
  for (const d of descend(root, 'variable_declarator')) {
    const name = d.childForFieldName('name');
    const val = d.childForFieldName('value');
    if (name?.type !== 'identifier' || !val) continue;
    m.decls.set(name.text, [...(m.decls.get(name.text) ?? []), val]);
  }
  for (const t of ['function_declaration', 'generator_function_declaration'])
    for (const f of descend(root, t)) {
      const n = f.childForFieldName('name')?.text;
      if (n) m.functions.set(n, f);
    }
  for (const i of descend(root, 'import_statement')) {
    const from = source(i);
    const clause = i.namedChildren.find((c) => c.type === 'import_clause');
    if (!from || !clause) continue;
    for (const c of clause.namedChildren) {
      if (c.type === 'identifier') m.imports.set(c.text, { from, name: 'default' });
      else if (c.type === 'namespace_import') { const n = descend(c, 'identifier')[0]; if (n) m.imports.set(n.text, { from, name: '*' }); }
      else if (c.type === 'named_imports')
        for (const s of c.namedChildren) {
          const name = s.childForFieldName('name')?.text;
          if (s.type === 'import_specifier' && name) m.imports.set(s.childForFieldName('alias')?.text ?? name, { from, name });
        }
    }
  }
  for (const e of root.namedChildren) {
    if (e.type !== 'export_statement') continue;
    const from = e.childForFieldName('source') ? source(e) : null;
    const clause = e.namedChildren.find((c) => c.type === 'export_clause');
    const decl = e.childForFieldName('declaration');
    const isDefault = e.children.some((c) => c.type === 'default');
    if (clause) {
      for (const s of clause.namedChildren) {
        const name = s.childForFieldName('name');
        if (s.type !== 'export_specifier' || !name) continue;
        const as = s.childForFieldName('alias')?.text ?? name.text;
        if (from) m.reexports.set(as, { from, name: name.text });
        else m.exports.set(as, name);
      }
    } else if (from) m.stars.push(from);
    else if (decl) {
      if (isDefault) m.exports.set('default', decl);
      const fnName = decl.childForFieldName('name');
      if (fnName && !isDefault) m.exports.set(fnName.text, decl);
      for (const d of descend(decl, 'variable_declarator')) {
        const name = d.childForFieldName('name');
        const val = d.childForFieldName('value');
        if (name?.type === 'identifier' && val && d.parent?.parent?.id === e.id) m.exports.set(name.text, val);
      }
    } else if (e.childForFieldName('value')) m.exports.set('default', e.childForFieldName('value')!);
  }
  return m;
}

/**
 * Which files of a Next.js app run only on the server. Pages, files marked 'use client' and whatever they import run
 * in the browser (pages on both sides, so they count as browser); the rest of app/, middleware and API routes do not.
 */
function serverSide(mods: Map<string, Mod>, dir: string): { files: Set<string>; routes: Set<string> } {
  const rel = (f: string) => path.relative(dir, f).split(path.sep).join('/').replace(/^src\//, '');
  const routes = new Set([...mods.keys()].filter((f) => /^pages\/api\/|^app\/(.*\/)?route\.[cm]?[jt]s$/.test(rel(f))));
  const directive = (m: Mod, d: string) => new RegExp(`^\\s*(?:(?://[^\\n]*|/\\*[\\s\\S]*?\\*/)\\s*)*['"]use ${d}['"]`).test(m.root.text);
  const todo = [...mods.values()].filter((m) => !routes.has(m.file) && (directive(m, 'client') || /^pages\//.test(rel(m.file))));
  const browser = new Set(todo.map((m) => m.file));
  for (let m = todo.pop(); m; m = todo.pop())
    for (const f of [...[...m.imports.values()].map((i) => i.from), ...[...m.reexports.values()].map((r) => r.from), ...m.stars]) {
      const t = mods.get(f);
      if (t && !browser.has(f) && !directive(t, 'server')) { browser.add(f); todo.push(t); }
    }
  return { files: new Set([...mods.keys()].filter((f) => !browser.has(f))), routes };
}

/** A local file for an import ("./x", "@/x", "~/x", or a path from the app or its src folder), else "pkg:<name>". */
function resolveImport(from: string, src: string, dir: string, files: Set<string>): string {
  const rel = src.replace(/^[@~]\//, '');
  const bases = src.startsWith('.') ? [path.resolve(path.dirname(from), src)] : [path.join(dir, 'src', rel), path.join(dir, rel)];
  for (const b of bases)
    for (const base of [b, b.replace(/\.(m|c)?js$/, '')])
      for (const x of EXT) {
        const c = path.normalize(base + x);
        if (files.has(c)) return c;
      }
  return `pkg:${src}`;
}

// ---------------- syntax helpers ----------------

/** Drops parentheses, `await` and TypeScript wrappers (x as T, x!, x satisfies T). */
function unwrap(n: Node): Node {
  while (/^(parenthesized_expression|as_expression|satisfies_expression|non_null_expression|await_expression|type_assertion)$/.test(n.type) && n.namedChildren.length) {
    n = n.type === 'type_assertion' ? n.namedChildren[n.namedChildren.length - 1] : n.namedChildren[0];
  }
  return n;
}
/** Value of a property of an object literal: a pair's value, a shorthand name, or a method. */
function member(obj: Node, key: string): Node | null {
  for (const p of obj.namedChildren) {
    if (p.type === 'pair' && p.childForFieldName('key')!.text.replace(/['"]/g, '') === key) return p.childForFieldName('value');
    if (p.type === 'shorthand_property_identifier' && p.text === key) return p;
    if (p.type === 'method_definition' && p.childForFieldName('name')?.text === key) return p;
  }
  return null;
}
/** Every call under a node, the node itself included (an arrow whose body is one call). */
function callsIn(n: Node): Node[] {
  const own = unwrap(n);
  return own.type === 'call_expression' ? [own, ...descend(own, 'call_expression')] : descend(n, 'call_expression');
}
/** What a function returns: an arrow's expression body, or its first return value. */
function returned(fn: Node): Node | null {
  const body = fn.childForFieldName('body');
  if (!body) return null;
  if (body.type !== 'statement_block') return body;
  return descend(body, 'return_statement')[0]?.namedChildren[0] ?? null;
}
function lastDecl(m: Mod, name: string, before: Node): Node | null {
  const cands = m.decls.get(name) ?? [];
  let best: Node | null = null;
  for (const c of cands) if (c.startIndex < before.startIndex) best = c;
  return best ?? cands[0] ?? null;
}
/** Base URL + path, unless the path is already a full URL. */
function join(base: string, url: string): string {
  if (!base || /^([a-z][a-z0-9+.-]*:\/\/|\$\{env:)/i.test(url)) return url;
  return `${base.replace(/\/+$/, '')}/${url.replace(/^\/+/, '')}`;
}
/** Placeholders reduced to {name}, query string and fragment dropped, doubled slashes merged. */
function clean(url: string): string {
  return url
    .replace(/(?<!\$)\{([^{}]*)\}/g, (_a, x: string) => `{${x.replace(/\W+/g, '_').replace(/^_+|_+$/g, '').slice(0, 30) || 'expr'}}`)
    .replace(/[?#].*$/s, '')
    .replace(/([^:/])\/{2,}/g, '$1/')
    .trim();
}
