/**
 * Browser app pack: React (Vite, Create React App, Next.js), React Native, Vue, Nuxt, Angular, Svelte, SvelteKit, Solid,
 * Preact, and apps with a bundler and no framework.
 *
 *  - services: package.json directories that ship an app (tier Frontend, runtime Browser or Mobile); each application of
 *    an Angular workspace is one
 *  - outbound calls: fetch, axios, ky and ofetch (instances made with create / extend carry their baseURL), Angular's
 *    HttpClient, Nuxt's useFetch, SWR keys, RTK Query endpoints, GraphQL clients, jQuery and XMLHttpRequest; local
 *    wrappers such as request(path, opts), api.get(path) or this.api.get(path) are followed to the places that call them,
 *    through functions, objects, composables and classes (constructor arguments and inheritance included)
 *  - sockets: new WebSocket(url), RxJS webSocket(url), socket.io-client (each emit is a call to "<namespace> <event>"),
 *    SignalR hub connections, and EventSource streams; a connection lists the events the app listens for
 *  - Next.js: API routes become endpoints of the app (read by the Node pack), and calls made on the server are marked
 *    runs_on "server"; the same for SvelteKit's +server files and form actions and Nuxt's server/ folder (frontend-server.ts)
 *  - an app that shares its package.json with a server becomes a service of its own (frontend-detect.ts tells them apart)
 *  - URLs: template strings, constants and config objects across ES modules, .vue and .svelte scripts included;
 *    import.meta.env.X, process.env.X, $env modules and Nuxt's runtimeConfig become ${env:X}
 *  - identity: an Authorization header, an interceptor that sets one, or cookies sent with the request
 *
 * A browser app has no endpoints of its own (API routes aside), so its calls have no source_endpoint. A same-origin path such as
 * "/api/users" names no host: the server-side linker matches those on path.
 */
import path from 'node:path';
import { Ctx, parserFor, read, walkFiles, exists, type Node } from './common.ts';
import { descend, argsOf, strVal, scanNode, clientRoot, declaredFor, isBrowserCode, nearest, nodeServiceName, socketUrl } from './node.ts';
import { appKind, aliasesOf, angularProjects, browserPart, holdsBrowserCode, resolveFile, sourceFiles, workspacePackages, SKIP_FILE, type AppKind, type BrowserPart } from './frontend-detect.ts';
import { FN, CLASS, callsIn, clean, indexModule, join, lastDecl, member, returned, unwrap, type Mod } from './frontend-modules.ts';
import { createValues, envOf, type Env, type Inst, type Ref } from './frontend-values.ts';
import { scriptsOf } from './frontend-sfc.ts';
import { serverRoutes, serverSplit } from './frontend-server.ts';

const HTTP_PKGS = new Set(['pkg:axios', 'pkg:ky', 'pkg:redaxios', 'pkg:ofetch', 'pkg:superagent']);
const VERBS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options']);
/** A parameter with one of these names holds a whole path, not one segment of it. */
const CARRIER = /^(path|url|uri|endpoint|route|resource|api|href|input)$/i;
const AUTH = /authorization|bearer|withCredentials\s*:\s*true|credentials\s*:\s*['"]include|x-api-key|x-auth-token/i;
const GRAPHQL_CTORS = new Set(['ApolloClient', 'HttpLink', 'BatchHttpLink', 'GraphQLClient']);
const MARK = /\{@(\d+)(?:\.(\w+))?\}/g;

export interface Http { url: string; method: string; opts: number | null; body: Node | null; auth: boolean; protocol?: string; /** Sockets: events the app listens for, and fields it sends. */ listens?: string[]; fields?: { name: string }[]; /** Wrapper parameter sent as the body, as a mark. */ bodyArg?: string | null }
/** A local function that sends requests to a path it is given. `calls`: the requests in it. */
interface Wrapper { fn: Ref; calls: Node[] }
interface App { dir: string; pkg: any; pkgFile: string; name: string; own: boolean; because: string; kind: AppKind; /** Set when a server shares the folder. */ part?: BrowserPart | null }

export async function scanReact(ctx: Ctx, taken: Set<string>) {
  const apps: App[] = [];
  const isTaken = (d: string) => taken.has(d) || apps.some((a) => a.dir === d);
  for (const f of walkFiles(ctx.root, (f) => f.endsWith('package.json'))) {
    const dir = path.dirname(f);
    try {
      const pkg = JSON.parse(read(f));
      const all = { ...pkg.devDependencies, ...pkg.dependencies };
      const kind = appKind(pkg, dir) ?? (taken.has(dir) && 'react-dom' in all ? { framework: 'React', platform: 'Browser' as const, because: 'package.json depends on react-dom' } : null);
      if (!kind) continue;
      const base = nodeServiceName(ctx, dir, pkg);
      const declared = (d: string) => ctx.declared.find((x) => x.dir === d)?.name;
      // An Angular workspace: each application is an app of its own.
      const projects = kind.framework === 'Angular' ? angularProjects(dir).filter((p) => p.app) : [];
      if (!taken.has(dir) || (projects.length && projects.every((p) => p.dir !== dir))) {
        if (projects.length > 1 || (projects.length === 1 && projects[0].dir !== dir)) {
          for (const p of projects) if (!isTaken(p.dir)) apps.push({ dir: p.dir, pkg, pkgFile: f, own: false, name: declared(p.dir) ?? (p.dir === dir ? base : p.name), because: kind.because, kind });
        } else apps.push({ dir, pkg, pkgFile: f, own: true, name: base, because: kind.because, kind });
        continue;
      }
      // A server pack owns this folder: the browser code in it is an app of its own, in its own folder or among the server's files.
      if (kind.platform !== 'Browser') continue;
      const nested = [...taken].filter((d) => d !== dir);
      const own = kind.meta ? null : clientRoot(dir, pkg, nested);
      // A folder declared in .strataview.yml is a service of its own, added below.
      const part = own ? null : browserPart(dir, kind, [...nested, ...ctx.declared.map((d) => d.dir).filter((d) => d !== dir)], aliasesOf(ctx, dir, kind.framework));
      const at = own ?? part?.dir;
      if (!at || (at !== dir && isTaken(at))) continue;
      const label = at === dir || path.basename(at) === 'src' ? 'web' : path.basename(at);
      apps.push({ dir: at, pkg, pkgFile: f, own: false, name: (at === dir ? null : declared(at)) ?? `${base}-${label}`, because: `${kind.because}, and ${kind.framework} code ${at === dir ? 'next to the server' : `in ${path.basename(at)}/`}`, kind, part });
    } catch {
      /* unreadable package.json */
    }
  }
  for (const d of declaredFor(ctx, new Set([...taken, ...apps.map((a) => a.dir)]), 'js', /^(node|java ?script|type ?script|js|ts|react|vue|svelte|angular)/i)) {
    const f = nearest(ctx, d.dir, 'package.json');
    const pkg = f && (isBrowserCode(d.dir) || holdsBrowserCode(d.dir)) ? JSON.parse(read(f)) : null;
    const kind = pkg && (appKind(pkg, path.dirname(f!)) ?? ('react-dom' in { ...pkg.devDependencies, ...pkg.dependencies } ? { framework: 'React', platform: 'Browser' as const, because: '' } : null));
    if (kind) apps.push({ dir: d.dir, pkg, pkgFile: f!, own: false, name: d.name, because: 'declared in .strataview.yml', kind });
  }
  if (!apps.length) return null;
  const tsParser = await parserFor('typescript');
  const tsxParser = await parserFor('tsx');
  const out = { services: [] as any[], endpoints: [] as any[], outbound_calls: [] as any[], datastores: [] as any[], reach: { methods: [] as any[] }, stats: { react_apps: 0, react_files: 0, react_calls: 0 } as Record<string, number> };
  const nested = [...taken, ...apps.map((a) => a.dir)];
  const packages = workspacePackages(ctx);

  for (const app of apps) {
    const { dir, pkg, pkgFile, name: svc, own, because, kind, part } = app;
    const others = nested.filter((d) => d !== dir && d.startsWith(dir + path.sep));
    const under = (f: string, d: string) => f.startsWith(d + path.sep);
    const files = sourceFiles(dir, kind.framework, (d) => others.includes(d)).filter((f) => !part || part.files.has(f) || /(nuxt|svelte)\.config\./.test(f));
    if (part) for (const f of part.files) if (!files.includes(f)) files.push(f);
    const fileSet = new Set(files);
    const mods = new Map<string, Mod>();
    const aliases = aliasesOf(ctx, dir, kind.framework);
    /** Shared code outside the app's folder it may be followed into: workspace packages and library folders, not another service. */
    const outside = (f: string) => under(f, ctx.root) && !/[\\/]node_modules[\\/]/.test(f) && !SKIP_FILE.test(f) && exists(f) && !under(f, dir) && ![...taken, ...apps.map((a) => a.dir)].some((d) => d !== dir && !under(dir, d) && under(f, d));
    /** A local file for an import ("./x", "@/x", an alias, a path from the app or its src folder, a workspace package), else "pkg:<name>". */
    const resolveImport = (from: string, src: string) => {
      const hit = resolveFile(from, src, dir, fileSet, aliases, outside);
      if (hit) return hit;
      const lib = packages.get(/^(@[^/]+\/)?[^/]+/.exec(src)?.[0] ?? '');
      if (lib && lib !== dir) for (const b of [src.replace(/^(@[^/]+\/)?[^/]+\/?/, ''), 'src', 'src/index', 'lib', 'index']) { const f = resolveFile(path.join(lib, 'x.js'), `./${b}`, lib, new Set(), [], outside); if (f) return f; }
      return `pkg:${src}`;
    };
    const load = (f: string) => {
      try {
        const sfc = /\.(vue|svelte)$/.test(f) ? scriptsOf(read(f)) : null;
        // JSX is common in plain .js files; only TypeScript without it needs the grammar where <T>x is a cast.
        const ts = sfc ? sfc.ts : /\.[cm]?ts$/.test(f);
        mods.set(f, indexModule(f, (ts ? tsParser : tsxParser).parse(sfc ? sfc.code : read(f)).rootNode, resolveImport));
      } catch {
        /* unparsable file */
      }
    };
    for (const f of files) load(f);
    // Libraries of the same repo the app imports, and what those import.
    for (let todo = [...mods.values()]; todo.length; ) {
      const next = new Set(todo.flatMap((m) => [...[...m.imports.values()].map((i) => i.from), ...[...m.reexports.values()].map((r) => r.from), ...m.stars]).filter((f) => !f.startsWith('pkg:') && !mods.has(f)));
      for (const f of next) load(f);
      todo = [...next].map((f) => mods.get(f)).filter((m): m is Mod => !!m);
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

    const nuxt = kind.framework === 'Nuxt';
    const nuxtConfig = nuxt ? [...mods.values()].find((m) => path.dirname(m.file) === dir && /^nuxt\.config\./.test(path.basename(m.file))) ?? null : null;
    const values = createValues(mods, { framework: kind.framework, nuxt: nuxtConfig, kit: kind.framework === 'SvelteKit' ? [...mods.values()].find((m) => path.dirname(m.file) === dir && /^svelte\.config\./.test(path.basename(m.file))) ?? null : null, auto: nuxt ? autoImports(mods, dir) : undefined });
    const { id, paramsOf, isParam, resolve, resolveOrTyped, settle, candidates, ownerOf, ev } = values;
    const inApp = (name: string, m: Mod) => m.functions.has(name) || m.decls.has(name) || (m.imports.get(name)?.from.startsWith('pkg:') === false);

    // ---------------- HTTP clients ----------------

    interface Client { key: string; cfg: Node | null; mod: Mod; env?: Env; angular?: boolean }
    /** The settings of the @nuxtjs/axios module, for this.$axios. */
    const nuxtAxios = (() => { const root = nuxtConfig?.exports.get('default'); const r = root ? settle(resolve(root, nuxtConfig!)) : null; const v = r?.node.type === 'object' ? member(r.node, 'axios') : null; return v?.type === 'object' ? v : null; })();
    /** An axios / ky / ofetch import ("pkg"), an instance made from one with create / extend (keyed by that call), or an injected client. */
    function client(expr: Node, m: Mod, env: Env = null, depth = 0): Client | null {
      const e = unwrap(expr);
      if (depth > 4) return null;
      const named = e.type === 'identifier' || e.type === 'member_expression';
      const r = named ? resolveOrTyped(e, m, 0, env) : { node: e, mod: m, env };
      if (r?.http) return { key: r.http, cfg: null, mod: r.mod, angular: r.http === 'angular' };
      if (r?.pkg && HTTP_PKGS.has(r.pkg)) return { key: 'pkg', cfg: null, mod: r.mod };
      // $axios and $http are what plugins call the client they install; $fetch is a global of Nuxt.
      const last = e.type === 'member_expression' ? e.childForFieldName('property')!.text : e.text;
      if (!r || r.node.id === e.id) if (named && (/^\$(axios|http)$/.test(last) || (last === 'axios' && e.type === 'member_expression' && e.childForFieldName('object')!.type === 'this') || (nuxt && e.text === '$fetch'))) return { key: last, cfg: last === '$axios' ? nuxtAxios : null, mod: nuxtConfig ?? m };
      if (r?.node.type !== 'call_expression') return r && named && r.node.id !== e.id && /^(identifier|member_expression)$/.test(r.node.type) ? client(r.node, r.mod, r.env ?? null, depth + 1) : null;
      const f = unwrap(r.node.childForFieldName('function')!);
      const cfg = argsOf(r.node)[0];
      if (f.type === 'member_expression' && /^(create|extend)$/.test(f.childForFieldName('property')!.text)) {
        if (!client(f.childForFieldName('object')!, r.mod, r.env ?? null, depth + 1)) return null;
        const c = cfg ? settle(resolve(cfg, r.mod, 1, r.env ?? null)) : null;
        return { key: id(r.node, r.mod), cfg: c?.node.type === 'object' ? c.node : null, mod: c?.mod ?? r.mod, env: c?.env ?? r.env };
      }
      // setupCache(axios.create(...)), wrapper(axios): a package's function around a client hands back a client.
      return cfg && resolve(f, r.mod, 1)?.pkg ? client(cfg, r.mod, r.env ?? null, depth + 1) : null;
    }
    // `api.defaults.baseURL = ...` and request interceptors that add credentials or a base URL, per client.
    const lateBase = new Map<string, { node: Node; mod: Mod }>();
    const authClients = new Set<string>();
    for (const m of mods.values()) {
      for (const a of descend(m.root, 'assignment_expression')) {
        const left = a.childForFieldName('left')!;
        if (left.type !== 'member_expression' || !/\.defaults\.(baseURL|withCredentials|headers\b.*authorization.*)$/i.test(left.text)) continue;
        let at: Node = left;
        while (at.type === 'member_expression' && at.childForFieldName('property')!.text !== 'defaults') at = at.childForFieldName('object')!;
        const c = client(at.childForFieldName('object')!, m, selfAt(a, m));
        if (c && /baseURL$/.test(left.text)) lateBase.set(c.key, { node: a.childForFieldName('right')!, mod: m });
        else if (c && a.childForFieldName('right')!.text !== 'false') authClients.add(c.key);
      }
      for (const call of descend(m.root, 'call_expression')) {
        const f = call.childForFieldName('function')!;
        // @nuxtjs/axios: $axios.onRequest(config => ...), $axios.setToken(token)
        const hook = f.type === 'member_expression' && /^(onRequest|setToken|setHeader)$/.test(f.childForFieldName('property')!.text);
        if (f.type !== 'member_expression' || !(hook || /\.interceptors\.request\.use$/.test(f.text))) continue;
        const c = client(hook ? f.childForFieldName('object')! : f.childForFieldName('object')!.childForFieldName('object')!.childForFieldName('object')!, m, selfAt(call, m));
        if (!c) continue;
        const fn = argsOf(call)[0] ? settle(resolve(argsOf(call)[0], m, 0, selfAt(call, m))) : null;
        const text = fn && FN.has(fn.node.type) ? fn.node.text : call.text;
        if (/authorization|bearer|token|api-?key/i.test(text)) authClients.add(c.key);
        for (const a of fn && FN.has(fn.node.type) ? descend(fn.node, 'assignment_expression') : []) if (/^\w+\.baseURL$/.test(a.childForFieldName('left')!.text)) lateBase.set(c.key, { node: a.childForFieldName('right')!, mod: fn!.mod });
      }
    }
    /** `this` for code outside any wrapper: the first instance its class can be. */
    function selfAt(n: Node, m: Mod): Env {
      const o = ownerOf(n);
      return o && 'cls' in o ? envOf([], undefined, candidates(o.cls, m)[0]) : null;
    }
    const clientInfo = (c: Client) => {
      const late = lateBase.get(c.key);
      const b = c.cfg ? member(c.cfg, 'baseURL') ?? member(c.cfg, 'prefixUrl') ?? member(c.cfg, 'baseUrl') : null;
      // An injected axios whose maker is unknown: its base URL is too.
      return { base: late ? ev(late.node, late.mod, null) : b ? ev(b, c.mod, c.env ?? null) : c.key === 'axios' ? '{baseURL}' : '', auth: authClients.has(c.key) || (!!c.cfg && AUTH.test(c.cfg.text)) };
    };

    // ---------------- Angular interceptors ----------------

    interface Hook { fn: Ref; clones: Node[] }
    const hooks: Hook[] = [];
    if (kind.framework === 'Angular') for (const m of mods.values()) {
      const add = (n: Node) => {
        const r = settle(resolve(n, m));
        const fn = r && CLASS.has(r.node.type) ? values.prop({ ...r, inst: true }, 'intercept', 0) : r;
        // Only what the app registers runs.
        if (fn && FN.has(fn.node.type) && !hooks.some((h) => h.fn.node.id === fn.node.id)) hooks.push({ fn, clones: descend(fn.node, 'call_expression').filter((c) => /\.clone$/.test(c.childForFieldName('function')!.text)) });
      };
      for (const c of descend(m.root, 'call_expression')) {
        if (c.childForFieldName('function')!.text !== 'withInterceptors' || !argsOf(c)[0]) continue;
        const list = settle(resolve(argsOf(c)[0], m));
        for (const x of list?.node.type === 'array' ? list.node.namedChildren : []) add(x);
      }
      for (const p of descend(m.root, 'pair')) if (p.childForFieldName('key')!.text === 'provide' && p.childForFieldName('value')!.text === 'HTTP_INTERCEPTORS') { const c = member(p.parent!, 'useClass') ?? member(p.parent!, 'useExisting'); if (c) add(c); }
    }
    /** Applies the interceptors to a request of Angular's HttpClient: a base URL put before relative URLs, and credentials. */
    function intercept(h: Http): Http {
      for (const { fn, clones } of hooks) {
        const env = envOf(paramsOf(fn.node, fn.mod).marks, undefined, fn.env?.self);
        /** Whether a request with this URL gets to `at`: what a condition asks about anything else is taken to hold. */
        const gets = (at: Node, url: string): boolean | null => {
          const leaf = (n: Node): boolean | null => {
            const f = n.type === 'call_expression' ? n.childForFieldName('function')! : null;
            const a = f ? argsOf(n)[0] : null;
            if (!f || !a || f.type !== 'member_expression' || !/\burl$/i.test(f.childForFieldName('object')!.text)) return null;
            const p = f.childForFieldName('property')!.text;
            const v = ev(a, fn.mod, env);
            return /^\{/.test(v) || !/^(startsWith|includes|endsWith)$/.test(p) ? null : (url as any)[p](v);
          };
          const local = (n: Node) => (n.type === 'identifier' && !isParam(n, fn.mod) ? lastDecl(fn.mod, n.text, n) : null);
          /** Whether a condition looks at the request's URL, itself, through a variable, or in a function that gets the whole request. */
          const onUrl = (n: Node, depth = 0): boolean => /\burl\b/i.test(n.text) || [n, ...descend(n, 'identifier')].some((x) => (x.type === 'identifier' && x.parent?.type === 'arguments' && env.has(x.text)) || (depth < 4 && (() => { const v = local(x); return !!v && !(v.startIndex <= x.startIndex && v.endIndex >= x.endIndex) && onUrl(v, depth + 1); })()));
          /** Whether the condition can come out as `want` for this URL; null when the part about the URL cannot be read. */
          const can = (cond: Node, want: boolean, depth = 0): boolean | null => {
            const e = unwrap(cond);
            if (depth > 12 || !onUrl(e)) return true;
            if (e.type === 'unary_expression' && e.text.startsWith('!')) return can(e.namedChildren[0], !want, depth + 1);
            const op = e.type === 'binary_expression' ? e.childForFieldName('operator')?.text : null;
            if (op === '&&' || op === '||') {
              const both = [can(e.childForFieldName('left')!, want, depth + 1), can(e.childForFieldName('right')!, want, depth + 1)];
              const stop = (op === '&&') !== want; // either side is enough
              return both.includes(stop) ? stop : both.includes(null) ? null : !stop;
            }
            const v = local(e);
            if (v) return can(v, want, depth + 1);
            const is = leaf(e);
            return is === null ? null : is === want;
          };
          let sure: boolean | null = true;
          const need = (cond: Node, want: boolean) => { const v = can(cond, want); sure = v === null ? sure && null : v ? sure : false; };
          for (let c = at, p = at.parent; p && c.id !== fn.node.id; c = p, p = p.parent) {
            const inside = (n: Node | null) => !!n && c.startIndex >= n.startIndex && c.endIndex <= n.endIndex;
            if ((p.type === 'if_statement' || p.type === 'ternary_expression') && !inside(p.childForFieldName('condition'))) need(p.childForFieldName('condition')!, inside(p.childForFieldName('consequence')));
            if (p.type === 'statement_block') for (const s of p.namedChildren) { if (s.startIndex >= c.startIndex) break; if (s.type === 'if_statement' && !s.childForFieldName('alternative') && /\breturn\b|\bthrow\b/.test(s.childForFieldName('consequence')!.text)) need(s.childForFieldName('condition')!, false); }
          }
          return sure;
        };
        const url = h.url;
        for (const c of clones) {
          const cfg = argsOf(c)[0];
          const u = cfg?.type === 'object' ? member(cfg, 'url') : null;
          if (u && !/^([a-z][a-z0-9+.-]*:\/\/|\$\{env:)/i.test(h.url) && gets(c, url) !== false) {
            const t = ev(u, fn.mod, env);
            if (/\{@0\.url\}/.test(t)) h.url = t.replace(/\/*\{@0\.url\}/, (x) => (x.startsWith('/') || !h.url.startsWith('/') ? `/${h.url.replace(/^\/+/, '')}` : h.url)).replace(/^\/\//, '/');
          }
          if (AUTH.test(c.text) || (/\bheaders\b/.test(c.text) && AUTH.test(fn.node.text))) h.auth ||= gets(c, url) === true;
        }
      }
      return h;
    }

    // ---------------- calls ----------------

    const wrappers = new Map<string, Wrapper>();
    const used = new Set<string>();
    let nesting = 0;
    const marker = (s: string) => { const x = /^\{@(\d+)\}$/.exec(s); return x ? Number(x[1]) : null; };
    const isMark = (s: string) => /^\{@\d+(\.\w+)?\}$/.test(s);
    /** The argument a mark stands for: the whole argument, or a property of an object given as one. */
    const argAt = (mark: string, args: Node[], m: Mod, env: Env): Ref | null => {
      const [, i, k] = /^\{@(\d+)(?:\.(\w+))?\}$/.exec(mark) ?? [];
      const a = i == null ? undefined : args[+i];
      if (!a || !k) return a ? { node: a, mod: m, env } : null;
      const r = settle(resolve(a, m, 0, env));
      return r?.node.type === 'object' ? (() => { const v = member(r.node, k); return v ? { node: v, mod: r.mod, env: r.env ?? null } : null; })() : null;
    };

    /** Method, body and credentials from an options object; a wrapper parameter passed as (or spread into) the options. */
    function options(h: Http, node: Node | undefined | null, m: Mod, env: Env, withUrl = false) {
      if (!node) return h;
      const o = unwrap(node);
      const whole = o.type === 'identifier' ? marker(env?.get(o.text) ?? '') : null;
      if (whole != null) h.opts = whole;
      const r = o.type === 'object' ? { node: o, mod: m, env } : o.type === 'identifier' || o.type === 'member_expression' ? settle(resolve(o, m, 0, env)) : null;
      if (r?.node.type !== 'object') return h;
      const obj = r.node;
      const inEnv = r.env ?? (r.mod === m ? env : null);
      for (const s of obj.namedChildren) if (s.type === 'spread_element') { const i = marker(env?.get(s.namedChildren[0]?.text ?? '') ?? ''); if (i != null) h.opts = i; }
      const method = member(obj, 'method') ?? (withUrl ? member(obj, 'type') : null);
      if (method) { const v = ev(method, r.mod, inEnv); h.method = isMark(v) ? v : /^[A-Za-z]+$/.test(v) ? v.toUpperCase() : h.method; }
      const url = withUrl ? member(obj, 'url') : null;
      if (url) h.url = ev(url, r.mod, inEnv);
      const base = member(obj, 'baseURL');
      if (base && !withUrl) h.url = join(ev(base, r.mod, inEnv), h.url);
      h.body = member(obj, 'body') ?? member(obj, 'data') ?? member(obj, 'json') ?? h.body;
      const head = member(obj, 'headers');
      const hr = head && head.type !== 'object' ? resolve(unwrap(head).type === 'call_expression' ? unwrap(head).childForFieldName('function')! : head, r.mod, 0, inEnv) : null;
      if (AUTH.test(obj.text) || (hr && !hr.pkg && !CLASS.has(hr.node.type) && AUTH.test(hr.node.text))) h.auth = true;
      return h;
    }

    /** The HTTP requests a call expression makes: one, or several for a wrapper that sends several. Inside a wrapper, notes which parameter is the body. */
    function httpAt(call: Node, m: Mod, env: Env): Http[] {
      const hs = request(call, m, env);
      for (const h of hs) {
        if (!env?.size || !h.body) continue;
        // The first parameter named in the body expression: `body`, JSON.stringify(body), body === undefined ? undefined : ...
        const b = unwrap(h.body);
        const named = [b, ...descend(b, 'identifier'), ...descend(b, 'shorthand_property_identifier')].find((x) => env.has(x.text));
        const via = b.type === 'member_expression' ? ev(b, m, env) : '';
        h.bodyArg = isMark(via) ? via : named ? env.get(named.text)! : null;
      }
      return hs;
    }
    const isOfetch = (fn: Node, m: Mod) => {
      const last = fn.type === 'member_expression' ? fn.childForFieldName('property')!.text : fn.text;
      if (nuxt && /^(\$fetch|useFetch|useLazyFetch)$/.test(last) && !inApp(fn.text, m) && !/^pkg:@vueuse/.test(m.imports.get(fn.text)?.from ?? '')) return true;
      return fn.type === 'identifier' && m.imports.get(fn.text)?.from === 'pkg:ofetch';
    };
    function request(call: Node, m: Mod, env: Env): Http[] {
      const fn = unwrap(call.childForFieldName('function')!);
      const args = argsOf(call);
      if (!args.length) return [];
      const h: Http = { url: '', method: 'GET', opts: null, body: null, auth: false };
      const last = fn.type === 'member_expression' ? fn.childForFieldName('property')!.text : fn.text;
      if ((/^((window|globalThis|self|event)\.)?fetch$/.test(fn.text) && !inApp('fetch', m)) || isOfetch(fn, m)) {
        h.url = ev(args[0], m, env);
        const req = unwrap(args[0]);
        if (req.type === 'new_expression' && argsOf(req)[1]) options(h, argsOf(req)[1], m, env);
        return [options(h, args[1], m, env)];
      }
      if (fn.type === 'identifier') {
        const imp = m.imports.get(fn.text);
        if (imp && /^pkg:swr(\/|$)/.test(imp.from) && /^useSWR(Immutable)?$/.test(fn.text)) {
          const k = unwrap(args[0]);
          if (k.type !== 'string' && k.type !== 'template_string' && k.type !== 'identifier' && k.type !== 'binary_expression') return [];
          h.url = ev(k, m, env);
          return /^(\/|https?:|\$\{env:)/.test(h.url) ? [h] : [];
        }
        // VueUse: useFetch(url).post(body).json()
        if (imp?.from === 'pkg:@vueuse/core' && imp.name === 'useFetch') {
          h.url = ev(args[0], m, env);
          options(h, args[1], m, env);
          for (let p = call.parent; p?.type === 'member_expression' && p.parent?.type === 'call_expression'; p = p.parent.parent) if (VERBS.has(p.childForFieldName('property')!.text)) { h.method = p.childForFieldName('property')!.text.toUpperCase(); h.body = argsOf(p.parent)[0] ?? h.body; }
          return [h];
        }
      }
      // Angular: httpResource(() => `/api/x`) or httpResource(() => ({ url, method }))
      if (/^httpResource(\.\w+)?$/.test(fn.text) && m.imports.get('httpResource')?.from === 'pkg:@angular/common/http') {
        const v = FN.has(args[0].type) ? returned(args[0]) : args[0];
        if (!v) return [];
        const x = unwrap(v);
        if (x.type === 'object') options(h, x, m, env, true);
        else h.url = ev(x, m, env);
        return [intercept(h)];
      }
      if (last === 'open' && args[1] && VERBS.has((strVal(args[0]) ?? '').toLowerCase())) return [{ ...h, method: strVal(args[0])!.toUpperCase(), url: ev(args[1], m, env) }]; // XMLHttpRequest
      if (fn.text === 'navigator.sendBeacon') return [{ ...h, method: 'POST', url: ev(args[0], m, env), body: args[1] ?? null }];
      const jq = /^(?:window\.)?(?:\$|jQuery)\.(ajax|get|post|getJSON)$/.exec(fn.text);
      if (jq && !m.functions.has('$')) {
        const cfg = args[0].type === 'object' || jq[1] === 'ajax' ? args[args[0].type === 'object' ? 0 : 1] : null;
        if (args[0].type !== 'object') h.url = ev(args[0], m, env);
        if (jq[1] === 'post') h.method = 'POST';
        if (cfg) { const u = h.url; options(h, cfg, m, env, true); h.url ||= u; } else if (jq[1] === 'post') h.body = args[1] ?? null;
        return [h];
      }
      if (fn.type === 'identifier') {
        const c = client(fn, m, env);
        if (c) {
          // axios(config) / axios(url, config) / ky(url, options)
          const info = clientInfo(c);
          h.auth = info.auth;
          const a0 = unwrap(args[0]);
          const cfg = a0.type === 'object' ? { node: a0, mod: m, env } : a0.type === 'identifier' && !args[1] ? settle(resolve(a0, m, 0, env)) : null;
          if (cfg?.node.type === 'object') {
            options(h, cfg.node, cfg.mod, cfg.env ?? null, true);
            const own = member(cfg.node, 'baseURL');
            h.url = join(own ? ev(own, cfg.mod, cfg.env ?? null) : info.base, h.url || '{url}');
          } else {
            const given = ev(a0, m, env);
            options(h, args[1], m, env);
            h.url = join(info.base, join(h.url, given));
            if (marker(given) != null && !args[1]) h.opts = marker(given);
          }
          return [c.angular ? intercept(h) : h];
        }
      }
      if (fn.type === 'member_expression' && (VERBS.has(last) || /^(request|raw|jsonp|del|\$(get|post|put|patch|delete|request))$/.test(last))) {
        const p = last.replace(/^\$/, ''); // @nuxtjs/axios: $axios.$get returns the data alone
        const c = client(fn.childForFieldName('object')!, m, env);
        if (c) {
          const info = clientInfo(c);
          h.auth = info.auth;
          if (p === 'request' && c.angular) {
            // http.request('POST', url, { body }) or http.request(new HttpRequest('POST', url, body))
            const r = args[0].type === 'new_expression' ? null : settle(resolve(args[0], m, 0, env));
            const nx = args[0].type === 'new_expression' ? args[0] : r?.node.type === 'new_expression' ? r.node : null;
            const a = nx ? argsOf(nx) : args;
            const v = ev(a[0], m, env);
            h.method = isMark(v) ? v : /^[A-Za-z]+$/.test(v) ? v.toUpperCase() : 'GET';
            h.url = ev(a[1], m, env);
            if (nx) { h.body = a[2] ?? null; options(h, a[3], m, env); } else options(h, a[2], m, env);
            return [intercept(h)];
          }
          if (p === 'request' || p === 'raw') {
            if (unwrap(args[0]).type === 'object' || !args[1]) options(h, args[0], m, env, true);
            else { h.url = ev(args[0], m, env); options(h, args[1], m, env); }
            const whole = marker(ev(args[0], m, env));
            h.url = join(info.base, h.url || (whole != null ? `{@${whole}.url}` : '{url}'));
            return [h];
          }
          h.url = ev(args[0], m, env);
          const sends = p === 'post' || p === 'put' || p === 'patch';
          // axios: (url, data, config); ky and friends: (url, { json })
          const second = args[1] ? unwrap(args[1]) : null;
          const kyStyle = !c.angular && second?.type === 'object' && !!(member(second, 'json') ?? member(second, 'searchParams') ?? member(second, 'headers'));
          if (kyStyle || !sends) options(h, args[1], m, env);
          else { h.body = second; options(h, args[2], m, env); h.body = second ?? h.body; }
          h.url = join(info.base, h.url);
          h.method = p === 'jsonp' ? 'GET' : p === 'del' ? 'DELETE' : p.toUpperCase();
          return [c.angular ? intercept(h) : h];
        }
      }
      // A local wrapper around one of the above.
      if (fn.type !== 'identifier' && fn.type !== 'member_expression' && fn.type !== 'call_expression') return [];
      const target = settle(resolve(fn, m, 0, env));
      const k = target && FN.has(target.node.type) ? id(target.node, target.mod) : '';
      const w = wrappers.get(k);
      if (!w || nesting > 6) return [];
      used.add(k);
      nesting++;
      const params = paramsOf(target!.node, target!.mod);
      const inside = envOf(params.marks, target!.env?.nodes, target!.env?.self);
      const sent = w.calls.flatMap((c) => httpAt(c, w.fn.mod, inside));
      nesting--;
      return sent.map((x) => {
        const r: Http = { url: '', method: 'GET', opts: null, body: null, auth: x.auth, protocol: x.protocol };
        let cfg: Node | null = null;
        const fill = (t: string) => t.replace(MARK, (mark, i, key) => {
          const a = argAt(mark, args, m, env);
          if (!a) return `{${key ?? params.names[+i] ?? 'arg'}}`;
          const v = settle(resolve(a.node, a.mod, 0, a.env ?? null));
          // request({ url: '/x', method: 'post' }) handed on as a whole
          if (!key && v?.node.type === 'object' && member(v.node, 'url')) { cfg = a.node; return ev(member(v.node, 'url'), v.mod, v.env ?? null); }
          return ev(a.node, a.mod, a.env ?? null);
        });
        r.url = x.url.replace(/\{@\d+(?:\.\w+)?\}/g, (mark, at) => { const v = fill(mark); return at > 0 && x.url[at - 1] === '/' ? v.replace(/^\/+/, '') : v; });
        // An absolute URL handed to a wrapper that puts a base before it stays what it is.
        const abs = /^\{@\d+(?:\.\w+)?\}$/.exec(x.url.slice(x.url.lastIndexOf('{@')));
        if (abs) { const v = fill(abs[0]); if (/^https?:\/\//i.test(v)) r.url = v; }
        const body = x.bodyArg ? argAt(x.bodyArg, args, m, env) : null;
        const mv = isMark(x.method) ? argAt(x.method, args, m, env) : null;
        if (!isMark(x.method)) r.method = x.method;
        else if (mv) { const v = ev(mv.node, mv.mod, mv.env ?? null); r.method = isMark(v) ? v : /^[A-Za-z]+$/.test(v) ? v.toUpperCase() : 'GET'; }
        else if (body) r.method = 'POST'; // method left to its default, with a body
        if (body) r.body = body.node;
        if (x.opts != null) options(r, args[x.opts], m, env, !!cfg);
        else if (cfg) options(r, cfg, m, env, false);
        return r;
      });
    }

    /** True when a wrapper parameter carries the path: `${BASE}${path}`, "/api" + path, or a parameter named like one. */
    const carries = (url: string, params: (string | null)[]) => {
      const u = url.replace(/[?#].*$/s, '');
      for (const x of u.matchAll(MARK)) {
        const prev = x.index ? u[x.index - 1] : '';
        const name = x[2] ?? params[+x[1]] ?? '';
        if (prev === '/' || x[2] ? CARRIER.test(name) : !/[-_.=]/.test(prev)) return true;
      }
      return false;
    };
    // Wrappers, innermost first: request(path) around fetch, then get(path) around request, and so on.
    const fns: Ref[] = [];
    for (const m of mods.values()) for (const t of FN) for (const node of descend(m.root, t)) if (paramsOf(node, m).marks.length) fns.push({ node, mod: m });
    // A path given to an outer function (useCrud('/users')) belongs to that one; a function inside it that takes the path itself comes first.
    fns.sort((a, b) => a.node.endIndex - a.node.startIndex - (b.node.endIndex - b.node.startIndex));
    const inner = new Set<string>();
    for (let pass = 0; pass < 4; pass++) {
      let found = false;
      for (const f of fns) {
        const k = id(f.node, f.mod);
        if (wrappers.has(k)) continue;
        const { names, marks } = paramsOf(f.node, f.mod);
        const env = envOf(marks, undefined, selfAt(f.node, f.mod)?.self);
        const calls = callsIn(f.node.childForFieldName('body') ?? f.node).filter((c) => !inner.has(id(c, f.mod)) && httpAt(c, f.mod, env).some((h) => carries(h.url, names)));
        if (!calls.length) continue;
        wrappers.set(k, { fn: f, calls });
        for (const c of calls) inner.add(id(c, f.mod));
        found = true;
      }
      if (!found) break;
    }
    used.clear();

    const seen = new Set<string>();
    const server = kind.framework === 'Next.js' ? serverSide(mods, dir) : serverSplit(kind.framework, mods, dir);
    const isServer = (m: Mod, at: Node) => {
      if (!server || server.files.has(m.file)) return !!server;
      for (let p: Node | null = at; p; p = p.parent) if (/^(getServerSideProps|getStaticProps|getStaticPaths)$/.test((FN.has(p.type) ? p.childForFieldName('name') ?? p.parent?.childForFieldName('name') : null)?.text ?? '')) return true;
      return false;
    };
    const lines = new Map<string, number>();
    /** Cleaned URL of a request, or null when it says nothing or is a file of the app itself. */
    const target = (h: Http): string | null => {
      if (h.protocol === 'WebSocket') return h.url;
      let url = clean(h.url.replace(MARK, (_a, i, k) => `{${k ?? `arg${i}`}}`));
      // Relative to the page, which is the app's own origin: "api/users", "./api/users".
      if (/^\.{0,2}\/?[\w-]+(\/|$)/.test(url)) url = `/${url.replace(/^(\.{0,2}\/)+/, '')}`;
      // Nothing but placeholders: the URL is built somewhere this pack cannot follow.
      if (!/[a-z]/i.test(url.replace(/\$\{env:[^}:]*|\{[^}]*\}/g, ''))) return null;
      return /^\/(assets|locales|i18n)\/.*\.(json|svg|html|md|txt)$/.test(url) ? null : url;
    };
    const fieldsOf = (h: Http, m: Mod) => {
      let body = h.body ? unwrap(h.body) : null;
      if (body?.type === 'call_expression' && /^JSON\.stringify$/.test(body.childForFieldName('function')!.text)) body = argsOf(body)[0] ? unwrap(argsOf(body)[0]) : null;
      if (body && body.type !== 'object') { const r = resolve(body, m); body = r?.node.type === 'object' ? r.node : null; }
      return (body?.namedChildren ?? []).filter((p) => p.type === 'pair' || p.type === 'shorthand_property_identifier').map((p) => ({ name: (p.childForFieldName('key') ?? p).text.replace(/['"]/g, '') }));
    };
    const emit = (m: Mod, at: Node, h: Http) => {
      if (kind.framework === 'Next.js' && server?.routes.has(m.file)) return; // an API route: the Node pack walks it from its endpoint
      const url = target(h);
      if (url == null) return;
      // The server loads this file too, and its own pack reads it: only a path without a host is surely the browser's.
      if (part?.shared.has(m.file) && !/^\/(?!\/)/.test(url)) return;
      const cite = ctx.cite(m.file, at);
      const key = `${cite.file_path}:${cite.line_start}@${svc}`;
      const method = isMark(h.method) ? 'GET' : h.method;
      if (seen.has(`${key}|${method}|${url}`)) return;
      seen.add(`${key}|${method}|${url}`);
      const n = (lines.get(key) ?? 0) + 1;
      lines.set(key, n);
      out.outbound_calls.push({
        key: n > 1 ? `${key}#${n}` : key, service: svc, source_endpoint: null, protocol: h.protocol ?? 'REST', method, url_template: url,
        auth: { identity_propagation: h.auth ? 'forwarded_user_token' : 'Unknown', source: 'parser' }, request_fields: h.fields ?? fieldsOf(h, m), citations: [cite],
        ...(h.listens ? { listens: h.listens } : {}), ...(isServer(m, at) ? { runs_on: 'server' } : {}),
      });
      out.stats.react_calls++;
    };

    // ---------------- sockets ----------------

    type Conn = { kind: 'io' | 'ws' | 'hub'; node: Node; mod: Mod; url: string; auth: boolean; listens: Set<string>; fields: Map<string, { name: string }> };
    const conns = new Map<string, Conn>();
    const connect = (kind: Conn['kind'], node: Node, m: Mod, url: Node | undefined, text: string) =>
      conns.set(id(node, m), { kind, node, mod: m, url: socketUrl(url && unwrap(url).type !== 'object' ? ev(url, m, selfAt(node, m)) : ''), auth: AUTH.test(text) || /\bauth\s*:|token/i.test(text), listens: new Set(), fields: new Map() });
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
        else if (from === 'pkg:rxjs/webSocket' && a[0]) { const cfg = settle(resolve(a[0], m, 0, selfAt(c, m))); connect('ws', c, m, cfg?.node.type === 'object' ? member(cfg.node, 'url') ?? undefined : a[0], c.text); }
        else if (/^pkg:(react-use-websocket|@vueuse\/core)$/.test(from) && /^useWebSocket$/.test(m.imports.get(f.text)!.name.replace('default', 'useWebSocket')) && a[0]) connect('ws', c, m, a[0], c.text);
        else if (f.type === 'member_expression' && f.childForFieldName('property')!.text === 'withUrl' && a[0] && /HubConnectionBuilder/.test(f.text)) connect('hub', c, m, a[0], c.text);
      }
    }
    /** The connection an expression holds. A ref, context value or prop that cannot be followed is it when the app has just one. */
    const connOf = (expr: Node, m: Mod, kinds: string): Conn | null => {
      const e = unwrap(expr);
      const obj = e.type === 'member_expression' && e.childForFieldName('property')!.text === 'current' ? unwrap(e.childForFieldName('object')!) : e;
      const r = settle(resolve(obj, m, 0, selfAt(obj, m)));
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
      else if (/^(emit|emitWithAck|invoke|send|next)$/.test(p)) {
        // socket.volatile.emit, socket.timeout(5000).emit
        const chain = /^(volatile|compressed)$/.test(obj.childForFieldName('property')?.text ?? '') ? obj.childForFieldName('object')! : obj.type === 'call_expression' && /\.timeout$/.test(obj.childForFieldName('function')!.text) ? obj.childForFieldName('function')!.childForFieldName('object')! : obj;
        const c = connOf(chain, m, p === 'invoke' ? 'hub' : p === 'send' ? 'ws hub io' : p === 'next' ? 'ws' : 'io');
        if (!c) continue;
        if (c.kind === 'ws') for (const x of payload(args, m)) c.fields.set(x.name, x);
        else if (c.kind === 'io' && p === 'send') sent.push({ m, at: call, c, event: 'message', fields: payload(args, m) });
        else sent.push({ m, at: call, c, event: ev(args[0], m, null), fields: payload(args.slice(1), m) });
      }
    }
    for (const c of conns.values()) emit(c.mod, c.node, { url: c.url, method: 'WS', opts: null, body: null, auth: c.auth, protocol: 'WebSocket', listens: c.kind === 'ws' ? ['*'] : [...c.listens].filter((x) => !/^(connect|disconnect|connect_error|error|close)$/.test(x)), fields: [...c.fields.values()] });
    for (const s of sent) emit(s.m, s.at, { url: socketUrl(s.c.url, s.event), method: 'WS', opts: null, body: null, auth: s.c.auth, protocol: 'WebSocket', fields: s.fields });

    /** A request written in a class is sent by every instance of it: one call for each URL they give. */
    function requestsAt(m: Mod, call: Node): Http[] {
      const o = /\b(this|super)\b/.test(call.text) ? ownerOf(call) : null;
      return o && 'cls' in o ? candidates(o.cls, m).flatMap((self: Inst) => httpAt(call, m, envOf([], undefined, self))) : httpAt(call, m, null);
    }
    const emitAt = (m: Mod, call: Node) => { for (const h of requestsAt(m, call)) emit(m, call, h); };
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
        emitAt(m, call);
      }
      for (const nx of descend(m.root, 'new_expression')) {
        const ctor = nx.childForFieldName('constructor')?.text ?? '';
        const a = argsOf(nx)[0];
        // Server-sent events: a GET request that stays open.
        if (/^((window|globalThis|self)\.)?EventSource(Polyfill)?$/.test(ctor) && a) emit(m, nx, { url: ev(a, m, selfAt(nx, m)), method: 'GET', opts: null, body: null, auth: AUTH.test(nx.text), protocol: 'SSE' });
        if (!GRAPHQL_CTORS.has(ctor)) continue;
        const u = a?.type === 'object' ? member(a, 'uri') ?? member(a, 'url') : a;
        if (u) emit(m, nx, { url: ev(u, m, null), method: 'POST', opts: null, body: null, auth: !!a && AUTH.test(a.text), protocol: 'GraphQL' });
      }
    }

    // A wrapper nobody was seen to call still sends its requests: shown where it is written, with its parameters as
    // placeholders. One that says no more than "/api" + path tells nothing.
    for (const [k, w] of wrappers) if (!used.has(k)) for (const c of w.calls) for (const h of requestsAt(w.fn.mod, c)) if (!/[^/]\{|^\{/.test(clean(h.url).replace(/^\$\{env:[^}]*\}/, ''))) emit(w.fn.mod, c, h);

    if (!server?.routes.size) continue;
    if (kind.framework !== 'Next.js') {
      const api = serverRoutes({ ctx, svc, dir, framework: kind.framework, base: values.base, mods, routes: server.routes, values, requestsAt, target, fieldsOf, deps: all });
      out.endpoints.push(...api.endpoints);
      out.datastores.push(...api.datastores);
      out.reach.methods.push(...api.reach);
      // A call an endpoint makes is listed under it, not a second time for its file.
      const of = new Set(api.outbound_calls.map((c: any) => `${c.citations[0].file_path}:${c.citations[0].line_start}`));
      out.outbound_calls = out.outbound_calls.filter((c) => c.service !== svc || c.runs_on !== 'server' || !of.has(`${c.citations[0].file_path}:${c.citations[0].line_start}`));
      out.outbound_calls.push(...api.outbound_calls);
      service.coverage = { expected_endpoints: api.endpoints.length, extracted_endpoints: api.endpoints.length, estimated: false };
      continue;
    }
    const api = await scanNode(ctx, new Set(), { dir, name: svc });
    if (!api) continue;
    // In a folder shared with a server, the consumers, jobs and stores of that server are its own.
    const mine = (e: any) => !part || part.files.has(path.resolve(ctx.root, e.handler?.file ?? e.citations?.[0]?.file_path ?? ''));
    const keys = new Set(api.endpoints.filter(mine).map((e: any) => e.key));
    api.outbound_calls = api.outbound_calls.filter((c: any) => (c.source_endpoint ? keys.has(c.source_endpoint) : mine(c)));
    out.endpoints.push(...api.endpoints.filter(mine));
    out.datastores.push(...(part ? api.datastores.map((d: any) => ({ ...d, access: (d.access ?? []).filter((a: any) => keys.has(a.endpoint)) })).filter((d: any) => d.access.length) : api.datastores));
    out.reach.methods.push(...api.reach.methods.map((r: any) => ({ ...r, endpoints: r.endpoints.filter((k: string) => keys.has(k)) })).filter((r: any) => r.endpoints.length));
    // A helper the routes call was already read from its endpoint, which says more than the file-level call.
    const line = (c: any) => `${c.citations[0].file_path}:${c.citations[0].line_start}`;
    const read_ = new Set(api.outbound_calls.map(line));
    out.outbound_calls = out.outbound_calls.filter((c) => c.service !== svc || c.runs_on !== 'server' || !read_.has(line(c)));
    out.outbound_calls.push(...api.outbound_calls.map((c: any) => ({ ...c, runs_on: 'server' })));
    service.coverage = api.services[0]?.coverage ?? service.coverage;
  }
  return out;
}

/** Nuxt puts what composables/, utils/ and stores/ export in scope everywhere, and server/utils/ in server code. */
function autoImports(mods: Map<string, Mod>, dir: string): Map<string, { file: string; name: string }> {
  const out = new Map<string, { file: string; name: string }>();
  for (const m of mods.values()) {
    const rel = path.relative(dir, m.file).split(path.sep).join('/').replace(/^(app|src|client)\//, '');
    if (!/^(composables|utils|stores|server\/utils)\//.test(rel)) continue;
    for (const name of [...m.exports.keys(), ...m.reexports.keys()]) {
      const as = name === 'default' ? path.basename(m.file).replace(/\.\w+$/, '').replace(/-(\w)/g, (_a, c) => c.toUpperCase()) : name;
      if (!out.has(as)) out.set(as, { file: m.file, name });
    }
  }
  return out;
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
