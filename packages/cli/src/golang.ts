/**
 * Go language pack (net/http and Go 1.22 ServeMux patterns, gin, echo, chi, gorilla/mux, fiber).
 *
 *  - services: go.mod folders whose code serves HTTP (a router library in go.mod, or http.ListenAndServe / HandleFunc),
 *    and workers (Kafka, AMQP, SQS, Redis pub/sub, cron libraries in go.mod) that have a consumer or scheduled job
 *  - endpoints: router.GET("/p", h) style registrations with groups (Group / Route / PathPrefix().Subrouter / Mount),
 *    followed through functions that receive a router, and their middleware (Use, route-level, group-level)
 *  - call chains: handler -> package functions, imported package functions and methods on the receiver's fields
 *    (struct field types, interfaces resolved to the one implementing type), depth 4; collecting net/http and resty
 *    calls, database/sql / sqlx / GORM, MongoDB collections, go-redis, Kafka, AMQP, SQS, SNS and Redis pub/sub publishes
 *  - consumers (kafka-go readers, sarama consumer groups, confluent-kafka, amqp Consume, SQS receive loops, go-redis
 *    Subscribe / PSubscribe) and scheduled jobs (robfig/cron, gocron) walked into their handlers like routes
 *  - WebSocket endpoints: a route whose handler upgrades the connection (gorilla/websocket, coder or nhooyr websocket,
 *    gobwas/ws, golang.org/x/net/websocket, fiber's websocket.New); what it writes to the connection is WebSocket_Publish.
 *    Who may connect is judged by what the middleware and the handler do (judge() in python.ts)
 *  - gRPC services registered on a grpc.Server, one endpoint per method ("/package.Service/Method"), with interceptors
 *  - request fields: Param / Query / PostForm / Bind targets (struct json tags), r.URL.Query(), chi.URLParam, mux.Vars
 *  - auth: middleware names, Authorization headers and JWT parsing in the handler
 *  - validation: binding / validate struct tags, validator.Struct
 */
import path from 'node:path';
import { Ctx, underCall, parserFor, read, walkFiles, exists, joinPath, normPath, type Node } from './common.ts';
import { declaredFor, nearest, socketAt } from './node.ts';
import { grpcClients, looseCalls, type GrpcClients } from './grpc.ts';
import { judge, namedGuard, protoFiles, socketAuth, CRED, NO_VERDICT, type FlowLang, type Proof, type Style } from './python.ts';
import { Stores, Reacher, emitSteps, constantFacts, unresolvedTopic, authOf, validationOf, engineOf, routePath, newSignals, SQL_RE, AUTH_NAME, type Step, type AuthSignals } from './pack.ts';

const ROUTER_LIBS: [RegExp, string][] = [[/github\.com\/gin-gonic\/gin/, 'gin'], [/github\.com\/labstack\/echo/, 'echo'], [/github\.com\/go-chi\/chi/, 'chi'], [/github\.com\/gorilla\/mux/, 'gorilla/mux'], [/github\.com\/gofiber\/fiber/, 'fiber'], [/github\.com\/julienschmidt\/httprouter/, 'httprouter']];
/** go.mod entries that make a module a worker service even when it serves no HTTP. */
const WORKER_LIBS = /segmentio\/kafka-go|(IBM|Shopify)\/sarama|confluent-kafka-go|amqp091-go|streadway\/amqp|aws-sdk-go(-v2)?\/service\/sqs|aws-sdk-go\b|redis\/go-redis|go-redis\/redis|robfig\/cron|go-co-op\/gocron/;
const WS_LIBS = /gorilla\/websocket|(nhooyr\.io|coder)\/websocket|gobwas\/ws|golang\.org\/x\/net\/websocket|gofiber\/(contrib\/|websocket)/;
const VERB_NAMES: Record<string, string> = { get: 'GET', post: 'POST', put: 'PUT', delete: 'DELETE', patch: 'PATCH', head: 'HEAD', options: 'OPTIONS', any: 'ANY', all: 'ANY' };
const MONGO_OPS = /^(Find|FindOne|InsertOne|InsertMany|UpdateOne|UpdateMany|UpdateByID|DeleteOne|DeleteMany|ReplaceOne|Aggregate|CountDocuments|FindOneAndUpdate|FindOneAndDelete|FindOneAndReplace|BulkWrite|Distinct)$/;
const REDIS_OPS = /^(Get|Set|SetEX|SetNX|HGet|HSet|HGetAll|HDel|Del|Expire|Incr|Decr|LPush|RPush|LPop|RPop|SAdd|SRem|SMembers|ZAdd|ZRange|Exists|MGet|MSet)$/;
const GORM_READ = /^(First|Find|Take|Last|Scan|Count|Pluck|FirstOrInit)$/;
const GORM_WRITE = /^(Create|Save|Update|Updates|Delete|FirstOrCreate|CreateInBatches|UpdateColumn|UpdateColumns)$/;

interface GoFile { file: string; root: Node; pkgDir: string; imports: Map<string, string> } // alias -> import path
interface GoPkg {
  dir: string;
  files: GoFile[];
  funcs: Map<string, { node: Node; file: GoFile }>;
  methods: Map<string, { node: Node; file: GoFile; recv: string }[]>; // method name -> by receiver type
  structs: Map<string, { node: Node; file: GoFile; fields: Map<string, string> }>; // type -> field name -> type text
  ifaces: Map<string, string[]>; // interface -> method names
  values: Map<string, { node: Node; file: GoFile }>; // package-level var / const
}

// ---------------------------------------------------------------- tree helpers
function descend(n: Node, type: string | string[], out: Node[] = []): Node[] {
  const types = Array.isArray(type) ? type : [type];
  for (const c of n.namedChildren) {
    if (types.includes(c.type)) out.push(c);
    descend(c, types, out);
  }
  return out;
}
const argsOf = (call: Node) => call.childForFieldName('arguments')?.namedChildren.filter((c) => c.type !== 'comment') ?? [];
/** The value of `Key: v` in a composite literal under n, unwrapping &v and aws.String(v). */
function keyed(n: Node | null | undefined, key: string): Node | null {
  const e = n ? descend(n, 'keyed_element').find((x) => x.namedChildren[0]?.text === key) : undefined;
  let v: Node | null | undefined = e?.namedChildren[1];
  if (v?.type === 'literal_element') v = v.namedChildren[0];
  if (v?.type === 'unary_expression') v = v.childForFieldName('operand');
  if (v?.type === 'call_expression' && /^aws\.String$/.test(v.childForFieldName('function')!.text)) v = argsOf(v)[0];
  return v ?? null;
}
/** A Go string literal's value ("..." or `...`), else null. */
export function goLit(n: Node | null | undefined): string | null {
  if (!n) return null;
  if (n.type === 'interpreted_string_literal') return n.text.slice(1, -1).replace(/\\"/g, '"');
  if (n.type === 'raw_string_literal') return n.text.slice(1, -1);
  return null;
}
const baseType = (t: string) => t.replace(/^[*\[\]]+/, '').replace(/^.*\./, '').replace(/\[.*$/, '');
const snakePlural = (s: string) => {
  const sn = s.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
  return /s$/.test(sn) ? `${sn}es` : /y$/.test(sn) && !/[aeiou]y$/.test(sn) ? `${sn.slice(0, -1)}ies` : `${sn}s`;
};

export async function scanGo(ctx: Ctx, taken: Set<string>) {
  const modDirs = walkFiles(ctx.root, (f) => path.basename(f) === 'go.mod').map((f) => path.dirname(f)).filter((d) => !taken.has(d));
  // A declared folder inside a module (cmd/worker): its own service, with the module packages it imports.
  const declared = declaredFor(ctx, new Set([...taken, ...modDirs]), 'go', /^go/i).filter((d) => nearest(ctx, d.dir, 'go.mod'));
  const mods = [...modDirs, ...declared.map((d) => d.dir)];
  if (!mods.length) return null;
  const parser = await parserFor('go');
  const out = { services: [] as any[], endpoints: [] as any[], outbound_calls: [] as any[], datastores: [] as any[], routing_facts: [] as any[], stats: { go_services: 0, go_files: 0 } as Record<string, number>, reach: null as any };
  out.routing_facts.push(...constantFacts(ctx, walkFiles(ctx.root, (f) => f.endsWith('.go') && !f.endsWith('_test.go'), (d) => /[\\/](testdata|vendor|node_modules|\.git)$/.test(d)), 'go', read));
  const reacher = new Reacher();

  for (const dir of mods) {
    const decl = declared.find((d) => d.dir === dir);
    const modDir = decl ? path.dirname(nearest(ctx, dir, 'go.mod')!) : dir;
    const gomod = read(path.join(modDir, 'go.mod'));
    const modulePath = /^module\s+(\S+)/m.exec(gomod)?.[1] ?? '';
    const nested = mods.filter((d) => d !== dir && d.startsWith(dir + path.sep));
    const files = walkFiles(dir, (f) => f.endsWith('.go') && !f.endsWith('_test.go'), (d) => nested.includes(d) || /[\\/](testdata|vendor|mocks?|docs)$/.test(d));
    if (decl) {
      const has = new Set(files);
      for (const f of files)
        for (const x of read(f).matchAll(/"([^"\s]+)"/g)) {
          if (!modulePath || !x[1].startsWith(`${modulePath}/`)) continue;
          const pkgDir = path.join(modDir, x[1].slice(modulePath.length));
          if (exists(pkgDir)) for (const g of walkFiles(pkgDir, (y) => y.endsWith('.go') && !y.endsWith('_test.go') && path.dirname(y) === pkgDir)) if (!has.has(g)) { has.add(g); files.push(g); }
        }
    }
    // ---- index packages
    const pkgs = new Map<string, GoPkg>();
    let servesHttp = false, servesGrpc = false, servesMux = false;
    for (const f of files) {
      let text: string;
      try {
        text = read(f);
      } catch {
        continue;
      }
      if (/\bhttp\.(ListenAndServe|HandleFunc|Handle|NewServeMux)\b|\.(Run|Start|Listen)\(\s*["':]/.test(text)) servesHttp = true;
      if (/\bgrpc\.NewServer\(/.test(text)) servesGrpc = true;
      if (/\bhttp\.(ListenAndServe|HandleFunc|Handle|NewServeMux)\b/.test(text)) servesMux = true;
      const root = parser.parse(text).rootNode;
      const pdir = path.dirname(f);
      const gf: GoFile = { file: f, root, pkgDir: pdir, imports: new Map() };
      for (const spec of descend(root, 'import_spec')) {
        const ip = goLit(spec.childForFieldName('path')) ?? '';
        const alias = spec.childForFieldName('name')?.text ?? ip.split('/').filter((s) => !/^v\d+$/.test(s)).pop()!.replace(/^go-/, '').replace(/\.v\d+$/, '');
        gf.imports.set(alias, ip);
      }
      const pkg = pkgs.get(pdir) ?? pkgs.set(pdir, { dir: pdir, files: [], funcs: new Map(), methods: new Map(), structs: new Map(), ifaces: new Map(), values: new Map() }).get(pdir)!;
      pkg.files.push(gf);
      for (const c of root.namedChildren) {
        if (c.type === 'function_declaration') pkg.funcs.set(c.childForFieldName('name')!.text, { node: c, file: gf });
        if (c.type === 'method_declaration') {
          const recv = baseType(c.childForFieldName('receiver')?.namedChildren[0]?.childForFieldName('type')?.text ?? '');
          const name = c.childForFieldName('name')!.text;
          (pkg.methods.get(name) ?? pkg.methods.set(name, []).get(name)!).push({ node: c, file: gf, recv });
        }
        if (c.type === 'type_declaration')
          for (const spec of c.namedChildren.filter((s) => s.type === 'type_spec')) {
            const name = spec.childForFieldName('name')!.text;
            const t = spec.childForFieldName('type');
            if (t?.type === 'struct_type') {
              const fields = new Map<string, string>();
              for (const fd of descend(t, 'field_declaration')) {
                const ft = fd.childForFieldName('type')?.text ?? '';
                const names = fd.namedChildren.filter((x) => x.type === 'field_identifier').map((x) => x.text);
                for (const nm of names.length ? names : [baseType(ft)]) fields.set(nm, ft);
              }
              pkg.structs.set(name, { node: spec, file: gf, fields });
            }
            if (t?.type === 'interface_type') pkg.ifaces.set(name, descend(t, 'method_spec').map((ms) => ms.childForFieldName('name')!.text));
          }
        if (c.type === 'var_declaration' || c.type === 'const_declaration')
          for (const spec of descend(c, ['var_spec', 'const_spec'])) {
            const names = spec.namedChildren.filter((x) => x.type === 'identifier');
            const vals = spec.childForFieldName('value')?.namedChildren ?? [];
            names.forEach((nm, i) => vals[i] && pkg.values.set(nm.text, { node: vals[i], file: gf }));
          }
      }
    }
    out.stats.go_files += files.length;
    const fw = ROUTER_LIBS.find(([re]) => re.test(gomod))?.[1] ?? (servesHttp && (servesMux || !servesGrpc) ? 'net/http' : servesGrpc ? 'gRPC' : WORKER_LIBS.test(gomod) || decl ? 'Go worker' : null);
    if (!fw) continue;
    const svc = decl?.name ?? ctx.declared.find((d) => d.dir === dir)?.name ?? path.basename(dir);
    const service: any = {
      name: svc, repo: ctx.repo, repo_path: ctx.rel(dir) || '.', language: 'Go', framework: decl?.framework ?? fw, detected_by: decl ? 'declared in .strataview.yml' : fw === 'net/http' ? 'go.mod, and the code serves net/http' : fw === 'gRPC' ? 'go.mod, and the code serves gRPC' : `go.mod requires ${fw === 'Go worker' ? WORKER_LIBS.exec(gomod)![0] : fw}`, aliases: decl ? [svc] : [svc, modulePath.split('/').pop()].filter((v, i, a) => v && a.indexOf(v) === i),
      runtime: { platform: exists(path.join(dir, 'Dockerfile')) ? 'Docker' : null, port: null }, secret_management: [], citations: [ctx.citeLine(path.join(modDir, 'go.mod'), 1)],
    };
    if (/front-?end|gateway|bff|web|ui/i.test(svc)) service.consumer_type = /bff/i.test(svc) ? 'BFF' : 'Gateway';
    out.services.push(service);
    out.stats.go_services++;
    const stores = new Stores(svc);
    let rpcs: GrpcClients | null = null;
    const grpcOut = () => (rpcs ??= grpcClients({ ctx, lang: 'go', files: [...pkgs.values()].flatMap((p) => p.files), str: (n, f) => goStr(n, [...pkgs.values()].flatMap((p) => p.files).find((x) => x.file === f)!) }));
    const sqlEngine = engineOf(gomod.match(/github\.com\/(lib\/pq|jackc\/pgx|go-sql-driver\/mysql|mattn\/go-sqlite3|denisenkom\/go-mssqldb|microsoft\/go-mssqldb)|gorm\.io\/driver\/(postgres|mysql|sqlite|sqlserver)/)?.[0] ?? '') ?? 'SQL';
    const pkgOfImport = (ip: string): GoPkg | null => (modulePath && (ip === modulePath || ip.startsWith(modulePath + '/')) ? pkgs.get(path.join(modDir, ip.slice(modulePath.length))) ?? null : null);
    const allMethods = (name: string) => [...pkgs.values()].flatMap((p) => (p.methods.get(name) ?? []).map((x) => ({ ...x, pkg: p })));
    const findStruct = (t: string, near: GoPkg) => near.structs.get(t) ?? [...pkgs.values()].map((p) => p.structs.get(t)).find(Boolean) ?? null;
    const isIface = (t: string) => [...pkgs.values()].some((p) => p.ifaces.has(t));

    // ---- evaluation
    function localValue(scope: Node | null, name: string, before: Node): Node | null {
      if (!scope) return null;
      let best: Node | null = null;
      for (const d of descend(scope, ['short_var_declaration', 'assignment_statement', 'var_spec'])) {
        if (d.startIndex >= before.startIndex) continue;
        const left = d.type === 'var_spec' ? d.namedChildren.filter((x) => x.type === 'identifier') : d.childForFieldName('left')?.namedChildren ?? [];
        const right = d.type === 'var_spec' ? d.childForFieldName('value')?.namedChildren ?? [] : d.childForFieldName('right')?.namedChildren ?? [];
        const i = left.findIndex((x) => x.text === name);
        if (i >= 0) best = right[i] ?? (right.length === 1 ? right[0] : null) ?? (d.type === 'var_spec' ? d.childForFieldName('type') : null);
      }
      return best;
    }
    const fnOf = (n: Node) => {
      for (let p: Node | null = n.parent; p; p = p.parent) if (p.type === 'function_declaration' || p.type === 'method_declaration' || p.type === 'func_literal') return p;
      return null;
    };
    function goStr(n: Node | null | undefined, gf: GoFile, depth = 0): string {
      if (!n || depth > 8) return '{?}';
      const lit = goLit(n);
      if (lit != null) return lit;
      switch (n.type) {
        case 'binary_expression':
          if (n.childForFieldName('operator')?.text === '+') return goStr(n.childForFieldName('left'), gf, depth + 1) + goStr(n.childForFieldName('right'), gf, depth + 1);
          return `{${n.text.slice(0, 20)}}`;
        case 'parenthesized_expression':
          return goStr(n.namedChildren[0], gf, depth + 1);
        case 'call_expression': {
          const f = n.childForFieldName('function')!.text;
          const a = argsOf(n);
          if (/^os\.(Getenv|LookupEnv)$/.test(f) && goLit(a[0])) return `\${env:${goLit(a[0])}}`;
          if (/^(viper\.Get(String)?|config\.Get(String)?|cfg\.Get(String)?)$/.test(f) && goLit(a[0])) return `\${cfg:${goLit(a[0])}}`;
          if (/^fmt\.Sprintf$/.test(f) && a.length) {
            let i = 1;
            return goStr(a[0], gf, depth + 1).replace(/%[-+# 0-9.]*[svdqxXfgt]/g, () => (a[i] ? goStr(a[i++], gf, depth + 1) : ''));
          }
          if (/^(path|url|filepath)\.Join$|\.JoinPath$/.test(f)) return a.map((x) => goStr(x, gf, depth + 1)).join('/').replace(/([^:])\/+/g, '$1/');
          if (/^strings\.(TrimSpace|TrimSuffix|ToLower)$/.test(f)) return goStr(a[0], gf, depth + 1);
          return `{${f.split('.').pop()}}`;
        }
        case 'identifier': {
          const local = localValue(fnOf(n), n.text, n);
          if (local) return goStr(local, gf, depth + 1);
          const pv = pkgs.get(gf.pkgDir)?.values.get(n.text);
          return pv ? goStr(pv.node, pv.file, depth + 1) : `{${n.text}}`;
        }
        case 'selector_expression': {
          const op = n.childForFieldName('operand')!;
          const field = n.childForFieldName('field')!.text;
          if (op.type === 'identifier' && gf.imports.has(op.text)) {
            const p = pkgOfImport(gf.imports.get(op.text)!);
            const v = p?.values.get(field);
            if (v) return goStr(v.node, v.file, depth + 1);
          }
          return `{${field}}`;
        }
        case 'type_conversion_expression':
          return goStr(n.childForFieldName('operand'), gf, depth + 1);
      }
      return `{${n.text.replace(/\W/g, '').slice(0, 20) || '?'}}`;
    }

    /** A string or number written in the code: a literal, or a constant of this package or an imported one. */
    function constOf(n: Node | null | undefined, gf: GoFile, depth = 0): string | null {
      if (!n || depth > 5) return null;
      if (goLit(n) != null) return goLit(n);
      if (n.type === 'int_literal') return n.text;
      if (n.type === 'binary_expression' && n.childForFieldName('operator')?.text === '+') { const l = constOf(n.childForFieldName('left'), gf, depth + 1), r = constOf(n.childForFieldName('right'), gf, depth + 1); return l != null && r != null ? l + r : null; }
      if (n.type === 'parenthesized_expression') return constOf(n.namedChildren[0], gf, depth + 1);
      if (n.type === 'identifier') { const l = localValue(fnOf(n), n.text, n), v = l ? { node: l, file: gf } : pkgs.get(gf.pkgDir)?.values.get(n.text); return v ? constOf(v.node, v.file, depth + 1) : null; }
      const op = n.type === 'selector_expression' ? n.childForFieldName('operand')! : null;
      const v = op?.type === 'identifier' && gf.imports.has(op.text) ? pkgOfImport(gf.imports.get(op.text)!)?.values.get(n.childForFieldName('field')!.text) : null;
      return v ? constOf(v.node, v.file, depth + 1) : null;
    }
    const goPath = (n: Node | null | undefined, gf: GoFile) => (n?.type === 'int_literal' ? null : constOf(n, gf));

    // ---- connections
    for (const p of pkgs.values())
      for (const gf of p.files)
        for (const call of descend(gf.root, 'call_expression')) {
          const f = call.childForFieldName('function')!.text;
          const a = argsOf(call);
          const cite = ctx.cite(gf.file, call);
          if (/^(sql|sqlx)\.(Open|Connect|MustConnect)$/.test(f) && a.length >= 2) stores.connect(engineOf(goStr(a[0], gf)) ?? sqlEngine, cite, { url: goStr(a[1], gf) });
          else if (/^gorm\.Open$/.test(f) && a[0]?.type === 'call_expression') stores.connect(engineOf(a[0].childForFieldName('function')!.text) ?? sqlEngine, cite, { url: goStr(argsOf(a[0])[0], gf) });
          else if (/^(pgx|pgxpool)\.(Connect|New|ParseConfig)$/.test(f)) stores.connect('PostgreSQL', cite, { url: goStr(a.at(-1), gf) });
          else if (/\.ApplyURI$/.test(f) && /mongo/.test(gomod)) stores.connect('MongoDB', cite, { url: goStr(a[0], gf) });
          else if (/^redis\.(NewClient|NewClusterClient|NewFailoverClient)$/.test(f) && a[0]) {
            const lit = a[0].type === 'unary_expression' ? a[0].childForFieldName('operand') : a[0];
            const kv = (k: string) => lit ? descend(lit, 'keyed_element').find((e) => e.namedChildren[0]?.text === k)?.namedChildren[1] ?? null : null;
            const val = (x: Node | null) => (x?.type === 'literal_element' ? x.namedChildren[0] : x);
            stores.connect('Redis', cite, { host: kv('Addr') ? goStr(val(kv('Addr')), gf) : null, password: kv('Password') && goStr(val(kv('Password')), gf) !== '' ? goStr(val(kv('Password')), gf) : null, tls: kv('TLSConfig') ? true : null });
          }
        }

    // ---- who may open a socket or call a gRPC method
    type GoFn = { node: Node; file: GoFile };
    const mwName = (n: Node) => n.text.replace(/\(.*$/s, '').slice(0, 60);
    /** A middleware as written, for reading what it does. `prefix`: app.Use("/ws", mw) runs below that path only. */
    interface Mw { name: string; node: Node; file: GoFile; prefix?: string }
    const strip = (n: Node): Node => ((n.type === 'parenthesized_expression' || (n.type === 'unary_expression' && n.text.startsWith('&')) || n.type === 'literal_element' || n.type === 'expression_list') && n.namedChildren.length === 1 ? strip(n.namedChildren[0]) : n);
    const opOf = (n: Node) => (n.type === 'binary_expression' ? n.childForFieldName('operator')?.text ?? '' : '');
    const paramNames = (fn: Node) => (fn.childForFieldName('parameters')?.namedChildren ?? []).flatMap((p) => p.namedChildren.filter((x) => x.type === 'identifier').map((x) => x.text));
    const recvOf = (fn: Node | null) => (fn?.type === 'method_declaration' ? baseType(fn.childForFieldName('receiver')?.namedChildren[0]?.childForFieldName('type')?.text ?? '') : null);
    const WHO_KEY = `"\\w*(?:user|uid|account|auth|login|email|logged)\\w*"`;
    const sessionUser = (n: Node): 'session' | null => ((n.type === 'index_expression' || n.type === 'call_expression') && new RegExp(`^[\\w.()]*sess\\w*(?:\\(\\w+\\))?(?:\\.Values\\[${WHO_KEY}\\]|\\.Get\\(${WHO_KEY}\\))$|^sessions\\.Default\\(\\w+\\)\\.Get\\(${WHO_KEY}\\)$`, 'i').test(n.text) ? 'session' : null);
    const flow: FlowLang<GoFn> = {
      body: (h) => h.node.childForFieldName('body'),
      nested: /^func_literal$/,
      loop: /^for_statement$/,
      call: 'call_expression',
      throws: false,
      // gin runs the next handler unless the context is aborted, whatever the middleware returned.
      hard: (style) => (style === 'connect' ? /\.Abort\w*\(|\bpanic\(/ : /\bpanic\(|\b(?:conn|ws|c|sock\w*|socket|client)\.Close(?:Now)?\(/),
      assigns: (n) => {
        if (!/^(short_var_declaration|assignment_statement)$/.test(n.type)) return null;
        const l = n.childForFieldName('left'), r = n.childForFieldName('right');
        return l && r ? { names: l.namedChildren.map((x) => x.text), value: r } : null;
      },
      // if _, err := parse(raw); err != nil { ... }: that err is gone after the if.
      scope: (n) => { if (n.type !== 'short_var_declaration') return null; for (let p = n.parent; p; p = p.parent) if (/^(block|if_statement|for_statement|\w*switch_statement|\w*_case|func_literal)$/.test(p.type)) return p; return null; },
      only: (name, value) => (/^err/i.test(name) || !/\bjwt\.Parse\w*\(|\.Parse(WithClaims|Unverified)?\(/.test(value.text) ? null : new RegExp(`^${name}\\.Valid$`)),
      // tok, _ := jwt.Parse(raw, key): the token comes back whatever its signature says.
      dropped: (c) => {
        const d = c.parent?.type === 'expression_list' ? c.parent.parent : null, to = d?.childForFieldName('left')?.namedChildren.at(-1)?.text;
        if (!/\.Parse(WithClaims)?$/.test(c.childForFieldName('function')!.text)) return false;
        if (!d) return c.parent?.type === 'expression_statement';
        return to === '_' && !new RegExp(`\\b${d.childForFieldName('left')!.namedChildren[0].text}\\.Valid\\b`).test(fnOf(c)?.text ?? '');
      },
      args: (c) => argsOf(c),
      callee: (c, h) => resolveCallee(c, h.file, h.node, recvOf(h.node)),
      bind: (c, to) => { const ps = paramNames(to.node); return argsOf(c).map((a, i): [string, Node] => [ps[i] ?? '', a]).filter(([p]) => p); },
      split: (cond) => {
        const c = strip(cond), op = opOf(c);
        if (op !== '&&' && op !== '||') return { op: null, parts: [c] };
        const flat = (n: Node): Node[] => { const x = strip(n); return opOf(x) === op ? [...flat(x.childForFieldName('left')!), ...flat(x.childForFieldName('right')!)] : [x]; };
        return { op: op === '&&' ? 'and' : 'or', parts: flat(c) };
      },
      negative: function neg(n0: Node): boolean {
        const n = strip(n0), op = opOf(n);
        if (n.type === 'unary_expression' && n.text.startsWith('!')) return !neg(n.childForFieldName('operand')!);
        if (op === '&&' || op === '||') return neg(n.childForFieldName('left')!) && neg(n.childForFieldName('right')!);
        if (op !== '==' && op !== '!=') return false;
        const l = n.childForFieldName('left')!.text, r = n.childForFieldName('right')!.text;
        if (r === 'nil') return /err(or)?$/i.test(l) || /^err/i.test(l) ? op === '!=' : op === '==';
        if (/^(false|0|""|http\.StatusUnauthorized|http\.StatusForbidden|40[13])$/.test(r)) return op === '==';
        return op === '!=' && r !== 'true' ? true : op === '!=';
      },
      reads: (n) => {
        if (/^(os\.(Getenv|LookupEnv)|viper\.|config\.|cfg\.)/.test(n.text)) return false;
        if (n.type === 'call_expression' && /\.BasicAuth$/.test(n.childForFieldName('function')!.text)) return true;
        if (!/string_literal$/.test(n.type)) return undefined;
        const at = n.parent?.type === 'argument_list' ? n.parent.parent?.childForFieldName('function')?.text ?? '' : '';
        return CRED.test(n.text) && (n.parent?.type === 'index_expression' || /\.(Get|GetHeader|GetReqHeaders|Query|QueryParam|DefaultQuery|Cookies?|FormValue|Params?|PathValue|Values|Peek)$/.test(at));
      },
      identity: (n, h) => {
        // s := sessions.Default(c); s.Get("user_id")
        const x = /^(\w+)(?:\.Values\[|\.Get\()"(\w+)"[\])]$/.exec(n.text), v = x && /user|uid|account|auth|login|email|logged/i.test(x[2]) ? localValue(h.node, x[1], n) : null;
        return v && /\bsessions?\.|[sS]tore\.Get\(/.test(v.text) ? 'session' : sessionUser(n);
      },
      equal: (n) => (/^[!=]=$/.test(opOf(n)) ? [n.childForFieldName('left')!, n.childForFieldName('right')!] : null),
      constant: (n) => /literal$|^(nil|true|false)$/.test(n.type) || /^(nil|true|false|http\.Status\w+)$/.test(n.text),
      literal: (n, h) => constOf(n, h.file),
      catches: () => null,
      shortCircuit: () => false,
      through: (style, h) => {
        if (style !== 'mw' && style !== 'connect') return /\.Upgrade\(|\.Accept\(|UpgradeHTTP\(|\.ServeHTTP\(/;
        const names = new Set(['next', 'handler']);
        for (let p: Node | null = h.node; p; p = p.parent) if (/^(func_literal|function_declaration|method_declaration)$/.test(p.type)) for (const x of p.childForFieldName('parameters')?.namedChildren ?? []) if (/Handler|func\(/.test(x.childForFieldName('type')?.text ?? '')) x.namedChildren.filter((y) => y.type === 'identifier').forEach((y) => names.add(y.text));
        return new RegExp(`\\.ServeHTTP\\(|\\.Next\\(\\)|\\b(?:${[...names].join('|')})\\(`);
      },
    };
    const check = (h: GoFn, style: Style, full?: string) => judge(flow, h, style, { full });
    /** The function a middleware or handler factory returns: the literal that takes the request, not a key callback inside it. */
    const innermost = (fn: Node): Node => descend(fn.childForFieldName('body') ?? fn, 'func_literal').filter((x) => /http\.Request|\.Context\b|\.Ctx\b|UnaryServerInfo|StreamServerInfo/.test(x.childForFieldName('parameters')?.text ?? '')).at(-1) ?? fn;
    /** The local function behind a middleware expression, or null when it comes from outside the module. */
    function mwFn(n: Node, gf: GoFile): GoFn | null {
      if (n.type === 'func_literal') return { node: n, file: gf };
      const r = n.type === 'call_expression' ? resolveCallee(n, gf, fnOf(n), recvOf(fnOf(n))) : n.type === 'identifier' || n.type === 'selector_expression' ? resolveHandler(n, gf) : null;
      return r ? { node: innermost(r.node), file: r.file } : null;
    }
    /** func(ctx) (context.Context, error), or func(key, c) (bool, error): lets the caller on by returning no error. */
    const passes: FlowLang<GoFn> = { ...flow, through: () => /\breturn\s+(?!false\b|nil\b)[^\n]*,\s*nil\s*(?:$|\})|\breturn\s+true\b/m };
    function mwProof(x: Mw, full: string, own: GoFn | null = null): Proof {
      const h = mwFn(x.node, x.file);
      if (h) return { v: check(h, fw === 'gin' ? 'connect' : 'mw', full), name: x.name };
      if (x.node.type === 'call_expression' && namedGuard(x.name, x.node.text).by) {
        // A library that asks a function of this repository who the caller is: grpc_auth.UnaryServerInterceptor(verify), middleware.KeyAuth(valid).
        const grpc = /\.(Unary|Stream)ServerInterceptor$/.test(x.name);
        for (const a of argsOf(x.node)) {
          const f = own ?? resolveHandler(a, x.file), gives = f?.node.childForFieldName('result')?.text ?? '';
          if (!f && grpc && !/string_literal$/.test(a.type) && !(a.type === 'selector_expression' && x.file.imports.has(a.childForFieldName('operand')!.text))) return { v: { ...NO_VERDICT, maybe: `the function it is given, ${a.text.replace(/\s+/g, ' ').slice(0, 40)}, could not be followed` }, name: x.name };
          if (!f || !(grpc ? /context\.Context/ : /\bbool\b/).test(gives)) continue;
          const v = judge(passes, f, 'fn', { full, given: paramNames(f.node) });
          return { v: v.by || v.maybe ? v : !grpc && v.proves ? { ...v, by: v.proves } : { ...v, ...(grpc || !/[!=]=/.test(f.node.text) ? { why: `the function it is given${v.why ? `: ${v.why}` : ' accepts everyone'}` } : { maybe: 'the function it is given compares the credential in a way that could not be followed' }) }, name: x.name };
        }
      }
      const v = x.node.type === 'identifier' ? localValue(fnOf(x.node), x.node.text, x.node) : null;
      return v && v.type !== 'identifier' && /call_expression|selector_expression|func_literal/.test(v.type) ? mwProof({ ...x, node: v, name: mwName(v) }, full) : { v: namedGuard(x.name, x.node.text), name: x.name };
    }
    const importedAs = (gf: GoFile, re: RegExp) => [...gf.imports].filter(([, ip]) => re.test(ip)).map(([a]) => a);
    /** http.Handle("/ws", &Handler{}) or NewHandler(hub): the ServeHTTP method of the value's type. */
    function serveHttp(n: Node, gf: GoFile): GoFn | null {
      if (!/^(identifier|selector_expression|composite_literal|call_expression)$/.test(n.type)) return null;
      const t = n.type === 'identifier' || n.type === 'selector_expression' ? typeOfExpr(n, gf, fnOf(n), recvOf(fnOf(n))) : typeOfValue(n, gf, fnOf(n), recvOf(fnOf(n)), 0);
      return (t && allMethods('ServeHTTP').find((x) => x.recv === t)) || null;
    }
    /** What a handler expression is made of: middleware wrapped around it, and golang.org/x/net/websocket or fiber handlers. */
    function peel(n0: Node, gf: GoFile, depth = 0): { wraps: Mw[]; inner: GoFn | null; before: GoFn | null; socket: boolean } {
      const none = { wraps: [], inner: null, before: null, socket: false };
      const n = strip(n0);
      if (depth > 6) return none;
      const own = serveHttp(n, gf);
      if (own && upgrades(own)) return { ...none, inner: own };
      if (n.type === 'identifier') {
        const pkg = pkgs.get(gf.pkgDir)!, v = pkg.funcs.has(n.text) ? null : localValue(fnOf(n), n.text, n) ?? pkg.values.get(n.text)?.node ?? null;
        return v && v.type !== 'identifier' ? peel(v, gf, depth + 1) : none;
      }
      const lib = importedAs(gf, /^golang\.org\/x\/net\/websocket$/), fib = importedAs(gf, /gofiber\/(contrib\/|websocket)/);
      if (n.type === 'composite_literal' && lib.some((a) => n.childForFieldName('type')?.text === `${a}.Server`)) {
        const h = keyed(n, 'Handler'), b = keyed(n, 'Handshake');
        return { wraps: [], inner: h ? resolveHandler(h, gf) ?? peel(h, gf, depth + 1).inner : null, before: b ? resolveHandler(b, gf) : null, socket: true };
      }
      if (n.type !== 'call_expression') return none;
      const f = n.childForFieldName('function')!.text, a = argsOf(n);
      if (lib.some((x) => f === `${x}.Handler`) || fib.some((x) => f === `${x}.New`)) return { wraps: [], inner: a[0] ? resolveHandler(a[0], gf) : null, before: null, socket: true };
      if (/HandlerFunc$/.test(f)) return a[0] ? peel(a[0], gf, depth + 1) : none;
      const arg = a.find((x) => isHandlerArg(strip(x)) || strip(x).type === 'composite_literal' || strip(x).type === 'call_expression');
      if (!arg) return none;
      const r = peel(arg, gf, depth + 1);
      return { ...r, wraps: [{ name: mwName(n), node: n, file: gf }, ...r.wraps] };
    }
    /** ListenAndServe(addr, auth(mux)): middleware around the one router of the service. */
    const serverWraps: Mw[] = [];
    /** The router that server hands requests to: the call that made it, 'default' for http.DefaultServeMux, null when it could not be followed. */
    let served1: number | 'default' | null = null;
    {
      const all = [...pkgs.values()].flatMap((p) => p.files), text = all.map((g) => g.root.text).join('\n');
      const makes = /\.New\w*$|\.Default$/;
      const roots = all.flatMap((gf): { n: Node | null; gf: GoFile }[] => [...descend(gf.root, 'call_expression').filter((c) => /\.ListenAndServe(TLS)?$|^http\.Serve(TLS)?$/.test(c.childForFieldName('function')!.text) && argsOf(c).length > 1).map((c) => ({ n: argsOf(c)[/\.ServeTLS$/.test(c.childForFieldName('function')!.text) ? 1 : argsOf(c).length - 1], gf })), ...descend(gf.root, 'composite_literal').filter((c) => /(^|\.)http\.Server$/.test(c.childForFieldName('type')?.text ?? '')).map((c) => ({ n: keyed(c, 'Handler'), gf })),
        // var srv http.Server: its handler, if any, is set somewhere else.
        ...[...gf.root.text.matchAll(/\bvar\s+\w+\s+\*?http\.Server\b|\bnew\(http\.Server\)/g)].map(() => ({ n: null, gf }))]);
      const routersMade = (text.match(/\b(gin\.(New|Default)|echo\.New|chi\.New\w+|mux\.NewRouter|http\.NewServeMux|httprouter\.New)\(/g) ?? []).length;
      if (roots.length === 1 && routersMade <= 1)
        for (let n: Node | null = roots[0].n && strip(roots[0].n), i = 0; n && i < 6; i++) {
          if (/^(nil|http\.DefaultServeMux)$/.test(n.text)) { served1 = 'default'; break; }
          if (n.type === 'identifier') { const v = localValue(fnOf(n), n.text, n); if (v?.type === 'call_expression' && makes.test(v.childForFieldName('function')!.text)) served1 = v.id; n = v && v.type === 'call_expression' && served1 == null ? v : null; continue; }
          if (n.type !== 'call_expression') break;
          const arg: Node | undefined = argsOf(n).find((x) => /identifier|call_expression|unary_expression/.test(x.type));
          if (!/HandlerFunc$/.test(n.childForFieldName('function')!.text)) serverWraps.push({ name: mwName(n), node: n, file: roots[0].gf });
          n = arg ? strip(arg) : null;
        }
    }

    // ---- routes
    /** made: the call that made the router, or 'default' for the one http.HandleFunc uses. */
    interface RouterEnv { prefix: string; mws: Mw[]; made?: number | 'default' }
    let expected = 0;
    const seen = new Set<string>();
    const handlerWalked = new Set<string>();
    const routerish = /^(r|e|g|app|api|v\d|router|mux|group|grp|rg|sub|subrouter|admin|auth|public|private|protected|secured|engine|server|srv|routes|\w+(Router|Group|Routes|Mux|API|Api|Grp))$/;
    /** The file a node was parsed from: routerOf() follows variables without one at hand. */
    const fileOf = (n: Node): GoFile => { let r = n; while (r.parent) r = r.parent; return [...pkgs.values()].flatMap((p) => p.files).find((g) => g.root.id === r.id)!; };
    const mwOf = (x: Node, at: Node): Mw => ({ name: mwName(x), node: x, file: fileOf(at) });
    const isHandlerArg = (n: Node) => n.type === 'func_literal' || n.type === 'identifier' || n.type === 'selector_expression' || (n.type === 'call_expression' && /HandlerFunc|Handler$/.test(n.childForFieldName('function')!.text));

    /** Walks a function's statements in order, tracking router variables, groups and middleware. */
    function walkRoutes(fn: Node, gf: GoFile, env: Map<string, RouterEnv>, depth: number) {
      if (depth > 6) return;
      const body = fn.childForFieldName('body');
      if (!body) return;
      // calls of this function only: nested func literals (Route / Group callbacks, inline handlers) are walked on their own
      const calls = descend(body, 'call_expression').filter((c) => fnOf(c)?.startIndex === fn.startIndex);
      for (const call of calls) {
        const f = call.childForFieldName('function')!;
        if (f.type !== 'selector_expression') {
          // RegisterRoutes(r) -> walk with the router bound to the parameter
          if (f.type === 'identifier') bindCall(call, gf, env, depth, pkgs.get(gf.pkgDir)!.funcs.get(f.text));
          continue;
        }
        const op = f.childForFieldName('operand')!;
        const meth = f.childForFieldName('field')!.text;
        const a = argsOf(call);
        // pkg.RegisterRoutes(r)
        if (op.type === 'identifier' && gf.imports.has(op.text)) {
          const p = pkgOfImport(gf.imports.get(op.text)!);
          if (p?.funcs.has(meth)) bindCall(call, gf, env, depth, p.funcs.get(meth));
          if (gf.imports.get(op.text) === 'net/http' && /^(HandleFunc|Handle)$/.test(meth)) route(call, gf, { prefix: '', mws: [], made: 'default' }, null, a);
          continue;
        }
        // receiver.method(r) on a handler struct: h.Register(r)
        if (!routerish.test(op.text) && a.some((x) => x.type === 'identifier' && routerOf(x, env))) {
          const target = resolveCallee(call, gf, fn, null);
          if (target) bindCall(call, gf, env, depth, target);
        }
        const base = routerOf(op, env);
        if (!base) continue;
        if (meth === 'Use' || meth === 'Pre') {
          // fiber: app.Use("/ws", mw) covers that path and what is below it.
          const under = goLit(a[0]);
          base.mws.push(...a.filter((x) => goLit(x) == null).map((x) => ({ name: mwName(x), node: x, file: gf, ...(under != null ? { prefix: normPath(routePath(joinPath(base.prefix, under))) } : {}) })));
          continue;
        }
        if (/^(Group|Route|Mount)$/.test(meth) && fw !== 'gorilla/mux') {
          const p = goPath(a[0], gf);
          const inner = a.find((x) => x.type === 'func_literal');
          if (inner && (meth === 'Route' || meth === 'Group')) {
            const param = inner.childForFieldName('parameters')?.namedChildren[0]?.childForFieldName('name')?.text;
            if (param) {
              const sub = new Map(env);
              sub.set(param, { ...base, prefix: joinPath(base.prefix, p ?? ''), mws: [...base.mws] });
              walkRoutes(inner, gf, sub, depth + 1);
            }
          }
          continue;
        }
        if (meth === 'HandleFunc' || meth === 'Handle' || meth === 'Methods') {
          if (meth === 'Methods') continue;
          route(call, gf, base, null, a);
          continue;
        }
        const verb = VERB_NAMES[meth.toLowerCase()];
        if (verb || (meth === 'Handle' && fw === 'gin') || meth === 'Add') {
          const method = verb ?? (goLit(a[0]) ?? 'ANY').toUpperCase();
          route(call, gf, base, method, verb ? a : a.slice(1));
        }
      }
      // group / subrouter assignments are handled by routerOf on the fly
    }
    function bindCall(call: Node, gf: GoFile, env: Map<string, RouterEnv>, depth: number, target?: { node: Node; file: GoFile }) {
      if (!target) return;
      const a = argsOf(call);
      const params = (target.node.childForFieldName('parameters')?.namedChildren ?? []).flatMap((p) => p.namedChildren.filter((x) => x.type === 'identifier').map((x) => x.text));
      const sub = new Map<string, RouterEnv>();
      a.forEach((x, i) => {
        const r = routerOf(x, env);
        if (r && params[i]) sub.set(params[i], { ...r, mws: [...r.mws] });
      });
      if (sub.size) {
        boundFns.add(`${target.file.file}:${target.node.startIndex}`);
        walkRoutes(target.node, target.file, sub, depth + 1);
      }
    }
    /** The router environment an expression denotes: a tracked variable, a Group(...) / With(...) / PathPrefix().Subrouter() call, or a new router. */
    function routerOf(n: Node, env: Map<string, RouterEnv>): RouterEnv | null {
      if (n.type === 'identifier') {
        if (env.has(n.text)) return env.get(n.text)!;
        const fnNode = fnOf(n);
        const v = fnNode ? localValue(fnNode, n.text, n) : null;
        if (v && v !== n) {
          const r = routerOf(v, env);
          if (r) {
            env.set(n.text, r);
            return r;
          }
        }
        return null;
      }
      if (n.type === 'unary_expression') return routerOf(n.childForFieldName('operand')!, env);
      if (n.type !== 'call_expression') return null;
      const f = n.childForFieldName('function')!;
      const ft = f.text;
      if (/^(gin\.(New|Default)|echo\.New|chi\.NewRouter|chi\.NewMux|mux\.NewRouter|fiber\.New|http\.NewServeMux|httprouter\.New)$/.test(ft)) return { prefix: '', mws: [], made: n.id };
      if (f.type !== 'selector_expression') return null;
      const meth = f.childForFieldName('field')!.text;
      const base = routerOf(f.childForFieldName('operand')!, env);
      if (!base) return null;
      const a = argsOf(n);
      if (meth === 'Group' && goPath(a[0], fileOf(n)) != null) return { ...base, prefix: joinPath(base.prefix, goPath(a[0], fileOf(n))!), mws: [...base.mws, ...a.slice(1).map((x) => mwOf(x, n))] };
      if (meth === 'Group' && fw === 'chi') return { ...base, mws: [...base.mws] };
      if (meth === 'With') return { ...base, mws: [...base.mws, ...a.map((x) => mwOf(x, n))] };
      if (meth === 'Subrouter') return base;
      if (meth === 'PathPrefix') return { ...base, prefix: joinPath(base.prefix, goPath(a[0], fileOf(n)) ?? ''), mws: [...base.mws] };
      if (meth === 'Methods' || meth === 'Name' || meth === 'Schemes') return null;
      return null;
    }
    function route(call: Node, gf: GoFile, env: RouterEnv, method: string | null, a: Node[]) {
      let raw = goPath(a[0], gf);
      if (raw == null) {
        // A path only known at run time is still a way in: counted, so the coverage shows it is missing.
        if (a.length > 1 && a.slice(1).some((x) => resolveHandler(x, gf))) expected++;
        return;
      }
      // Go 1.22: mux.HandleFunc("GET /users/{id}", h)
      const pat = /^([A-Z]+)\s+(\/.*)$/.exec(raw);
      if (pat) {
        method = pat[1];
        raw = pat[2];
      }
      if (!raw.startsWith('/') && raw !== '*') return;
      if (!method) {
        // gorilla: r.HandleFunc("/p", h).Methods("GET", "POST")
        const outer = call.parent?.type === 'selector_expression' && call.parent.childForFieldName('field')?.text === 'Methods' ? call.parent.parent : null;
        const ms = outer ? argsOf(outer).map(goLit).filter((x): x is string => !!x) : [];
        for (const m of ms.length ? ms : ['ANY']) addRoute(call, gf, env, m.toUpperCase(), raw, a.slice(1));
        return;
      }
      addRoute(call, gf, env, method, raw, a.slice(1));
    }
    /** go.mod also lists what other modules need; only code that imports a WebSocket library can upgrade. */
    const wsImported = [...pkgs.values()].some((p) => p.files.some((gf) => [...gf.imports.values()].some((ip) => WS_LIBS.test(ip))));
    function addRoute(call: Node, gf: GoFile, env: RouterEnv, method: string, raw: string, rest: Node[]) {
      expected++;
      const full = normPath(routePath(joinPath(env.prefix, raw)));
      // gin / chi / fiber: middleware..., handler last; echo: handler first, middleware after
      const handlerArg = fw === 'echo' ? rest[0] : rest.filter(isHandlerArg).at(-1) ?? rest.at(-1);
      const mws = [...env.mws.filter((x) => !x.prefix || full === x.prefix || full.startsWith(`${x.prefix.replace(/\/$/, '')}/`)), ...rest.filter((x) => x !== handlerArg).map((x): Mw => ({ name: mwName(x), node: x, file: gf }))];
      const cite = ctx.cite(gf.file, call);
      const parts = wsImported && handlerArg ? peel(handlerArg, gf) : null;
      const h = parts?.inner ?? (handlerArg ? resolveHandler(handlerArg, gf) : null);
      const socket = /^(ANY|GET)$/.test(method) && wsImported && (parts!.socket || (!!h && upgrades(h)));
      if (socket) method = 'WS';
      const key = `${svc}|${method}|${full}`;
      if (seen.has(key)) return;
      seen.add(key);
      const fields = new Map<string, any>();
      const signals = newSignals();
      const steps: Step[] = [];
      if (h) walk(h.node, h.file, key, steps, fields, signals, new Set(), 0);
      // websocket.Handler(echo).ServeHTTP(w, r) inside the handler: echo is where the messages go.
      if (socket && h && !parts!.socket) for (const x of served(h)) if (x.inner) walk(x.inner.node, x.inner.file, key, steps, fields, signals, new Set(), 0);
      for (const p of [...full.matchAll(/\{(\w+)\}/g)].map((x) => x[1])) if (!fields.has(`path.${p}`)) fields.set(`path.${p}`, { name: p, location: 'path', required: true });
      const ep: any = {
        key, service: svc, protocol: socket ? 'WebSocket' : 'REST', method, path: full,
        handler: { file: ctx.rel(h?.file.file ?? gf.file), symbol: handlerArg?.type === 'func_literal' ? 'func literal' : handlerArg?.text.slice(0, 80) ?? null, ...(h ? { line_start: h.node.startPosition.row + 1, line_end: h.node.endPosition.row + 1 } : {}) },
        citations: [cite], request_schema: [...fields.values()],
      };
      Object.assign(ep, socket
        ? socketAuth(cite, [...[...(served1 == null || env.made == null || served1 === env.made ? serverWraps : []), ...mws, ...parts!.wraps].map((x) => mwProof(x, full)), ...(parts!.before ? [{ v: check(parts!.before, 'fn', full), name: 'Handshake' }] : []), ...(h ? [{ v: check(h, 'fn', full) }] : [])], 'No check found before the connection is upgraded')
        : authOf(cite, { route: mws.map((x) => x.name).filter((x) => AUTH_NAME.test(x)), global: [], signals }));
      ep.input_validation = validationOf(cite, signals.validators, ep.request_schema, socket);
      ep.execution_steps = emitSteps(svc, key, steps, stores, out.outbound_calls);
      out.endpoints.push(ep);
    }
    /** golang.org/x/net/websocket handlers a function serves itself. */
    const served = (h: GoFn) => descend(h.node, 'call_expression').filter((c) => /\.ServeHTTP$/.test(c.childForFieldName('function')!.text)).map((c) => peel(c.childForFieldName('function')!.childForFieldName('operand')!, h.file)).filter((x) => x.socket);
    /** The handler, or a function it hands the request to, turns the connection into a WebSocket. */
    function upgrades(h: { node: Node; file: GoFile }, depth = 0): boolean {
      const body = h.node.childForFieldName('body');
      if (!body) return false;
      const calls = (lib: RegExp, fn: string) => importedAs(h.file, lib).some((a) => new RegExp(`\\b${a}\\.${fn}\\(`).test(body.text));
      if (calls(/(nhooyr\.io|coder)\/websocket$/, 'Accept') || calls(/gobwas\/ws$/, 'UpgradeHTTP') || served(h).length) return true;
      const recv = h.node.type === 'method_declaration' ? baseType(h.node.childForFieldName('receiver')?.namedChildren[0]?.childForFieldName('type')?.text ?? '') : null;
      const params = h.node.childForFieldName('parameters')?.text ?? '';
      // upgrader.Upgrade(w, r, header): billing.Upgrade(plan) and the service's own methods are something else.
      const upgrade = (c: Node) => {
        const f = c.childForFieldName('function')!;
        if (f.type !== 'selector_expression' || f.childForFieldName('field')!.text !== 'Upgrade') return false;
        const a = argsOf(c);
        // gobwas: ws.HTTPUpgrader{}.Upgrade(r, w) takes them the other way round.
        if (a.length === 2 && importedAs(h.file, /gobwas\/ws$/).length) return new RegExp(`\\b${a[0].text.replace(/\W/g, '')}\\s+\\*http\\.Request\\b`).test(params) && !resolveCallee(c, h.file, h.node, recv);
        return a.length >= 3 && (/(^|\.)Request(\(\))?$/.test(a[1].text) || new RegExp(`\\b${a[1].text.replace(/\W/g, '')}\\s+\\*http\\.Request\\b`).test(params)) && !resolveCallee(c, h.file, h.node, recv);
      };
      if (descend(body, 'call_expression').some(upgrade)) return true;
      return depth < 2 && descend(body, 'call_expression').some((c) => {
        const t = resolveCallee(c, h.file, h.node, recv);
        return !!t && /http\.ResponseWriter|gin\.Context|echo\.Context/.test(t.node.childForFieldName('parameters')?.text ?? '') && upgrades(t, depth + 1);
      });
    }
    function resolveHandler(n: Node, gf: GoFile): { node: Node; file: GoFile } | null {
      const pkg = pkgs.get(gf.pkgDir)!;
      if (n.type === 'func_literal') return { node: n, file: gf };
      if (n.type === 'identifier') {
        if (pkg.funcs.has(n.text)) return pkg.funcs.get(n.text)!;
        const v = localValue(fnOf(n), n.text, n);
        return v && v.type === 'func_literal' ? { node: v, file: gf } : null;
      }
      if (n.type === 'call_expression') {
        const f = n.childForFieldName('function')!.text;
        if (/HandlerFunc$/.test(f)) return resolveHandler(argsOf(n)[0], gf);
        // a middleware wrapping the handler: auth(h.Get) -> the innermost handler-looking argument
        const inner = argsOf(n).find(isHandlerArg);
        if (inner) return resolveHandler(inner, gf);
        // handler factory: h.GetUser() returns a func literal
        const r = resolveCallee(n, gf, fnOf(n), null);
        const lit = r ? descend(r.node, 'return_statement').map((x) => x.namedChildren[0]?.namedChildren[0] ?? x.namedChildren[0]).find((x) => x?.type === 'func_literal') : null;
        return lit && r ? { node: lit, file: r.file } : null;
      }
      if (n.type === 'selector_expression') {
        const op = n.childForFieldName('operand')!;
        const field = n.childForFieldName('field')!.text;
        if (op.type === 'identifier' && gf.imports.has(op.text)) {
          const p = pkgOfImport(gf.imports.get(op.text)!);
          return p?.funcs.get(field) ?? null;
        }
        const t = typeOfExpr(op, gf, fnOf(n), null);
        const cands = allMethods(field).filter((x) => !t || x.recv === t);
        const pick = cands.length === 1 ? cands[0] : allMethods(field).length === 1 ? allMethods(field)[0] : null;
        return pick ? { node: pick.node, file: pick.file } : null;
      }
      return null;
    }
    /** The (base) type name of an expression: receiver, typed parameter or var, struct field, constructor result. */
    function typeOfExpr(e: Node, gf: GoFile, fn: Node | null, recvType: string | null, depth = 0): string | null {
      if (depth > 4 || !fn) return null;
      if (e.type === 'identifier') {
        const recv = fn.type === 'method_declaration' ? fn.childForFieldName('receiver')?.namedChildren[0] : null;
        if (recv?.childForFieldName('name')?.text === e.text) return baseType(recv.childForFieldName('type')!.text);
        for (const p of fn.childForFieldName('parameters')?.namedChildren ?? []) if (p.namedChildren.some((x) => x.type === 'identifier' && x.text === e.text)) return baseType(p.childForFieldName('type')?.text ?? '');
        const v = localValue(fn, e.text, e);
        if (v) return typeOfValue(v, gf, fn, recvType, depth + 1);
        const pv = pkgs.get(gf.pkgDir)?.values.get(e.text);
        return pv ? typeOfValue(pv.node, pv.file, null, null, depth + 1) : null;
      }
      if (e.type === 'selector_expression') {
        const ot = typeOfExpr(e.childForFieldName('operand')!, gf, fn, recvType, depth + 1);
        const st = ot ? findStruct(ot, pkgs.get(gf.pkgDir)!) : null;
        const ft = st?.fields.get(e.childForFieldName('field')!.text);
        return ft ? baseType(ft) : null;
      }
      return null;
    }
    function typeOfValue(v: Node, gf: GoFile, fn: Node | null, recvType: string | null, depth: number): string | null {
      if (v.type === 'unary_expression') return typeOfValue(v.childForFieldName('operand')!, gf, fn, recvType, depth);
      if (v.type === 'composite_literal') return baseType(v.childForFieldName('type')?.text ?? '');
      if (/_type$|^type_identifier$/.test(v.type)) return baseType(v.text);
      if (v.type === 'call_expression') {
        const r = resolveCallee(v, gf, fn, recvType);
        const res = r?.node.childForFieldName('result')?.text;
        if (res) return baseType(res.replace(/^\(|,.*$/g, ''));
        if (/^new$/.test(v.childForFieldName('function')!.text)) return baseType(argsOf(v)[0]?.text ?? '');
      }
      if (v.type === 'identifier' || v.type === 'selector_expression') return typeOfExpr(v, gf, fn, recvType, depth + 1);
      return null;
    }
    /** The function a call goes to: package function, imported function, or a method chosen by receiver type (interfaces resolve to their one implementation). */
    function resolveCallee(call: Node, gf: GoFile, fn: Node | null, recvType: string | null): { node: Node; file: GoFile } | null {
      const f = call.childForFieldName('function')!;
      const pkg = pkgs.get(gf.pkgDir)!;
      if (f.type === 'identifier') return pkg.funcs.get(f.text) ?? null;
      if (f.type !== 'selector_expression') return null;
      const op = f.childForFieldName('operand')!;
      const name = f.childForFieldName('field')!.text;
      if (op.type === 'identifier' && gf.imports.has(op.text)) {
        const p = pkgOfImport(gf.imports.get(op.text)!);
        return p?.funcs.get(name) ?? null;
      }
      const cands = allMethods(name);
      if (!cands.length) return null;
      const t = typeOfExpr(op, gf, fn, recvType);
      if (t) {
        const exact = cands.filter((c) => c.recv === t);
        if (exact.length === 1) return exact[0];
        if (isIface(t)) {
          const impl = cands.filter((c) => !isIface(c.recv));
          if (impl.length === 1) return impl[0];
          const named = impl.filter((c) => c.recv.toLowerCase().includes(t.replace(/^I(?=[A-Z])/, '').replace(/(er|Interface|Service|Repository|Repo|Store)$/, '').toLowerCase()));
          if (named.length === 1) return named[0];
        }
        return null;
      }
      return cands.length === 1 ? cands[0] : null;
    }

    const boundFns = new Set<string>();
    // First pass marks functions that receive routers from callers; roots are walked with no bound routers.
    for (const p of pkgs.values()) for (const [, fnx] of p.funcs) walkRoutes(fnx.node, fnx.file, new Map(), 0);
    for (const p of pkgs.values()) for (const ms of p.methods.values()) for (const m of ms) if (!boundFns.has(`${m.file.file}:${m.node.startIndex}`)) walkRoutes(m.node, m.file, new Map(), 0);
    // Functions with router parameters nobody calls in this module (registered from elsewhere): prefix "".
    for (const p of pkgs.values())
      for (const fnx of [...p.funcs.values(), ...[...p.methods.values()].flat()]) {
        if (boundFns.has(`${fnx.file.file}:${fnx.node.startIndex}`)) continue;
        const env = new Map<string, RouterEnv>();
        for (const prm of fnx.node.childForFieldName('parameters')?.namedChildren ?? []) {
          const t = prm.childForFieldName('type')?.text ?? '';
          if (/(gin\.(Engine|RouterGroup|IRouter|IRoutes)|echo\.(Echo|Group)|chi\.(Router|Mux)|mux\.Router|fiber\.(App|Router)|http\.ServeMux|\*fiber\.Group)/.test(t)) for (const id of prm.namedChildren.filter((x) => x.type === 'identifier')) env.set(id.text, { prefix: '', mws: [] });
        }
        if (env.size) walkRoutes(fnx.node, fnx.file, env, 0);
      }

    // ---- gRPC: pb.RegisterQuotesServer(s, &server{}), one endpoint per method, guarded by the interceptors of its own kind
    if (servesGrpc) {
      const proto = protoFiles(walkFiles(ctx.root, (f) => f.endsWith('.proto')));
      const every = [...pkgs.values()].flatMap((p) => p.files).flatMap((gf) => descend(gf.root, 'call_expression').map((c) => ({ c, gf, f: c.childForFieldName('function')!.text })));
      const servers = every.filter((x) => /^grpc\.NewServer$/.test(x.f));
      for (const { c, gf, f } of every) {
        const name = /(?:^|\.)Register(\w+)Server$/.exec(f)?.[1];
        const a = argsOf(c);
        if (!name || a.length !== 2) continue;
        const impl = strip(a[1]), t = impl.type === 'composite_literal' ? baseType(impl.childForFieldName('type')!.text) : typeOfExpr(impl, gf, fnOf(c), recvOf(fnOf(c))) ?? typeOfValue(impl, gf, fnOf(c), null, 0);
        const sv = proto.services.get(name);
        const found = [...pkgs.values()].flatMap((p) => [...p.methods].flatMap(([m, l]) => l.filter((x) => x.recv === t).map((x) => ({ m, x })))).filter(({ m, x }) => (sv ? sv.methods.has(m) : /^[A-Z]/.test(m) && /context\.Context|\w+_\w+Server\b|grpc\.\w*Stream/.test(x.node.childForFieldName('parameters')?.text ?? '')));
        expected += sv ? Math.max(0, sv.methods.size - found.length) : found.length ? 0 : 1;
        const made = a[0].type === 'identifier' ? localValue(fnOf(c), a[0].text, c) : a[0];
        const at = servers.find((x) => x.c.id === made?.id) ?? (servers.length === 1 ? servers[0] : null);
        for (const { m, x } of found) {
          const params = x.node.childForFieldName('parameters')?.text ?? '';
          const streams = sv?.methods.get(m)?.streams ?? !/context\.Context/.test(params);
          const full = `/${sv?.full ?? name}/${m}`, key = `${svc}|POST|${full}`;
          expected++;
          if (seen.has(key)) continue;
          seen.add(key);
          // A unary interceptor does not see streams, and the other way round.
          const proofs: Proof[] = [];
          const opts = (n: Node, depth = 0): void => {
            const o = strip(n);
            if (o.type === 'identifier' && depth < 4) { const v = localValue(fnOf(o), o.text, o); if (v) return opts(v, depth + 1); }
            if (o.type === 'composite_literal') return o.childForFieldName('body')!.namedChildren.forEach((y) => opts(y, depth + 1));
            const of = o.type === 'call_expression' ? o.childForFieldName('function')!.text : '';
            const kind = /^grpc\.(?:Chain)?(Unary|Stream)Interceptor$/.exec(of)?.[1];
            // A service with an AuthFuncOverride method answers for itself instead of the function the interceptor was given.
            if (kind) { if ((kind === 'Stream') === streams) for (const i of argsOf(o)) proofs.push({ ...mwProof({ name: mwName(i), node: i, file: at!.gf }, full, /auth/i.test(i.text) ? allMethods('AuthFuncOverride').find((y) => y.recv === t) ?? null : null), note: 'gRPC interceptor' }); }
            else if (!/^grpc\.\w+$/.test(of)) proofs.push({ v: { ...NO_VERDICT, maybe: `the server options ${o.text.slice(0, 40)} could not be followed, and may hold an interceptor` }, name: 'grpc.NewServer' });
          };
          if (at) argsOf(at.c).forEach((y) => opts(y.type === 'variadic_argument' ? y.namedChildren[0] : y));
          else proofs.push({ v: { ...NO_VERDICT, maybe: 'the grpc.NewServer() this service is registered on was not found' }, name: 'grpc.NewServer' });
          const cite = ctx.cite(x.file.file, x.node), steps: Step[] = [], signals = newSignals();
          walk(x.node, x.file, key, steps, new Map(), signals, new Set(), 0);
          const req = sv?.methods.get(m)?.request;
          const fields = (req ? proto.fields.get(req) ?? [] : []).map((n) => ({ name: n, location: 'body' }));
          out.endpoints.push({
            key, service: svc, protocol: 'gRPC', method: 'POST', path: full, handler: { file: ctx.rel(x.file.file), symbol: `${t}.${m}`, line_start: x.node.startPosition.row + 1, line_end: x.node.endPosition.row + 1 },
            citations: [cite, ctx.cite(gf.file, c)], request_schema: fields, ...socketAuth(cite, [...proofs, { v: check(x, 'fn', full), note: 'Checked inside the method' }], 'No interceptor or token check found for this method'),
            input_validation: validationOf(cite, signals.validators, fields), execution_steps: emitSteps(svc, key, steps, stores, out.outbound_calls),
          });
        }
      }
    }

    // ---- consumers and scheduled jobs, walked into their handlers like routes
    type Fn = { node: Node; file: GoFile };
    const symOf = (h: Fn) => (h.node.type === 'func_literal' ? `func literal ${path.basename(h.file.file)}:${h.node.startPosition.row + 1}` : `${h.node.type === 'method_declaration' ? baseType(h.node.childForFieldName('receiver')?.namedChildren[0]?.childForFieldName('type')?.text ?? '') + '.' : ''}${h.node.childForFieldName('name')?.text}`);
    /** The function that runs the receive loop: the enclosing one if it reads, else the one function in the package that does. */
    const loopFn = (call: Node, gf: GoFile, reads: RegExp): Fn | null => {
      const enc = fnOf(call);
      if (enc && reads.test(enc.text)) return { node: enc, file: gf };
      const pkg = pkgs.get(gf.pkgDir)!;
      const cands = [...pkg.funcs.values(), ...[...pkg.methods.values()].flat()].filter((x) => reads.test(x.node.childForFieldName('body')?.text ?? ''));
      return cands.length === 1 ? cands[0] : enc ? { node: enc, file: gf } : null;
    };
    const strsOf = (n: Node | null | undefined, gf: GoFile): string[] => (!n ? [] : n.type === 'composite_literal' ? (n.childForFieldName('body')?.namedChildren ?? []).map((x) => goStr(x.type === 'literal_element' ? x.namedChildren[0] : x, gf)) : [goStr(n, gf)]);
    const addTriggered = (gf: GoFile, at: Node, protocol: string, topic: string, h: Fn | null, extra: Record<string, any> = {}) => {
      if (!topic || (unresolvedTopic(topic) && protocol !== 'Scheduled')) return;
      expected++;
      const key = `${svc}|N/A|${topic}`;
      if (seen.has(key)) return;
      seen.add(key);
      const steps: Step[] = [];
      if (h) walk(h.node, h.file, key, steps, new Map(), newSignals(), new Set(), 0);
      const job = protocol === 'Scheduled';
      out.endpoints.push({
        key, service: svc, protocol, method: 'N/A', path: topic, ...extra,
        handler: h ? { file: ctx.rel(h.file.file), symbol: symOf(h), line_start: h.node.startPosition.row + 1, line_end: h.node.endPosition.row + 1 } : { file: ctx.rel(gf.file), symbol: null },
        authn: { mechanism: 'N/A', notes: job ? "Scheduled job; runs with the service's own identity" : `Message consumer${h ? '' : '; the handler could not be resolved, so its steps are not in the model'}`, source: 'parser' },
        authz: { model: 'N/A', source: 'parser' }, input_validation: { library: 'N/A', source: 'parser' },
        citations: [ctx.cite(gf.file, at)], execution_steps: emitSteps(svc, key, steps, stores, out.outbound_calls),
      });
    };
    for (const p of pkgs.values())
      for (const gf of p.files)
        for (const call of descend(gf.root, 'call_expression')) {
          const fnode = call.childForFieldName('function')!;
          const f = fnode.text;
          const meth = fnode.type === 'selector_expression' ? fnode.childForFieldName('field')!.text : f;
          const a = argsOf(call);
          // kafka-go: kafka.NewReader(kafka.ReaderConfig{Topic: ...}); the loop calling ReadMessage / FetchMessage handles it.
          if (/^kafka\.NewReader$/.test(f) && a[0]) {
            for (const t of [...strsOf(keyed(a[0], 'Topic'), gf), ...strsOf(keyed(a[0], 'GroupTopics'), gf)]) addTriggered(gf, call, 'Kafka_Consumer', t, loopFn(call, gf, /\.(ReadMessage|FetchMessage)\(/));
          }
          // sarama: group.Consume(ctx, []string{"t"}, handler) -> handler's ConsumeClaim
          else if (meth === 'Consume' && /sarama/.test(gomod) && a.length >= 3) {
            const t = typeOfExpr(a[2], gf, fnOf(call), null) ?? baseType(a[2].text.replace(/^&/, '').replace(/\{[\s\S]*$/, ''));
            const cands = allMethods('ConsumeClaim');
            const h = cands.find((c) => c.recv === t) ?? (cands.length === 1 ? cands[0] : null);
            for (const topic of strsOf(a[1], gf)) addTriggered(gf, call, 'Kafka_Consumer', topic, h);
          }
          // confluent-kafka-go: c.SubscribeTopics([]string{...}, nil) / c.Subscribe("t", nil)
          else if (/^Subscribe(Topics)?$/.test(meth) && /confluent-kafka-go/.test(gomod) && a[0]) {
            for (const t of strsOf(a[0], gf)) addTriggered(gf, call, 'Kafka_Consumer', t, loopFn(call, gf, /\.(ReadMessage|Poll)\(/));
          }
          // amqp: ch.Consume(queue, ...) -> the function ranging over the deliveries
          else if (meth === 'Consume' && /amqp/.test(gomod) && a[0]) {
            addTriggered(gf, call, 'RabbitMQ_Consumer', goStr(a[0], gf), fnOf(call) ? { node: fnOf(call)!, file: gf } : null);
          }
          // go-redis: rdb.Subscribe(ctx, "ch"...) / PSubscribe(ctx, "cache.*")
          else if (/^P?Subscribe$/.test(meth) && /go-redis/.test(gomod) && a.length >= 2) {
            const h = loopFn(call, gf, /\.(Channel|ReceiveMessage|Receive)\(/);
            for (const x of a.slice(1)) {
              const c = goStr(x, gf);
              addTriggered(gf, call, 'Redis_Consumer', c, h, meth === 'PSubscribe' && /[*?[]/.test(c) ? { topic_pattern: true } : {});
            }
          }
          // SQS: ReceiveMessage(ctx, &sqs.ReceiveMessageInput{QueueUrl: ...}) in a poll loop
          else if (/^ReceiveMessage(WithContext)?$/.test(meth) && keyed(call, 'QueueUrl')) {
            addTriggered(gf, call, 'SQS_Consumer', goStr(keyed(call, 'QueueUrl'), gf), fnOf(call) ? { node: fnOf(call)!, file: gf } : null);
          }
          // robfig/cron: c.AddFunc("spec", fn) / c.AddJob("spec", job) -> job.Run
          else if (/^Add(Func|Job)$/.test(meth) && /robfig\/cron/.test(gomod) && a.length >= 2) {
            let h: Fn | null = null;
            if (meth === 'AddFunc') h = resolveHandler(a[1], gf);
            else {
              const t = typeOfExpr(a[1], gf, fnOf(call), null) ?? baseType(a[1].text.replace(/^&/, '').replace(/\{[\s\S]*$/, ''));
              const cands = allMethods('Run');
              h = cands.find((c) => c.recv === t) ?? null;
            }
            const spec = goStr(a[0], gf);
            addTriggered(gf, call, 'Scheduled', h ? symOf(h) : `cron ${spec}`, h, { schedule: /^@every /.test(spec) ? `every ${spec.slice(7)}` : `cron ${spec}` });
          }
          // gocron v1: s.Every(5).Minutes().Do(fn); v2: s.NewJob(gocron.DurationJob(d) | CronJob(spec, secs), gocron.NewTask(fn))
          else if (meth === 'Do' && /gocron/.test(gomod) && /\.Every\(/.test(f) && a[0]) {
            const h = resolveHandler(a[0], gf);
            const when = fnode.childForFieldName('operand')!.text.replace(/^[\s\S]*?\.Every\(/, 'every(').replace(/\s+/g, '');
            addTriggered(gf, call, 'Scheduled', h ? symOf(h) : when, h, { schedule: when });
          } else if (meth === 'NewJob' && /gocron/.test(gomod) && a.length >= 2) {
            const task = a[1].type === 'call_expression' ? argsOf(a[1])[0] : null;
            const h = task ? resolveHandler(task, gf) : null;
            const def = a[0].type === 'call_expression' ? a[0] : null;
            const kind = def?.childForFieldName('function')!.text.split('.').pop() ?? '';
            const da = def ? argsOf(def) : [];
            const when = kind === 'CronJob' ? `cron ${goStr(da[0], gf)}` : kind === 'DurationJob' ? `every ${da[0]?.text.replace(/\s+/g, '')}` : a[0].text.replace(/\s+/g, ' ');
            addTriggered(gf, call, 'Scheduled', h ? symOf(h) : when, h, { schedule: when });
          }
        }
    if (!decl && !seen.size && (fw === 'Go worker' || declared.some((d) => d.dir.startsWith(dir + path.sep)))) {
      // Worker libraries but no consumer or job: a library module, not a service. Likewise a module whose code all
      // belongs to services declared inside it.
      out.services.pop();
      out.stats.go_services--;
      continue;
    }
    out.outbound_calls.push(...looseCalls(svc, grpcOut().rest()));
    service.coverage = { expected_endpoints: expected, extracted_endpoints: seen.size, estimated: false };
    out.datastores.push(...stores.list());

    // ---------------------------------------------------------------- handler walk
    function structFields(t: string | null, gf: GoFile): { name: string; validated: boolean }[] {
      const st = t ? findStruct(t, pkgs.get(gf.pkgDir)!) : null;
      if (!st) return [];
      return descend(st.node, 'field_declaration').flatMap((fd) => {
        const tag = fd.childForFieldName('tag')?.text ?? '';
        const json = /json:"([^",]*)/.exec(tag)?.[1];
        if (json === '-') return [];
        const names = fd.namedChildren.filter((x) => x.type === 'field_identifier').map((x) => x.text);
        return names.map((nm) => ({ name: json || nm, validated: /(binding|validate):"/.test(tag) }));
      });
    }
    function walk(fn: Node, gf: GoFile, epKey: string, steps: Step[], fields: Map<string, any>, signals: AuthSignals, visiting: Set<string>, depth: number) {
      const sig = `${gf.file}:${fn.startIndex}`;
      if (visiting.has(sig) || depth > 4) return;
      visiting.add(sig);
      reacher.mark(ctx, gf.file, fn, epKey);
      handlerWalked.add(sig);
      const body = fn.childForFieldName('body');
      if (!body) return void visiting.delete(sig);
      const text = body.text;
      if (/Header\.Get\(\s*"Authorization"|GetHeader\(\s*"Authorization"|Get\(\s*"Authorization"/i.test(text)) signals.authHeader = true;
      if (/\bjwt\.(Parse|ParseWithClaims)\b|jwtauth\.|\.ParseToken\(|VerifyToken|ValidateToken/.test(text)) signals.jwt = true;
      if (/sessions?\.(Get|Default)\(|\.Cookie\(\s*"session/.test(text)) signals.session = true;
      if (/\.Cookie\(/.test(text)) signals.cookie = true;
      if (/validate\.Struct\(|validator\.New\(\)|\.Validate\(\)/.test(text)) signals.validators.add('go-playground/validator');
      const recvType = fn.type === 'method_declaration' ? baseType(fn.childForFieldName('receiver')?.namedChildren[0]?.childForFieldName('type')?.text ?? '') : null;
      for (const call of descend(body, 'call_expression')) {
        const f = call.childForFieldName('function')!;
        const ft = f.text;
        const a = argsOf(call);
        const cite = ctx.cite(gf.file, call);
        const meth = f.type === 'selector_expression' ? f.childForFieldName('field')!.text : ft;
        const op = f.type === 'selector_expression' ? f.childForFieldName('operand')! : null;
        // request fields
        const s0 = goLit(a[0]);
        if (s0 && /^(Param|Params|URLParam)$/.test(meth)) fields.set(`path.${s0}`, { name: s0, location: 'path', required: true });
        if (s0 == null && /^chi\.URLParam$/.test(ft) && goLit(a[1])) fields.set(`path.${goLit(a[1])}`, { name: goLit(a[1]), location: 'path', required: true });
        if (s0 && /^(Query|DefaultQuery|QueryParam|GetQuery|QueryArray)$/.test(meth)) fields.set(`query.${s0}`, { name: s0, location: 'query' });
        if (s0 && /^(PostForm|DefaultPostForm|FormValue|PostFormValue|GetPostForm)$/.test(meth)) fields.set(`body.${s0}`, { name: s0, location: 'body' });
        if (s0 && meth === 'Get' && /URL\.Query\(\)$/.test(op?.text ?? '')) fields.set(`query.${s0}`, { name: s0, location: 'query' });
        if (/^(ShouldBindJSON|BindJSON|ShouldBind|Bind|ShouldBindWith|BodyParser|Decode|ShouldBindQuery|BindQuery)$/.test(meth) && a[0]) {
          const target = a[0].type === 'unary_expression' ? a[0].childForFieldName('operand')! : a[0];
          const t = target.type === 'identifier' ? typeOfExpr(target, gf, fn, recvType) : null;
          const loc = /Query/.test(meth) ? 'query' : 'body';
          for (const fdef of structFields(t, gf)) {
            fields.set(`${loc}.${fdef.name}`, { name: fdef.name, location: loc });
            if (fdef.validated) signals.validators.add(fw === 'gin' && /Bind/.test(meth) ? 'gin binding (validator)' : 'go-playground/validator');
          }
          if (meth === 'Decode' && !/Body/.test(op?.text ?? '')) fields.delete(`${loc}.`);
        }
        const sock = socketAt(epKey);
        if (sock != null) {
          // Messages from and to the client: conn.ReadJSON(&m), json.Unmarshal(raw, &m), wsjson.Read(ctx, conn, &m); conn.WriteJSON(v)
          const xnet = importedAs(gf, /^golang\.org\/x\/net\/websocket$/).map((x) => /^(?:JSON|Message)\.(Receive|Send)$/.exec(ft.startsWith(`${x}.`) ? ft.slice(x.length + 1) : '')?.[1]).find(Boolean);
          // A connection this code dialled: what it writes goes to that server, not to its own clients.
          const dialled = op?.type === 'identifier' ? localValue(fn, op.text, call) : null;
          if (dialled && /\.Dial(Context|Config)?\(/.test(dialled.text) && /^Write/.test(meth)) continue;
          if (/^(ReadJSON|Unmarshal)$/.test(meth) || ft === 'wsjson.Read' || xnet === 'Receive') {
            const last = a.at(-1);
            const t = last?.type === 'unary_expression' ? typeOfExpr(last.childForFieldName('operand')!, gf, fn, recvType) : null;
            for (const x of structFields(t, gf)) { fields.set(`message.${x.name}`, { name: x.name, location: 'message' }); if (x.validated && /validate\.Struct\(|\.Validate\(\)/.test(text)) signals.validators.add('go-playground/validator'); }
            continue;
          }
          if (/^(WriteJSON|WriteMessage|WriteServerMessage|WriteServerText|WriteServerBinary)$/.test(meth) || xnet === 'Send' || ft === 'wsjson.Write' || (meth === 'Write' && /conn|ws|sock/i.test(op?.text ?? '') && /websocket\.Message/.test(call.text))) {
            if (/CloseMessage|PingMessage|PongMessage/.test(call.text)) continue;
            const v = meth === 'WriteJSON' ? a[0] : ft === 'wsjson.Write' ? a[2] : xnet === 'Send' ? a[1] : null;
            const t = v ? typeOfExpr(v.type === 'unary_expression' ? v.childForFieldName('operand')! : v, gf, fn, recvType) : null;
            steps.push({ kind: 'publish', protocol: 'WebSocket_Publish', topic: sock, summary: `Push ${sock} to connected clients`, citation: cite, fields: structFields(t, gf).map((x) => ({ name: x.name })) });
            continue;
          }
        }
        // WebSocket clients: websocket.DefaultDialer.Dial(url, header), websocket.Dial(ctx, url, opts)
        if (/^Dial(Context)?$/.test(meth) && importedAs(gf, /websocket$|gobwas\/ws$/).some((x) => ft.startsWith(`${x}.`))) {
          const u = a.find((x) => !/^(ctx|context\.\w+\(\)|\w*\.Context\(\))$/.test(x.text)), url = goStr(u, gf);
          steps.push({ kind: 'call', protocol: 'WebSocket', method: 'WS', url, summary: `Connect ${url}`, citation: cite, forwardsAuth: false });
          continue;
        }
        const rpc = grpcOut().step(call, gf.file);
        if (rpc) { steps.push(...rpc); continue; }
        // HTTP clients
        if (/^http\.(Get|Post|PostForm|Head)$/.test(ft) || (op && /client|http|cli/i.test(op.text) && /^(Get|Post|PostForm|Head)$/.test(meth) && !/router|mux|group|^r$|^e$|app/i.test(op.text))) {
          const method = meth === 'PostForm' ? 'POST' : meth.toUpperCase();
          const url = goStr(a[0], gf);
          steps.push({ kind: 'call', protocol: 'REST', method, url, summary: `${method} ${url}`, citation: cite, forwardsAuth: false });
          continue;
        }
        if (/^http\.NewRequest(WithContext)?$/.test(ft)) {
          const off = /WithContext/.test(ft) ? 1 : 0;
          const mm = goLit(a[off]) ?? (/http\.Method(\w+)/.exec(a[off]?.text ?? '')?.[1] ?? 'GET');
          const method = mm.toUpperCase();
          const url = goStr(a[off + 1], gf);
          const forwardsAuth = /Header\.(Set|Add)\(\s*"Authorization"/.test(text) && /(r|req|c)\.(Header\.Get|GetHeader|Request\.Header)/.test(text);
          steps.push({ kind: 'call', protocol: 'REST', method, url, summary: `${method} ${url}`, citation: cite, forwardsAuth });
          continue;
        }
        if (op && /\.R\(\)/.test(op.text) && /^(Get|Post|Put|Delete|Patch)$/.test(meth)) {
          const url = goStr(a[0], gf);
          steps.push({ kind: 'call', protocol: 'REST', method: meth.toUpperCase(), url, summary: `${meth.toUpperCase()} ${url}`, citation: cite, forwardsAuth: /SetAuthToken|SetHeader\(\s*"Authorization"/.test(op.text) });
          continue;
        }
        // SQL
        if (/^(Query|QueryRow|QueryContext|QueryRowContext|Exec|ExecContext|Get|GetContext|Select|SelectContext|Prepare|PrepareContext|QueryRowx|Queryx|NamedExec|Raw)$/.test(meth)) {
          const sqlNode = a.find((x) => SQL_RE.test(goStr(x, gf)));
          if (sqlNode) {
            const sql = goStr(sqlNode, gf);
            const mm = SQL_RE.exec(sql)!;
            steps.push({ kind: 'db', engine: sqlEngine, container: mm[2], op: /^select/i.test(mm[1]) ? 'read' : 'write', summary: sql.replace(/\s+/g, ' ').slice(0, 120), citation: cite });
            continue;
          }
        }
        // GORM: db.Where(...).First(&user), db.Create(&order), db.Model(&User{}).Update(...)
        if (/gorm/.test(gomod) && (GORM_READ.test(meth) || GORM_WRITE.test(meth)) && op && /db|gorm|tx|orm|conn/i.test(op.text.split('.')[0] + op.text)) {
          const modelCall = descend(op, 'call_expression').concat(op.type === 'call_expression' ? [op] : []).find((c) => /\.Model$/.test(c.childForFieldName('function')!.text));
          const strip = (x: Node | undefined) => (x?.type === 'unary_expression' ? x.childForFieldName('operand')! : x ?? null);
          const argT = strip(modelCall && !/^(Create|Save|First|Find|Take|Last|Scan)$/.test(meth) ? argsOf(modelCall)[0] : a[0]) ?? strip(modelCall ? argsOf(modelCall)[0] : undefined);
          const t = argT?.type === 'composite_literal' ? baseType(argT.childForFieldName('type')!.text) : argT && (argT.type === 'identifier' || argT.type === 'selector_expression') ? typeOfExpr(argT, gf, fn, recvType) : null;
          const tn = t ? baseType(t) : null;
          if (tn) {
            const tableFn = allMethods('TableName').find((x) => x.recv === tn);
            const table = tableFn ? goLit(descend(tableFn.node, 'return_statement')[0]?.namedChildren[0]?.namedChildren[0] ?? descend(tableFn.node, 'return_statement')[0]?.namedChildren[0]) ?? snakePlural(tn) : snakePlural(tn);
            steps.push({ kind: 'db', engine: sqlEngine, container: table, op: GORM_WRITE.test(meth) ? 'write' : 'read', summary: `gorm ${meth} ${tn}`, citation: cite, fields: structFields(tn, gf).map((x) => ({ name: x.name })) });
            continue;
          }
        }
        // MongoDB: coll.FindOne(...), db.Collection("users").InsertOne(...)
        if (MONGO_OPS.test(meth) && op && /mongo/.test(gomod)) {
          let coll: string | null = null;
          const cm = /Collection\(\s*"([^"]+)"\s*\)\s*$/.exec(op.text);
          if (cm) coll = cm[1];
          else if (op.type === 'identifier') {
            const v = localValue(fn, op.text, call);
            const vm = v ? /Collection\(\s*"([^"]+)"/.exec(v.text) : null;
            coll = vm?.[1] ?? null;
          } else if (op.type === 'selector_expression') {
            // r.users / r.collection: a field assigned from db.Collection("x") in a constructor
            const field = op.childForFieldName('field')!.text;
            for (const p of pkgs.values()) for (const g of p.files) for (const ke of descend(g.root, 'keyed_element')) if (ke.namedChildren[0]?.text === field && /Collection\(\s*"([^"]+)"/.test(ke.text)) coll = /Collection\(\s*"([^"]+)"/.exec(ke.text)![1];
          }
          if (coll) {
            steps.push({ kind: 'db', engine: 'MongoDB', container: coll, op: /^(Insert|Update|Delete|Replace|FindOneAnd|Bulk)/.test(meth) ? 'write' : 'read', summary: `${coll}.${meth}`, citation: cite });
            continue;
          }
        }
        // Redis (go-redis): rdb.Get(ctx, key)
        if (/go-redis|redis\/go-redis|gomodule\/redigo/.test(gomod) && op && /redis|rdb|cache|client|rds/i.test(op.text) && REDIS_OPS.test(meth) && a[1]) {
          const k = goStr(a[1], gf).replace(/\{[^}]*\}/g, '*');
          steps.push({ kind: 'db', engine: 'Redis', container: k, op: /^(Get|HGet|HGetAll|SMembers|ZRange|Exists|MGet|LPop|RPop)$/.test(meth) ? 'read' : 'write', summary: `${meth} ${k}`, citation: cite });
          continue;
        }
        // SQS / SNS (aws-sdk-go v1 and v2)
        if (/^SendMessage(Batch)?(WithContext)?$/.test(meth) && keyed(call, 'QueueUrl')) {
          const t = goStr(keyed(call, 'QueueUrl'), gf);
          steps.push({ kind: 'publish', protocol: 'SQS_Publish', topic: t, summary: `SQS ${t}`, citation: cite });
          continue;
        }
        if (/^Publish(Batch)?(WithContext)?$/.test(meth) && (keyed(call, 'TopicArn') || keyed(call, 'TargetArn'))) {
          const t = goStr(keyed(call, 'TopicArn') ?? keyed(call, 'TargetArn'), gf);
          steps.push({ kind: 'publish', protocol: 'SNS_Publish', topic: t, summary: `SNS ${t}`, citation: cite });
          continue;
        }
        // go-redis pub/sub: rdb.Publish(ctx, channel, msg)
        if (meth === 'Publish' && /go-redis/.test(gomod) && a.length === 3 && !/amqp/.test(op?.text ?? '')) {
          const t = goStr(a[1], gf);
          steps.push({ kind: 'publish', protocol: 'Redis_Publish', topic: t, summary: `Redis PUBLISH ${t}`, citation: cite });
          continue;
        }
        // Publishing
        if (meth === 'WriteMessages' || meth === 'SendMessage' || (meth === 'Produce' && /confluent-kafka-go/.test(gomod))) {
          const TOPIC = /Topic:\s*&?("[^"]*"|\w+)/;
          const tm = TOPIC.exec(call.text) ?? (() => {
            for (const p of pkgs.values()) for (const g of p.files) for (const cl of descend(g.root, 'composite_literal')) if (/kafka\.Writer|sarama\.ProducerMessage/.test(cl.childForFieldName('type')?.text ?? '') && /Topic:/.test(cl.text)) return TOPIC.exec(cl.text);
            return null;
          })();
          if (tm) {
            const t = tm[1].startsWith('"') ? tm[1].slice(1, -1) : `{${tm[1]}}`;
            steps.push({ kind: 'publish', protocol: 'Kafka_Produce', topic: t, summary: `Kafka ${t}`, citation: cite });
            continue;
          }
        }
        if (/^(Publish|PublishWithContext)$/.test(meth) && /amqp/.test(gomod)) {
          const off = meth === 'PublishWithContext' ? 1 : 0;
          const ex = goStr(a[off], gf);
          const t = ex && !ex.startsWith('{') && ex !== '' ? ex : goStr(a[off + 1], gf);
          steps.push({ kind: 'publish', protocol: 'RabbitMQ_Publish', topic: t, summary: `AMQP ${t}`, citation: cite });
          continue;
        }
        // Recurse
        const target = resolveCallee(call, gf, fn, recvType);
        if (target) underCall(call, () => walk(target.node, target.file, epKey, steps, fields, signals, visiting, depth + 1));
      }
      visiting.delete(sig);
    }
  }
  out.reach = reacher.reach();
  return out;
}
