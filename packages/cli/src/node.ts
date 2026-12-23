/**
 * Node.js language pack (Express / Koa / Fastify-style routers).
 *
 *  - services: package.json directories that depend on a web framework
 *  - services: also packages with no web framework that consume queues or run schedules (workers)
 *  - endpoints: <router>.<verb>('/path', ...middleware, handler), with app.use('/prefix', router) mounts;
 *    message consumers (kafkajs, amqplib, sqs-consumer / SQS receive loops, Redis pub/sub, BullMQ workers,
 *    NestJS @EventPattern/@MessagePattern) and scheduled jobs (node-cron, node-schedule, cron, setInterval,
 *    NestJS @Cron/@Interval), each walked into its handler like a route
 *  - WebSocket endpoints (protocol WebSocket, method WS): socket.io, ws, express-ws, @fastify/websocket and NestJS
 *    gateways. The path is the namespace or server path, plus the event name after a space: "/chat chat:send". The
 *    connection itself is an endpoint too ("/chat"); a raw ws server has only that one, since its messages carry no name.
 *    Pushes to connected clients are WebSocket_Publish calls. A timer started inside a connection belongs to it.
 *  - call chains: handler -> local helpers -> required local modules (depth 3), collecting
 *    request/axios/fetch/got/superagent calls, SQL/Mongo/Mongoose/Redis operations and Kafka/AMQP/SQS/SNS/Redis/BullMQ publishes
 *  - request fields: req.body.x / req.params.x / req.query.x and destructuring
 *  - auth: route/global middleware names, session/cookie/Authorization header use, jwt.verify
 *  - validation: joi / zod / celebrate / express-validator / ajv usage
 */
import path from 'node:path';
import { Ctx, underCall, conditionField, parserFor, read, walkFiles, exists, joinPath, normPath, type Node, type Citation, type Declared } from './common.ts';
import type { Fact } from './infra.ts';
import type { Reach } from '@strataview/schema';

const FRAMEWORKS = ['express', 'koa', '@koa/router', 'koa-router', 'fastify', 'restify', 'hapi', '@hapi/hapi', '@nestjs/core'];
const VERBS = new Set(['get', 'post', 'put', 'delete', 'patch', 'del', 'all']);
const HTTP_LIBS = new Set(['request', 'axios', 'got', 'superagent', 'needle', 'node-fetch', 'undici', 'request-promise', 'request-promise-native', 'http', 'https']);
const AUTH_MW = /auth|jwt|token|passport|login|ensure|require(User|Login|Auth)|verify|session|guard|protect|isLogged|checkUser/i;
const VALID_MW = /valid|celebrate|schema|sanitiz|check\(|body\(/i;
/** Dependencies that make a package a worker even without a web framework. */
const WORKER_DEPS = ['socket.io', 'ws', '@nestjs/websockets', 'kafkajs', 'amqplib', 'amqp-connection-manager', 'sqs-consumer', '@aws-sdk/client-sqs', 'node-cron', 'node-schedule', 'cron', 'bullmq', 'bull', '@nestjs/microservices', '@nestjs/schedule'];
const FN_NODE = new Set(['function_declaration', 'function_expression', 'function', 'arrow_function', 'method_definition', 'generator_function_declaration']);
/** Events socket.io raises itself: handled as part of the connection, not as messages a client can send. */
const SOCKET_LIFECYCLE = /^(connect|connection|disconnect|disconnecting|error|connect_error|close|open|ping|pong|newListener|removeListener)$/;
const SQL_RE = /\b(select\b[\s\S]*?\bfrom|insert\s+into|update|delete\s+from)\s+`?([\w.]+)`?/i;

interface Mod {
  file: string;
  root: Node;
  requires: Map<string, string>; // identifier -> resolved local file, or "pkg:<name>"
  decls: Map<string, Node[]>; // variable name -> value nodes
  functions: Map<string, Node>; // function name -> function node
  exportsObj: Node | null;
  exportFns: Map<string, Node>;
  /** Local name -> the name it has in the module it comes from ("default" when absent). */
  imported: Map<string, string>;
  /** Exported values that are not functions, e.g. a shared socket.io server. */
  exportVals: Map<string, Node>;
}
/** A socket.io namespace or a ws server, or one socket connected to it. */
interface Sock { lib: 'io' | 'ws'; path: string; /** No path configured: the server accepts any. */ any?: boolean; def: string; opts: Node | null; mod: Mod; /** The function that hands HTTP upgrades to it (noServer mode). */ upgrade?: FnRef | null }
type FnRef = { node: Node; mod: Mod };
/** Does a middleware or handler check who is calling? `why`: what it does instead. `by`: the signal it amounts to. */
interface Check { ok: boolean; text: string; why: string; by: 'authHeader' | 'session' | 'cookie'; name?: string }
interface SocketEvent { event: string; h: FnRef | null; at: Node; mod: Mod; bound: Map<string, Sock> }

/** "ws://host/chat" + "chat:send" -> "ws://host/chat chat:send": the shape both ends of a socket use for path and event. */
export function socketUrl(url: string, event?: string | null): string {
  const u = url.replace(/[?#].*$/s, '');
  const base = /^([a-z][\w+.-]*:\/\/[^/]+|\$\{env:[^}]*\})?(.*)$/is.exec(u)!;
  const p = `/${base[2]}`.replace(/\/+/g, '/').replace(/(.)\/$/, '$1');
  return `${base[1] ?? ''}${p}${event ? ` ${event}` : ''}`;
}

/** The namespace or server path of the WebSocket endpoint being walked, or null outside one. */
export const socketAt = (epKey: string): string | null => /\|WS\|([^ ]*)/.exec(epKey)?.[1] ?? null;

const SOURCE_EXT: [RegExp, string][] = [[/\.(c|m)?[jt]sx?$/, 'js'], [/\.py$/, 'py'], [/\.go$/, 'go'], [/\.cs$/, 'cs'], [/\.(java|kt)$/, 'java']];
/** Services declared in .strataview.yml whose folder holds mostly this language and that no pack has taken yet. */
export function declaredFor(ctx: Ctx, taken: Set<string>, ext: 'js' | 'py' | 'go' | 'cs', language: RegExp): Declared[] {
  return ctx.declared.filter((d) => {
    if (taken.has(d.dir)) return false;
    if (d.language) return language.test(d.language);
    const n = new Map<string, number>();
    for (const f of walkFiles(d.dir, () => true)) { const e = SOURCE_EXT.find(([re]) => re.test(f))?.[1]; if (e) n.set(e, (n.get(e) ?? 0) + 1); }
    return (n.get(ext) ?? 0) > 0 && [...n.values()].every((c) => c <= n.get(ext)!);
  });
}
/** The closest file with this name in `dir` or a folder above it, up to the scan root. */
export function nearest(ctx: Ctx, dir: string, name: string): string | null {
  for (let d = dir; ; d = path.dirname(d)) {
    if (exists(path.join(d, name))) return path.join(d, name);
    if (d === ctx.root || d === path.dirname(d)) return null;
  }
}
export function nodeServiceName(ctx: Ctx, dir: string, pkg: any): string {
  const own = ctx.declared.find((d) => d.dir === dir);
  return own?.name ?? (dir === ctx.root ? String(pkg.name ?? path.basename(dir)) : path.basename(dir));
}

/** Holds React code and no server: a declared folder like this belongs to the React pack. */
export function isBrowserCode(dir: string): boolean {
  const text = walkFiles(dir, (f) => /\.(c|m)?[jt]sx?$/.test(f)).map(read);
  return text.some((t) => REACT_IMPORT.test(t)) && !text.some((t) => SERVER_IMPORT.test(t));
}
const REACT_IMPORT = /(?:require\(\s*|from\s+)['"]react(-dom|-native)?(\/client)?['"]/;
const SERVER_IMPORT = /(?:require\(\s*|from\s+)['"](express|koa|fastify|restify|@hapi\/hapi|hapi|socket\.io|ws)['"]/;
/** Registers routes on an app or router it may have been handed: app.get('/orders', ...). */
const ROUTE_CODE = /\b(app|server|\w*[rR]outer)\.(get|post|put|patch|delete|all|use)\(\s*['"`]\/[^'"`]*['"`]\s*,/;
const BROWSER_CODE = /\b(createRoot|hydrateRoot|hydrate)\(|ReactDOM\.render\(|\buse(State|Effect|Reducer|Ref|Context|LayoutEffect)\b|\bon(Click|Submit|Change|Input|KeyDown)=|\b(document|window|localStorage)\./;
/**
 * The folder with the React code of a package that also holds a server (one package.json for both), or null when the
 * package has no React app or the two are mixed in one folder and cannot be told apart.
 */
export function clientRoot(dir: string, pkg: any, nested: string[] = []): string | null {
  if (!('react-dom' in { ...pkg.devDependencies, ...pkg.dependencies })) return null;
  const files = walkFiles(dir, (f) => /\.(c|m)?[jt]sx?$/.test(f) && !/\.d\.ts$|\.(spec|test|stories)\.[jt]sx?$/.test(f), (d) => nested.includes(d) || /[\\/](test|tests|__tests__|e2e|scripts|docs)$/.test(d));
  const text = new Map(files.map((f) => [f, read(f)]));
  const react = files.filter((f) => /\.[jt]sx$/.test(f) || REACT_IMPORT.test(text.get(f)!));
  if (!react.length) return null;
  // A component nobody mounts or interacts with is a template the server renders (an e-mail, a PDF), not an app.
  if (!react.some((f) => BROWSER_CODE.test(text.get(f)!))) return null;
  const servers = files.filter((f) => SERVER_IMPORT.test(text.get(f)!) || ROUTE_CODE.test(text.get(f)!));
  /** Server files and every local file they load: `module.exports = (app) => ...` imports no framework itself. */
  const loaded = new Set(servers);
  for (const f of loaded) for (const x of text.get(f)?.matchAll(/(?:require\(\s*|from\s+|import\s+)['"](\.[^'"]*)['"]/g) ?? []) { const to = resolveRequire(f, x[1]); if (to && text.has(to)) loaded.add(to); }
  const under = (f: string, d: string) => f.startsWith(d + path.sep);
  let root = path.dirname(react[0]);
  while (root !== dir && !react.every((f) => under(f, root))) root = path.dirname(root);
  if (root === dir || servers.some((f) => under(f, root))) return null;
  for (let up = path.dirname(root); up !== dir && ![...loaded].some((f) => under(f, up)); up = path.dirname(up)) root = up;
  return root;
}

/** `next`: scan the API routes of this Next.js app instead (called by the React pack, which owns the service). */
export async function scanNode(ctx: Ctx, javaDirs: Set<string>, next?: { dir: string; name: string }) {
  const pkgs = next ? [path.join(next.dir, 'package.json')] : walkFiles(ctx.root, (f) => f.endsWith('package.json')).filter((f) => {
    try {
      const p = JSON.parse(read(f));
      const deps = { ...p.dependencies, ...p.devDependencies };
      return FRAMEWORKS.some((d) => d in deps) || (!('next' in deps) && WORKER_DEPS.some((d) => d in deps));
    } catch {
      return false;
    }
  });
  // A declared folder with a browser app in its package.json is left to the React pack.
  const declared = next ? [] : declaredFor(ctx, javaDirs, 'js', /^(node|java ?script|type ?script|js|ts)/i).filter((d) => {
    const f = nearest(ctx, d.dir, 'package.json');
    if (!f) return false;
    const own = path.dirname(f) === d.dir;
    const p = JSON.parse(read(f));
    const all = { ...p.dependencies, ...p.devDependencies };
    if (!own) return !isBrowserCode(d.dir);
    return pkgs.includes(f) || !['next', 'react-dom', 'react-native', 'expo'].some((x) => x in all);
  });
  if (!pkgs.length && !declared.length) return null;
  const serviceDirs = [...new Set([...pkgs.map((f) => path.dirname(f)).filter((d) => !javaDirs.has(d)), ...declared.map((d) => d.dir)])];
  const jsParser = await parserFor('javascript');
  const tsParser = await parserFor('typescript');
  let deps: Record<string, any> = {};
  let mods = new Map<string, Mod>();
  const out = { services: [] as any[], endpoints: [] as any[], outbound_calls: [] as any[], datastores: [] as any[], routing_facts: [] as Fact[], stats: { node_services: 0, js_files: 0 } as Record<string, number>, reach: { methods: [], beans: [], type_uses: {} } as Reach };
  // Functions each endpoint's call chain reaches (handler -> helpers -> local modules), for binding crypto uses.
  // Sockets of the service being scanned: what each tracked parameter holds, the endpoints and functions that are theirs.
  let bound = new Map<string, Sock>();
  let queue: SocketEvent[] = [];
  let sockets = new Map<string, Sock>();
  let callers: Map<string, { call: Node; mod: Mod }[]> | null = null;
  const socketKeys = new Set<string>();
  const socketFns = new Set<string>();
  const connected = new Set<string>();
  const resolving = new Set<string>();
  const reachedBy = new Map<string, { file: string; start: number; end: number; eps: Set<string> }>();

  for (const dir of serviceDirs) {
    const decl = declared.find((d) => d.dir === dir);
    const pkgFile = nearest(ctx, dir, 'package.json')!;
    const pkg = JSON.parse(read(pkgFile));
    deps = { ...pkg.dependencies, ...pkg.devDependencies };
    const svc = next?.name ?? nodeServiceName(ctx, dir, pkg);
    // React code in the same package is a service of its own (the React pack adds it).
    const browser = next ? null : clientRoot(dir, pkg, serviceDirs.filter((d) => d !== dir));
    const others = serviceDirs.filter((d) => d !== dir && d.startsWith(dir + path.sep));
    const files = walkFiles(
      dir,
      (f) => /\.(c|m)?[jt]s$/.test(f) && !/\.min\.js$|\.d\.ts$|[\\/](test|tests|__tests__|spec)[\\/]|\.(spec|test)\.[jt]s$/.test(f),
      (d) => others.includes(d) || d === browser || !(next && path.dirname(d) !== dir) && /[\\/](public|static|test|tests|__tests__|spec|docs|scripts|assets|www|client)$/.test(d) && !/[\\/]bin$/.test(d),
    );
    out.stats.js_files += files.length;
    mods = new Map<string, Mod>();
    for (const f of files) {
      try {
        const tree = (f.endsWith('.ts') ? tsParser : jsParser).parse(read(f));
        mods.set(f, indexModule(f, tree.rootNode, dir));
      } catch {
        /* unparsable file */
      }
    }
    const known = FRAMEWORKS.find((d) => d in deps);
    const socketLib = ['socket.io', 'ws'].find((d) => d in deps);
    const fw = decl?.framework ?? known ?? socketLib ?? 'Node worker';
    const because = known ?? WORKER_DEPS.find((d) => d in deps);
    const service: any = {
      name: svc, repo: ctx.repo, repo_path: ctx.rel(dir) || '.', language: 'JavaScript', framework: fw.replace(/^@\w+\//, ''),
      ...(decl?.tier ? { tier: decl.tier } : {}),
      detected_by: decl ? 'declared in .strataview.yml' : `package.json depends on ${because}`,
      aliases: [svc, path.basename(dir), pkgFile === path.join(dir, 'package.json') ? String(pkg.name ?? '') : ''].filter((v, i, a) => v && a.indexOf(v) === i),
      runtime: { platform: exists(path.join(dir, 'Dockerfile')) ? 'Docker' : null, port: null },
      secret_management: [] as any[], citations: [ctx.citeLine(pkgFile, 1)],
    };
    if (/front-?end|gateway|bff|web|ui/i.test(svc)) service.consumer_type = /bff/i.test(svc) ? 'BFF' : 'Gateway';
    out.services.push(service);
    out.stats.node_services++;

    // Mount prefixes: app.use('/prefix', ident) where ident is a required local module.
    const prefixOf = new Map<string, string>();
    for (const m of mods.values()) {
      for (const call of calls(m.root)) {
        const fn = call.childForFieldName('function');
        if (fn?.type !== 'member_expression' || fn.childForFieldName('property')?.text !== 'use') continue;
        const args = argsOf(call);
        if (args.length < 2 || !isStr(args[0])) continue;
        const target = args.at(-1)!;
        const file = target.type === 'identifier' ? m.requires.get(target.text) : target.type === 'call_expression' && target.childForFieldName('function')?.text === 'require' ? resolveRequire(m.file, strVal(argsOf(target)[0]) ?? '') : null;
        if (file && !file.startsWith('pkg:')) prefixOf.set(file, strVal(args[0])!);
      }
    }
    startSockets();
    // Global middleware (app.use(authMiddleware)); io.use(...) guards sockets, not routes.
    const globalAuth: string[] = [];
    for (const m of mods.values())
      for (const call of calls(m.root)) {
        const fn = call.childForFieldName('function');
        if (fn?.type === 'member_expression' && fn.childForFieldName('property')?.text === 'use' && !socketOf(fn.childForFieldName('object'), m)) {
          const a = argsOf(call);
          const last = a.at(-1);
          if (last && a.length === 1 && AUTH_MW.test(last.text) && !/cookieParser|bodyParser|session\(\{/i.test(last.text)) globalAuth.push(last.text.slice(0, 60));
        }
      }

    const socketScope = middlewareScope();

    const stores = new Map<string, any>();
    const storeFor = (engine: string, cite?: Citation) => {
      let ds = [...stores.values()].find((s) => s.engine === engine);
      if (!ds) {
        ds = { key: `${svc}|${engine}|default`, service: svc, engine, instance_name: null, connection: { credential_source: 'Unknown' }, containers: [], access: [], citations: cite ? [cite] : [] };
        stores.set(ds.key, ds);
      }
      return ds;
    };
    // Datastore connections.
    for (const m of mods.values()) {
      for (const call of calls(m.root)) {
        const fnText = call.childForFieldName('function')?.text ?? '';
        const args = argsOf(call);
        let engine: string | null = null;
        if (/(^|\.)(createConnection|createPool|createPoolCluster)$/.test(fnText) && /mysql|pool|connection/i.test(fnText + JSON.stringify(Object.keys(deps)))) engine = 'mysql' in deps || 'mysql2' in deps ? 'MySQL' : 'pg' in deps ? 'PostgreSQL' : 'SQL';
        else if (/MongoClient\.connect|mongoose\.connect|mongoose\.createConnection/.test(fnText)) engine = 'MongoDB';
        else if (/(redis|ioredis)?\.?createClient$/.test(fnText) && ('redis' in deps || 'ioredis' in deps)) engine = 'Redis';
        if (!engine) continue;
        const cite = ctx.cite(m.file, call);
        const ds = storeFor(engine, cite);
        const cfg = args[0];
        const conn: any = { citations: [cite], auth_method: 'Unknown', credential_source: 'Unknown' };
        if (cfg?.type === 'object') {
          const pw = prop(cfg, 'password') ?? prop(cfg, 'pass');
          const host = prop(cfg, 'host');
          if (host) conn.host = { kind: 'literal', value: evalJs(host, m, mods) };
          if (pw) {
            const v = evalJs(pw, m, mods);
            conn.auth_method = 'Password';
            conn.credential_source = /\$\{env:/.test(v) ? 'env' : 'static_config';
            conn.has_literal_default_password = !/\$\{env:[^}:]+\}/.test(v) && !/^\{/.test(v);
          }
          conn.tls = prop(cfg, 'ssl') || prop(cfg, 'tls') ? true : null;
        } else if (cfg) {
          const url = evalJs(cfg, m, mods);
          conn.host = { kind: /\$\{env:/.test(url) ? 'env' : 'literal', value: url.replace(/\/\/[^@/]*@/, '//') };
          const pw = /:\/\/[^:/]+:([^@]+)@/.exec(url)?.[1];
          conn.auth_method = pw ? 'Password' : 'None';
          if (pw) {
            conn.credential_source = pw.includes('${env:') ? 'env' : 'static_config';
            conn.has_literal_default_password = !pw.includes('${env:');
          }
          conn.tls = /ssl=true|tls=true|^rediss:/.test(url) ? true : null;
        }
        ds.connection = conn;
        // Values resolved from identifiers (e.g. HOST/PASSWORD constants) are cited at their declarations.
      }
    }

    /** Execution steps, datastore access and outbound calls of one endpoint from the steps its handler walk collected. */
    const emitExec = (key: string, steps: any[]) => {
      const exec: any[] = [];
      let order = 1;
      const seenCall = new Set<string>();
      for (const s of steps) {
        if (s.kind === 'db') {
          const ds = storeFor(s.engine);
          if (s.container && !ds.containers.some((c: any) => c.name === s.container))
            ds.containers.push({ name: s.container, kind: s.engine === 'MongoDB' ? 'collection' : s.engine === 'Redis' ? 'key_pattern' : 'table', schema_source: 'inferred_from_code', fields: s.fields ?? [], citations: [s.citation] });
          exec.push({ step_order: order++, step_type: 'DB_Query', target_type: 'datastore', target_ref: `${ds.key}#${s.container}`, operation: s.op, summary: s.summary, citation: s.citation, ...conditionField(s.citation) });
          if (!ds.access.some((a: any) => a.endpoint === key && a.container === s.container && a.operation === s.op)) ds.access.push({ endpoint: key, container: s.container, operation: s.op });
        } else {
          const ck = `${s.citation.file_path}:${s.citation.line_start}@${key}`;
          if (seenCall.has(ck)) continue;
          seenCall.add(ck);
          const call: any = { key: ck, service: svc, source_endpoint: key, step_order: order, protocol: s.protocol, method: s.method, url_template: s.url, topic: s.topic, is_async: s.kind === 'publish' || undefined, auth: { identity_propagation: s.forwardsAuth ? 'forwarded_user_token' : 'Unknown', source: 'parser' }, request_fields: s.fields ?? [], citations: [s.citation] };
          out.outbound_calls.push(call);
          exec.push({ step_order: order++, step_type: s.kind === 'publish' ? 'Publish_Event' : 'Outbound_Call', target_type: 'outbound_call', target_ref: ck, summary: s.summary, citation: s.citation, ...conditionField(s.citation) });
        }
      }
      return exec;
    };

    // Endpoints.
    let expected = 0;
    const seen = new Set<string>();
    /** A consumer or scheduled job: walked into its handler like a route, with no request auth. */
    const addTriggered = (m: Mod, protocol: string, path: string, handler: { node: Node; mod: Mod } | null, at: Node, extra: Record<string, any> = {}) => {
      expected++;
      const key = `${svc}|N/A|${path}`;
      if (seen.has(key)) return;
      seen.add(key);
      const steps: any[] = [];
      if (handler) walkHandler(handler.node, handler.mod, key, steps, new Map(), { session: false, cookie: false, authHeader: false, jwtVerify: false, validators: new Set<string>() }, new Set(), 0);
      const job = protocol === 'Scheduled';
      out.endpoints.push({
        key, service: svc, protocol, method: 'N/A', path, ...extra,
        handler: handler ? { file: ctx.rel(handler.mod.file), symbol: fnName(handler.node) ?? path, line_start: handler.node.startPosition.row + 1, line_end: handler.node.endPosition.row + 1 } : { file: ctx.rel(m.file), symbol: null },
        authn: { mechanism: 'N/A', notes: job ? "Scheduled job; runs with the service's own identity" : `Message consumer${handler ? '' : '; the handler could not be resolved, so its steps are not in the model'}`, source: 'parser' },
        authz: { model: 'N/A', source: 'parser' }, input_validation: { library: 'N/A', source: 'parser' },
        citations: [ctx.cite(m.file, at)], execution_steps: emitExec(key, steps),
      });
    };
    /** The function's own name, or "timer <file>:<line>" for an anonymous one, for a job's path. */
    const jobName = (m: Mod, h: { node: Node; mod: Mod } | null, at: Node, kind = 'job') => fnName(h?.node ?? null) ?? `${kind} ${path.basename(m.file)}:${at.startPosition.row + 1}`;
    const redisDep = 'redis' in deps || 'ioredis' in deps;
    /** Callback registered on the same client object, e.g. consumer.run({ eachMessage }) or sub.on('message', fn). */
    const sibling = (m: Mod, objText: string, method: string, pick: (args: Node[]) => Node | null) => {
      for (const c of calls(m.root)) {
        const f = c.childForFieldName('function');
        if (f?.type !== 'member_expression' || f.childForFieldName('property')?.text !== method || f.childForFieldName('object')?.text !== objText) continue;
        const n = pick(argsOf(c));
        const h = n ? resolveFn(n, m, mods) : null;
        if (h) return h;
      }
      return null;
    };
    const enclosingFn = (n: Node, m: Mod) => {
      for (let p = n.parent; p; p = p.parent) if (['function_declaration', 'function_expression', 'function', 'arrow_function', 'method_definition'].includes(p.type)) return { node: p, mod: m };
      return null;
    };
    const topicsOf = (n: Node | null, m: Mod): string[] => (!n ? [] : n.type === 'array' ? n.namedChildren.map((x) => evalJs(x, m, mods)) : [evalJs(n, m, mods)]);
    function triggeredEntries(m: Mod) {
      for (const call of calls(m.root)) {
        const fn = call.childForFieldName('function');
        const fnText = fn?.text ?? '';
        const args = argsOf(call);
        const objText = fn?.type === 'member_expression' ? fn.childForFieldName('object')!.text : '';
        const p0 = fn?.type === 'member_expression' ? fn.childForFieldName('property')!.text : fnText;
        const last = args.at(-1) ?? null;
        // kafkajs: consumer.subscribe({ topic | topics }) + consumer.run({ eachMessage | eachBatch })
        if (p0 === 'subscribe' && args[0]?.type === 'object' && (prop(args[0], 'topic') || prop(args[0], 'topics'))) {
          const h = sibling(m, objText, 'run', (a) => (a[0]?.type === 'object' ? prop(a[0], 'eachMessage') ?? prop(a[0], 'eachBatch') : null));
          for (const t of topicsOf(prop(args[0], 'topic') ?? prop(args[0], 'topics'), m)) addTriggered(m, 'Kafka_Consumer', t, h, call);
          continue;
        }
        // amqplib: channel.consume(queue, handler)
        if (p0 === 'consume' && args.length >= 2 && !/sqs/i.test(objText)) {
          const t = evalJs(args[0], m, mods);
          if (t && t !== '{?}') addTriggered(m, 'RabbitMQ_Consumer', t, args[1] ? resolveFn(args[1], m, mods) : null, call);
          continue;
        }
        // sqs-consumer: Consumer.create({ queueUrl, handleMessage })
        if (/(^|\.)Consumer\.create$/.test(fnText) && args[0]?.type === 'object' && prop(args[0], 'queueUrl')) {
          const hn = prop(args[0], 'handleMessage') ?? prop(args[0], 'handleMessageBatch');
          addTriggered(m, 'SQS_Consumer', evalJs(prop(args[0], 'queueUrl'), m, mods), hn ? resolveFn(hn, m, mods) : null, call);
          continue;
        }
        // AWS SDK receive loops: new ReceiveMessageCommand({ QueueUrl }) / sqs.receiveMessage({ QueueUrl }): the enclosing function handles it.
        const recv = call.type === 'call_expression' && p0 === 'receiveMessage' && args[0]?.type === 'object' ? args[0] : null;
        if (recv && prop(recv, 'QueueUrl')) {
          addTriggered(m, 'SQS_Consumer', evalJs(prop(recv, 'QueueUrl'), m, mods), enclosingFn(call, m), call);
          continue;
        }
        // Redis pub/sub: node-redis v4 subscribe(ch, listener) / pSubscribe; ioredis/v3 subscribe(ch...) + on('message').
        if (redisDep && /^(subscribe|pSubscribe|psubscribe|sSubscribe|ssubscribe)$/.test(p0) && args.length && args[0].type !== 'object') {
          const pattern = /^p/i.test(p0);
          const isFn = (a: Node) => ['arrow_function', 'function_expression', 'function'].includes(a.type) || (a.type === 'identifier' && m.functions.has(a.text));
          const chans = args.filter((a) => !isFn(a)).flatMap((a) => topicsOf(a, m)).filter((c) => c && !/^\{.*\}$/.test(c));
          // node-redis v4+ passes the listener to subscribe; ioredis and node-redis v3 deliver through on('message' | 'pmessage').
          const v3 = 'ioredis' in deps || /^[~^]?[0-3]\./.test(String(deps.redis ?? ''));
          const inline = !v3 && last && isFn(last) ? resolveFn(last, m, mods) : null;
          const h = inline ?? sibling(m, objText, 'on', (a) => (a[0] && /^p?message(Buffer)?$/.test(strVal(a[0]) ?? '') && strVal(a[0])!.startsWith('p') === pattern ? a[1] ?? null : null));
          for (const c of chans) addTriggered(m, 'Redis_Consumer', c, h, call, pattern && /[*?[]/.test(c) ? { topic_pattern: true } : {});
          continue;
        }
        // Schedules: node-cron, node-schedule, setInterval
        if ((/(^|\.)schedule$/.test(fnText) && 'node-cron' in deps) || (/(^|\.)scheduleJob$/.test(fnText) && 'node-schedule' in deps)) {
          // node-cron: schedule(spec, fn, options); node-schedule: scheduleJob([name,] spec, fn).
          const cronLib = /schedule$/.test(fnText) && !/scheduleJob$/.test(fnText);
          const h = cronLib ? (args[1] ? resolveFn(args[1], m, mods) : null) : last ? resolveFn(last, m, mods) : null;
          const specNode = cronLib ? args[0] : args.length > 2 ? args[1] : args[0];
          const spec = specNode ? (specNode.type === 'object' ? specNode.text.replace(/\s+/g, ' ') : evalJs(specNode, m, mods)) : null;
          addTriggered(m, 'Scheduled', jobName(m, h, call), h, call, { schedule: spec ? `cron ${spec}` : 'schedule not resolved' });
          continue;
        }
        if (fnText === 'setInterval' && args.length >= 2) {
          // Started per connection: part of that socket's endpoint, which already has its steps.
          if (inSocket(call, m)) continue;
          const h = resolveFn(args[0], m, mods);
          if (h) addTriggered(m, 'Scheduled', jobName(m, h, call, 'timer'), h, call, { schedule: `every ${evalJs(args[1], m, mods).replace(/^\{(.*)\}$/, '$1')} ms` });
          continue;
        }
        if (/(^|\.)CronJob\.from$/.test(fnText) && args[0]?.type === 'object') {
          const h = prop(args[0], 'onTick') ? resolveFn(prop(args[0], 'onTick')!, m, mods) : null;
          addTriggered(m, 'Scheduled', jobName(m, h, call), h, call, { schedule: `cron ${evalJs(prop(args[0], 'cronTime'), m, mods)}` });
        }
      }
      for (const nx of descend(m.root, 'new_expression')) {
        const ctor = nx.childForFieldName('constructor')?.text ?? '';
        const args = nx.childForFieldName('arguments')?.namedChildren ?? [];
        if (/(^|\.)CronJob$/.test(ctor) && args.length >= 2) {
          const h = resolveFn(args[1], m, mods);
          addTriggered(m, 'Scheduled', jobName(m, h, nx), h, nx, { schedule: `cron ${evalJs(args[0], m, mods)}` });
        } else if (ctor === 'Worker' && ('bullmq' in deps) && args.length >= 2) {
          addTriggered(m, 'BullMQ_Consumer', evalJs(args[0], m, mods), resolveFn(args[1], m, mods), nx);
        } else if (ctor === 'Queue' && 'bull' in deps && args[0]) {
          // Bull: const q = new Queue('name'); q.process(handler)
          const v = nx.parent?.type === 'variable_declarator' ? nx.parent.childForFieldName('name')?.text : null;
          const h = v ? sibling(m, v, 'process', (a) => a.at(-1) ?? null) : null;
          if (h) addTriggered(m, 'BullMQ_Consumer', evalJs(args[0], m, mods), h, nx);
        }
      }
      // NestJS decorators on class methods: @Cron / @Interval, @EventPattern / @MessagePattern.
      for (const md of descend(m.root, 'method_definition')) {
        const decos = [...md.namedChildren.filter((c) => c.type === 'decorator')];
        for (let s = md.previousNamedSibling; s?.type === 'decorator'; s = s.previousNamedSibling) decos.push(s);
        for (const d of decos) {
          const c = d.namedChildren[0];
          if (c?.type !== 'call_expression') continue;
          const name = c.childForFieldName('function')?.text ?? '';
          const a = argsOf(c);
          const h = { node: md, mod: m };
          const cls = (() => { for (let p = md.parent; p; p = p.parent) if (/^(class|class_declaration|abstract_class_declaration)$/.test(p.type)) return p.childForFieldName('name')?.text ?? null; return null; })();
          const sym = `${cls ? cls + '.' : ''}${md.childForFieldName('name')?.text}`;
          if (name === 'Cron' && a[0]) addTriggered(m, 'Scheduled', sym, h, d, { schedule: `cron ${evalJs(a[0], m, mods).replace(/^\{CronExpression\.(\w+)\}$/, '$1')}` });
          else if (name === 'Interval' && a.length) addTriggered(m, 'Scheduled', sym, h, d, { schedule: `every ${evalJs(a.at(-1)!, m, mods).replace(/^\{(.*)\}$/, '$1')} ms` });
          else if ((name === 'EventPattern' || name === 'MessagePattern') && a[0]) addTriggered(m, 'Event_Consumer', evalJs(a[0], m, mods), h, d);
        }
      }
    }
    const socketAuth = (names: string[], text: string, how: string, cite: Citation) => ({
      mechanism: /jwt|jose|bearer|token/i.test(text) ? 'JWT_Custom' : /session|cookie|passport/i.test(text) ? 'Session_Cookie' : 'Custom_Middleware',
      issuer_or_verifier: names.join(', ').slice(0, 200), notes: how, source: 'parser', citations: [cite],
    });
    /** One WebSocket endpoint: a connection (no event) or a message handler, walked by the caller. */
    const addSocket = (path: string, event: string | null, h: FnRef | null, at: Node, m: Mod, authn: any, fields: Map<string, any>, signals: any, steps: any[], extra: Record<string, any> = {}, roles: string[] = [], tag = '') => {
      const p = `${path}${event ? ` ${event}` : ''}${tag}`;
      const key = `${svc}|WS|${p}`;
      const cite = ctx.cite(m.file, at);
      for (const x of path.matchAll(/\{(\w+)\}/g)) if (!fields.has(`path.${x[1]}`)) fields.set(`path.${x[1]}`, { name: x[1], location: 'path', required: true });
      const message = [...fields.values()].some((f) => f.location === 'message');
      const validators = [...signals.validators];
      out.endpoints.push({
        key, service: svc, protocol: 'WebSocket', method: 'WS', path: p, ...extra,
        handler: h ? { file: ctx.rel(h.mod.file), symbol: fnName(h.node) ?? `on ${event ?? 'connection'}`, line_start: h.node.startPosition.row + 1, line_end: h.node.endPosition.row + 1 } : { file: ctx.rel(m.file), symbol: null },
        authn, authz: { model: roles.length ? 'RBAC' : authn.mechanism === 'None' ? 'None' : 'Unknown', rules: roles.length ? roles : undefined, ownership_check: 'Unknown', source: 'parser' },
        input_validation: validators.length ? { library: validators[0], validated_surfaces: ['message'], source: 'parser', citations: [cite] } : { library: message ? 'None' : 'N/A', source: 'parser' },
        request_schema: [...fields.values()], citations: [cite], execution_steps: emitExec(key, steps),
      });
    };
    /** What proves who opened a socket when no middleware does: a token or session read in the connection handler. */
    const handshakeAuth = (signals: any, cite: Citation, not: string[] = []) =>
      signals.jwtVerify || signals.authHeader ? { mechanism: signals.jwtVerify ? 'JWT_Custom' : 'Bearer_Header_Custom', notes: 'Token checked inside the connection handler (no middleware)', source: 'parser', citations: [cite] }
      : signals.session || signals.cookie ? { mechanism: 'Session_Cookie', notes: 'The connection handler reads the session or cookies; check whether anonymous sockets are rejected', source: 'parser', citations: [cite] }
      : { mechanism: 'None', notes: [...new Set([...not, signals.why].filter(Boolean))].map((x) => `${x}.`).join(' ') || 'No handshake check found: no io.use / verifyClient middleware and no token or session checked when the socket connects', source: 'parser', citations: [cite] };

    /** Every connection handler of one namespace or ws server, its messages, and what authenticates the handshake. */
    function socketEndpoints() {
      const groups: { s: Sock; on: { h: FnRef | null; at: Node; m: Mod }[] }[] = [];
      const guards: { s: Sock; path: string | null; names: string[]; text: string; cite: Citation; how: string; why: string }[] = [];
      /** 'io' stands for a server that could not be traced to where it is made. */
      const same = (a: Sock, b: Sock) => a.lib === b.lib && (a.def === b.def || a.def === 'io' || b.def === 'io');
      const oldIo = /^[~^]?[012]\./.test(String(deps['socket.io'] ?? ''));
      for (const m of mods.values())
        for (const call of calls(m.root)) {
          const fn = call.childForFieldName('function');
          if (fn?.type !== 'member_expression') continue;
          const p0 = fn.childForFieldName('property')!.text;
          const obj = fn.childForFieldName('object')!;
          const a = argsOf(call);
          if (p0 === 'use' && a[0]) {
            // io.engine.use(...) runs for every handshake; io.use(...) only for its own namespace since socket.io v3.
            const engine = obj.type === 'member_expression' && obj.childForFieldName('property')!.text === 'engine';
            const s = socketOf(engine ? obj.childForFieldName('object') : obj, m);
            if (!s) continue;
            const c = guardCheck(a[0], m);
            if (!c.ok && !c.why) continue;
            const name = a[0].type === 'identifier' || a[0].type === 'member_expression' ? a[0].text : a[0].type === 'call_expression' ? c.name ?? a[0].childForFieldName('function')!.text : 'inline middleware';
            guards.push({ s, path: engine || (oldIo && s.path === '/') ? null : s.path, names: [name], text: c.text, cite: ctx.cite(m.file, call), how: `Checked when the socket connects (${fn.text}), so it covers every message on it`, why: c.ok ? '' : `${name} runs when the socket connects, but ${c.why}` });
            continue;
          }
          if (!/^(on|once|addListener)$/.test(p0) || !/^connect(ion)?$/.test(strVal(a[0]) ?? '')) continue;
          const s = socketOf(obj, m);
          if (!s || a.length < 2) continue;
          let g = groups.find((x) => x.s.path === s.path && same(x.s, s));
          if (!g) groups.push((g = { s, on: [] }));
          g.on.push({ h: resolveFn(a[1], m, mods), at: call, m });
        }
      const paths = new Set<string>();
      for (const { s, on } of groups) {
        const p = s.path;
        // A second server on the same path listens elsewhere: named after its port, so neither hides the other.
        const tag = paths.has(p) ? serverTag(s) : '';
        paths.add(p);
        const key = `${svc}|WS|${p}${tag}`;
        const mine = guards.filter((g) => same(g.s, s) && (g.path === p || g.path === null));
        const opt = optionGuard(s);
        const guard = mine.find((g) => g.path === p && !g.why) ?? mine.find((g) => !g.why) ?? (opt?.why ? null : opt);
        const not = [...mine.map((g) => g.why), opt?.why ?? ''].filter(Boolean);
        const signals = newSocketSignals();
        const fields = new Map<string, any>();
        const steps: any[] = [];
        queue = [];
        socketKeys.add(key);
        for (const { h } of on) if (h) withBound(h, [s], () => { walkHandler(h.node, h.mod, key, steps, fields, signals, new Set(), 0, paramNames(h.node)[1] ?? ''); });
        const at = on[0];
        const authn = guard ? socketAuth(guard.names, guard.text, guard.how, guard.cite) : handshakeAuth(signals, ctx.cite(at.m.file, at.at), not);
        expected++;
        if (seen.has(key)) continue;
        seen.add(key);
        addSocket(p, null, at.h, at.at, at.m, authn, fields, signals, steps, { ...(s.lib === 'io' ? { handshake: true } : {}), ...(s.any ? { any_path: true } : {}) }, [], tag);
        socketEvents(p, authn, tag);
      }
      // Handlers registered in a way that could not be followed (handlers.forEach(h => h(io, socket))): still messages.
      if (!('socket.io' in deps)) return;
      const only = groups.filter((g) => g.s.lib === 'io');
      const at = only.length === 1 ? only[0].s : null;
      const strays = new Map<string, Sock>();
      queue = [];
      for (const m of mods.values())
        for (const call of calls(m.root)) {
          const fn = call.childForFieldName('function');
          if (fn?.type !== 'member_expression' || fn.childForFieldName('property')!.text !== 'on' || !/^(socket|sock)$/i.test(fn.childForFieldName('object')!.text)) continue;
          const [ev, cb] = argsOf(call);
          const outer = enclosingFn(call, m);
          if (!ev || !cb || !outer || inSocket(call, m) || !paramNames(outer.node).includes(fn.childForFieldName('object')!.text)) continue;
          const name = evalJs(ev, m, mods);
          const s = at ?? { lib: 'io' as const, path: '/', def: '', opts: null, mod: m };
          if (!SOCKET_LIFECYCLE.test(name)) queue.push({ event: name, h: resolveFn(cb, m, mods), at: call, mod: m, bound: new Map([...strays, [bindKey(outer.node, m, fn.childForFieldName('object')!.text), s]]) });
        }
      if (queue.length) {
        const p = at?.path ?? '/';
        const known = out.endpoints.find((e) => e.key === `${svc}|WS|${p}`);
        socketEvents(p, known?.authn ?? { mechanism: 'Unknown', notes: 'The connection these handlers belong to was not found', source: 'parser' });
      }
    }
    /** Endpoints for the messages the last walk queued (and those their own handlers register). */
    function socketEvents(p: string, authn: any, tag = '') {
      for (let i = 0; i < queue.length; i++) {
        const q = queue[i];
        const key = `${svc}|WS|${p} ${q.event}${tag}`;
        expected++;
        if (seen.has(key)) continue;
        seen.add(key);
        socketKeys.add(key);
        const steps: any[] = [];
        const signals = newSocketSignals();
        const fields = q.h ? payloadFields(q.h.node) : new Map<string, any>();
        const was = bound;
        bound = q.bound;
        if (q.h) walkHandler(q.h.node, q.h.mod, key, steps, fields, signals, new Set(), 0, '');
        bound = was;
        const own = authn.mechanism === 'None' && (signals.jwtVerify || signals.session) ? { ...handshakeAuth(signals, ctx.cite(q.mod.file, q.at)), notes: 'Checked inside the message handler; the connection itself is open' } : authn;
        addSocket(p, q.event, q.h, q.at, q.mod, own, fields, signals, steps, {}, [], tag);
      }
      queue = [];
    }
    /** verifyClient (ws), allowRequest (socket.io) or a check in the HTTP upgrade handler. */
    function optionGuard(s: Sock) {
      const opt = s.opts ? prop(s.opts, 'verifyClient') ?? prop(s.opts, 'allowRequest') ?? s.opts.namedChildren.find((c) => c.type === 'method_definition' && /^(verifyClient|allowRequest)$/.test(c.childForFieldName('name')!.text)) ?? null : null;
      if (opt) {
        const f = opt.type === 'method_definition' ? { node: opt, mod: s.mod } : opt.type === 'shorthand_property_identifier' ? namedFn(opt.text, s.mod) : null;
        const c = f ? bodyCheck(f, true) : guardCheck(opt, s.mod, true);
        const name = opt.type === 'method_definition' ? opt.childForFieldName('name')!.text : opt.type === 'identifier' || opt.type === 'member_expression' || opt.type === 'shorthand_property_identifier' ? opt.text : prop(s.opts!, 'verifyClient') ? 'verifyClient' : 'allowRequest';
        return { names: [name], text: c.text, how: 'Checked before the socket is accepted', cite: ctx.cite(s.mod.file, opt), why: c.ok ? '' : `${name} runs before the socket is accepted, but ${c.why || 'nothing in it was found to check who is connecting'}` };
      }
      if (s.upgrade) {
        const c = bodyCheck(s.upgrade);
        if (c.ok || c.why) return { names: ['upgrade handler'], text: c.text, how: 'Checked in the HTTP upgrade handler, before the socket is accepted', cite: ctx.cite(s.upgrade.mod.file, s.upgrade.node, false), why: c.ok ? '' : `The HTTP upgrade handler runs before the socket is accepted, but ${c.why}` };
      }
      return null;
    }
    /** app.ws('/path', mw, handler) and Fastify's { websocket: true } routes. */
    const socketRoute = (m: Mod, call: Node, full: string, args: Node[]) => {
      const key = `${svc}|WS|${full}`;
      expected++;
      if (seen.has(key)) return;
      seen.add(key);
      socketKeys.add(key);
      const h = resolveFn(args.at(-1)!, m, mods);
      const cite = ctx.cite(m.file, call);
      const steps: any[] = [];
      const fields = new Map<string, any>();
      const signals = newSocketSignals();
      if (h) withBound(h, [{ lib: 'ws', path: full, def: key, opts: null, mod: m }], () => { walkHandler(h.node, h.mod, key, steps, fields, signals, new Set(), 0, paramNames(h.node)[1] ?? 'req'); });
      // Fastify runs these hooks of the options object before it upgrades the connection.
      const own = args.slice(1, -1).flatMap((a) => (a.type !== 'object' ? [a] : ['onRequest', 'preParsing', 'preValidation', 'preHandler'].flatMap((k) => { const v = prop(a, k); return !v ? [] : v.type === 'array' ? v.namedChildren : [v]; })));
      const mw: string[] = [], not: string[] = [];
      for (const { n, m: at } of [...own.map((n) => ({ n, m })), ...socketScope(call, m, full)]) {
        const c = guardCheck(n, at);
        const name = n.type === 'arrow_function' || n.type.startsWith('function') ? 'inline middleware' : n.text.slice(0, 80);
        if (c.ok) mw.push(name);
        else if (c.why) not.push(`${name} runs before the socket is accepted, but ${c.why}`);
      }
      addSocket(full, null, h, call, m, mw.length ? socketAuth(mw, mw.join(), 'Route middleware, checked before the socket is accepted', cite) : handshakeAuth(signals, cite, not), fields, signals, steps, {}, mw.filter((x) => /role|admin|permission|scope/i.test(x)));
    };
    /** NestJS @WebSocketGateway classes: @SubscribeMessage methods, handleConnection, and guards on either. */
    function gateways(m: Mod) {
      for (const type of ['class_declaration', 'class'])
        for (const cls of descend(m.root, type)) {
          const s = gatewayOf(cls, m);
          if (!s) continue;
          const body = cls.childForFieldName('body')!;
          const methods = body.namedChildren.filter((c) => c.type === 'method_definition');
          const guardNames = (n: Node) => decoratorsOf(n).filter((d) => decoName(d) === 'UseGuards').flatMap((d) => argsOf(d.namedChildren[0]).map((a) => a.text));
          const clsGuards = guardNames(cls);
          const conn = methods.find((x) => x.childForFieldName('name')!.text === 'handleConnection') ?? null;
          const run = (event: string | null, md: Node | null, at: Node) => {
            const key = `${svc}|WS|${s.path}${event ? ` ${event}` : ''}`;
            expected++;
            if (seen.has(key)) return;
            seen.add(key);
            socketKeys.add(key);
            const steps: any[] = [];
            const signals = newSocketSignals();
            const fields = md && event ? payloadFields(md) : new Map<string, any>();
            const h = md ? { node: md, mod: m } : null;
            if (h) withBound(h, paramNames(md!).map((_n, i) => (/ConnectedSocket|:\s*(Socket|WebSocket)\b/.test(paramNodes(md!)[i].text) || (!event && i === 0) ? s : null)), () => { walkHandler(h.node, m, key, steps, fields, signals, new Set(), 0, ''); });
            if (/ValidationPipe/.test([...decoratorsOf(cls), ...(md ? decoratorsOf(md) : [])].map((d) => d.text).join())) signals.validators.add('class-validator');
            // Nest runs guards for messages only: handleConnection is open to anyone.
            const gs = event ? [...new Set([...clsGuards, ...(md ? guardNames(md) : [])])] : [];
            const cite = ctx.cite(m.file, at);
            connSignals ??= signals;
            const authn = gs.length ? socketAuth(gs, gs.join(), 'NestJS guard, run for each message', cite) : handshakeAuth(connSignals, cite, clsGuards.length ? [`${clsGuards.join(', ')} guards the messages only: NestJS does not run guards when a socket connects`] : []);
            addSocket(s.path, event, h, at, m, authn, fields, signals, steps, event ? {} : { handshake: true }, gs.filter((x) => /role|admin|permission|scope/i.test(x)));
          };
          let connSignals: any = null;
          run(null, conn, conn ?? decoratorsOf(cls).find((d) => decoName(d) === 'WebSocketGateway')!);
          for (const md of methods) for (const d of decoratorsOf(md)) if (decoName(d) === 'SubscribeMessage' && argsOf(d.namedChildren[0])[0]) run(evalJs(argsOf(d.namedChildren[0])[0], m, mods), md, d);
        }
    }
    socketEndpoints();
    /** Connections to other services opened outside any handler, when the service starts. */
    function socketClients(m: Mod) {
      const steps: any[] = [];
      for (const nx of descend(m.root, 'new_expression')) {
        const url = nx.childForFieldName('arguments')?.namedChildren[0];
        if (url && isWsClient(nx, m) && !connected.has(`${m.file}:${nx.startIndex}`)) connectStep(nx, url, ctx.cite(m.file, nx), m, steps);
      }
      for (const c of calls(m.root)) if (m.requires.get(c.childForFieldName('function')!.text) === 'pkg:socket.io-client' && argsOf(c)[0] && !connected.has(`${m.file}:${c.startIndex}`)) connectStep(c, argsOf(c)[0], ctx.cite(m.file, c), m, steps);
      for (const s of steps) out.outbound_calls.push({ key: `${s.citation.file_path}:${s.citation.line_start}@${svc}`, service: svc, source_endpoint: null, protocol: s.protocol, method: s.method, url_template: s.url, auth: { identity_propagation: 'Unknown', source: 'parser' }, request_fields: [], citations: [s.citation] });
    }
    /** One HTTP route, walked into its handler. */
    const addRest = (m: Mod, at: Node, method: string, full: string, symbol: string, handlerNode: FnRef | null, middleware: string[], before: any = null) => {
      expected++;
      const key = `${svc}|${method}|${full}`;
      if (seen.has(key)) return;
      seen.add(key);
      const cite = ctx.cite(m.file, at);
      const ep: any = { key, service: svc, protocol: 'REST', method, path: full, handler: { file: ctx.rel(m.file), symbol: handlerNode?.mod.functions.size ? symbol : null }, citations: [cite] };
      if (handlerNode && handlerNode.mod.file === m.file) Object.assign(ep.handler, { line_start: handlerNode.node.startPosition.row + 1, line_end: handlerNode.node.endPosition.row + 1 });
      const fields = new Map<string, any>();
      const signals = { session: false, cookie: false, authHeader: false, jwtVerify: false, validators: new Set<string>() };
      const steps: any[] = [];
      if (handlerNode) walkHandler(handlerNode.node, handlerNode.mod, key, steps, fields, signals, new Set(), 0);
      for (const p of [...full.matchAll(/\{(\w+)\}/g)].map((x) => x[1])) if (!fields.has(`path.${p}`)) fields.set(`path.${p}`, { name: p, location: 'path', required: true });
      ep.request_schema = [...fields.values()];
      // AuthN
      const mwAuth = middleware.filter((x) => AUTH_MW.test(x));
      if (mwAuth.length || globalAuth.length) ep.authn = { mechanism: signals.jwtVerify || mwAuth.some((x) => /jwt|token|bearer/i.test(x)) ? 'JWT_Custom' : /session|login/i.test(mwAuth.join()) ? 'Session_Cookie' : 'Custom_Middleware', issuer_or_verifier: [...mwAuth, ...globalAuth].join(', '), source: 'parser', citations: [cite] };
      else if (signals.jwtVerify || signals.authHeader) ep.authn = { mechanism: signals.jwtVerify ? 'JWT_Custom' : 'Bearer_Header_Custom', notes: 'Token read inside the handler (no middleware)', source: 'parser', citations: [cite] };
      else if (signals.session || signals.cookie) ep.authn = { mechanism: 'Session_Cookie', notes: `Handler reads ${signals.session ? 'req.session' : 'cookies'} for identity; enforcement is not a middleware, check whether anonymous requests are rejected`, source: 'parser', citations: [cite] };
      else ep.authn = { mechanism: 'None', notes: 'No auth middleware, session or token handling detected for this route', source: 'parser', citations: [cite] };
      if (before && ep.authn.mechanism === 'None') ep.authn = before;
      ep.authz = { model: mwAuth.some((x) => /role|admin|permission|scope/i.test(x)) ? 'RBAC' : ep.authn.mechanism === 'None' ? 'None' : 'Unknown', rules: mwAuth.length ? mwAuth : undefined, ownership_check: 'Unknown', source: 'parser' };
      const hasBody = [...fields.values()].some((f) => f.location === 'body');
      const validators = [...signals.validators, ...middleware.filter((x) => VALID_MW.test(x))];
      ep.input_validation = validators.length ? { library: validators[0], validated_surfaces: ['body'], source: 'parser', citations: [cite] } : { library: hasBody ? 'None' : 'N/A', source: 'parser' };
      ep.execution_steps = emitExec(key, steps);
      out.endpoints.push(ep);
    };
    /** Next.js API routes: the file is the path. pages/api files answer the methods they compare req.method with. */
    function nextRoutes(m: Mod) {
      const rel = path.relative(dir, m.file).split(path.sep).join('/');
      const file = /^(?:src\/)?(?:pages\/(api(?:\/.*)?)|app\/((?:.*\/)?)route)\.[cm]?[jt]s$/.exec(rel);
      if (!file) return;
      const full = joinPath('/', (file[1] ?? file[2]).split('/').filter((x) => x && !/^(\(.*\)|@.*|index)$/.test(x)).map((x) => x.replace(/^\[{1,2}(?:\.{3})?(\w+)\]{1,2}$/, '{$1}')).join('/'));
      /** export default withAuth(handler): the wrapper's name stands for the check it does. */
      const unwrapped = (name: string): { h: FnRef | null; at: Node; mw: string[] } | null => {
        const own = m.exportFns.get(name);
        if (own) return { h: { node: own, mod: m }, at: own, mw: [] };
        let v = m.exportVals.get(name) ?? null;
        const at = v;
        const mw: string[] = [];
        while (v?.type === 'call_expression') {
          mw.push(v.childForFieldName('function')!.text.slice(0, 80));
          const inner: Node | undefined = argsOf(v).find((a) => a.type === 'call_expression' || resolveFn(a, m, mods));
          const h = inner ? resolveFn(inner, m, mods) : null;
          if (h) return { h, at: at!, mw };
          v = inner ?? null;
        }
        return at ? { h: null, at, mw } : null;
      };
      if (file[1] == null) {
        for (const v of ['GET', 'POST', 'PUT', 'PATCH', 'DELETE']) { const x = unwrapped(v); if (x) addRest(m, x.at, v, full, `${v} ${full}`, x.h, x.mw, edge?.(full)); }
        return;
      }
      const x = unwrapped('default');
      if (!x) return;
      const methods = [...new Set([...m.root.text.matchAll(/\.method\s*[!=]==?\s*['"]([A-Z]+)['"]|case\s+['"](GET|POST|PUT|PATCH|DELETE)['"]/g)].map((a) => a[1] ?? a[2]))];
      for (const v of methods.length ? methods : ['ANY']) addRest(m, x.at, v, full, `${v} ${full}`, x.h, x.mw, edge?.(full));
    }
    const edge = next ? edgeCheck(dir) : null;
    for (const m of mods.values()) {
      if ('@nestjs/websockets' in deps) gateways(m);
      const prefix = prefixOf.get(m.file) ?? '';
      // Next.js routes are files; `api.get('/x', opts)` in one is a call.
      for (const call of next ? [] : calls(m.root)) {
        const fn = call.childForFieldName('function');
        if (fn?.type !== 'member_expression') continue;
        const verb = fn.childForFieldName('property')?.text ?? '';
        const wsRoute = verb === 'ws' && ('express-ws' in deps || '@small-tech/express-ws' in deps);
        if (!VERBS.has(verb) && !wsRoute) continue;
        const args = argsOf(call);
        if (args.length < 2 || !isStr(args[0])) continue;
        const raw = strVal(args[0])!;
        if (!raw.startsWith('/') && raw !== '*') continue;
        // axios.post('/orders', body) has the shape of a route.
        if (HTTP_LIBS.has((m.requires.get(fn.childForFieldName('object')!.text) ?? '').replace(/^pkg:/, ''))) continue;
        if (wsRoute || (args[1].type === 'object' && prop(args[1], 'websocket')?.text === 'true')) {
          socketRoute(m, call, normPath(joinPath(prefix, raw)), args);
          continue;
        }
        const method = verb === 'del' ? 'DELETE' : verb === 'all' ? 'ANY' : verb.toUpperCase();
        addRest(m, call, method, normPath(joinPath(prefix, raw)), `${verb} ${raw}`, resolveFn(args.at(-1)!, m, mods), args.slice(1, -1).map((a) => a.text.slice(0, 80)));
      }
      triggeredEntries(m);
      socketClients(m);
      if (next) nextRoutes(m);
    }
    if ((!known && !decl && !next && !seen.size) || (!decl && !seen.size && declared.some((d) => d.dir.startsWith(dir + path.sep)))) {
      // Worker dependencies but no consumer or job found: a library, not a service. Likewise a root whose code all
      // belongs to services declared inside it.
      out.services.pop();
      out.stats.node_services--;
      continue;
    }
    service.coverage = { expected_endpoints: expected, extracted_endpoints: seen.size, estimated: false };
    out.datastores.push(...stores.values());
  }
  out.reach.methods = [...reachedBy.values()].map((r) => ({ file: r.file, start: r.start, end: r.end, endpoints: [...r.eps] }));
  return out;

  // ---------------- helpers ----------------

  function walkHandler(fnNode: Node, m: Mod, epKey: string, steps: any[], fields: Map<string, any>, signals: any, visiting: Set<string>, depth: number, req?: string) {
    const sig = `${m.file}:${fnNode.startIndex}`;
    if (visiting.has(sig) || depth > 3) return;
    visiting.add(sig);
    const socket = socketKeys.has(epKey);
    if (socket) socketFns.add(sig);
    const file = ctx.rel(m.file), start = fnNode.startPosition.row + 1;
    const r = reachedBy.get(`${file}:${start}`) ?? reachedBy.set(`${file}:${start}`, { file, start, end: fnNode.endPosition.row + 1, eps: new Set() }).get(`${file}:${start}`)!;
    r.eps.add(epKey);
    const params = fnNode.childForFieldName('parameters')?.namedChildren.map((p) => p.text) ?? (fnNode.childForFieldName('parameter') ? [fnNode.childForFieldName('parameter')!.text] : []);
    const reqName = (depth === 0 ? req ?? params[0]?.split(':')[0] ?? 'req' : 'req').replace(/[^\w$]/g, '').replace(/\$/g, '\\$') || 'req';
    const body = fnNode.childForFieldName('body') ?? fnNode;
    if (socket) {
      const c = depth ? null : bodyCheck({ node: fnNode, mod: m });
      if (c?.ok) signals[c.by] = true;
      else if (c?.why && c.why !== LOADS) signals.why = `The connection handler runs, but ${c.why}`;
      if (/\b(request|handshake)\.session\??\.\w*(user|uid|account|auth|login|email|passport)/i.test(body.text)) signals.session = true;
    }
    /** Message handlers inside this function: endpoints of their own, so their steps are not this one's. */
    const apart: [number, number][] = [];
    if (socket) for (const c of calls(body)) {
      const on = c.childForFieldName('function');
      const [ev, cb] = argsOf(c);
      if (!cb || on?.type !== 'member_expression' || !/^(on|once)$/.test(on.childForFieldName('property')!.text) || SOCKET_LIFECYCLE.test(evalJs(ev, m, mods)) || socketOf(on.childForFieldName('object'), m)?.lib !== 'io') continue;
      const h = resolveFn(cb, m, mods);
      if (h?.mod === m && h.node.startIndex > fnNode.startIndex && h.node.endIndex <= fnNode.endIndex) apart.push([h.node.startIndex, h.node.endIndex]);
    }
    // request fields
    for (const me of descend(body, 'member_expression')) {
      const t = me.text;
      const mm = new RegExp(`^${reqName}\\.(body|params|query|headers)\\.(\\w+)`).exec(t);
      if (mm && me.parent?.type !== 'member_expression') {
        const loc = mm[1] === 'params' ? 'path' : mm[1] === 'headers' ? 'header' : mm[1];
        if (loc === 'header' && !socket && /authorization/i.test(mm[2])) signals.authHeader = true;
        if (!fields.has(`${loc}.${mm[2]}`) && loc !== 'header') fields.set(`${loc}.${mm[2]}`, { name: mm[2], location: loc });
      }
      if (new RegExp(`^${reqName}\\.session\\b`).test(t)) signals.session = true;
      if (!socket && new RegExp(`^${reqName}\\.(signedC|c)ookies\\b`).test(t)) signals.cookie = true;
    }
    for (const d of descend(body, 'variable_declarator')) {
      const name = d.childForFieldName('name');
      const val = d.childForFieldName('value')?.text ?? '';
      // Next.js route handlers and other Request-based ones: const { sku } = await req.json()
      if (new RegExp(`^await\\s+${reqName}\\.json\\(\\)`).test(val) && name) for (const n of name.type === 'object_pattern' ? patternKeys(name) : accessed(body, name.text)) fields.set(`body.${n}`, { name: n, location: 'body' });
      if (/^(await\s+)?(getServerSession|getSession|getToken|auth|getAuth|currentUser)\(/.test(val) && 'next' in deps) signals.session = true;
      const mm = new RegExp(`^${reqName}\\.(body|params|query)$`).exec(val);
      if (mm && name?.type === 'object_pattern') for (const p of name.namedChildren) {
        const n = (p.childForFieldName('key') ?? p).text.split(/[:=]/)[0].trim();
        if (n) fields.set(`${mm[1]}.${n}`, { name: n, location: mm[1] === 'params' ? 'path' : mm[1] });
      }
    }
    for (const call of [...(body.type === 'call_expression' ? [body] : []), ...calls(body)]) {
      if (apart.some(([a, b]) => call.startIndex >= a && call.endIndex <= b)) continue;
      const fn = call.childForFieldName('function')!;
      const fnText = fn.text;
      const args = argsOf(call);
      const cite = ctx.cite(m.file, call);
      const head = fn.type === 'member_expression' ? fn.childForFieldName('object')!.text.split('.')[0] : fnText;
      const prop0 = fn.type === 'member_expression' ? fn.childForFieldName('property')!.text : '';
      const lib = m.requires.get(head);
      if (/jwt\.verify|jsonwebtoken|jose\.jwtVerify/.test(fnText)) signals.jwtVerify = true;
      if (/(^|\.)(validate|validateAsync|parse|safeParse)$/.test(fnText) && /joi|zod|schema|yup|ajv/i.test(fnText + [...m.requires.values()].join())) signals.validators.add(/zod/.test([...m.requires.values()].join()) ? 'zod' : /joi/.test([...m.requires.values()].join()) ? 'joi' : 'schema');
      if (!socket && /^(req|request)\.get$/.test(fnText) && args[0] && /authorization/i.test(args[0].text)) signals.authHeader = true;
      if (socketStep(call, fn, prop0, args, cite, m, epKey, steps, fields, (h) => underCall(call, () => walkHandler(h.node, h.mod, epKey, steps, fields, signals, visiting, depth + 1)))) continue;
      // HTTP clients
      const isHttp =
        (lib && HTTP_LIBS.has(lib.replace(/^pkg:/, ''))) || ['fetch', 'request', 'axios', 'got', 'superagent', 'needle', 'rp'].includes(head);
      if (isHttp && (fn.type === 'identifier' || ['get', 'post', 'put', 'delete', 'patch', 'del', 'head', 'request'].includes(prop0)) && args.length) {
        let urlNode: Node | null = args[0];
        let method = fn.type === 'member_expression' && prop0 !== 'request' ? (prop0 === 'del' ? 'DELETE' : prop0.toUpperCase()) : 'GET';
        let forwardsAuth = false;
        const opts = args[0].type === 'object' ? args[0] : args[1]?.type === 'object' ? args[1] : null;
        if (args[0].type === 'object') urlNode = prop(args[0], 'uri') ?? prop(args[0], 'url');
        else if (args[0].type === 'identifier') {
          const init = lastDecl(m, args[0].text, call);
          if (init?.type === 'object') {
            urlNode = prop(init, 'uri') ?? prop(init, 'url');
            const mm = prop(init, 'method');
            if (mm) method = evalJs(mm, m, mods).toUpperCase();
            if (/authorization|headers/i.test(init.text) && /req\.(headers|get)/.test(init.text)) forwardsAuth = true;
          }
        }
        if (opts) {
          const mm = prop(opts, 'method');
          if (mm) method = evalJs(mm, m, mods).toUpperCase();
          if (/req\.(headers|get|cookies|session)/.test(opts.text) && /headers|cookie|authorization/i.test(opts.text)) forwardsAuth = true;
        }
        const url = urlNode ? evalJs(urlNode, m, mods) : '{?}';
        const bodyNode = opts ? prop(opts, 'json') ?? prop(opts, 'body') ?? prop(opts, 'data') ?? prop(opts, 'form') : args[1] && ['post', 'put', 'patch'].includes(prop0) ? args[1] : null;
        const bodyFields = bodyNode?.type === 'object' ? bodyNode.namedChildren.filter((p) => p.type === 'pair' || p.type === 'shorthand_property_identifier').map((p) => ({ name: (p.childForFieldName('key') ?? p).text.replace(/['"]/g, '') })) : [];
        steps.push({ kind: 'call', protocol: 'REST', method, url, summary: `${method} ${url}`, citation: cite, forwardsAuth, fields: bodyFields });
        continue;
      }
      // SQL
      if (['query', 'execute'].includes(prop0) && args[0]) {
        const sql = evalJs(args[0], m, mods);
        const mm = SQL_RE.exec(sql);
        if (mm) {
          const op = /^select/i.test(mm[1]) ? 'read' : 'write';
          steps.push({ kind: 'db', engine: 'mysql' in deps || 'mysql2' in deps ? 'MySQL' : 'pg' in deps ? 'PostgreSQL' : 'SQL', container: mm[2], op, summary: sql.replace(/\s+/g, ' ').slice(0, 120), citation: cite });
          continue;
        }
      }
      // Mongo driver: db.collection('x').find()
      const coll = /\.collection\(\s*['"`]([\w.-]+)['"`]\s*\)\.(\w+)/.exec(fnText + '.' + prop0) ?? /collection\(\s*['"`]([\w.-]+)['"`]\s*\)/.exec(fnText);
      if (coll && prop0) {
        const op = /^(insert|update|delete|replace|remove|save|bulk|findOneAnd)/i.test(prop0) ? 'write' : 'read';
        steps.push({ kind: 'db', engine: 'MongoDB', container: coll[1], op, summary: `${coll[1]}.${prop0}`, citation: cite });
        continue;
      }
      // Mongoose models: Model.find(...)
      if (fn.type === 'member_expression' && /^[A-Z]\w*$/.test(head) && /^(find|findOne|findById|create|insertMany|updateOne|updateMany|deleteOne|deleteMany|findOneAndUpdate|findByIdAndUpdate|findByIdAndDelete|countDocuments|aggregate|save)$/.test(prop0) && ('mongoose' in deps)) {
        const op = /^(create|insert|update|delete|save|findOneAnd|findByIdAnd)/.test(prop0) ? 'write' : 'read';
        steps.push({ kind: 'db', engine: 'MongoDB', container: head.toLowerCase() + 's', op, summary: `${head}.${prop0}`, citation: cite });
        continue;
      }
      // Redis
      if (('redis' in deps || 'ioredis' in deps) && /redis|client|cache/i.test(head) && /^(get|set|setex|hget|hset|hgetall|del|expire|incr|lpush|rpush|sadd|zadd)$/i.test(prop0) && args[0]) {
        const k = evalJs(args[0], m, mods).replace(/\{[^}]*\}/g, '*');
        steps.push({ kind: 'db', engine: 'Redis', container: k, op: /^(get|hget|hgetall)$/i.test(prop0) ? 'read' : 'write', summary: `${prop0} ${k}`, citation: cite });
        continue;
      }
      const objFull = fn.type === 'member_expression' ? fn.childForFieldName('object')!.text : '';
      // AWS SDK v3: client.send(new SendMessageCommand({ QueueUrl })) / new PublishCommand({ TopicArn })
      if (prop0 === 'send' && args[0]?.type === 'new_expression') {
        const ctor = args[0].childForFieldName('constructor')?.text ?? '';
        const o = args[0].childForFieldName('arguments')?.namedChildren[0];
        if (/^SendMessage(Batch)?Command$/.test(ctor) && o?.type === 'object') {
          const t = evalJs(prop(o, 'QueueUrl'), m, mods);
          steps.push({ kind: 'publish', protocol: 'SQS_Publish', topic: t, summary: `SQS ${t}`, citation: cite });
          continue;
        }
        if (/^Publish(Batch)?Command$/.test(ctor) && o?.type === 'object') {
          const t = evalJs(prop(o, 'TopicArn') ?? prop(o, 'TargetArn'), m, mods);
          steps.push({ kind: 'publish', protocol: 'SNS_Publish', topic: t, summary: `SNS ${t}`, citation: cite });
          continue;
        }
      }
      // AWS SDK v2: sqs.sendMessage({ QueueUrl }) / sns.publish({ TopicArn })
      if (/^sendMessage(Batch)?$/.test(prop0) && args[0]?.type === 'object' && prop(args[0], 'QueueUrl')) {
        const t = evalJs(prop(args[0], 'QueueUrl'), m, mods);
        steps.push({ kind: 'publish', protocol: 'SQS_Publish', topic: t, summary: `SQS ${t}`, citation: cite });
        continue;
      }
      if (prop0 === 'publish' && args[0]?.type === 'object' && (prop(args[0], 'TopicArn') || prop(args[0], 'TargetArn'))) {
        const t = evalJs(prop(args[0], 'TopicArn') ?? prop(args[0], 'TargetArn'), m, mods);
        steps.push({ kind: 'publish', protocol: 'SNS_Publish', topic: t, summary: `SNS ${t}`, citation: cite });
        continue;
      }
      // Redis pub/sub: publisher.publish(channel, message)
      if (prop0 === 'publish' && args.length >= 2 && ('redis' in deps || 'ioredis' in deps) && !/amqp|rabbit|channel|^ch$/i.test(objFull)) {
        const t = evalJs(args[0], m, mods);
        steps.push({ kind: 'publish', protocol: 'Redis_Publish', topic: t, summary: `Redis PUBLISH ${t}`, citation: cite });
        continue;
      }
      // BullMQ / Bull: queue.add(name, data) on a queue created as new Queue('x')
      if (prop0 === 'add' && fn.type === 'member_expression' && ('bullmq' in deps || 'bull' in deps)) {
        const o = fn.childForFieldName('object')!;
        const init = o.type === 'identifier' ? lastDecl(m, o.text, call) : null;
        if (init?.type === 'new_expression' && /(^|\.)Queue$/.test(init.childForFieldName('constructor')?.text ?? '')) {
          const t = evalJs(init.childForFieldName('arguments')?.namedChildren[0] ?? null, m, mods);
          steps.push({ kind: 'publish', protocol: 'BullMQ_Publish', topic: t, summary: `BullMQ ${t}`, citation: cite });
          continue;
        }
      }
      // NestJS ClientProxy: this.client.emit('pattern', data) / send(...)
      if ((prop0 === 'emit' || prop0 === 'send') && args.length >= 2 && isStr(args[0]) && /client|proxy|broker|bus/i.test(objFull) && !/socket|io\b|emitter|res\b/i.test(objFull)) {
        const t = strVal(args[0])!;
        steps.push({ kind: 'publish', protocol: 'Event_Publish', topic: t, summary: `emit ${t}`, citation: cite });
        continue;
      }
      // Publishing
      if (prop0 === 'send' && args[0]?.type === 'object' && prop(args[0], 'topic')) {
        const t = evalJs(prop(args[0], 'topic')!, m, mods);
        steps.push({ kind: 'publish', protocol: 'Kafka_Produce', topic: t, summary: `Kafka ${t}`, citation: cite });
        continue;
      }
      if ((prop0 === 'sendToQueue' || prop0 === 'publish') && args[0] && /channel|^ch$|^chan$|amqp|rabbit/i.test(objFull.split('.').pop() ?? head)) {
        const t = evalJs(prop0 === 'publish' ? args[1] ?? args[0] : args[0], m, mods);
        steps.push({ kind: 'publish', protocol: 'RabbitMQ_Publish', topic: t, summary: `AMQP ${t}`, citation: cite });
        continue;
      }
      // Recurse into local helpers / local modules
      let target: { node: Node; mod: Mod } | null = null;
      if (fn.type === 'identifier') target = namedFn(fnText, m);
      else if (fn.type === 'member_expression') {
        const file = m.requires.get(head);
        const mod = file && !file.startsWith('pkg:') ? mods.get(file) : null;
        if (mod) {
          const f = mod.exportFns.get(prop0) ?? mod.functions.get(prop0);
          if (f) target = { node: f, mod };
        } else if (head === 'this') target = ownMethod(fn, m);
      }
      if (target) underCall(call, () => withBound(target, args.map((a) => socketOf(a, m)), () => walkHandler(target.node, target.mod, epKey, steps, fields, signals, visiting, depth + 1), args));
    }
    for (const nx of descend(body, 'new_expression')) {
      const url = nx.childForFieldName('arguments')?.namedChildren[0];
      if (url && isWsClient(nx, m) && !apart.some(([a, b]) => nx.startIndex >= a && nx.endIndex <= b)) connectStep(nx, url, ctx.cite(m.file, nx), m, steps);
    }
    visiting.delete(sig);
  }

  // ---------------- who is calling ----------------

  /**
   * Whether a function finds out who is calling and turns strangers away, looking into the local functions it calls. A
   * name is no proof: a session loader, an Origin check, a rate limiter and a self-declared username all sit in the same
   * place and read the same handshake. `decides`: its result is the answer, so it need not refuse by itself.
   */
  function bodyCheck(h: FnRef, decides = false): Check {
    const been = new Set<string>();
    let verified = false, refuses = decides, session = false, reads = false, origin = false, text = '';
    const visit = (f: FnRef, depth: number, given: string[] = []) => {
      const k = `${f.mod.file}:${f.node.startIndex}`;
      if (been.has(k) || depth > 3) return;
      been.add(k);
      const body = f.node.childForFieldName('body') ?? f.node;
      // Handlers for later events run after the caller is in.
      const later = calls(body).filter((c) => /\.(on|once)$/.test(c.childForFieldName('function')!.text) && socketOf(c.childForFieldName('function')!.childForFieldName('object'), f.mod)?.lib !== 'ws').flatMap((c) => argsOf(c).filter((a) => FN_NODE.has(a.type)));
      const now = (n: Node) => !later.some((l) => n.startIndex >= l.startIndex && n.endIndex <= l.endIndex);
      const src = later.reduce((t, l) => t.replace(l.text, ''), body.text);
      text += `${src}\n`;
      refuses ||= REFUSES.test(src);
      origin ||= /\borigin\b/i.test(src);
      const held = new Set<string>(given), who = new Set<string>();
      const cred = (n: Node): boolean => {
        if (FN_NODE.has(n.type) || n.text.startsWith('process.env')) return false;
        if (n.type === 'string') {
          // headers['x-api-key'], searchParams.get('token'), url.split('token=')
          const call = n.parent?.type === 'arguments' ? n.parent.parent?.childForFieldName('function')?.text ?? '' : '';
          return CRED.test(n.text) && (n.parent?.type === 'subscript_expression' || /(params|query|headers|cookies)\??\.get$/i.test(call) || /=['"]$/.test(n.text));
        }
        // req.cookies.lang is a cookie, not a credential.
        if (n.type === 'member_expression' && /\bcookies$/.test(n.childForFieldName('object')!.text)) return CRED.test(n.childForFieldName('property')!.text);
        if (/^(shorthand_property_)?identifier$|^property_identifier$/.test(n.type)) return held.has(n.text) || (CRED.test(n.text) && !NOT_CRED.test(n.text));
        return n.namedChildren.some(cred);
      };
      for (const d of descend(body, 'variable_declarator').filter(now)) {
        const name = d.childForFieldName('name')!, v = d.childForFieldName('value');
        if (!v) continue;
        const names = name.type === 'object_pattern' ? patternKeys(name) : [name.text];
        if (/\.session$|\b(req|request)\??\.user$/.test(v.text) || IDENTITY.test(v.text)) names.forEach((x) => who.add(x));
        else if (name.type === 'identifier' && cred(v)) held.add(name.text);
      }
      reads ||= cred(body);
      for (const c of descendSelf(body, 'call_expression').filter(now)) {
        const fn = c.childForFieldName('function')!;
        const to = calleeOf(c, f.mod);
        const args = argsOf(c);
        if (to) { visit(to, depth + 1, paramNames(to.node).filter((x, i): x is string => !!x && !!args[i] && cred(args[i]))); continue; }
        const name = fn.type === 'member_expression' ? fn.childForFieldName('property')!.text : fn.text;
        if (CHECKS.test(name) && !/origin|captcha|e-?mail/i.test(fn.text)) {
          verified = true;
          // It throws, or is handed next() to refuse with.
          let tried = false;
          for (let p = c.parent; p && p.id !== body.id; p = p.parent) if (p.type === 'try_statement') tried = true;
          if ((/verif/i.test(name) && !tried && !args.some((a) => FN_NODE.has(a.type))) || [args, c.parent?.type === 'call_expression' ? argsOf(c.parent) : []].some((l) => l.some((a) => a.text === 'next'))) refuses = true;
        } else if (!CARRIES.test(name) && !NOT_CRED.test(fn.text) && args.some(cred)) verified = true;
      }
      const constant = (n: Node) => /^(string|number|null|undefined|true|false)$/.test(n.type) || n.text === 'undefined';
      for (const b of descendSelf(body, 'binary_expression').filter(now)) {
        const l = b.childForFieldName('left')!, r = b.childForFieldName('right')!;
        if (/^[!=]==?$/.test(b.childForFieldName('operator')?.text ?? '') && !constant(l) && !constant(r) && !/^typeof/.test(l.text) && (cred(l) || cred(r))) verified = true;
      }
      const tests = [...descend(body, 'if_statement'), ...descendSelf(body, 'ternary_expression')].filter(now).map((x) => x.childForFieldName('condition')!.text);
      if (tests.some((t) => IDENTITY.test(t) || [...who].some((w) => new RegExp(`\\b${w.replace(/\$/g, '\\$')}\\b`).test(t)))) session = true;
    };
    visit(h, 0);
    const ok = (verified || session) && refuses;
    const why = ok ? '' : verified || session ? 'it never refuses a caller it does not know' : reads ? 'it reads a credential and nothing was found that checks it' : /session/i.test(text) ? LOADS : origin ? 'it only checks the Origin header, which any client outside a browser can set' : '';
    return { ok, text, why, by: verified ? (/\bcookies?\b/i.test(text) && !/token|authorization/i.test(text) ? 'cookie' : 'authHeader') : 'session' };
  }
  /** The same for a middleware expression: a function, a factory call, an adapter around another middleware, or a package's. */
  function guardCheck(n: Node, m: Mod, decides = false, depth = 0): Check {
    const no = (why = ''): Check => ({ ok: false, text: n.text, why, by: 'session' });
    if (depth > 4) return no();
    const f = resolveFn(n, m, mods);
    if (f) return bodyCheck(f, decides);
    if (n.type === 'identifier') {
      const v = lastDecl(m, n.text, n);
      if (v && v.type === 'call_expression' && !requireTarget(v, m.file)) return guardCheck(v, m, decides, depth + 1);
      const mod = mods.get(m.requires.get(n.text) ?? '');
      const ext = mod?.exportVals.get(m.imported.get(n.text) ?? 'default');
      if (ext && ext.type === 'call_expression') return guardCheck(ext, mod!, decides, depth + 1);
    }
    const callee = n.type === 'call_expression' ? n.childForFieldName('function')! : n;
    const from = m.requires.get(callee.text.split(/[.(]/)[0]) ?? '';
    if (SESSION_PKG.test(from) || /^passport\.(initialize|session)$/.test(callee.text)) return no(LOADS);
    if (n.type === 'call_expression') {
      const own = calleeOf(n, m);
      const c = own ? bodyCheck(own, decides) : null;
      if (c?.ok) return c;
      // wrap(sessionMiddleware): what counts is the middleware inside.
      let why = c?.why ?? '';
      for (const a of argsOf(n)) if (a.type === 'identifier' || a.type === 'call_expression' || a.type === 'member_expression' || FN_NODE.has(a.type)) {
        const x = guardCheck(a, m, decides, depth + 1);
        if (x.ok) return { ...x, name: FN_NODE.has(a.type) ? 'inline middleware' : a.text.slice(0, 60) };
        why = x.why || why;
      }
      if (c) return no(why);
      if (why && !GUARD_NAME.test(callee.text)) return no(why);
    }
    // Code outside the repository: its name is all there is to go by.
    if (NOT_GUARD.test(callee.text)) return no(/origin/i.test(callee.text) ? 'it only checks the Origin header, which any client outside a browser can set' : '');
    if (GUARD_NAME.test(callee.text)) return { ok: true, text: n.text, why: '', by: 'authHeader' };
    return no(/session/i.test(callee.text) ? LOADS : '');
  }

  /**
   * middleware.ts (proxy.ts since Next.js 16) runs before the routes its matcher names. Returns what it proves about the
   * caller of a path, as an authn record, or null when it does not run there or checks nothing.
   */
  function edgeCheck(dir: string): ((full: string) => any) | null {
    const m = ['', 'src'].flatMap((d) => ['middleware', 'proxy'].flatMap((n) => ['ts', 'js', 'mjs'].map((x) => mods.get(path.join(dir, d, `${n}.${x}`))))).find(Boolean);
    if (!m) return null;
    const file = path.basename(m.file);
    const name = /^\w+/.exec(file)![0];
    // export { default } from 'next-auth/middleware'; export { auth as middleware } from '@/auth'
    const re = m.root.namedChildren.filter((e) => e.type === 'export_statement' && e.childForFieldName('source')).find((e) => descend(e, 'export_specifier').some((x) => ['default', name].includes((x.childForFieldName('alias') ?? x.childForFieldName('name')!).text)));
    const own = m.exportFns.get(name) ?? m.exportFns.get('default');
    const val = m.exportVals.get(name) ?? m.exportVals.get('default') ?? null;
    const at = own ?? val ?? re;
    if (!at) return null;
    /** Handlers given to a wrapper run inside it: withAuth(function middleware(req) { ... }), auth((req) => { ... }). */
    const inner = own ?? (val?.type === 'call_expression' ? argsOf(val).map((a) => resolveFn(a, m, mods)?.node).find(Boolean) ?? null : null);
    const c = own ? bodyCheck({ node: own, mod: m }) : null;
    let ok = !!c?.ok, maybe = false;
    if (!own) {
      const src = re ? strVal(re.childForFieldName('source')) ?? '' : m.requires.get(/^\w+/.exec(val!.text)?.[0] ?? '')?.replace(/^pkg:/, '') ?? '';
      const within = inner ? bodyCheck({ node: inner, mod: m }).ok : false;
      // next-auth's middleware refuses by itself; Clerk's and Auth.js's only identify unless told what to protect.
      if (src === 'next-auth/middleware') ok = true;
      else if (/^@clerk\//.test(src)) ok = /^authMiddleware/.test(val?.text ?? '') || /\.protect\(/.test(val?.text ?? '');
      else ok = within || /\bauthorized\b/.test((mods.get(src) ?? m).root.text);
      maybe = !ok && !within && !/^@clerk\//.test(src) && GUARD_NAME.test(at.text);
    }
    if (!ok && !maybe) return null;
    const matchers = matchersOf(m);
    const cite = ctx.cite(m.file, at);
    const text = c?.text ?? at.text;
    const unsure = (why: string) => ({ mechanism: 'Unknown', notes: `${file} runs before this route, but ${why}`, source: 'parser', citations: [cite] });
    return (full) => {
      const on = matchers === null ? null : !matchers.length || matchers.some((x) => x.test(full));
      if (on === false) return null;
      const passes = inner ? skips(inner, m, full) : false;
      if (passes === true) return null;
      if (maybe) return unsure('what it checks could not be read');
      if (on === null || passes === null) return unsure('whether its login check applies to this path could not be read');
      return { mechanism: /next-auth|session/i.test(text) ? 'Session_Cookie' : /jwt|jose|bearer|token/i.test(text) ? 'JWT_Custom' : /cookie|clerk/i.test(text) ? 'Session_Cookie' : 'Custom_Middleware', issuer_or_verifier: file, notes: `Checked in ${file}, which runs before this route`, source: 'parser', citations: [cite] };
    };
  }
  /** config.matcher as patterns: empty when it names no path (runs everywhere), null when it cannot be read. */
  function matchersOf(m: Mod): RegExp[] | null {
    const cfg = m.exportVals.get('config');
    const v = cfg?.type === 'object' ? prop(cfg, 'matcher') : null;
    if (!v) return [];
    const out: RegExp[] = [];
    for (const x of v.type === 'array' ? v.namedChildren.filter((k) => k.type !== 'comment') : [v]) {
      const src = strVal(x.type === 'object' ? prop(x, 'source') : x);
      // has / missing conditions depend on the request.
      if (src == null || (x.type === 'object' && (prop(x, 'has') || prop(x, 'missing')))) return null;
      try {
        out.push(new RegExp(`^${src.replace(/\\\\/g, '\\').replace(/\/:\w+\*/g, '(?:/.*)?').replace(/\/:\w+\?/g, '(?:/[^/]+)?').replace(/:\w+\+/g, '.+').replace(/:\w+(?=\()/g, '').replace(/:\w+/g, '[^/]+')}/?$`));
      } catch {
        return null;
      }
    }
    return out;
  }
  /** Whether a middleware lets this path through before (or without) its check. Null when its conditions cannot be read. */
  function skips(fn: Node, m: Mod, full: string): boolean | null {
    const about = /pathname|nextUrl|\.url\b/;
    /** The condition as a caller nobody knows meets it: `!user` holds. */
    const test = (n: Node): boolean | null => {
      if (n.type === 'parenthesized_expression') return test(n.namedChildren[0]);
      if (n.type === 'unary_expression' && n.text.startsWith('!')) { const v = test(n.namedChildren[0]); return v === null ? (onPath(n) ? null : true) : !v; }
      if (n.type === 'identifier') { const v = lastDecl(m, n.text, n); return v ? test(v) : null; }
      if (n.type === 'binary_expression') {
        const op = n.childForFieldName('operator')?.text, l = n.childForFieldName('left')!, r = n.childForFieldName('right')!;
        if (op === '&&' || op === '||') {
          const [a, b] = [test(l), test(r)];
          const stop = op === '||';
          return a === stop || b === stop ? stop : a === null || b === null ? null : !stop;
        }
        const lit = strVal(r) ?? strVal(l);
        return lit != null && /^[!=]==?$/.test(op ?? '') && about.test(n.text) ? (full === lit) === op!.startsWith('=') : null;
      }
      if (n.type !== 'call_expression') return null;
      const f = n.childForFieldName('function')!;
      const [a] = argsOf(n);
      if (f.type !== 'member_expression' || !a) return null;
      const p = f.childForFieldName('property')!.text, o = f.childForFieldName('object')!;
      if (p === 'startsWith' && about.test(o.text) && isStr(a)) return full.startsWith(strVal(a)!);
      const list = o.type === 'array' ? o : o.type === 'identifier' ? lastDecl(m, o.text, o) : null;
      if (list?.type !== 'array' || !list.namedChildren.every(isStr)) return null;
      const all = list.namedChildren.map((x) => strVal(x)!);
      if (p === 'includes' && about.test(a.text)) return all.includes(full);
      return p === 'some' && /startsWith\(/.test(a.text) && !/[&|!]/.test(a.text) ? all.some((x) => full.startsWith(x)) : null;
    };
    const names = descend(fn, 'variable_declarator').filter((d) => about.test(d.childForFieldName('value')?.text ?? '')).map((d) => d.childForFieldName('name')!.text).filter((x) => /^\w+$/.test(x));
    const onPath = (n: Node) => about.test(n.text) || names.some((x) => new RegExp(`\\b${x}\\b`).test(n.text));
    let unsure = false;
    for (const i of descend(fn, 'if_statement')) {
      const cond = i.childForFieldName('condition')!, then = i.childForFieldName('consequence')!;
      if (!onPath(cond)) continue;
      const v = test(cond);
      const refuses = REFUSES.test(then.text) || CHECKS.test(/(\w+)\(/.exec(then.text)?.[1] ?? '');
      // `if (isPublic) return NextResponse.next()` lets the path in; `if (isAdmin) { verify }` leaves the others open.
      const open = !refuses && /\breturn\b/.test(then.text) ? v : refuses && !REFUSES.test(fn.text.replace(i.text, '')) ? (v === null ? null : !v) : false;
      if (open === true) return true;
      if (open === null) unsure = true;
    }
    return unsure ? null : false;
  }

  /** Finds the middleware that runs before a socket route: on its own router or app, or on one it is mounted under. */
  function middlewareScope() {
    type Host = { key: string; kind: 'router' | 'app' | '?' };
    const hostOf = (n: Node, m: Mod, depth = 0): Host => {
      const v = n.type === 'identifier' ? lastDecl(m, n.text, n) : n;
      const file = n.type === 'identifier' ? m.requires.get(n.text) : v ? requireTarget(v, m.file) : null;
      const mod = mods.get(file ?? '');
      const ext = mod?.exportVals.get(m.imported.get(n.text) ?? 'default');
      if (ext && depth < 4) return hostOf(ext, mod!, depth + 1);
      const kind = v && /^(new\s+)?([\w.]+\.)?Router\(/.test(v.text) ? 'router' : v && /^(new\s+)?(express|fastify|Koa|restify\.createServer)\(/i.test(v.text) ? 'app' : null;
      return kind ? { key: `${m.file}:${v!.startIndex}`, kind } : { key: `${m.file}#${n.text}`, kind: /router/i.test(n.text) ? 'router' : '?' };
    };
    const uses: { m: Mod; at: number; host: Host; prefix: string; before: Node[]; child: Host | null }[] = [];
    for (const m of mods.values())
      for (const call of calls(m.root)) {
        const fn = call.childForFieldName('function');
        if (fn?.type !== 'member_expression' || fn.childForFieldName('property')!.text !== 'use' || socketOf(fn.childForFieldName('object'), m)) continue;
        const args = argsOf(call);
        const prefix = isStr(args[0]) ? strVal(args[0])!.replace(/\/$/, '') : '';
        const before = isStr(args[0]) ? args.slice(1) : args;
        const last = before.at(-1);
        const child = last && /^(identifier|call_expression)$/.test(last.type) && !resolveFn(last, m, mods) ? hostOf(last, m) : null;
        const mount = child?.kind === 'router' ? child : null;
        uses.push({ m, at: call.startIndex, host: hostOf(fn.childForFieldName('object')!, m), prefix, before: mount ? before.slice(0, -1) : before, child: mount });
      }
    return (route: Node, m: Mod, full: string): { n: Node; m: Mod }[] => {
      const host = hostOf(route.childForFieldName('function')!.childForFieldName('object')!, m);
      const above = new Set([host.key]);
      for (const k of above) for (const u of uses) if (u.child?.key === k) above.add(u.host.key);
      return uses.filter((u) => {
        if (u.child) return u.child.key !== u.host.key && above.has(u.child.key);
        if (u.prefix && !`${full}/`.startsWith(`${u.prefix}/`)) return false;
        // Express runs middleware in the order it was added.
        if (u.host.key === host.key) return !(u.m === m && u.at > route.startIndex);
        return above.has(u.host.key) || (u.host.kind !== 'router' && !(u.host.kind === 'app' && host.kind === 'app'));
      }).flatMap((u) => u.before.map((n) => ({ n, m: u.m })));
    };
  }

  // ---------------- sockets ----------------

  /** " (port 8082)": tells a second server on the same path from the first. */
  function serverTag(s: Sock): string {
    const at = Number(s.def.split(':').pop());
    const nx = descend(s.mod.root, 'new_expression').find((x) => x.startIndex === at);
    // new WebSocketServer({ port }), new Server(3001)
    const port = (s.opts ? prop(s.opts, 'port') : null) ?? nx?.childForFieldName('arguments')?.namedChildren.find((a) => a.type === 'number') ?? null;
    const n = port ? evalJs(port, s.mod, mods).replace(/^\{(\d+)\}$/, '$1') : '';
    const made = nx?.parent;
    const name = /(\w+)$/.exec((made?.childForFieldName('name') ?? made?.childForFieldName('left'))?.text ?? '')?.[1];
    return ` (${/^\d+$/.test(n) ? `port ${n}` : `server ${name ?? at}`})`;
  }

  function startSockets() {
    bound = new Map();
    queue = [];
    sockets = new Map();
    callers = null;
  }
  /** A function by name: declared here, or imported from another file of the service. */
  function namedFn(name: string, m: Mod): FnRef | null {
    if (m.functions.has(name)) return { node: m.functions.get(name)!, mod: m };
    const mod = mods.get(m.requires.get(name) ?? '');
    const f = mod?.exportFns.get(m.imported.get(name) ?? 'default');
    return mod && f ? { node: f, mod } : null;
  }
  /** Runs `f` with the function's parameters known to hold these sockets (by position, or by name in a destructured one). */
  function withBound<T>(h: FnRef, socks: (Sock | null)[], f: () => T, args: Node[] = []): T {
    const was = bound;
    const names = paramNames(h.node);
    const add: [string, Sock][] = [];
    socks.forEach((s, i) => { if (s && names[i]) add.push([bindKey(h.node, h.mod, names[i]!), s]); });
    if (add.length) bound = new Map([...bound, ...add]);
    try {
      return f();
    } finally {
      bound = was;
    }
  }
  function calleeOf(call: Node, m: Mod): FnRef | null {
    const f = call.childForFieldName('function');
    if (f?.type === 'identifier') return namedFn(f.text, m);
    if (f?.type === 'member_expression' && f.childForFieldName('object')!.type === 'this') return ownMethod(f, m);
    // require('./sockets')(io)
    const target = f?.type === 'call_expression' ? requireTarget(f, m.file) : f?.type === 'member_expression' ? m.requires.get(f.childForFieldName('object')!.text) : null;
    const mod = mods.get(target ?? '');
    const fn = mod?.exportFns.get(f!.type === 'member_expression' ? f!.childForFieldName('property')!.text : 'default');
    return mod && fn ? { node: fn, mod } : null;
  }
  /** The socket.io namespace, ws server or connected socket an expression holds, or null. */
  function socketOf(n: Node | null | undefined, m: Mod, depth = 0): Sock | null {
    if (!n || depth > 8 || !['socket.io', 'ws', 'express-ws', '@small-tech/express-ws', '@fastify/websocket', '@nestjs/websockets'].some((d) => d in deps)) return null;
    const from = (x: string) => m.requires.get(x.split('.')[0]) ?? '';
    const root = (): Sock => ({ lib: 'io', path: '/', def: 'io', opts: null, mod: m });
    switch (n.type) {
      case 'parenthesized_expression': case 'non_null_expression': case 'as_expression': case 'await_expression':
        return socketOf(n.namedChildren[0], m, depth + 1);
      case 'identifier': {
        for (let p = n.parent; p; p = p.parent) {
          if (p.type === 'for_in_statement' && new RegExp(`\\b${n.text.replace(/\$/g, '\\$')}\\b`).test(p.childForFieldName('left')?.text ?? '')) {
            const right = p.childForFieldName('right');
            if (right?.type === 'member_expression' && right.childForFieldName('property')!.text === 'clients') return socketOf(right.childForFieldName('object'), m, depth + 1);
          }
          if (!FN_NODE.has(p.type)) continue;
          const b = bound.get(bindKey(p, m, n.text));
          if (b) return b;
          const i = paramNames(p).indexOf(n.text);
          if (i >= 0) return argument(p, m, i, depth) ?? ('socket.io' in deps && n.text === 'io' ? root() : null);
        }
        const v = lastDecl(m, n.text, n);
        const hit = v && !(n.startIndex >= v.startIndex && n.endIndex <= v.endIndex) ? socketOf(v, m, depth + 1) : null;
        if (hit) return hit;
        // let io; io = new Server(server)
        for (const a of descend(m.root, 'assignment_expression')) {
          const s = a.childForFieldName('left')!.text === n.text && a.childForFieldName('right')!.type !== 'identifier' ? socketOf(a.childForFieldName('right'), m, depth + 1) : null;
          if (s) return s;
        }
        const mod = mods.get(m.requires.get(n.text) ?? '');
        const ext = mod?.exportVals.get(m.imported.get(n.text) ?? 'default');
        return (ext ? socketOf(ext, mod!, depth + 1) : null) ?? (n.text === 'io' && 'socket.io' in deps && !/^pkg:/.test(from('io')) && !/socket\.io-client/.test(v?.text ?? '') ? root() : null);
      }
      case 'new_expression': {
        const ctor = n.childForFieldName('constructor')!.text;
        const lib = from(ctor) === 'pkg:socket.io' ? 'io' : from(ctor) === 'pkg:ws' && (/Server$/.test(ctor) || m.imported.get(ctor) === 'WebSocketServer' || m.imported.get(ctor) === 'Server') ? 'ws' : null;
        return lib ? server(n, m, lib) : null;
      }
      case 'call_expression': {
        const f = n.childForFieldName('function')!;
        if (f.type === 'call_expression') return requireTarget(f, m.file) === 'pkg:socket.io' ? server(n, m, 'io') : null;
        if (f.type === 'identifier') {
          if (from(f.text) === 'pkg:socket.io') return server(n, m, 'io');
          // getIO()
          const g = namedFn(f.text, m);
          const ret = g ? descend(g.node, 'return_statement').find((x) => x.namedChildren[0]?.type === 'identifier')?.namedChildren[0] : null;
          return ret ? socketOf(ret, g!.mod, depth + 1) : null;
        }
        if (f.type !== 'member_expression') return null;
        const p = f.childForFieldName('property')!.text;
        const obj = f.childForFieldName('object')!;
        if (p === 'listen' && from(obj.text) === 'pkg:socket.io') return server(n, m, 'io');
        if (p === 'get' && /^['"](io|socketio|socket\.io)['"]$/.test(argsOf(n)[0]?.text ?? '') && 'socket.io' in deps) return root();
        if (p === 'of') {
          const s = socketOf(obj, m, depth + 1);
          const ns = argsOf(n)[0];
          return s?.lib === 'io' && ns ? { ...s, path: ns.type === 'regex' ? ns.text : socketUrl(evalJs(ns, m, mods)) } : null;
        }
        return /^(to|in|except|timeout|compress|use|on|once)$/.test(p) ? socketOf(obj, m, depth + 1) : null;
      }
      case 'member_expression': {
        const p = n.childForFieldName('property')!.text;
        const obj = n.childForFieldName('object')!;
        if (/^(broadcast|volatile|local|sockets|nsp)$/.test(p)) return socketOf(obj, m, depth + 1);
        if (obj.type === 'this') {
          for (let c = n.parent; c; c = c.parent)
            if (CLASS.test(c.type)) {
              const g = gatewayOf(c, m);
              if (!g) return fieldSocket(c, p, m, depth);
              const field = c.childForFieldName('body')!.namedChildren.find((x) => /WebSocketServer/.test(x.type === 'decorator' ? x.nextNamedSibling?.text === p ? x.text : '' : decoratorsOf(x).map((d) => d.text).join()) && x.childForFieldName('name')?.text === p);
              return field || /^(server|io|wss)$/.test(p) ? g : null;
            }
          return null;
        }
        const mod = obj.type === 'identifier' ? mods.get(m.requires.get(obj.text) ?? '') : null;
        const ext = mod?.exportVals.get(p);
        return ext ? socketOf(ext, mod!, depth + 1) : null;
      }
    }
    return null;
  }
  /** A socket server kept on a field: this.wss = new WebSocketServer(...), a field initializer, or a constructor argument. */
  function fieldSocket(cls: Node, name: string, m: Mod, depth: number): Sock | null {
    const body = cls.childForFieldName('body')!;
    const field = body.namedChildren.find((x) => FIELD.test(x.type) && fieldName(x) === name) ?? null;
    const init = field?.childForFieldName('value');
    const own = init ? socketOf(init, m, depth + 1) : null;
    if (own) return own;
    for (const a of descend(body, 'assignment_expression')) {
      const s = a.childForFieldName('left')!.text === `this.${name}` ? socketOf(a.childForFieldName('right'), m, depth + 1) : null;
      if (s) return s;
    }
    // constructor(private readonly io: Server)
    const ctor = body.namedChildren.find((x) => x.type === 'method_definition' && x.childForFieldName('name')!.text === 'constructor') ?? null;
    const i = ctor ? paramNodes(ctor).findIndex((p, k) => paramNames(ctor)[k] === name && /^(private|public|protected|readonly)\b/.test(p.text)) : -1;
    const given = i >= 0 ? argument(ctor!, m, i, depth) : null;
    const type = /:\s*(\w+)/.exec((i >= 0 ? paramNodes(ctor!)[i] : field)?.childForFieldName('type')?.text ?? '')?.[1] ?? '';
    return given ?? (m.requires.get(type) === 'pkg:socket.io' && (m.imported.get(type) ?? type) === 'Server' ? { lib: 'io', path: '/', def: 'io', opts: null, mod: m } : null);
  }
  function constructorOf(nx: Node, m: Mod): FnRef | null {
    const name = nx.childForFieldName('constructor')!.text;
    const local = (['class_declaration', 'class'] as const).flatMap((t) => descend(m.root, t)).find((c) => c.childForFieldName('name')?.text === name);
    const mod = local ? m : mods.get(m.requires.get(name) ?? '');
    const cls = local ?? mod?.exportVals.get(m.imported.get(name) ?? 'default');
    const ctor = cls && CLASS.test(cls.type) ? cls.childForFieldName('body')!.namedChildren.find((x) => x.type === 'method_definition' && x.childForFieldName('name')!.text === 'constructor') : null;
    return mod && ctor ? { node: ctor, mod } : null;
  }
  /** What callers pass for a parameter: the one value every call site that could be followed agrees on first. */
  function argument(fn: Node, m: Mod, i: number, depth: number): Sock | null {
    const k = `${m.file}:${fn.startIndex}#${i}`;
    if (resolving.has(k)) return null;
    resolving.add(k);
    try {
      // wss.clients.forEach((client) => client.send(...))
      const at = fn.parent?.type === 'arguments' ? fn.parent.parent : null;
      const f = at?.childForFieldName('function');
      if (i === 0 && f?.type === 'member_expression' && f.childForFieldName('property')!.text === 'forEach') {
        const set = f.childForFieldName('object')!;
        if (set.type === 'member_expression' && set.childForFieldName('property')!.text === 'clients') return socketOf(set.childForFieldName('object'), m, depth + 1);
      }
      if (!callers) {
        callers = new Map();
        for (const mod of mods.values()) for (const call of [...calls(mod.root), ...descend(mod.root, 'new_expression')]) {
          const t = call.type === 'new_expression' ? constructorOf(call, mod) : calleeOf(call, mod);
          if (!t) continue;
          const key = `${t.mod.file}:${t.node.startIndex}`;
          callers.set(key, [...(callers.get(key) ?? []), { call, mod }]);
        }
      }
      for (const c of callers.get(`${m.file}:${fn.startIndex}`) ?? []) {
        const s = socketOf(argsOf(c.call)[i], c.mod, depth + 1);
        if (s) return s;
      }
      return null;
    } finally {
      resolving.delete(k);
    }
  }
  function server(n: Node, m: Mod, lib: 'io' | 'ws'): Sock {
    const def = `${m.file}:${n.startIndex}`;
    const hit = sockets.get(def);
    if (hit) return hit;
    const opts = (n.childForFieldName('arguments')?.namedChildren ?? []).find((a) => a.type === 'object') ?? null;
    const s: Sock = { lib, path: '/', def, opts, mod: m };
    sockets.set(def, s);
    if (lib === 'io') return s;
    const own = opts ? prop(opts, 'path') : null;
    if (own) s.path = socketUrl(evalJs(own, m, mods));
    else s.any = true;
    // noServer: the path is whatever the upgrade handler compares the URL with before handing the socket over.
    for (const mod of mods.values())
      for (const call of calls(mod.root)) {
        const f = call.childForFieldName('function')!;
        if (f.type !== 'member_expression' || f.childForFieldName('property')!.text !== 'handleUpgrade' || socketOf(f.childForFieldName('object'), mod) !== s) continue;
        for (let p = call.parent; p; p = p.parent) {
          const cond = p.type === 'if_statement' ? p.childForFieldName('condition')?.text : p.type === 'switch_case' ? p.childForFieldName('value')?.text : null;
          const at = cond ? /['"](\/[^'"]*)['"]/.exec(cond)?.[1] : null;
          if (at && !own) { s.path = at; s.any = false; }
          if (FN_NODE.has(p.type) && !s.upgrade) s.upgrade = { node: p, mod };
        }
      }
    return s;
  }
  function gatewayOf(cls: Node, m: Mod): Sock | null {
    const d = decoratorsOf(cls).find((x) => decoName(x) === 'WebSocketGateway');
    if (!d) return null;
    const def = `${m.file}:${cls.startIndex}`;
    const hit = sockets.get(def);
    if (hit) return hit;
    const opts = (d.namedChildren[0]?.type === 'call_expression' ? argsOf(d.namedChildren[0]) : []).find((a) => a.type === 'object') ?? null;
    const ns = opts ? prop(opts, 'namespace') : null;
    const s: Sock = { lib: 'io', path: ns ? socketUrl(evalJs(ns, m, mods)) : '/', def, opts: null, mod: m };
    sockets.set(def, s);
    return s;
  }
  /** Inside a function that a socket endpoint runs. */
  function inSocket(n: Node, m: Mod) {
    for (let p = n.parent; p; p = p.parent) if (FN_NODE.has(p.type) && socketFns.has(`${m.file}:${p.startIndex}`)) return true;
    return false;
  }
  /**
   * The socket part of a call in a handler: a message handler being registered, a push to connected clients, a timer
   * or lifecycle callback that belongs to the connection, or a connection to another service. True when it was one.
   */
  function socketStep(call: Node, fn: Node, p0: string, args: Node[], cite: Citation, m: Mod, epKey: string, steps: any[], fields: Map<string, any>, follow: (h: FnRef) => void): boolean {
    const socket = socketKeys.has(epKey);
    if (socket && /^(setInterval|setTimeout|setImmediate)$/.test(fn.text) && args[0]?.type === 'identifier') {
      const h = resolveFn(args[0], m, mods);
      if (h) follow(h);
      return true;
    }
    if (fn.type === 'identifier' && m.requires.get(fn.text) === 'pkg:socket.io-client' && args[0]) return connectStep(call, args[0], cite, m, steps);
    if (fn.type !== 'member_expression') return false;
    const obj = fn.childForFieldName('object')!;
    if (/^(on|once|onAny|addEventListener)$/.test(p0) && socket) {
      const s = socketOf(obj, m);
      const cb = args.at(-1);
      if (!s || !cb || s.lib === 'ws' && args.length < 2) return false;
      const h = resolveFn(cb, m, mods);
      const event = p0 === 'onAny' ? '*' : evalJs(args[0], m, mods);
      if (s.lib === 'io' && !SOCKET_LIFECYCLE.test(event)) {
        queue.push({ event, h, at: call, mod: m, bound: new Map(bound) });
        return true;
      }
      if (h && s.lib === 'ws' && event === 'message') for (const [k, f] of parsedFields(h.node)) if (!fields.has(k)) fields.set(k, f);
      if (h && cb.type === 'identifier') follow(h);
      return true;
    }
    if (!/^(emit|emitWithAck|send)$/.test(p0) || !args.length) return false;
    const s = socketOf(obj, m);
    if (!s || (s.lib === 'ws' && p0 !== 'send') || (p0 !== 'send' && SOCKET_LIFECYCLE.test(strVal(args[0]) ?? ''))) return false;
    const topic = s.lib === 'ws' ? s.path : `${s.path} ${p0 === 'send' ? 'message' : evalJs(args[0], m, mods)}`;
    const sent = args.slice(s.lib === 'io' && p0 !== 'send' ? 1 : 0).map((a) => (a.type === 'call_expression' && a.childForFieldName('function')!.text === 'JSON.stringify' ? argsOf(a)[0] : a)).find((a) => a?.type === 'object');
    steps.push({ kind: 'publish', protocol: 'WebSocket_Publish', topic, summary: `Push ${topic} to connected clients`, citation: cite, fields: objectKeys(sent) });
    return true;
  }
  function connectStep(at: Node, url: Node, cite: Citation, m: Mod, steps: any[]): boolean {
    connected.add(`${m.file}:${at.startIndex}`);
    const u = socketUrl(evalJs(url, m, mods));
    steps.push({ kind: 'call', protocol: 'WebSocket', method: 'WS', url: u, summary: `Connect ${u}`, citation: cite, forwardsAuth: false });
    return true;
  }

  function resolveFn(n: Node, m: Mod, mods: Map<string, Mod>): { node: Node; mod: Mod } | null {
    if (['function_expression', 'function', 'arrow_function', 'function_declaration'].includes(n.type)) return { node: n, mod: m };
    if (n.type === 'identifier') return namedFn(n.text, m);
    // this.onMessage.bind(this)
    const bind = n.type === 'call_expression' ? n.childForFieldName('function') : null;
    if (bind?.type === 'member_expression' && bind.childForFieldName('property')!.text === 'bind') return resolveFn(bind.childForFieldName('object')!, m, mods);
    if (n.type === 'member_expression' && n.childForFieldName('object')!.type === 'this') return ownMethod(n, m);
    if (n.type === 'member_expression') {
      const file = m.requires.get(n.childForFieldName('object')!.text);
      const mod = file ? mods.get(file) : null;
      const f = mod?.exportFns.get(n.childForFieldName('property')!.text);
      if (mod && f) return { node: f, mod };
    }
    return null;
  }

  function evalJs(n: Node | null, m: Mod, mods: Map<string, Mod>, depth = 0): string {
    if (!n || depth > 8) return '{?}';
    switch (n.type) {
      case 'string':
        return strVal(n) ?? '';
      case 'template_string':
        return n.namedChildren.length
          ? n.text.slice(1, -1).replace(/\$\{([^}]*)\}/g, (_a, expr) => {
              const sub = n.namedChildren.find((c) => c.type === 'template_substitution' && c.text === `\${${expr}}`);
              return sub ? evalJs(sub.namedChildren[0], m, mods, depth + 1) : `{${expr}}`;
            })
          : n.text.slice(1, -1);
      case 'parenthesized_expression':
        return evalJs(n.namedChildren[0], m, mods, depth + 1);
      case 'binary_expression': {
        const op = n.childForFieldName('operator')?.text;
        const l = n.childForFieldName('left')!;
        const r = n.childForFieldName('right')!;
        if (op === '+') return evalJs(l, m, mods, depth + 1) + evalJs(r, m, mods, depth + 1);
        if (op === '||' || op === '??') {
          const lv = evalJs(l, m, mods, depth + 1);
          const rv = evalJs(r, m, mods, depth + 1);
          const env = /^\$\{env:([^}:]+)\}$/.exec(lv);
          return env ? `\${env:${env[1]}:${rv}}` : lv.startsWith('{') ? rv : lv;
        }
        return `{${n.text.slice(0, 20)}}`;
      }
      case 'member_expression': {
        const t = n.text;
        const env = /^process\.env\.(\w+)$/.exec(t);
        if (env) return `\${env:${env[1]}}`;
        const obj = n.childForFieldName('object')!;
        const p = n.childForFieldName('property')!.text;
        if (obj.type === 'identifier') {
          const file = m.requires.get(obj.text);
          const mod = file ? mods.get(file) : null;
          if (mod?.exportsObj) {
            const v = prop(mod.exportsObj, p);
            if (v) return evalJs(v, mod, mods, depth + 1);
          }
          const ext = mod?.exportVals.get(m.imported.get(obj.text) ?? 'default');
          const local = lastDecl(m, obj.text, n) ?? ext;
          if (local?.type === 'object') {
            const v = prop(local, p);
            if (v) return evalJs(v, local === ext ? mod! : m, mods, depth + 1);
          }
        }
        return `{${p}}`;
      }
      case 'subscript_expression': {
        const env = /^process\.env\[['"](\w+)['"]\]$/.exec(n.text);
        return env ? `\${env:${env[1]}}` : `{${n.text.slice(0, 20)}}`;
      }
      case 'identifier': {
        const v = lastDecl(m, n.text, n);
        const from = v ? null : mods.get(m.requires.get(n.text) ?? '');
        const ext = from?.exportVals.get(m.imported.get(n.text) ?? 'default');
        return v && v !== n ? evalJs(v, m, mods, depth + 1) : ext ? evalJs(ext, from!, mods, depth + 1) : `{${n.text}}`;
      }
      case 'call_expression': {
        const fn = n.childForFieldName('function')!.text;
        const args = argsOf(n);
        if (/(^|\.)format$/.test(fn) && args.length) {
          let fmt = evalJs(args[0], m, mods, depth + 1);
          let i = 1;
          fmt = fmt.replace(/%[sdj]/g, () => (args[i] ? evalJs(args[i++], m, mods, depth + 1) : ''));
          return fmt;
        }
        if (/\.(join|resolve)$/.test(fn) && /path|url/.test(fn)) return args.map((a) => evalJs(a, m, mods, depth + 1)).join('/').replace(/([^:])\/+/g, '$1/');
        if (/\.(toString|trim|toLowerCase)$/.test(fn)) return evalJs(n.childForFieldName('function')!.childForFieldName('object'), m, mods, depth + 1);
        return `{${fn.split('.').pop()}}`;
      }
      default:
        return `{${n.text.replace(/\W/g, '').slice(0, 20) || '?'}}`;
    }
  }
}

const CLASS = /^(class|class_declaration|abstract_class_declaration)$/;
const FIELD = /^(public_)?field_definition$/;
const fieldName = (f: Node) => (f.childForFieldName('name') ?? f.childForFieldName('property'))?.text;
/** this.x: the method, or the function held by a field, of the class around it. */
function ownMethod(n: Node, m: Mod): FnRef | null {
  if (n.childForFieldName('object')?.type !== 'this') return null;
  const name = n.childForFieldName('property')!.text;
  for (let c = n.parent; c; c = c.parent) if (CLASS.test(c.type)) {
    const x = c.childForFieldName('body')!.namedChildren.find((k) => (k.type === 'method_definition' && k.childForFieldName('name')!.text === name) || (FIELD.test(k.type) && fieldName(k) === name));
    const node = x?.type === 'method_definition' ? x : x?.childForFieldName('value');
    return node && FN_NODE.has(node.type) ? { node, mod: m } : null;
  }
  return null;
}

// ---------------- identity checks ----------------

/** A value that proves who the caller is. */
const CRED = /token|jwt|passw|secret|api[-_]?key|authorization|^sid$|session_?id|signature|credential|ticket|cookie/i;
const NOT_CRED = /bucket|limit|count/i;
const CHECKS = /verif|authenticat|authori[sz]|introspect|timingSafeEqual|^(check|ensure|require|is)_?(auth|login|logged|token|session|jwt)|validate_?(token|session|jwt|user|credentials|auth)|^(getToken|getSession|getServerSession|getUser)$/i;
/** Calls that move a credential around without checking it. */
const CARRIES = /^(next|cb|done|callback|resolve|reject|set|add|push|join|emit|send|delete|del|fetch|axios|get|post|put|to|in|log|info|warn|error|debug|trace|decode|parse|parseCookie|parseCookies|split|slice|substring|replace|trim|startsWith|endsWith|match|test|toString|toLowerCase|decodeURIComponent|encodeURIComponent|String|Boolean|Number|assign|stringify|from|json)$/;
const REFUSES = /\bnext\(\s*[^)\s]|\bdisconnect\(|\.(close|terminate|destroy)\(|\bthrow\b|\breject\(|\b(cb|done|callback|fn)\(\s*(false|null|new Error|err)|\b40[13]\b|\bredirect\(/;
/** The server's own record of who logged in: a session's fields, or the user a login library put on the request. */
const IDENTITY = /\bsession\??\.\w+|\b(req|request)\??\.(user|auth)\b|\bisAuthenticated\(/;
const GUARD_NAME = /auth|jwt|login|verif|guard|protect|ensure|token/i;
const NOT_GUARD = /origin|limit|throttl|bucket|csrf|cors|log(ger|ging)/i;
const SESSION_PKG = /^pkg:(express-session|cookie-session|cookie-parser|koa-session|@fastify\/(session|cookie))$/;
const LOADS = 'it only loads a session and lets anonymous callers through';

// ---------------- socket syntax ----------------

const newSocketSignals = () => ({ session: false, cookie: false, authHeader: false, jwtVerify: false, why: '', validators: new Set<string>() });
const bindKey = (fn: Node, m: Mod, name: string) => `${m.file}:${fn.startIndex}:${name}`;
const isWsClient = (nx: Node, m: Mod) => {
  const c = nx.childForFieldName('constructor')?.text ?? '';
  return (c === 'WebSocket' && !/^\//.test(m.requires.get(c) ?? '')) || (m.requires.get(c) === 'pkg:ws' && !/Server$/.test(m.imported.get(c) ?? c));
};
function paramNodes(fn: Node): Node[] {
  const one = fn.childForFieldName('parameter');
  return one ? [one] : (fn.childForFieldName('parameters')?.namedChildren ?? []).filter((c) => c.type !== 'comment');
}
/** Positional parameter names; null for a destructured one. */
function paramNames(fn: Node): (string | null)[] {
  return paramNodes(fn).map((p) => {
    let t: Node | null = p;
    if (t.type === 'required_parameter' || t.type === 'optional_parameter') t = t.childForFieldName('pattern');
    if (t?.type === 'assignment_pattern') t = t.childForFieldName('left');
    return t?.type === 'identifier' ? t.text : null;
  });
}
const decoratorsOf = (n: Node): Node[] => {
  const out = n.namedChildren.filter((c) => c.type === 'decorator');
  // `@X() export class Y`: the decorator hangs on the export statement.
  if (n.parent?.type === 'export_statement') out.push(...n.parent.namedChildren.filter((c) => c.type === 'decorator'));
  for (let s = n.previousNamedSibling; s?.type === 'decorator'; s = s.previousNamedSibling) out.push(s);
  return out.filter((d, i) => out.findIndex((x) => x.startIndex === d.startIndex) === i);
};
const decoName = (d: Node) => (d.namedChildren[0]?.type === 'call_expression' ? d.namedChildren[0].childForFieldName('function')!.text : d.namedChildren[0]?.text ?? '');
const objectKeys = (o: Node | null | undefined) => (o?.namedChildren ?? []).filter((p) => p.type === 'pair' || p.type === 'shorthand_property_identifier').map((p) => ({ name: (p.childForFieldName('key') ?? p).text.replace(/['"]/g, '') }));
/** Names bound by { a, b: c }: the keys. */
const patternKeys = (p: Node) => p.namedChildren.map((c) => (c.childForFieldName('key') ?? c.childForFieldName('left') ?? c).text.split(/[:=]/)[0].trim()).filter((x) => /^\w+$/.test(x));
const STRINGY = /^(length|toString|trim|slice|map|forEach|filter|includes|split|toLowerCase|toUpperCase|replace|match|substring|then|push|join|reduce|some|every|find|keys|values)$/;
/** Fields of a socket.io message: a destructured or accessed payload, else the argument itself. Acknowledgement callbacks are not data. */
function payloadFields(fn: Node): Map<string, any> {
  const out = new Map<string, any>();
  const add = (name: string) => out.set(`message.${name}`, { name, location: 'message' });
  const body = fn.childForFieldName('body');
  paramNodes(fn).forEach((p, i) => {
    if (/ConnectedSocket|:\s*(Socket|WebSocket)\b/.test(p.text)) return;
    const pat = descendSelf(p, 'object_pattern')[0];
    if (pat) return patternKeys(pat).forEach(add);
    const name = paramNames(fn)[i];
    if (!name || /^(ack|cb|callback|done|respond|_\w*)$/.test(name) || (body && calls(body).some((c) => c.childForFieldName('function')!.text === name))) return;
    if (fn.type === 'method_definition' && i === 0 && /^(client|socket)$/.test(name)) return;
    const used = body ? accessed(body, name) : [];
    if (used.length) used.forEach(add);
    else add(name);
  });
  return out;
}
/** Fields of a raw ws message: what the handler reads from JSON.parse(data). */
function parsedFields(fn: Node): Map<string, any> {
  const out = new Map<string, any>();
  const body = fn.childForFieldName('body');
  for (const d of body ? descend(body, 'variable_declarator') : []) {
    if (!/^(await\s+)?JSON\.parse\(/.test(d.childForFieldName('value')?.text ?? '')) continue;
    const name = d.childForFieldName('name')!;
    for (const f of name.type === 'object_pattern' ? patternKeys(name) : accessed(body!, name.text)) out.set(`message.${f}`, { name: f, location: 'message' });
  }
  return out;
}
const accessed = (body: Node, name: string) => [...new Set(descend(body, 'member_expression').filter((x) => x.childForFieldName('object')!.text === name).map((x) => x.childForFieldName('property')!.text).filter((x) => !STRINGY.test(x)))];
const descendSelf = (n: Node, type: string) => (n.type === type ? [n] : descend(n, type));

// ---------------- module indexing ----------------

function indexModule(file: string, root: Node, dir: string): Mod {
  const m: Mod = { file, root, requires: new Map(), decls: new Map(), functions: new Map(), exportsObj: null, exportFns: new Map(), imported: new Map(), exportVals: new Map() };
  for (const d of descend(root, 'variable_declarator')) {
    const name = d.childForFieldName('name');
    const val = d.childForFieldName('value');
    if (!name || !val) continue;
    // const { save, log: write } = require('./store')
    const src = name.type === 'object_pattern' ? requireTarget(val, file) : null;
    for (const p of src ? name.namedChildren : []) {
      const local = p.type === 'pair_pattern' ? p.childForFieldName('value')!.text : p.text;
      m.requires.set(local, src!);
      m.imported.set(local, p.type === 'pair_pattern' ? p.childForFieldName('key')!.text : p.text);
    }
    if (name.type === 'identifier') {
      m.decls.set(name.text, [...(m.decls.get(name.text) ?? []), val]);
      const req = requireTarget(val, file);
      if (req) {
        m.requires.set(name.text, req);
        if (val.type === 'member_expression') m.imported.set(name.text, val.childForFieldName('property')!.text);
      }
      if (['function_expression', 'function', 'arrow_function'].includes(val.type)) m.functions.set(name.text, val);
    }
  }
  for (const f of descend(root, 'function_declaration')) {
    const n = f.childForFieldName('name')?.text;
    if (n) m.functions.set(n, f);
  }
  for (const i of descend(root, 'import_statement')) {
    const src = /from\s+['"]([^'"]+)['"]/.exec(i.text)?.[1] ?? /import\s+['"]([^'"]+)['"]/.exec(i.text)?.[1];
    if (!src) continue;
    // "@/lib/db": the alias Next.js and Vite projects give their own source folder.
    const alias = /^[@~]\//.test(src) ? [path.join(dir, src.slice(2)), path.join(dir, 'src', src.slice(2))].map((b) => resolveRequire(path.join(dir, 'x'), b)).find(Boolean) : null;
    const target = src.startsWith('.') ? resolveRequire(file, src) ?? `pkg:${src}` : alias ?? `pkg:${src}`;
    for (const id of descend(i, 'identifier')) m.requires.set(id.text, target);
    for (const s of descend(i, 'import_specifier')) m.imported.set((s.childForFieldName('alias') ?? s.childForFieldName('name')!).text, s.childForFieldName('name')!.text);
  }
  for (const a of descend(root, 'assignment_expression')) {
    const left = a.childForFieldName('left')!.text;
    const right = a.childForFieldName('right')!;
    if (left === 'module.exports' && right.type === 'object') {
      m.exportsObj = right;
      for (const p of right.namedChildren) {
        if (p.type === 'pair') {
          const v = p.childForFieldName('value')!;
          const k = p.childForFieldName('key')!.text.replace(/['"]/g, '');
          if (['function_expression', 'function', 'arrow_function'].includes(v.type)) m.exportFns.set(k, v);
          else if (v.type === 'identifier' && m.functions.has(v.text)) m.exportFns.set(k, m.functions.get(v.text)!);
        } else if (p.type === 'method_definition') m.exportFns.set(p.childForFieldName('name')!.text, p);
        else if (p.type === 'shorthand_property_identifier' && m.functions.has(p.text)) m.exportFns.set(p.text, m.functions.get(p.text)!);
      }
    }
    const ex = /^(?:module\.)?exports\.(\w+)$/.exec(left)?.[1] ?? (left === 'module.exports' ? 'default' : null);
    if (ex) exportAs(m, ex, right);
    if (left === 'module.exports' && right.type === 'object') for (const p of right.namedChildren) if (p.type === 'pair' || p.type === 'shorthand_property_identifier') exportAs(m, (p.childForFieldName('key') ?? p).text.replace(/['"]/g, ''), p.childForFieldName('value') ?? p);
  }
  for (const e of root.namedChildren) {
    if (e.type !== 'export_statement') continue;
    const decl = e.childForFieldName('declaration');
    const name = decl?.childForFieldName('name')?.text;
    if (e.children.some((c) => c.type === 'default')) exportAs(m, 'default', decl ?? e.childForFieldName('value')!);
    else if (decl && name) exportAs(m, name, decl);
    else if (decl) for (const d of descend(decl, 'variable_declarator').filter((x) => x.parent?.id === decl.id)) if (d.childForFieldName('value')) exportAs(m, d.childForFieldName('name')!.text, d.childForFieldName('value')!);
    for (const s of e.childForFieldName('source') ? [] : descend(e, 'export_specifier')) exportAs(m, (s.childForFieldName('alias') ?? s.childForFieldName('name')!).text, s.childForFieldName('name')!);
  }
  return m;
}
function exportAs(m: Mod, name: string, v: Node | null) {
  if (!v) return;
  const named = v.type === 'identifier' || v.type === 'shorthand_property_identifier';
  const fn = FN_NODE.has(v.type) ? v : named ? m.functions.get(v.text) : null;
  if (fn) m.exportFns.set(name, fn);
  else m.exportVals.set(name, named ? lastDecl(m, v.text, v) ?? v : v);
}

function requireTarget(val: Node, file: string): string | null {
  let call = val;
  while (call.type === 'member_expression') call = call.childForFieldName('object')!;
  if (call.type === 'call_expression' && call.childForFieldName('function')?.type === 'call_expression') call = call.childForFieldName('function')!;
  if (call.type !== 'call_expression' || call.childForFieldName('function')?.text !== 'require') return null;
  const src = strVal(argsOf(call)[0]);
  if (!src) return null;
  return src.startsWith('.') ? resolveRequire(file, src) ?? `pkg:${src}` : `pkg:${src}`;
}
function resolveRequire(from: string, src: string): string | null {
  const base = path.resolve(path.dirname(from), src);
  for (const c of [base, `${base}.js`, `${base}.ts`, `${base}.mjs`, `${base}.cjs`, ...(/\.m?js$/.test(base) ? [base.replace(/js$/, 'ts')] : []), path.join(base, 'index.js'), path.join(base, 'index.ts')]) if (exists(c) && /\.(c|m)?[jt]s$/.test(c)) return c;
  return null;
}

/** Name of a function node: its own, the variable or property it is assigned to, or the method name. */
function fnName(n: Node | null): string | null {
  if (!n) return null;
  const own = n.childForFieldName('name')?.text;
  if (own) return own;
  const p = n.parent;
  if (p?.type === 'variable_declarator') return p.childForFieldName('name')?.text ?? null;
  if (p?.type === 'pair') return p.childForFieldName('key')?.text ?? null;
  if (p && FIELD.test(p.type)) return fieldName(p) ?? null;
  return null;
}
export function descend(n: Node, type: string, out: Node[] = []): Node[] {
  for (const c of n.namedChildren) {
    if (c.type === type) out.push(c);
    descend(c, type, out);
  }
  return out;
}
function calls(n: Node) {
  return descend(n, 'call_expression');
}
export function argsOf(call: Node): Node[] {
  return call.childForFieldName('arguments')?.namedChildren.filter((c) => c.type !== 'comment') ?? [];
}
function isStr(n: Node | undefined) {
  return !!n && (n.type === 'string' || (n.type === 'template_string' && !n.namedChildren.some((c) => c.type === 'template_substitution')));
}
export function strVal(n: Node | undefined | null): string | null {
  if (!n) return null;
  if (n.type === 'string') return n.text.slice(1, -1);
  if (n.type === 'template_string') return n.text.slice(1, -1);
  return null;
}
function prop(obj: Node, key: string): Node | null {
  for (const p of obj.namedChildren) {
    if (p.type === 'pair' && p.childForFieldName('key')!.text.replace(/['"]/g, '') === key) return p.childForFieldName('value');
    if (p.type === 'shorthand_property_identifier' && p.text === key) return p;
  }
  return null;
}
function lastDecl(m: Mod, name: string, before: Node): Node | null {
  const cands = m.decls.get(name) ?? [];
  let best: Node | null = null;
  for (const c of cands) if (c.startIndex < before.startIndex) best = c;
  return best ?? cands[0] ?? null;
}
