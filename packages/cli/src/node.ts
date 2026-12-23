/**
 * Node.js language pack (Express, Koa, Fastify, NestJS; restify and hapi basics).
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
 *    Calls through wrappers, shared clients and client classes get the URL and method their caller passes (node-values.ts);
 *    config.get('a.b') is ${cfg:a.b}, with its value taken from config/default.* when the service has one
 *  - request fields: req.body.x / req.params.x / req.query.x and destructuring
 *  - routes and logins: the start-up code is followed (routeGraph) through modules, factories, classes and plugins, to
 *    know where each router is mounted and which middleware, hooks and guards were added before it. Each of those is
 *    then walked as a caller without credentials (anonymous). It protects a route only when that caller is always
 *    turned away; what could not be followed is Unknown, with the reason. Packages are judged by name and options.
 *  - validation: joi / zod / celebrate / express-validator / ajv usage
 */
import path from 'node:path';
import YAML from 'yaml';
import { Ctx, callKeys, underCall, conditionField, parserFor, read, walkFiles, exists, joinPath, normPath, type Node, type Citation, type Declared } from './common.ts';
import type { Fact } from './infra.ts';
import type { Reach } from '@strataview/schema';
import { appKind, browserFiles, holdsBrowserCode } from './frontend-detect.ts';
import { nodeValues, type Given, type Held } from './node-values.ts';
import { isCatchAll, openCall, takesParams, type OpenRoute } from './node-dispatch.ts';
import { grpcClients, looseCalls, servedBy, isService, rpcName, rpcFields, DENIES, UNREAD, type GrpcClients } from './grpc.ts';

const FRAMEWORKS = ['express', 'koa', '@koa/router', 'koa-router', 'fastify', 'restify', 'hapi', '@hapi/hapi', '@nestjs/core'];
const VERBS = new Set(['get', 'post', 'put', 'delete', 'patch', 'del', 'all']);
const ROUTE_VERBS = new Set([...VERBS, 'head', 'options']);
export const HTTP_LIBS = new Set(['request', 'axios', 'got', 'superagent', 'needle', 'node-fetch', 'undici', 'request-promise', 'request-promise-native', 'http', 'https']);
const AUTH_MW = /auth|jwt|token|passport|login|ensure|require(User|Login|Auth)|verify|session|guard|protect|isLogged|checkUser/i;
const VALID_MW = /valid|celebrate|schema|sanitiz|check\(|body\(/i;
/** Dependencies that make a package a worker even without a web framework. */
const WORKER_DEPS = ['socket.io', 'ws', '@nestjs/websockets', 'kafkajs', 'amqplib', 'amqp-connection-manager', 'sqs-consumer', '@aws-sdk/client-sqs', 'node-cron', 'node-schedule', 'cron', 'bullmq', 'bull', '@nestjs/microservices', '@nestjs/schedule', '@grpc/grpc-js', 'grpc'];
export const FN_NODE = new Set(['function_declaration', 'function_expression', 'function', 'arrow_function', 'method_definition', 'generator_function_declaration']);
/** Events socket.io raises itself: handled as part of the connection, not as messages a client can send. */
const SOCKET_LIFECYCLE = /^(connect|connection|disconnect|disconnecting|error|connect_error|close|open|ping|pong|newListener|removeListener)$/;
const SQL_RE = /\b(select\b[\s\S]*?\bfrom|insert\s+into|update|delete\s+from)\s+`?([\w.]+)`?/i;

export interface Mod {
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
type FnRef = { node: Node; mod: Mod; /** The scope it was made in, when the start-up walk saw it. */ env?: Env };
/** Names in force while the start-up code is walked. */
interface Env { vars: Map<string, Val>; up: Env | null; mod: Mod; self: Val | null; /** Conditions in force where a name was declared. */ at?: Map<string, Cond[]> }
/** A condition of the start-up code, one object each time it is met: code under the same object runs, or not, together. */
interface Cond { text: string }
/** How a statement leaves the code around it. */
type Left = '' | 'ret' | 'throw' | 'break' | 'continue';
interface Frame { /** Everything it may return, in order. */ rets: Val[]; /** Ways out taken only under a condition: what follows them runs only when it did not hold. */ exits: { c: Cond; k: Left }[]; /** Inside a try that swallows what is thrown. */ caught?: boolean; /** An async function called without waiting for it; `waiting` once it reached an await. */ loose?: boolean; waiting?: boolean }
type FnVal = { t: 'fn'; ref: FnRef; env: Env; self?: Val | null };
type ClassVal = { t: 'class'; node: Node; env: Env };
/** What an expression of the start-up code holds, as far as routing needs to know. `expr`: anything else, kept as code. */
type Val =
  | { t: 'host'; h: Host } | FnVal | ClassVal | { t: 'obj'; props: Map<string, Val>; cls?: ClassVal; n?: Node } | { t: 'arr'; items: Val[]; n?: Node; /** Where each item is written. */ ns?: Node[]; /** Changed in a way that was not followed. */ open?: boolean }
  | { t: 'str'; s: string } | { t: 'expr'; n: Node; env: Env } | { t: 'pkg'; name: string; path: string[] } | { t: 'none' }
  | { t: 'route'; h: Host; raws: string[]; pre: Mw[] } | { t: 'mount'; prefix: string; of: Val; /** koa-mount: what is inside sees the path without the prefix. */ cut?: boolean } | { t: 'plugin'; of: Val } | { t: 'hapi'; h: Host }
  | { t: 'any'; items: Mw[]; all: boolean } | { t: 'either'; items: Val[]; cond: string };
/** A middleware, hook or guard where it is added. */
interface Mw { val: Val; n: Node; mod: Mod }
/** Middleware added to a router: for which paths (null: all), and under what condition. `late`: added by a plugin once it loads. */
interface Use { seq: number; pats: string[] | null; mws: Mw[]; maybe: Cond[]; cut?: boolean; exact?: boolean; method?: string; late?: boolean; strategy?: boolean }
/** An app, router or plugin scope. */
interface Host { kind: 'express' | 'koa' | 'fastify' | 'hapi'; app: boolean; nest?: NestApp; prefix: string; events: Use[]; mounts: { parent: Host; seq: number; prefixes: string[]; maybe: Cond[]; cut?: boolean }[]; decor: Map<string, Val> }
/** A NestJS application: its root module, and the calls made on it that hold for every controller. */
interface NestApp { root: Val | null; mod: Mod; calls: { p: string; n: Node; env: Env; maybe: Cond[] }[]; /** Conditions it is only started under. */ base: Cond[] }
/** One route registration. */
interface Reg { h: Host; seq: number; n: Node; mod: Mod; method: string; raws: string[]; label: string; mws: Mw[]; handler: Mw | null; schema: boolean; auth?: Mw | null; maybe: Cond[]; /** Fastify's config option: null without one, undefined when the options could not be read. */ config?: Val | null }
interface Item { mw: Mw; use: Use; base: string; kind: Host['kind']; /** Conditions the route does not share. */ cond: string | null; /** What koa-mount took off the path. */ cut: string }
interface Chain { prefix: string; items: Item[]; /** Not traced to an app. */ lost: boolean; root: Host; cut: string; /** The registrations that lead to it, for telling which of two routes comes first. */ order: number[]; /** Middleware of routers mounted earlier under the same parent. */ aside: Item[] }
/** What a login check does for one route: it holds, it does not, or it could not be followed. */
interface Verdict { v: 'yes' | 'no' | 'unsure'; name: string; text: string; why: string; cite: Citation | null; /** It writes req.user from something nobody checked. */ forges?: boolean; /** It goes by the req.user an earlier step wrote. */ trusts?: boolean }
interface Found { r: Reg; full: string; handler: FnRef | null; verdicts: Verdict[]; req: Req }
interface Deco { name: string; n: Node; env: Env; made: Node | null; outside: boolean }
interface NestRoute { m: Mod; md: Node; at: Node; method: string; full: string; verdicts: Verdict[]; symbol: string; pipes: boolean; req: Req; rpc?: { fields: any[] } }
/** The request a middleware is judged for. `rel`: the path as its router sees it. `target`: a handler it wraps. */
interface Req { full: string; rel: string; method: string; mode: 'express' | 'koa' | 'fastify' | 'hapi' | 'nest' | /** A gRPC interceptor (method, call), or a handler (call, callback). */ 'grpc'; meta?: (key: Node, env: Env) => Val | null; target?: FnRef; user?: boolean;
  /** The caller sends a credential, but a made-up one. */ bad?: boolean;
  /** The function is the route's handler: what counts is whether it answers. */ handler?: boolean;
  /** It belongs to the route, so next('route') skips the handler. */ own?: boolean;
  config?: Val | null;
  /** What earlier middleware left on the request for a caller without credentials. */ given?: Map<string, any>;
  /** Whether a path has a route of its own, so that a parameter never holds it. 'other': only for another method. */ taken?: (path: string) => boolean | 'other';
  /** Such paths that an allow-list opens for this method as well. */ leaks?: Set<string> }
interface Graph {
  routes: Reg[]; hosts: Host[]; loads: number[]; prefixOf: Map<string, string>; peek: (n: Node, env: Env) => Val; moduleEnv: (m: Mod) => Env; passes: (x: Mw) => boolean;
  get: (v: Val | null, key: string) => Val | null; strOf: (v: Val) => string; str: (n: Node, env: Env) => string; parentOf: (c: ClassVal) => Val | null; member: (c: ClassVal, key: string, of: Val | null) => Val | null; construct: (c: ClassVal, args: Val[]) => Val;
  /** Names some code of the service adds to a Fastify instance. */
  decorated: Set<string>;
  /** Calls on an app or router that the walk came by. */
  visited: Set<string>;
}
/** Does a middleware or handler check who is calling? `why`: what it does instead. `by`: the signal it amounts to. */
interface Check { ok: boolean; text: string; why: string; by: 'authHeader' | 'session' | 'cookie'; name?: string; /** It looks at who is calling, whether or not it refuses. */ knows?: boolean; /** The identity it tests is one it wrote itself, from something nobody checked. */ claimed?: boolean }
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
    if (!own) return !isBrowserCode(d.dir) && !holdsBrowserCode(d.dir);
    return pkgs.includes(f) || !(appKind(p, d.dir) || 'react-dom' in all);
  });
  if (!pkgs.length && !declared.length) return null;
  const serviceDirs = [...new Set([...pkgs.map((f) => path.dirname(f)).filter((d) => !javaDirs.has(d)), ...declared.map((d) => d.dir)])];
  const jsParser = await parserFor('javascript');
  const tsParser = await parserFor('typescript');
  let deps: Record<string, any> = {};
  let mods = new Map<string, Mod>();
  let grpcOut: () => GrpcClients = () => { throw new Error('no service yet'); };
  const out = { services: [] as any[], endpoints: [] as any[], outbound_calls: [] as any[], datastores: [] as any[], routing_facts: [] as Fact[], stats: { node_services: 0, js_files: 0 } as Record<string, number>, open_routes: [] as OpenRoute[], reach: { methods: [], beans: [], type_uses: {} } as Reach };
  // Functions each endpoint's call chain reaches (handler -> helpers -> local modules), for binding crypto uses.
  // Sockets of the service being scanned: what each tracked parameter holds, the endpoints and functions that are theirs.
  let bound = new Map<string, Sock>();
  /** What the functions the walk is inside of were called with. */
  let given: Given = new Map();
  const inside = <T>(g: Given, f: () => T): T => { const was = given; given = g; try { return f(); } finally { given = was; } };
  const values = nodeValues(() => mods, namedFn, (h, depth) => inside(h.given, () => evalJs(h.n, h.m, mods, depth)));
  let queue: SocketEvent[] = [];
  let sockets = new Map<string, Sock>();
  let graph: Graph | null = null;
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
    // Browser code among the server's files is that app's too: `api.get('/x', opts)` there is a call, not a route.
    const ui = next ? new Set<string>() : browserFiles(ctx, dir, pkg, serviceDirs.filter((d) => d !== dir));
    const files = walkFiles(
      dir,
      (f) => !ui.has(f) && /\.(c|m)?[jt]s$/.test(f) && !/\.min\.js$|\.d\.ts$|[\\/](test|tests|__tests__|spec)[\\/]|\.(spec|test)\.[jt]s$/.test(f),
      (d) => others.includes(d) || d === browser || !(next && path.dirname(d) !== dir) && /[\\/](public|static|test|tests|__tests__|spec|docs|scripts|assets|www|client)$/.test(d) && !/[\\/]bin$/.test(d),
    );
    out.stats.js_files += files.length;
    mods = new Map<string, Mod>();
    const alias = pathAliases(ctx, dir);
    for (const f of files) {
      try {
        const tree = (f.endsWith('.ts') ? tsParser : jsParser).parse(read(f));
        mods.set(f, indexModule(f, tree.rootNode, dir, alias));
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
    graph = null;
    if (!next) graph = routeGraph(prefixOf);
    const socketScope = middlewareScope();

    const own = mods;
    let rpcs: GrpcClients | null = null;
    grpcOut = () => (rpcs ??= grpcClients({ ctx, lang: 'node', files: [...own.values()], str: (n, f) => evalJs(n, own.get(f)!, own) }));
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
      const keyOf = callKeys();
      for (const s of steps) {
        if (s.kind === 'db') {
          const ds = storeFor(s.engine);
          if (s.container && !ds.containers.some((c: any) => c.name === s.container))
            ds.containers.push({ name: s.container, kind: s.engine === 'MongoDB' ? 'collection' : s.engine === 'Redis' ? 'key_pattern' : 'table', schema_source: 'inferred_from_code', fields: s.fields ?? [], citations: [s.citation] });
          exec.push({ step_order: order++, step_type: 'DB_Query', target_type: 'datastore', target_ref: `${ds.key}#${s.container}`, operation: s.op, summary: s.summary, citation: s.citation, ...conditionField(s.citation) });
          if (!ds.access.some((a: any) => a.endpoint === key && a.container === s.container && a.operation === s.op)) ds.access.push({ endpoint: key, container: s.container, operation: s.op });
        } else {
          const ck = keyOf(`${s.citation.file_path}:${s.citation.line_start}@${key}`, s);
          if (!ck) continue;
          const call: any = { key: ck, service: svc, source_endpoint: key, step_order: order, protocol: s.protocol, method: s.method, url_template: s.url, ...(s.path ? { path: s.path } : {}), ...(s.tls != null ? { tls: s.tls } : {}), topic: s.topic, is_async: s.kind === 'publish' || undefined, auth: { identity_propagation: s.forwardsAuth ? 'forwarded_user_token' : 'Unknown', source: 'parser' }, request_fields: s.fields ?? [], citations: [s.citation, ...(s.via ?? [])] };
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
      for (const { n, m: at, at: base } of [...own.map((n): { n: Node; m: Mod; at?: string } => ({ n, m })), ...socketScope(call, m, full)]) {
        const c = guardCheck(n, at);
        const name = n.type === 'arrow_function' || n.type.startsWith('function') ? 'inline middleware' : n.text.slice(0, 80);
        // An allow-list or a check that lets strangers pass is open here too.
        const f = c.ok && base != null && graph ? resolveFn(n, at, mods) : null;
        const end = f ? anonymous({ t: 'fn', ref: f, env: graph!.moduleEnv(f.mod) }, { full, rel: strip(full, base!), method: 'GET', mode: 'express' }).end : 'closed';
        if (end === 'open') not.push(`${name} runs before the socket is accepted, but it lets this path through without a check`);
        else if (c.ok) mw.push(name);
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
    const atStart = callKeys();
    function socketClients(m: Mod) {
      const steps: any[] = [];
      for (const nx of descend(m.root, 'new_expression')) {
        const url = nx.childForFieldName('arguments')?.namedChildren[0];
        if (url && isWsClient(nx, m) && !connected.has(`${m.file}:${nx.startIndex}`)) connectStep(nx, url, ctx.cite(m.file, nx), m, steps);
      }
      for (const c of calls(m.root)) if (m.requires.get(c.childForFieldName('function')!.text) === 'pkg:socket.io-client' && argsOf(c)[0] && !connected.has(`${m.file}:${c.startIndex}`)) connectStep(c, argsOf(c)[0], ctx.cite(m.file, c), m, steps);
      for (const s of steps) {
        const ck = atStart(`${s.citation.file_path}:${s.citation.line_start}@${svc}`, s);
        if (ck) out.outbound_calls.push({ key: ck, service: svc, source_endpoint: null, protocol: s.protocol, method: s.method, url_template: s.url, auth: { identity_propagation: 'Unknown', source: 'parser' }, request_fields: [], citations: [s.citation] });
      }
    }
    /** One HTTP route, walked into its handler. */
    const addRest = (m: Mod, at: Node, method: string, full: string, symbol: string, handlerNode: FnRef | null, middleware: string[], before: any = null, more: { verdicts: Verdict[]; schema?: string; md?: Node; req?: Req; /** A gRPC method: its request fields come from the .proto file, its checks from `verdicts` alone. */ rpc?: { fields: any[]; cites?: Citation[] } } | null = null) => {
      expected++;
      const key = `${svc}|${method}|${full}`;
      if (seen.has(key)) return;
      seen.add(key);
      const cite = ctx.cite(m.file, at);
      const ep: any = { key, service: svc, protocol: more?.rpc ? 'gRPC' : 'REST', method, path: full, handler: { file: ctx.rel(m.file), symbol: more?.md || handlerNode?.mod.functions.size ? symbol : null }, citations: [cite, ...(more?.rpc?.cites ?? [])] };
      if (handlerNode && handlerNode.mod.file === m.file) Object.assign(ep.handler, { line_start: handlerNode.node.startPosition.row + 1, line_end: handlerNode.node.endPosition.row + 1 });
      const fields = new Map<string, any>();
      const signals = { session: false, cookie: false, authHeader: false, jwtVerify: false, validators: new Set<string>(), open: null as Omit<OpenRoute, 'endpoint'> | null };
      const steps: any[] = [];
      const reqParam = more?.md ? paramNames(more.md)[paramNodes(more.md).findIndex((p) => /@Req(uest)?\(/.test(p.text))] ?? '' : undefined;
      if (handlerNode) walkHandler(handlerNode.node, handlerNode.mod, key, steps, fields, signals, new Set(), 0, reqParam);
      if (more?.rpc) { fields.clear(); for (const f of more.rpc.fields) fields.set(f.name, f); }
      else if (more?.md && nestFields(more.md, m, fields) && more.schema) signals.validators.add(more.schema);
      else if (more?.schema && !more.md) signals.validators.add(more.schema);
      for (const p of [...full.matchAll(/\{(\w+)\}/g)].map((x) => x[1])) if (!fields.has(`path.${p}`)) fields.set(`path.${p}`, { name: p, location: 'path', required: true });
      ep.request_schema = [...fields.values()];
      // AuthN
      const found = more?.verdicts ?? middleware.filter((x) => AUTH_MW.test(x)).map((x): Verdict => ({ v: 'yes', name: x, text: '', why: '', cite: null }));
      const uniq = (xs: string[]) => [...new Set(xs)];
      const holds = found.filter((x) => x.v === 'yes'), unsure = found.filter((x) => x.v === 'unsure');
      const mwAuth = uniq(holds.map((x) => x.name));
      const cites = (xs: Verdict[]) => [cite, ...xs.flatMap((x) => (x.cite && x.cite.line_start !== cite.line_start ? [x.cite] : []))].slice(0, 4);
      // A token or session read in the handler counts when the code turns strangers away.
      const reads = !more?.rpc && (signals.jwtVerify || signals.authHeader || signals.session || signals.cookie);
      const inside = handlerNode && !more?.rpc && (reads || /\b(req|request|state|locals)\??\.(user|auth|account)\b/.test(handlerNode.node.text)) ? bodyCheck(handlerNode) : null;
      const forged = inside?.by === 'session' && !/\bsession\??\.\w+/.test(inside.text) ? found.find((x) => x.forges) : null;
      if (forged && inside!.ok) { inside!.ok = false; unsure.push({ ...forged, why: `the handler trusts the user that ${forged.name} sets, and nothing was found that checks the credential it comes from` }); }
      else if (inside?.ok && !reads) { inside.ok = false; unsure.push({ v: 'unsure', name: symbol, text: '', why: 'the handler turns callers away by the user an earlier step sets, and whether every anonymous caller is refused could not be read', cite: null }); }
      // A refusal on one branch is not a refusal of everybody.
      if (inside?.ok && reads && graph && more?.req && handlerNode) {
        const f: FnVal = { t: 'fn', ref: handlerNode, env: handlerNode.env ?? graph.moduleEnv(handlerNode.mod) }, go = { ...more.req, handler: true, target: undefined, given: new Map(more.req.given ?? []) };
        const end = anonymous(f, go).end, all = end === 'closed' ? anonymous(f, { ...go, bad: true }).end : end;
        if (all !== 'closed') inside.ok = false;
        if (all === 'maybe') unsure.push({ v: 'unsure', name: symbol, text: '', why: 'the handler refuses some callers without credentials, and whether it refuses all of them could not be read', cite: null });
      }
      const names = mwAuth.join(), texts = holds.map((x) => x.text).join('\n');
      if (holds.length) ep.authn = { mechanism: more?.rpc && names === 'client certificate' ? 'mTLS_Client_Cert' : signals.jwtVerify || /jwt|token|bearer/i.test(names) ? 'JWT_Custom' : /session|login/i.test(names) ? 'Session_Cookie' : /\bjwt|jsonwebtoken|\bjose\b/i.test(texts) ? 'JWT_Custom' : /\bsession\b|isAuthenticated|\bcookies?\b/i.test(texts) ? 'Session_Cookie' : 'Custom_Middleware', issuer_or_verifier: mwAuth.join(', ').slice(0, 300), ...(more?.req?.leaks?.size ? { notes: `Anyone gets through with the path ${[...more.req.leaks].slice(0, 5).join(', ')}: it is let through for every method, and this route takes it as well.` } : {}), source: 'parser', citations: cites(holds) };
      else if (inside?.ok && (signals.jwtVerify || signals.authHeader)) ep.authn = { mechanism: signals.jwtVerify ? 'JWT_Custom' : 'Bearer_Header_Custom', notes: 'Token read inside the handler (no middleware)', source: 'parser', citations: [cite] };
      else if (inside?.ok) ep.authn = { mechanism: 'Session_Cookie', notes: `Handler reads ${signals.session ? 'req.session' : 'cookies'} for identity; enforcement is not a middleware, check whether anonymous requests are rejected`, source: 'parser', citations: [cite] };
      else if (unsure.length) ep.authn = { mechanism: 'Unknown', notes: `Not known to be protected: ${uniq(unsure.map((x) => x.why)).join('; ')}.`, source: 'parser', citations: cites(unsure) };
      else if (reads) ep.authn = { mechanism: 'Unknown', notes: `The handler reads ${signals.jwtVerify || signals.authHeader ? 'a token' : signals.session ? 'req.session' : 'an identity cookie'}, but no check that turns anonymous callers away was found, in it or in middleware`, source: 'parser', citations: [cite] };
      else ep.authn = { mechanism: 'None', notes: uniq(found.map((x) => x.why).filter(Boolean)).filter((x, i, all) => !x.endsWith(LOADS) || i === all.findIndex((y) => y.endsWith(LOADS))).map((x) => `${x}.`).join(' ') || (more?.rpc ? 'No interceptor, guard or token check found for this method' : 'No auth middleware, session or token handling detected for this route'), source: 'parser', citations: cites(found.filter((x) => x.why)) };
      if (before && ep.authn.mechanism === 'None') ep.authn = before;
      ep.authz = { model: mwAuth.some((x) => /role|admin|permission|scope/i.test(x)) ? 'RBAC' : ep.authn.mechanism === 'None' ? 'None' : 'Unknown', rules: mwAuth.length ? mwAuth : undefined, ownership_check: 'Unknown', source: 'parser' };
      const hasBody = [...fields.values()].some((f) => f.location === 'body');
      const validators = [...signals.validators, ...middleware.filter((x) => VALID_MW.test(x))];
      ep.input_validation = validators.length ? { library: validators[0], validated_surfaces: ['body'], source: 'parser', citations: [cite] } : { library: hasBody ? 'None' : 'N/A', source: 'parser' };
      ep.execution_steps = emitExec(key, steps);
      out.endpoints.push(ep);
      // A route that stands for many operations and shows no call: say so, or it reads as one that calls nothing.
      const open: Omit<OpenRoute, 'endpoint'> | null = more?.rpc ? null : signals.open ?? (handlerNode ? null : { why: 'missing', at: cite });
      if (!open || steps.some((s) => s.kind === 'call' || s.kind === 'publish')) return;
      const many = isCatchAll(full) && !steps.length && !('next' in deps || 'nuxt' in deps) && !/static|not_?found|404|swagger/i.test(symbol);
      if (open.why === 'picked' ? takesParams(full) || isCatchAll(full) || fields.size : many) out.open_routes.push({ endpoint: ep, ...open });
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
    const grpcDep = !!graph && ('@grpc/grpc-js' in deps || 'grpc' in deps);
    /** grpc-js: server.addService(proto.Quotes.service, { getQuote }), one endpoint per method. */
    function grpcServers(m: Mod) {
      const g = graph!, news = grpcDep ? [...mods.values()].flatMap((x) => descend(x.root, 'new_expression').filter((n) => /(^|\.)Server$/.test(n.childForFieldName('constructor')?.text ?? '') && (/grpc/i.test(n.childForFieldName('constructor')!.text) || /grpc/.test(x.requires.get('Server') ?? ''))).map((n) => ({ n, m: x }))) : [];
      for (const call of calls(m.root)) {
        const fn = call.childForFieldName('function'), a = argsOf(call);
        if (fn?.type !== 'member_expression' || fn.childForFieldName('property')!.text !== 'addService' || a.length !== 2) continue;
        const env = g.moduleEnv(m), decl = (n: Node): Node => (n.type === 'identifier' ? lastDecl(m, n.text, n) ?? n : n);
        // proto.shop.v1.Quotes.service, or the generated QuotesService
        const of = (/^(.*?)(?:\.service|\[['"]service['"]\])?$/s.exec(decl(a[0]).text)?.[1] ?? '').split('.').pop()!.replace(/\W/g, '');
        const name = !isService(ctx, of) && /.Service$/.test(of) ? of.slice(0, -7) : of;
        if (!name) { expected++; continue; }
        const seenVal = g.peek(a[1], env), impl = seenVal.t === 'expr' && decl(a[1]) !== a[1] ? g.peek(decl(a[1]), env) : seenVal;
        const own = new Map<string, { val: Val; n: Node; mod: Mod }>();
        if (impl.t === 'obj') {
          for (const [k, v] of impl.props) {
            const at = impl.n && !impl.cls ? impl.n.namedChildren.find((x) => (x.childForFieldName('key') ?? x.childForFieldName('name') ?? x).text.replace(/['"]/g, '') === k) : null;
            const file = at ? [...mods.values()].find((x) => x.root.id === rootOf(at).id) : null;
            own.set(k, { val: v, n: at?.childForFieldName('value') ?? at ?? (v.t === 'fn' ? v.ref.node : a[1]), mod: file ?? (v.t === 'fn' ? v.ref.mod : m) });
          }
          for (let c: Val | null = impl.cls ?? null, d = 0; c?.t === 'class' && d < 6; c = g.parentOf(c), d++)
            for (const x of c.node.childForFieldName('body')?.namedChildren ?? []) {
              const k = x.type === 'method_definition' ? x.childForFieldName('name')!.text : 'constructor', v = own.has(k) ? null : g.get(impl, k);
              if (k !== 'constructor' && v?.t === 'fn') own.set(k, { val: v, n: x, mod: v.ref.mod });
            }
        }
        const def = servedBy(ctx, name, [...own.keys()], m.file);
        const found = [...own].flatMap(([k, x]) => { const n = def.methods.size ? rpcName(def, k) : k[0].toUpperCase() + k.slice(1); return n && (def.methods.size || x.val.t === 'fn') ? [{ n, val: x.val, at: x.n, mod: x.mod }] : []; });
        expected += def.methods.size ? Math.max(0, def.methods.size - found.length) : found.length ? 0 : 1;
        // The server it is added to, and the interceptors that one was made with.
        const obj = fn.childForFieldName('object')!, mine = decl(obj), srv = news.find((x) => x.n.id === mine.id) ?? (news.length === 1 ? news[0] : null);
        const opts = srv?.n.childForFieldName('arguments')?.namedChildren.filter((x) => x.type !== 'comment')[0] ?? null;
        const o = opts && srv ? g.peek(opts, g.moduleEnv(srv.m)) : null, list = o?.t === 'obj' ? g.get(o, 'interceptors') : null;
        const lost = (why: string): Verdict => ({ v: 'unsure', name: 'grpc.Server', text: '', why, cite: srv ? ctx.cite(srv.m.file, srv.n) : null });
        const cert = srv && descend(srv.m.root, 'call_expression').filter((x) => /ServerCredentials\.create/.test(x.childForFieldName('function')!.text));
        for (const { n, val, at, mod } of found) {
          const full = `/${def.full}/${n}`, req: Req = { full, rel: full, method: 'POST', mode: 'grpc', given: new Map() }, mw: Mw = { val, n: at, mod };
          const verdicts: Verdict[] = !srv ? [lost('the grpc.Server this service is added to was not found')] : opts && o?.t !== 'obj' ? [lost('the options of the server could not be followed, and may hold an interceptor')]
            : list && (list.t !== 'arr' || list.open) ? [lost('the interceptors of the server could not be followed')] : list?.t === 'arr' ? list.items.map((v, i) => judge({ val: v, n: list.ns?.[i] ?? opts!, mod: srv.m }, req)) : [];
          const h = handlerOf(mw);
          if (h?.wrapped) verdicts.push(val.t === 'fn' ? judgeFn(mw, val, { ...req, target: h.ref }, at.type === 'call_expression' ? at.childForFieldName('function')!.text : label(mw), (v, why = '', text = '') => ({ v, name: at.type === 'call_expression' ? at.childForFieldName('function')!.text : label(mw), text, why, cite: ctx.cite(mod.file, at) })) : judge(mw, req));
          if (h) verdicts.push(...ownCheck(h.ref, req, n));
          if (cert?.length && cert.every((c) => /createSsl$/.test(c.childForFieldName('function')!.text) && argsOf(c)[2]?.text === 'true')) verdicts.push({ v: 'yes', name: 'client certificate', text: 'mtls', why: '', cite: ctx.cite(srv!.m.file, cert[0]) });
          addRest(mod, h?.ref.mod === mod ? h.ref.node : at, 'POST', full, h ? fnName(h.ref.node) ?? n : n, h?.ref ?? null, [], null, { verdicts, req, rpc: { fields: rpcFields(def, n), cites: [ctx.cite(m.file, call)] } });
        }
      }
    }
    /** A gRPC method that reads the call's metadata and answers by itself. */
    function ownCheck(h: FnRef, req: Req, name: string): Verdict[] {
      const c = bodyCheck(h), text = c.text, say = (v: Verdict['v'], why: string): Verdict[] => [{ v, name, text, why, cite: ctx.cite(h.mod.file, h.node) }];
      if (!/\bmetadata\b|getAuthContext|getPeer/i.test(text)) return DENIES.test(text) ? say('unsure', UNREAD) : [];
      const f: FnVal = { t: 'fn', ref: h, env: h.env ?? graph!.moduleEnv(h.mod) }, none = anonymous(f, { ...req, handler: true });
      const bad = none.end === 'open' ? none : anonymous(f, { ...req, handler: true, bad: true });
      if ((c.knows || none.proof || bad.proof) && none.end === 'closed' && bad.end === 'closed') return say('yes', '');
      if (none.end === 'open') return c.knows || DENIES.test(text) ? say('no', 'the method answers callers that send no credential') : [];
      return c.knows || DENIES.test(text) || /authorization|token|api[-_]?key/i.test(text) ? say(bad.end === 'open' ? 'no' : 'unsure', bad.end === 'open' ? 'the method answers whatever the credential says' : 'the method reads a credential, and whether it refuses every caller without a valid one could not be read') : [];
    }
    const edge = next ? edgeCheck(dir) : null;
    const plainRoutes = graph ? httpRoutes(graph) : [];
    const nestOnes = graph && ('@nestjs/common' in deps || '@nestjs/core' in deps) ? nestRoutes() : [];
    const nestPipes = nestOnes.length > 0 && [...mods.values()].some((m) => /useGlobalPipes\(\s*new\s+ValidationPipe|APP_PIPE/.test(m.root.text));
    for (const m of mods.values()) {
      if ('@nestjs/websockets' in deps) gateways(m);
      const prefix = prefixOf.get(m.file) ?? '';
      // Socket routes; plain ones come from the route graph. Next.js routes are files.
      for (const call of next ? [] : calls(m.root)) {
        const fn = call.childForFieldName('function');
        if (fn?.type !== 'member_expression') continue;
        const verb = fn.childForFieldName('property')?.text ?? '';
        const wsRoute = verb === 'ws' && ('express-ws' in deps || '@small-tech/express-ws' in deps);
        if (!VERBS.has(verb) && !wsRoute) continue;
        const args = argsOf(call);
        if (args.length < 2 || !isStr(args[0]) || !(wsRoute || (args[1].type === 'object' && prop(args[1], 'websocket')?.text === 'true'))) continue;
        const raw = strVal(args[0])!;
        if (raw.startsWith('/') || raw === '*') for (const p of socketScope.prefixes(call, m) ?? [prefix]) socketRoute(m, call, normPath(joinPath(p, raw)), args);
      }
      for (const x of plainRoutes.filter((y) => y.r.mod === m)) {
        const own = x.r.mws.map((y) => (FN_NODE.has(y.n.type) ? 'inline middleware' : y.n.text.slice(0, 80)));
        addRest(m, x.r.n, x.r.method, x.full, x.r.label, x.handler, own, null, { verdicts: x.verdicts, schema: x.r.schema ? 'fastify schema' : undefined, req: x.req });
      }
      for (const x of nestOnes.filter((y) => y.m === m)) addRest(m, x.at, x.method, x.full, x.symbol, { node: x.md, mod: m }, [], null, { verdicts: x.verdicts, md: x.md, req: x.req, schema: x.pipes || nestPipes ? 'class-validator' : undefined, rpc: x.rpc });
      if (grpcDep) grpcServers(m);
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
    if (!known && !decl?.framework && out.endpoints.some((e) => e.service === svc && e.protocol === 'gRPC')) service.framework = 'gRPC';
    service.coverage = { expected_endpoints: expected, extracted_endpoints: seen.size, estimated: false };
    out.outbound_calls.push(...looseCalls(svc, grpcOut().rest()));
    configFacts(dir, svc);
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
      // Writing a session is what a login does; it says nothing about who is asking.
      const p0 = me.parent;
      const written = !socket && ((p0?.type === 'assignment_expression' && p0.childForFieldName('left')!.id === me.id) || /\.session\.(destroy|save|regenerate|reload|touch|cookie|id)\b/.test(t) || (/\.session$/.test(t) && p0?.type === 'member_expression'));
      if (new RegExp(`^${reqName}\\.session\\b`).test(t) && !written) signals.session = true;
      if (!socket && new RegExp(`^${reqName}\\.(signedC|c)ookies\\.(\\w+)`).test(t) && /log|user|auth|sess|account|member|\buid\b/i.test(t.split('ookies.')[1]) || (!socket && new RegExp(`^${reqName}\\.(signedC|c)ookies\\.`).test(t) && CRED.test(t.split('ookies.')[1]))) signals.cookie = true;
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
      const rpc = grpcOut().step(call, m.file);
      if (rpc) { steps.push(...rpc); continue; }
      // HTTP clients
      const at: Held = { n: call, m, given };
      const target = localTarget(fn, m) ?? values.callee(at);
      const http = values.request(at);
      const isHttp = !!http || (!target && ((lib && HTTP_LIBS.has(lib.replace(/^pkg:/, ''))) || ['fetch', 'request', 'axios', 'got', 'superagent', 'needle', 'rp'].includes(head)) && (fn.type === 'identifier' || ['get', 'post', 'put', 'delete', 'patch', 'del', 'head', 'request'].includes(prop0)));
      if (isHttp && args.length) {
        const q = values.read(at, http ?? { client: { base: null, up: null }, verb: prop0 && prop0 !== 'request' ? prop0 : null });
        const forwardsAuth = /\b(req|request|ctx)\.(headers|get|cookies|session)/.test(q.text) && /headers|cookie|authorization/i.test(q.text);
        const bodyFields = (q.body?.namedChildren ?? []).filter((p) => p.type === 'pair' || p.type === 'shorthand_property_identifier').map((p) => ({ name: (p.childForFieldName('key') ?? p).text.replace(/['"]/g, '') }));
        const via = q.sites.filter((x) => x.file_path !== cite.file_path || x.line_start !== cite.line_start).slice(0, 3);
        steps.push({ kind: 'call', protocol: 'REST', method: q.method, url: q.url, summary: `${q.method ?? 'HTTP'} ${q.url}`, citation: cite, via, forwardsAuth, fields: bodyFields });
        continue;
      }
      const open = target ? null : openCall(call, m, reqName);
      if (open && signals.open?.why !== 'picked' && signals.open?.why !== open) signals.open = { why: open, at: cite };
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
      if (target) underCall(call, () => withBound(target, args.map((a) => socketOf(a, m)), () => inside(values.enter(target, at, cite), () => walkHandler(target.node, target.mod, epKey, steps, fields, signals, visiting, depth + 1)), args));
    }
    for (const nx of descend(body, 'new_expression')) {
      const url = nx.childForFieldName('arguments')?.namedChildren[0];
      if (url && isWsClient(nx, m) && !apart.some(([a, b]) => nx.startIndex >= a && nx.endIndex <= b)) connectStep(nx, url, ctx.cite(m.file, nx), m, steps);
    }
    visiting.delete(sig);
  }

  /** The function of this service a call runs, by name, from a module, or of this class. */
  function localTarget(fn: Node, m: Mod): FnRef | null {
    if (fn.type === 'identifier') return namedFn(fn.text, m);
    if (fn.type !== 'member_expression') return null;
    const head = fn.childForFieldName('object')!.text.split('.')[0], name = fn.childForFieldName('property')!.text;
    const file = m.requires.get(head);
    const mod = file && !file.startsWith('pkg:') ? mods.get(file) : null;
    if (mod) {
      const f = mod.exportFns.get(name) ?? mod.functions.get(name);
      return f ? { node: f, mod } : null;
    }
    return head === 'this' ? ownMethod(fn, m) ?? injected(fn, m) : null;
  }

  /** Values of the settings this service's calls name, from its config/default.* (node-config). Only those: the rest is not needed. */
  function configFacts(dir: string, svc: string) {
    const used = new Set<string>();
    for (const c of out.outbound_calls) if (c.service === svc) for (const x of `${c.url_template ?? ''} ${c.topic ?? ''}`.matchAll(/\$\{cfg:([^}:]+)/g)) used.add(x[1]);
    for (const key of used) {
      if (/secret|password|passwd|token|api_?key|private_?key|credential/i.test(key)) continue;
      for (const f of ['json', 'yaml', 'yml', 'js', 'ts', 'cjs'].map((x) => path.join(dir, 'config', `default.${x}`)).filter(exists)) {
        let v: unknown = null;
        const m = mods.get(f), root = m?.exportVals.get('default') ?? m?.exportsObj;
        if (m && root) {
          const h = key.split('.').reduce<Held | null>((o, k) => values.get(o, k), { n: root, m, given: new Map() });
          v = h ? inside(h.given, () => evalJs(h.n, h.m, mods)) : null;
        } else if (!/s$/.test(f)) try { v = key.split('.').reduce((o: any, k) => o?.[k], YAML.parse(read(f))); } catch { /* not readable */ }
        if ((typeof v !== 'string' && typeof v !== 'number') || /^\{/.test(String(v))) continue;
        const value = String(v).replace(/\/\/[^/@]*@/, '//'); // no user:password
        const last = key.split('.').pop()!, line = read(f).split('\n').findIndex((l) => new RegExp(`(^|[\\s"'{,])${last}["']?\\s*:`).test(l) && (typeof v === 'number' || l.includes(String(v).slice(0, 12)))) + 1;
        out.routing_facts.push({ key: `config|${svc}|${key}`, kind: 'config', scope: svc, name: key, value, citations: [ctx.citeLine(f, line || 1, `${last}: ${value}`)] });
        break;
      }
    }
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
          return CRED.test(n.text) && (n.parent?.type === 'subscript_expression' || /(params|query|headers|cookies|metadata|getContext(<[^>]*>)?\(\))\??\.get$/i.test(call) || /=['"]$/.test(n.text));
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
        if (/\.session$|\b(req|request)\??\.user$/.test(v.text) || IDENTITY.test(v.text) || (name.type === 'object_pattern' && names.includes('user') && /getRequest(<[^>]*>)?\(\)$|^(req|request|ctx\.state)$/.test(v.text))) names.forEach((x) => who.add(x));
        else if (name.type === 'identifier' && cred(v)) held.add(name.text);
      }
      reads ||= cred(body);
      for (const c of [...(body.type === 'call_expression' ? [body] : []), ...calls(body)].filter(now)) {
        const fn = c.childForFieldName('function')!;
        const seen = graph ? graph.peek(fn, f.env ?? graph.moduleEnv(f.mod)) : null;
        const to = calleeOf(c, f.mod) ?? (seen?.t === 'fn' ? { ...seen.ref, env: seen.env } : null);
        const args = argsOf(c);
        if (to) { visit(to, depth + 1, paramNames(to.node).filter((x, i): x is string => !!x && !!args[i] && cred(args[i]))); continue; }
        const name = fn.type === 'member_expression' ? fn.childForFieldName('property')!.text : fn.text;
        if (CHECKS.test(name) && !/origin|captcha|e-?mail/i.test(fn.text)) {
          verified = true;
          // It throws, or is handed next() to refuse with.
          let tried = false;
          for (let p = c.parent; p && p.id !== body.id; p = p.parent) if (p.type === 'try_statement') tried = true;
          if ((/verif/i.test(name) && !tried && !args.some((a) => FN_NODE.has(a.type))) || [args, c.parent?.type === 'call_expression' ? argsOf(c.parent) : []].some((l) => l.some((a) => a.text === 'next'))) refuses = true;
        } else if (!CARRIES.test(name) && !/decode/i.test(name) && !NOT_CRED.test(fn.text) && !NOT_CHECK.test(fn.text) && args.some(cred)) verified = true;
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
    const claimed = !verified && /\b(req|request|ctx\.state|locals)\??\.(user|auth|account)\s*=(?!=|\s*(null|undefined)\b)/.test(text) && !/\bsession\??\.\w+/.test(text);
    if (claimed) session = false;
    const ok = (verified || session) && refuses;
    const why = ok ? '' : verified || session ? 'it never refuses a caller it does not know' : reads ? 'it reads a credential and nothing was found that checks it' : /session/i.test(text) ? LOADS : origin ? 'it only checks the Origin header, which any client outside a browser can set' : '';
    return { ok, text, why, claimed, knows: verified || session, by: verified ? (/\bcookies?\b/i.test(text) && !/token|authorization/i.test(text) ? 'cookie' : 'authHeader') : 'session' };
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
    /** Where the router a route is on is mounted, through every router above it; null when no mount of it was seen. */
    const mounted = (key: string, above: string[] = []): string[] | null => {
      const by = uses.filter((u) => u.child?.key === key && u.host.key !== key && !above.includes(u.host.key));
      return by.length ? by.flatMap((u) => (mounted(u.host.key, [...above, key]) ?? ['']).map((p) => joinPath(p, u.prefix))).slice(0, 40) : null;
    };
    const covering = (route: Node, m: Mod, full: string): { n: Node; m: Mod; at?: string }[] => {
      const host = hostOf(route.childForFieldName('function')!.childForFieldName('object')!, m);
      const above = new Set([host.key]);
      for (const k of above) for (const u of uses) if (u.child?.key === k) above.add(u.host.key);
      return uses.filter((u) => {
        if (u.child) return u.child.key !== u.host.key && above.has(u.child.key);
        if (u.prefix && !`${full}/`.startsWith(`${u.prefix}/`)) return false;
        // Express runs middleware in the order it was added.
        if (u.host.key === host.key) return !(u.m === m && u.at > route.startIndex);
        return above.has(u.host.key) || (u.host.kind !== 'router' && !(u.host.kind === 'app' && host.kind === 'app'));
      }).flatMap((u) => u.before.map((n) => ({ n, m: u.m, at: u.prefix })));
    };
    return Object.assign(covering, { prefixes: (route: Node, m: Mod) => mounted(hostOf(route.childForFieldName('function')!.childForFieldName('object')!, m).key) });
  }

  // ---------------- routers: what is registered where, and in what order ----------------

  /**
   * Runs the start-up code of the service the way Node would, module by module and into the local functions it calls, so
   * that every use / get / register / addHook lands on the app or router it is made on, in the order it happens. What a
   * login check covers follows from that: the routes registered after it, on its own router and on those mounted later.
   */
  function routeGraph(prefixOf: Map<string, string>): Graph {
    let seq = 0, budget = 80000, cold = 0, inline = 0, frozen = false;
    const maybe: Cond[] = [];
    const said = (cs: Cond[]) => cs.map((c) => c.text).join(' and ');
    /** Callbacks and what follows an await in a function nobody waits for: they run once the program has started. */
    const later: (() => void)[] = [];
    const defer = (f: () => void) => { const conds = [...maybe]; later.push(() => { maybe.length = 0; maybe.push(...conds); try { f(); } finally { maybe.length = 0; } }); };
    const flush = () => { for (let f = later.shift(); f; f = later.shift()) f(); };
    const routes: Reg[] = [];
    const hosts: Host[] = [];
    /** Moments at which Fastify loaded the plugins registered so far (await register, await after). */
    const loads: number[] = [];
    const visited = new Set<string>();
    const running: string[] = [];
    const envs = new Map<string, Env>();
    const exported = new Map<string, Val>();
    /** Conditions each module was loaded under. */
    const loaded = new Map<string, Cond[]>();
    const none: Val = { t: 'none' };
    const at = (n: Node, m: Mod) => `${m.file}:${n.startIndex}`;
    const expr = (n: Node, env: Env): Val => ({ t: 'expr', n, env });
    const look = (name: string, env: Env): Val | null => { for (let e: Env | null = env; e; e = e.up) { const v = e.vars.get(name); if (v) return v; } return null; };
    const self = (env: Env): Val | null => { for (let e: Env | null = env; e; e = e.up) if (e.self) return e.self; return null; };
    const newHost = (kind: Host['kind'], app: boolean, prefix = ''): Host => { const h: Host = { kind, app, prefix, events: [], mounts: [], decor: new Map() }; hosts.push(h); return h; };
    const inst = (h: Host): Val => ({ t: 'host', h });
    const moduleEnv = (m: Mod): Env => envs.get(m.file) ?? envs.set(m.file, { vars: new Map(), up: null, mod: m, self: null }).get(m.file)!;

    function runModule(m: Mod): Val {
      const was = exported.get(m.file);
      if (was) return was;
      exported.set(m.file, { t: 'obj', props: new Map() });
      const c = cold;
      cold = 0;
      // Loaded under a condition: what it does to others is under it too, what it holds itself is not.
      const conds = maybe.length;
      loaded.set(m.file, [...maybe]);
      exec(m.root, moduleEnv(m), { rets: [], exits: [] });
      maybe.length = conds;
      cold = c;
      return exported.get(m.file)!;
    }
    const setExport = (m: Mod, name: string, v: Val) => { const x = exported.get(m.file); if (x?.t === 'obj') x.props.set(name, over(x.props.get(name), v, loaded.get(m.file))); };
    const same = (a: Val, b: Val) => a === b || (a.t === 'none' && b.t === 'none') || (a.t === 'str' && b.t === 'str' && a.s === b.s) || (a.t === 'fn' && b.t === 'fn' && a.ref.node.id === b.ref.node.id && a.env === b.env) || (a.t === 'expr' && b.t === 'expr' && a.n.id === b.n.id && a.env === b.env);
    /** One of several values; which one depends on `cond`. A router is that router, whatever else it might have been. */
    function oneOf(vals: Val[], cond: string): Val {
      const all = vals.flatMap((v) => (v.t === 'either' ? v.items : [v]));
      const some = all.filter((v, i) => all.findIndex((x) => same(x, v)) === i);
      return some.length < 2 ? some[0] ?? none : some.find((v) => v.t === 'host' || v.t === 'route') ?? { t: 'either', items: some, cond };
    }
    /** What a name or property holds after `v` is assigned to it: perhaps still the old value, when that depends on something. */
    const over = (old: Val | undefined, v: Val, base: Cond[] = []): Val => (old && maybe.some((c) => !base.includes(c)) ? oneOf([old, v], said(maybe.filter((c) => !base.includes(c)))) : v);
    const put = (env: Env, name: string, v: Val) => { env.vars.set(name, v); if (maybe.length) (env.at ??= new Map()).set(name, [...maybe]); else env.at?.delete(name); };
    /** What an import of `name` from a file or package gives. */
    function imported(target: string, name: string): Val | null {
      if (target.startsWith('pkg:')) return { t: 'pkg', name: target.slice(4), path: /^(default|\*)$/.test(name) ? [] : [name] };
      const m = mods.get(target);
      if (!m) return null;
      const x = runModule(m);
      if (name === '*') return x;
      const own = get(x, name);
      return own ?? (name === 'default' ? x : null);
    }
    function get(v: Val | null, key: string, depth = 0): Val | null {
      if (v?.t === 'pkg') return key === 'default' ? v : { ...v, path: [...v.path, key] };
      if (v?.t === 'either') { const got = v.items.map((x) => get(x, key, depth)); return got.some(Boolean) ? oneOf(got.map((x, i) => x ?? (v.items[i].t === 'expr' ? v.items[i] : none)), v.cond) : null; }
      if (v?.t === 'host') return v.h.kind === 'hapi' && key === 'auth' ? { t: 'hapi', h: v.h } : decorOf(v.h, key);
      if (v?.t === 'obj') {
        const own = v.props.get(key);
        if (own) return own;
        const d = v.cls ? null : v.props.get('default');
        return v.cls ? member(v.cls, key, v) : d?.t === 'obj' && key !== 'default' && depth < 3 ? get(d, key, depth + 1) : null;
      }
      return v?.t === 'class' ? member(v, key, null) : null;
    }
    function decorOf(h: Host, key: string, depth = 0): Val | null {
      return h.decor.get(key) ?? (depth > 8 ? null : h.mounts.map((x) => decorOf(x.parent, key, depth + 1)).find(Boolean) ?? null);
    }
    /** A method of a class or of the local class it extends. */
    function member(c: ClassVal, key: string, of: Val | null, depth = 0): Val | null {
      const x = c.node.childForFieldName('body')?.namedChildren.find((k) => k.type === 'method_definition' && k.childForFieldName('name')!.text === key);
      if (x) return { t: 'fn', ref: { node: x, mod: c.env.mod }, env: c.env, self: of };
      const field = of ? null : c.node.childForFieldName('body')?.namedChildren.find((k) => FIELD.test(k.type) && fieldName(k) === key)?.childForFieldName('value');
      if (field) return ev(field, c.env);
      const up = parentOf(c);
      return up?.t === 'class' && depth < 6 ? member(up, key, of, depth + 1) : null;
    }
    function parentOf(c: ClassVal): Val | null { const x = heritage(c.node); return x ? ev(x, c.env) : null; }

    function construct(c: ClassVal, args: Val[], of?: Val, depth = 0): Val {
      const o: Val = of ?? { t: 'obj', props: new Map(), cls: c };
      if (o.t !== 'obj' || depth > 6) return o;
      const env: Env = { vars: new Map(), up: c.env, mod: c.env.mod, self: o };
      const ctor = member({ ...c }, 'constructor', o);
      const own = ctor?.t === 'fn' && c.node.startIndex <= ctor.ref.node.startIndex && ctor.ref.node.endIndex <= c.node.endIndex && ctor.ref.mod === c.env.mod;
      const up = own ? null : parentOf(c);
      if (up?.t === 'class') construct(up, args, o, depth + 1);
      for (const f of c.node.childForFieldName('body')?.namedChildren ?? []) {
        const v = FIELD.test(f.type) ? f.childForFieldName('value') : null;
        if (v) o.props.set(fieldName(f)!, ev(v, env));
      }
      if (own && ctor?.t === 'fn') {
        // constructor(private readonly app: Application)
        paramNodes(ctor.ref.node).forEach((p, i) => { const n = paramNames(ctor.ref.node)[i]; if (n && args[i] && /^(private|public|protected|readonly)\b/.test(p.text)) o.props.set(n, args[i]); });
        invoke(ctor, args);
      }
      return o;
    }
    const awaits = (n: Node): boolean => n.type === 'await_expression' || (!FN_NODE.has(n.type) && n.namedChildren.some(awaits));
    function invoke(f: FnVal, args: Val[], loose = false): Val {
      const { node, mod } = f.ref, k = at(node, mod);
      if (running.length > 40 || running.filter((x) => x === k).length > 1 || budget < 0) return none;
      running.push(k);
      const env: Env = { vars: new Map(), up: f.env, mod, self: node.type === 'arrow_function' ? null : f.self ?? null };
      paramNodes(node).forEach((p, i) => { const rest = restOf(p); if (rest) env.vars.set(rest, { t: 'arr', items: args.slice(i) }); else bind(p, args[i] ?? null, env); });
      const body = node.childForFieldName('body');
      const conds = maybe.length;
      const frame: Frame = { rets: [], exits: [], loose: loose && /^async\b/.test(node.text) };
      try {
        if (body && body.type !== 'statement_block') return ev(body, env);
        if (body && exec(body, env, frame) !== 'ret' && frame.rets.length) frame.rets.push(none);
        return oneOf(frame.rets, frame.exits[0]?.c.text.replace(/^not /, '') ?? 'the code before it');
      } finally {
        running.pop();
        maybe.length = conds;
      }
    }
    function bind(p: Node, v: Val | null, env: Env) {
      if (p.type === 'required_parameter' || p.type === 'optional_parameter') return bind(p.childForFieldName('pattern') ?? p.namedChildren[0], v ?? (p.childForFieldName('value') ? ev(p.childForFieldName('value')!, env) : null), env);
      if (p.type === 'assignment_pattern' || p.type === 'object_assignment_pattern') return bind(p.childForFieldName('left')!, v ?? ev(p.childForFieldName('right')!, env), env);
      if (/^(identifier|shorthand_property_identifier_pattern)$/.test(p.type)) { put(env, p.text, v ?? expr(p, { vars: new Map(), up: null, mod: env.mod, self: null })); return; }
      if (p.type === 'object_pattern') for (const c of p.namedChildren) {
        const key = (c.childForFieldName('key') ?? c.childForFieldName('left') ?? c).text;
        const of = get(v, key);
        if (c.type === 'pair_pattern') bind(c.childForFieldName('value')!, of, env);
        else if (of || c.type !== 'rest_pattern') bind(c, of, env);
      }
      if (p.type === 'array_pattern') p.namedChildren.forEach((c, i) => bind(c, v?.t === 'arr' ? v.items[i] ?? null : null, env));
    }
    function under<T>(cond: string, f: () => T): T { const n = maybe.length; maybe.push({ text: cond }); try { return f(); } finally { maybe.length = n; } }
    /** Runs one arm of a statement. What it left conditionally still holds after it, except what ends with this statement. */
    function arm(cond: string | null, fr: Frame, ends: Left[], f: () => Left): Left {
      const n = maybe.length, x = fr.exits.length;
      if (cond) maybe.push({ text: cond });
      try { return f(); } finally {
        maybe.length = n;
        fr.exits.push(...fr.exits.splice(x).filter((e) => !ends.includes(e.k)));
        maybe.push(...fr.exits.slice(x).map((e) => e.c));
      }
    }
    /** The statement goes on only when `cond` does not hold. A start-up that throws serves nothing, unless something catches it. */
    const leaves = (fr: Frame, k: Left, cond: string) => { if (k === 'throw' && !fr.caught) return; const c = { text: `not ${cond}`.replace(/^not not /, '') }; fr.exits.push({ c, k }); maybe.push(c); };

    /** How this statement leaves the code around it, when it always does. */
    function exec(n: Node, env: Env, fr: Frame): Left {
      if (--budget < 0) return 'ret';
      switch (n.type) {
        case 'program': case 'statement_block': {
          for (const c of n.namedChildren) {
            const f = c.type === 'export_statement' ? c.childForFieldName('declaration') ?? c.childForFieldName('value') : c;
            const name = /function_declaration$/.test(f?.type ?? '') ? f!.childForFieldName('name')?.text : null;
            if (name) env.vars.set(name, { t: 'fn', ref: { node: f!, mod: env.mod }, env });
          }
          // Imports run before the code that uses them.
          const rest = n.type === 'program' ? [...n.namedChildren].sort((a, b) => Number(b.type === 'import_statement') - Number(a.type === 'import_statement') || a.startIndex - b.startIndex) : n.namedChildren;
          for (const [i, c] of rest.entries()) {
            const left = exec(c, env, fr);
            if (left) return left;
            if (fr.loose && !fr.waiting && awaits(c)) fr.waiting = true;
            if (fr.waiting) { const more = rest.slice(i + 1); if (more.length) defer(() => { const f: Frame = { rets: [], exits: [] }; for (const x of more) if (exec(x, env, f)) break; }); return ''; }
          }
          return '';
        }
        case 'import_statement': return importInto(n, env), '';
        case 'export_statement': return exportFrom(n, env, fr), '';
        case 'lexical_declaration': case 'variable_declaration':
          for (const d of n.namedChildren) if (d.type === 'variable_declarator') {
            const v = d.childForFieldName('value'), name = d.childForFieldName('name')!;
            if (v || (name.type === 'identifier' && !env.vars.has(name.text))) bind(name, v ? ev(v, env) : null, env);
          }
          return '';
        case 'class_declaration': case 'abstract_class_declaration':
          if (n.childForFieldName('name')) env.vars.set(n.childForFieldName('name')!.text, { t: 'class', node: n, env });
          return '';
        case 'enum_declaration': {
          const props = new Map<string, Val>();
          (n.childForFieldName('body')?.namedChildren ?? []).forEach((c, i) => { const v = c.childForFieldName('value'); props.set((c.childForFieldName('name') ?? c).text.replace(/['"]/g, ''), v ? (isStr(v) ? { t: 'str', s: strVal(v)! } : ev(v, env)) : { t: 'str', s: String(i) }); });
          env.vars.set(n.childForFieldName('name')!.text, { t: 'obj', props });
          return '';
        }
        case 'expression_statement': if (n.namedChildren[0]) ev(n.namedChildren[0], env); return '';
        case 'return_statement': fr.rets.push(n.namedChildren[0] ? ev(n.namedChildren[0], env) : none); return 'ret';
        case 'throw_statement': return 'throw';
        case 'break_statement': return 'break';
        case 'continue_statement': return 'continue';
        case 'if_statement': {
          const cond = n.childForFieldName('condition')!.text.replace(/\s+/g, ' ').replace(/^\((.*)\)$/, '$1').slice(0, 80);
          const [a, b] = [n.childForFieldName('consequence')!, n.childForFieldName('alternative')];
          // if (require.main === module): how a script notices it is the program.
          if (/require\.main|module\.parent|import\.meta/.test(cond)) return exec(a, env, fr) || (b ? exec(b, env, fr) : '');
          // setup(app, { auth: true }): a flag whose value is in the code. The other arm is still read, for its routes.
          const holds = flag(n.childForFieldName('condition')!, env);
          const x = arm(holds ? null : cond, fr, [], () => exec(a, env, fr)), y = b ? arm(holds === false ? null : `not ${cond}`, fr, [], () => exec(b, env, fr)) : '';
          if (holds !== null) return holds ? x : y;
          if (x && y) { if (x !== y && y !== 'throw') leaves(fr, y, `not ${cond}`); return x === 'throw' ? y : x; }
          if (x) leaves(fr, x, cond);
          if (y) leaves(fr, y, `not ${cond}`);
          return '';
        }
        case 'else_clause': case 'labeled_statement': for (const c of n.namedChildren) { const left = c.type === 'statement_identifier' ? '' : exec(c, env, fr); if (left) return left; } return '';
        case 'try_statement': {
          const was = fr.caught;
          if (n.childForFieldName('handler')) fr.caught = true;
          const done = arm(null, fr, ['throw'], () => exec(n.childForFieldName('body')!, env, fr));
          fr.caught = was;
          const fin = n.childForFieldName('finalizer');
          return (fin?.namedChildren[0] ? exec(fin.namedChildren[0], env, fr) : '') || (done === 'throw' && n.childForFieldName('handler') ? '' : done);
        }
        case 'for_in_statement': {
          const list = ev(n.childForFieldName('right')!, env), left = n.childForFieldName('left')!, body = n.childForFieldName('body')!;
          const known = list.t === 'arr' && !list.open;
          arm(known ? null : `${n.childForFieldName('right')!.text.slice(0, 60)} is not empty`, fr, ['break', 'continue'], () => {
            for (const x of list.t === 'arr' ? list.items : [null]) { bind(left, x, env); if (/^(break|ret)$/.test(arm(null, fr, ['continue'], () => exec(body, env, fr)))) break; }
            return '';
          });
          return '';
        }
        case 'for_statement': case 'while_statement': arm('the loop runs', fr, ['break', 'continue'], () => exec(n.childForFieldName('body')!, env, fr)); return '';
        case 'do_statement': arm(null, fr, ['break', 'continue'], () => exec(n.childForFieldName('body')!, env, fr)); return '';
        case 'switch_statement': {
          const on = `switch ${n.childForFieldName('value')!.text}`;
          for (const c of n.childForFieldName('body')!.namedChildren) {
            const k = arm(on, fr, ['break'], () => { for (const x of c.namedChildren) if (/statement|declaration/.test(x.type)) { const left = exec(x, env, fr); if (left) return left; } return ''; });
            if (k && k !== 'break') leaves(fr, k, on);
          }
          return '';
        }
      }
      return '';
    }
    /** A name (or its negation) that is known to be true or false here. Settings read off an object may be changed elsewhere. */
    function flag(n: Node, env: Env): boolean | null {
      if (n.type === 'parenthesized_expression') return flag(n.namedChildren[0], env);
      if (n.type === 'unary_expression' && n.text.startsWith('!')) { const v = flag(n.namedChildren[0], env); return v === null ? null : !v; }
      const v = n.type === 'identifier' ? look(n.text, env) : null;
      return v?.t === 'fn' || v?.t === 'host' ? true : v?.t === 'expr' && /^(true|false|null)$/.test(v.n.type) ? v.n.type === 'true' : null;
    }
    function importInto(n: Node, env: Env) {
      const m = env.mod;
      const src = strVal(n.childForFieldName('source') ?? descend(n, 'string')[0]);
      if (!src) return;
      const put = (local: string, name: string) => { const v = imported(m.requires.get(local) ?? localFile(m, src) ?? `pkg:${src}`, name); if (v) env.vars.set(local, v); };
      const req = n.namedChildren.find((c) => c.type === 'import_require_clause');
      if (req) { const v = imported(localFile(m, src) ?? `pkg:${src}`, 'default'); if (v) env.vars.set(req.namedChildren[0].text, v); return; }
      const clause = n.namedChildren.find((c) => c.type === 'import_clause');
      if (!clause) { const f = mods.get(localFile(m, src) ?? ''); if (f) runModule(f); return; }
      for (const c of clause.namedChildren) {
        if (c.type === 'identifier') put(c.text, 'default');
        else if (c.type === 'namespace_import') put(c.namedChildren[0].text, '*');
        else for (const s of descend(c, 'import_specifier')) put((s.childForFieldName('alias') ?? s.childForFieldName('name')!).text, s.childForFieldName('name')!.text);
      }
    }
    const localFile = (m: Mod, src: string) => (src.startsWith('.') ? resolveRequire(m.file, src) : null);
    function exportFrom(n: Node, env: Env, fr: Frame) {
      const m = env.mod, src = strVal(n.childForFieldName('source'));
      if (src != null) {
        const file = localFile(m, src) ?? `pkg:${src}`;
        const specs = descend(n, 'export_specifier');
        for (const s of specs) { const v = imported(file, s.childForFieldName('name')!.text); if (v) setExport(m, (s.childForFieldName('alias') ?? s.childForFieldName('name')!).text, v); }
        const all = !specs.length && mods.get(file) ? runModule(mods.get(file)!) : null;
        if (all?.t === 'obj') for (const [k, v] of all.props) if (k !== 'default') setExport(m, k, v);
        return;
      }
      const decl = n.childForFieldName('declaration');
      const isDefault = n.children.some((c) => c.type === 'default');
      if (decl) {
        exec(decl, env, fr);
        const names = decl.childForFieldName('name') ? [decl.childForFieldName('name')!.text] : decl.namedChildren.flatMap((d) => (d.type === 'variable_declarator' ? (d.childForFieldName('name')!.type === 'identifier' ? [d.childForFieldName('name')!.text] : patternKeys(d.childForFieldName('name')!)) : []));
        for (const x of names) { const v = env.vars.get(x); if (v) setExport(m, isDefault ? 'default' : x, v); }
        if (isDefault && !names.length) setExport(m, 'default', FN_NODE.has(decl.type) ? { t: 'fn', ref: { node: decl, mod: m }, env } : { t: 'class', node: decl, env });
        return;
      }
      const value = n.childForFieldName('value') ?? (n.children.some((c) => c.type === '=') ? n.namedChildren[0] : null);
      if (value) { const v = ev(value, env); if (isDefault) setExport(m, 'default', v); else exported.set(m.file, v); return; }
      for (const s of descend(n, 'export_specifier')) { const v = look(s.childForFieldName('name')!.text, env); if (v) setExport(m, (s.childForFieldName('alias') ?? s.childForFieldName('name')!).text, v); }
    }
    function assign(left: Node, v: Val, env: Env) {
      if (left.type === 'identifier') {
        for (let e: Env | null = env; e; e = e.up) if (e.vars.has(left.text) || !e.up) { e.vars.set(left.text, over(e.vars.get(left.text), v, e.at?.get(left.text))); return; }
      }
      if (left.type !== 'member_expression') return;
      const key = left.childForFieldName('property')!.text, obj = left.childForFieldName('object')!;
      if (left.text === 'module.exports') { const was = exported.get(env.mod.file); exported.set(env.mod.file, over(was?.t === 'obj' && !was.props.size ? undefined : was, v, loaded.get(env.mod.file))); return; }
      if (obj.text === 'exports' || obj.text === 'module.exports') return setExport(env.mod, key, v);
      const o = ev(obj, env);
      if (o.t === 'obj') o.props.set(key, over(o.props.get(key), v));
      else if (o.t === 'host') o.h.decor.set(key, over(o.h.decor.get(key), v));
      else if (o.t === 'arr') o.open = true;
    }

    function ev(n: Node, env: Env): Val {
      if (--budget < 0) return expr(n, env);
      switch (n.type) {
        case 'parenthesized_expression': case 'non_null_expression': case 'as_expression': case 'satisfies_expression': return n.namedChildren[0] ? ev(n.namedChildren[0], env) : none;
        case 'type_assertion': return ev(n.namedChildren.at(-1)!, env);
        case 'await_expression': {
          const v = ev(n.namedChildren[0], env);
          if (v.t === 'host' && v.h.kind === 'fastify' && /\.(register|after|ready)\b/.test(n.text)) loads.push(seq++);
          return v;
        }
        case 'identifier': case 'shorthand_property_identifier': return look(n.text, env) ?? (n.text === 'exports' ? exported.get(env.mod.file) ?? none : expr(n, env));
        case 'this': return self(env) ?? expr(n, env);
        case 'member_expression': {
          if (n.text === 'module.exports') return exported.get(env.mod.file) ?? none;
          return get(ev(n.childForFieldName('object')!, env), n.childForFieldName('property')!.text) ?? expr(n, env);
        }
        case 'subscript_expression': { const k = strVal(n.childForFieldName('index')); return (k ? get(ev(n.childForFieldName('object')!, env), k) : null) ?? expr(n, env); }
        case 'assignment_expression': { const v = ev(n.childForFieldName('right')!, env); if (!frozen) assign(n.childForFieldName('left')!, v, env); return v; }
        case 'array': { const all = spreadOut(n.namedChildren.filter((c) => c.type !== 'comment'), env); return { t: 'arr', n, items: all.vals, ns: all.nodes }; }
        case 'object': {
          const o: Val = { t: 'obj', props: new Map(), n };
          for (const p of n.namedChildren) {
            if (p.type === 'pair') o.props.set(p.childForFieldName('key')!.text.replace(/['"]/g, ''), ev(p.childForFieldName('value')!, env));
            else if (p.type === 'shorthand_property_identifier') o.props.set(p.text, ev(p, env));
            else if (p.type === 'method_definition') o.props.set(p.childForFieldName('name')!.text, { t: 'fn', ref: { node: p, mod: env.mod }, env, self: o });
            else if (p.type === 'spread_element') { const v = ev(p.namedChildren[0], env); if (v.t === 'obj') for (const [k, x] of v.props) o.props.set(k, x); }
          }
          return o;
        }
        case 'ternary_expression': {
          const cond = n.childForFieldName('condition')!.text.slice(0, 80);
          return { t: 'either', cond, items: [under(cond, () => ev(n.childForFieldName('consequence')!, env)), under(`not ${cond}`, () => ev(n.childForFieldName('alternative')!, env))] };
        }
        case 'binary_expression': {
          const op = n.childForFieldName('operator')?.text, l = n.childForFieldName('left')!, r = n.childForFieldName('right')!;
          if (op === '&&') { const v = under(l.text.slice(0, 80), () => ev(r, env)); return v.t === 'expr' && v.n === r ? expr(n, env) : { t: 'either', cond: l.text.slice(0, 80), items: [v, none] }; }
          if (op !== '||' && op !== '??') return expr(n, env);
          const v = ev(l, env);
          if (v.t !== 'expr' && v.t !== 'none') return v;
          const w = v.t === 'none' ? ev(r, env) : under(`not ${l.text.slice(0, 80)}`, () => ev(r, env));
          // opts.auth || requireAuth: whatever was passed may be used instead.
          return w.t === 'expr' ? expr(n, env) : v.t === 'expr' && (w.t === 'fn' || w.t === 'arr') ? oneOf([v, w], l.text.slice(0, 80)) : w;
        }
        case 'class': return { t: 'class', node: n, env };
        case 'new_expression': {
          const ctor = n.childForFieldName('constructor')!;
          const args = (n.childForFieldName('arguments')?.namedChildren ?? []).filter((c) => c.type !== 'comment').map((a) => ev(a, env));
          const c = ev(ctor, env);
          if (ctor.text === 'Set' && c.t === 'expr' && (!args[0] || args[0].t === 'arr')) return { t: 'arr', items: args[0]?.t === 'arr' ? [...args[0].items] : [], open: args[0]?.t === 'arr' && args[0].open };
          return c.t === 'class' ? construct(c, args) : c.t === 'pkg' ? made(c, args, n, env) : c.t === 'fn' ? invoke(c, args) : expr(n, env);
        }
        case 'call_expression': return evCall(n, env);
        case 'sequence_expression': return n.namedChildren.map((c) => ev(c, env)).at(-1)!;
      }
      return FN_NODE.has(n.type) ? { t: 'fn', ref: { node: n, mod: env.mod }, env } : expr(n, env);
    }
    /** Runs functions written in place as arguments: `connect().then(() => { app.use(...) })`. Not those handed to a route. */
    const runInline = (args: Val[], nodes: Node[]) => { if (!cold && !frozen) args.forEach((a, i) => { if (a.t === 'fn' && FN_NODE.has(nodes[i].type)) defer(() => { invoke(a, []); }); }); };

    /** main(); main().then(...); const ready = main(): nobody waits for the call to finish before going on. */
    const unheld = (n: Node): boolean => {
      for (let p = n.parent; p; p = p.parent) {
        if (p.type === 'await_expression' || p.type === 'return_statement' || p.type === 'arrow_function') return false;
        if (/statement$|declaration$|^program$/.test(p.type)) return true;
      }
      return true;
    };
    function evCall(n: Node, env: Env): Val {
      const f = n.childForFieldName('function')!, nodes = argsOf(n);
      if (f.text === 'require' || f.type === 'import') {
        const src = strVal(nodes[0]);
        if (src != null) return imported(localFile(env.mod, src) ?? `pkg:${src}`, '*') ?? expr(n, env);
        return nodes[0] ? dirModules(str(nodes[0], env), env.mod) ?? expr(n, env) : none;
      }
      if (f.type === 'super') {
        const me = self(env), cls = enclosingClass(n);
        const up = cls ? parentOf({ t: 'class', node: cls, env: moduleEnv(env.mod) }) : null;
        if (me && up?.t === 'class') construct(up, nodes.map((a) => ev(a, env)), me, 1);
        return none;
      }
      if (f.type === 'member_expression') {
        const obj = f.childForFieldName('object')!, p = f.childForFieldName('property')!.text;
        const o = ev(obj, env);
        if (o.t === 'host') return hostCall(o.h, p, n, nodes, env);
        if (o.t === 'route') return routeVerb(o, p, n, nodes, env);
        if (o.t === 'hapi') { if (p === 'default' && !frozen && nodes[0]) o.h.events.push({ seq: seq++, pats: null, mws: [{ val: ev(nodes[0], env), n, mod: env.mod }], maybe: [...maybe], strategy: true }); return none; }
        const m = get(o, p);
        if (m && /^(pkg|fn|either)$/.test(m.t)) return apply(m, args(nodes, env), n, env);
        if (o.t === 'fn' && p === 'bind') return nodes[0] ? { ...o, self: ev(nodes[0], env) } : o;
        if (o.t === 'fn' && p === 'call') return invoke(o, args(nodes, env).slice(1));
        const vals = args(nodes, env);
        if (o.t === 'arr' && /^(push|unshift|add|splice|pop|shift|delete|clear|fill)$/.test(p)) {
          // An allow-list or a chain that is filled in after it is made.
          if (frozen) return o;
          const more = spreadOut(nodes, env);
          if (p === 'push' || p === 'unshift' || p === 'add') { const at = p === 'unshift' ? 0 : o.items.length, add = maybe.length ? more.vals.map((v) => oneOf([none, v], said(maybe))) : more.vals; if (o.ns?.length === o.items.length) o.ns.splice(at, 0, ...more.nodes); else o.ns = undefined; o.items.splice(at, 0, ...add); } else o.open = true;
          return o;
        }
        const list = /^Object\.(entries|values|keys)$/.test(f.text) && vals[0]?.t === 'obj' ? [...vals[0].props].map(([k, v]): Val => { const key: Val = { t: 'str', s: k }; return f.text.endsWith('entries') ? { t: 'arr', items: [key, v] } : f.text.endsWith('keys') ? key : v; }) : null;
        if (list) return { t: 'arr', items: list };
        const fn = vals[0];
        if (o.t === 'arr' && /^(forEach|map|flatMap)$/.test(p) && fn?.t === 'fn') return { t: 'arr', items: o.items.map((x, i) => invoke(fn, [x, { t: 'str', s: String(i) }], unheld(n))) };
        if (o.t === 'arr' && (p === 'slice' || p === 'filter') && nodes[0] && nodes[0].text !== 'Boolean') return { ...o, items: o.items.map((x) => (/^(fn|expr|pkg|str)$/.test(x.t) ? oneOf([none, x], n.text.slice(0, 60)) : x)) };
        if (o.t === 'arr' && /^(filter|concat|reverse|flat|sort|slice)$/.test(p)) return { t: 'arr', open: o.open, items: [...o.items, ...(p === 'concat' ? vals.flatMap((v) => (v.t === 'arr' ? v.items : [v])) : [])] };
        runInline(vals, nodes);
        return expr(n, env);
      }
      const c = ev(f, env);
      if (/^(pkg|fn|either)$/.test(c.t)) return apply(c, args(nodes, env), n, env);
      const vals = args(nodes, env);
      runInline(vals, nodes);
      return expr(n, env);
    }
    function apply(c: Val, vals: Val[], n: Node, env: Env): Val {
      return c.t === 'fn' ? invoke(c, vals, unheld(n)) : c.t === 'pkg' ? made(c, vals, n, env) : c.t === 'either' ? oneOf(c.items.map((x) => under(c.cond, () => (x.t === 'none' ? none : apply(x, vals, n, env)))), c.cond) : expr(n, env);
    }
    /** Expressions of a list or call, `...items` taken apart. */
    function spreadOut(list: Node[], env: Env): { vals: Val[]; nodes: Node[] } {
      const vals: Val[] = [], nodes: Node[] = [];
      for (const c of list) {
        const v = ev(c.type === 'spread_element' ? c.namedChildren[0] : c, env);
        if (c.type !== 'spread_element') { vals.push(v); nodes.push(c); continue; }
        if (v.t !== 'arr') { vals.push(v.t === 'expr' || v.t === 'pkg' ? expr(c, env) : v); nodes.push(c); continue; }
        v.items.forEach((x, i) => { vals.push(x); nodes.push(v.ns?.length === v.items.length ? v.ns[i] : x.t === 'expr' ? x.n : c); });
        if (v.open) { vals.push(expr(c, env)); nodes.push(c); }
      }
      return { vals, nodes };
    }
    const args = (nodes: Node[], env: Env) => spreadOut(nodes, env).vals;
    /** require(`./routes/${file}`) and require(path.join(__dirname, 'routes', file)): every module of that folder. */
    function dirModules(s: string, m: Mod): Val | null {
      const base = /^([^{]*\/)[^/]*\{/.exec(s.replace(/^\{(__)?dirname\}\//, './'))?.[1];
      if (!base || !/^\.{1,2}\//.test(base)) return null;
      const dir = path.resolve(path.dirname(m.file), base);
      const found = [...mods.values()].filter((x) => x !== m && path.dirname(x.file) === dir);
      return found.length ? { t: 'arr', items: found.map((x) => imported(x.file, 'default')!) } : null;
    }
    /** A value a package makes: an app, a router, or a wrapper that matters for what runs where. */
    function made(p: Extract<Val, { t: 'pkg' }>, vals: Val[], n: Node, env: Env): Val {
      const fn = p.path.join('.'), opt = (k: string) => { const v = get(vals[0] ?? null, k); return v ? strOf(v) : ''; };
      if (p.name === 'express') { if (!fn) return inst(newHost('express', true)); if (fn === 'Router') return inst(newHost('express', false)); }
      if ((p.name === 'express-promise-router' && !fn) || (p.name === 'router' && !fn) || (p.name === 'restify-router' && fn === 'Router')) return inst(newHost('express', false));
      if (p.name === 'fastify' && (!fn || fn === 'fastify')) return inst(newHost('fastify', true));
      if (p.name === 'koa' && !fn) return inst(newHost('koa', true));
      if (/^(@koa\/router|koa-router)$/.test(p.name) && (!fn || fn === 'Router')) return inst(newHost('koa', false, opt('prefix')));
      if (p.name === 'restify' && fn === 'createServer') return inst(newHost('express', true));
      if (/^(@hapi\/)?hapi$/.test(p.name) && /^([sS]erver)?$/.test(fn)) return inst(newHost('hapi', true));
      if (p.name === '@nestjs/core' && /^NestFactory\.create/.test(fn)) { const h = newHost('express', true); h.nest = { root: vals[0] ?? null, mod: env.mod, calls: [], base: [...maybe] }; return inst(h); }
      if (p.name === '@nestjs/common' && fn === 'mixin' && vals[0]) return vals[0];
      if (p.name === 'fastify-plugin' && vals[0]) return { t: 'plugin', of: vals[0] };
      if (p.name === 'koa-mount') return vals.length > 1 ? { t: 'mount', prefix: strOf(vals[0]), of: vals[1], cut: true } : vals[0] ?? none;
      if (p.name === 'koa-compose' && vals[0]) return vals[0];
      if (/express-ws$/.test(p.name) && vals[0]) return { t: 'obj', props: new Map([['app', vals[0]]]) };
      // addAsync(express()): an app handed to a wrapper is still that app.
      if (vals[0]?.t === 'host' && /express|async/i.test(p.name)) return vals[0];
      runInline(vals, argsOf(n));
      return expr(n, env);
    }

    // ---- text ----
    const strOf = (v: Val): string => (v.t === 'str' ? v.s : v.t === 'expr' ? str(v.n, v.env) : '{?}');
    /** A string expression with what is not known left as {name}. */
    function str(n: Node, env: Env, depth = 0): string {
      const clean = (s: string) => s.replace(/\$\{env:\w+:([^}]*)\}/g, '$1').replace(/\$\{env:(\w+)\}/g, '{$1}');
      if (depth > 8) return '{?}';
      if (n.type === 'template_string') return n.text.slice(1, -1).replace(/\$\{([^}]*)\}/g, (_a, x) => { const sub = n.namedChildren.find((c) => c.type === 'template_substitution' && c.text === `\${${x}}`); return sub ? str(sub.namedChildren[0], env, depth + 1) : `{${x}}`; });
      if (n.type === 'binary_expression' && n.childForFieldName('operator')?.text === '+') return str(n.childForFieldName('left')!, env, depth + 1) + str(n.childForFieldName('right')!, env, depth + 1);
      if (n.type === 'call_expression' && /(^|\.)(join|resolve)$/.test(n.childForFieldName('function')!.text) && argsOf(n).length > 1) return argsOf(n).map((a) => str(a, env, depth + 1)).join('/').replace(/\/+/g, '/');
      // config.get('app.base'): named after the setting, so that two settings are not taken for one.
      if (n.type === 'call_expression' && /\.get$/.test(n.childForFieldName('function')!.text) && argsOf(n).length === 1 && isStr(argsOf(n)[0])) return `{${strVal(argsOf(n)[0])!.replace(/\W+/g, '_') || '?'}}`;
      if (/^(identifier|member_expression|subscript_expression)$/.test(n.type)) {
        const v = ev(n, env);
        if (v.t === 'str') return v.s;
        if (v.t === 'expr' && v.n !== n) return str(v.n, v.env, depth + 1);
      }
      return clean(evalJs(n, env.mod, mods));
    }
    /** The path argument of a registration, or null when it is not one. */
    function pathsOf(v: Val, n: Node): string[] | null {
      if (v.t === 'arr') { const all = v.items.map((x) => pathsOf(x, x.t === 'expr' ? x.n : n)); return all.length && all.every(Boolean) ? all.flatMap((x) => x!) : null; }
      if (v.t === 'str') return [v.s];
      if (v.t === 'either') { const all = v.items.map((x) => pathsOf(x, n)); return all.every(Boolean) ? all.flatMap((x) => x!) : null; }
      // config.adminPath, with config from a package
      if (v.t === 'pkg' && v.path.length && PATHY.test(v.path.at(-1)!)) return [`/{${v.path.at(-1)}}`];
      if (v.t !== 'expr') return null;
      if (v.n.type === 'regex') return [`re:${v.n.text}`];
      if (!/^(string|template_string|binary_expression|identifier|member_expression|call_expression|subscript_expression)$/.test(v.n.type)) return null;
      const s = str(v.n, v.env);
      if (/^(\/|\*|\(|$)/.test(s)) return [s];
      if (/^(string|template_string|binary_expression)$/.test(v.n.type)) return [`/${s}`];
      return /^\{\w+\}$/.test(s) && PATHY.test(s) ? [`/${s}`] : null;
    }
    const PATHY = /^(?!.*(router|routes)).*(path|prefix|base|url|route)/i;
    /** A first argument that may be the path the others are for, or one more middleware. */
    const unread = (v: Val): boolean => (v.t === 'expr' && (/^(identifier|member_expression|subscript_expression)$/.test(v.n.type) || (v.n.type === 'call_expression' && /\.get$/.test(v.n.childForFieldName('function')!.text)))) || (v.t === 'pkg' && v.path.length > 0) || (v.t === 'either' && v.items.some((x) => x.t === 'str' || unread(x)));
    /** Middleware arguments one by one: arrays are taken apart. */
    const flat = (v: Val, n: Node, mod: Mod): Mw[] => {
      if (v.t !== 'arr') return [{ val: v, n, mod }];
      return v.items.flatMap((x, i) => flat(x, v.ns?.length === v.items.length ? v.ns[i] : x.t === 'expr' ? x.n : n, mod));
    };

    // ---- registrations ----
    const HOOKS = ['onRequest', 'preParsing', 'preValidation', 'preHandler'];
    const hooksOf = (o: Val, n: Node, mod: Mod): Mw[] => HOOKS.flatMap((k) => { const v = get(o, k); return v ? flat(v, (n.type === 'object' ? prop(n, k) : null) ?? n, mod) : []; });
    const event = (h: Host, pats: string[] | null, mws: Mw[], more: Partial<Use> = {}) => h.events.push({ seq: seq++, pats, mws, maybe: [...maybe], late: inline > 0, ...more });
    const isOpts = (v: Val | undefined): v is Extract<Val, { t: 'obj' }> => v?.t === 'obj' && !v.cls;

    function hostCall(h: Host, p: string, n: Node, given: Node[], env: Env): Val {
      const me = inst(h), mod = env.mod;
      if (frozen) return p === 'auth' && given.length ? { t: 'any', items: flat(ev(given[0], env), given[0], mod), all: /['"]and['"]/.test(given[1]?.text ?? '') } : /^(routes|middleware|callback)$/.test(p) ? me : expr(n, env);
      if (p === 'routes' || p === 'middleware' || p === 'callback') return me;
      if (p === 'allowedMethods') return none;
      visited.add(at(n, mod));
      cold++;
      const { vals, nodes } = spreadOut(given, env);
      cold--;
      if (h.nest) { if (/^(useGlobalGuards|setGlobalPrefix|enableVersioning)$/.test(p)) h.nest.calls.push({ p, n, env, maybe: [...maybe] }); if (p === 'listen') h.nest.base = [...maybe]; }
      if (p === 'use' || p === 'pre') {
        const pats = nodes[0] && vals.length > 1 ? pathsOf(vals[0], nodes[0]) : null;
        // app.use(settings.admin, requireAuth): for which path is not known. One of two paths: neither for sure.
        const known = pats ? (vals[0].t === 'either' ? ['/{?}'] : pats) : vals.length > 1 && unread(vals[0]) ? ['/{?}'] : null;
        const rest = pats ? 1 : 0;
        for (let i = rest; i < vals.length; i++) for (const x of flat(vals[i], nodes[i], mod)) {
          const cut = x.val.t === 'mount' && x.val.cut;
          let v = x.val, on = pats, use = i ? known : pats;
          if (v.t === 'mount') { on = use = [v.prefix]; v = v.of; }
          for (const y of v.t === 'either' ? v.items : [v]) if (y.t === 'host' && y.h !== h) y.h.mounts.push({ parent: h, seq: seq++, prefixes: on ?? [''], maybe: [...maybe], cut });
          if (v.t !== 'host' && !(v.t === 'either' && v.items.some((y) => y.t === 'host'))) event(h, use, [{ ...x, val: v }], { cut });
        }
        return me;
      }
      if (p === 'addHook') { if (HOOKS.includes(strVal(nodes[0]) ?? '')) event(h, null, vals.slice(1).flatMap((v, i) => flat(v, nodes[i + 1], mod))); return me; }
      if (p === 'decorate' || p === 'decorateRequest') { const k = strVal(nodes[0]); if (k && vals[1]) h.decor.set(k, over(h.decor.get(k), vals[1])); return me; }
      if (p === 'register' && h.kind !== 'koa') { register(h, vals, nodes, env); return me; }
      if (p === 'auth' && nodes.length) return { t: 'any', items: flat(vals[0], nodes[0], mod), all: /['"]and['"]/.test(nodes[1]?.text ?? '') };
      if (p === 'prefix' && h.kind === 'koa' && nodes[0]) { h.prefix = str(nodes[0], env); return me; }
      if (p === 'route' && nodes[0]) {
        const raws = pathsOf(vals[0], nodes[0]);
        if (raws) return { t: 'route', h, raws, pre: [] };
        for (const [i, o] of (vals[0].t === 'arr' ? vals[0].items : [vals[0]]).entries()) routeObject(h, o, nodes[0].type === 'array' ? nodes[0].namedChildren[i] : nodes[0], n, env);
        return me;
      }
      // koa-router: router.register('/x', ['GET', 'POST'], handler)
      if (p === 'register' && h.kind === 'koa') {
        const raws = nodes[0] ? pathsOf(vals[0], nodes[0]) : null, to = vals.slice(2).flatMap((v, i) => flat(v, nodes[i + 2], mod)), handler = to.pop() ?? null;
        for (const x of raws && vals[1]?.t === 'arr' ? vals[1].items : []) routes.push({ h, seq: seq++, n, mod, method: strOf(x).toUpperCase(), raws: raws!, label: `${strOf(x).toLowerCase()} ${raws![0]}`, mws: to, handler, schema: false, maybe: [...maybe] });
        return me;
      }
      // app.options('*', cors()) answers preflight requests: no route of the service's own.
      if (p === 'options' && nodes.length > 1 && (/\bcors\b/i.test(nodes.at(-1)!.text) || /\*/.test(strVal(nodes[0]) ?? ''))) return me;
      if (ROUTE_VERBS.has(p)) {
        // koa-router: router.get('name', '/path', handler)
        const named = h.kind === 'koa' && vals.length > 2 && isStr(nodes[0]) && isStr(nodes[1]) ? 1 : 0;
        const raws = nodes[named] ? pathsOf(vals[named], nodes[named]) ?? (vals.length > 1 + named && unread(vals[named]) ? [`/{${/(\w+)\W*$/.exec(nodes[named].text)?.[1] ?? '?'}}`] : null) : null;
        if (!raws || vals.length < 2 + named) return nodes.length > 1 ? me : expr(n, env);
        verb(h, p, raws, [], vals.slice(1 + named), nodes.slice(1 + named), n, mod);
        return me;
      }
      vals.forEach((v) => { if (v.t === 'fn' && /^(after|ready|listen|then|group|configure)$/.test(p)) invoke(v, [me]); });
      return /^(set|get|on|once|address|inject|close|toString|url|param|listen)$/.test(p) ? expr(n, env) : me;
    }
    const methodOf = (p: string) => (p === 'del' ? 'DELETE' : p === 'all' ? 'ANY' : p.toUpperCase());
    function verb(h: Host, p: string, raws: string[], pre: Mw[], vals: Val[], nodes: Node[], n: Node, mod: Mod) {
      const opts = h.kind === 'fastify' && isOpts(vals[0]) ? vals[0] : null;
      if (isOpts(vals[0]) && get(vals[0], 'websocket')) return;
      const all = vals.flatMap((v, i) => (v === opts ? [] : flat(v, nodes[i], mod)));
      const own = opts ? get(opts, 'handler') : null;
      const config = h.kind !== 'fastify' ? undefined : opts ? get(opts, 'config') : vals.length > 1 ? undefined : null;
      const handler = all.pop() ?? (own ? { val: own, n: prop(nodes[0], 'handler') ?? nodes[0], mod } : null);
      routes.push({ h, seq: seq++, n, mod, method: methodOf(p), raws, label: `${p} ${raws[0].replace(/^re:/, '')}`, mws: [...pre, ...(opts ? hooksOf(opts, nodes[0], mod) : []), ...all], handler, schema: !!opts && !!get(get(opts, 'schema'), 'body'), maybe: [...maybe], config });
    }
    function routeVerb(r: Extract<Val, { t: 'route' }>, p: string, n: Node, given: Node[], env: Env): Val {
      if (frozen || !ROUTE_VERBS.has(p)) return r;
      visited.add(at(n, env.mod));
      cold++;
      const { vals, nodes } = spreadOut(given, env);
      cold--;
      const all = vals.flatMap((v, i) => flat(v, nodes[i], env.mod));
      // router.route('/x').all(requireAuth).get(...): the check runs before each verb that follows.
      if (p === 'all' && all.every((x) => passes(x))) r.pre.push(...all);
      else if (all.length) verb(r.h, p, r.raws, r.pre, vals, nodes, n, env.mod);
      return r;
    }
    function routeObject(h: Host, o: Val, node: Node, n: Node, env: Env) {
      const url = get(o, 'url') ?? get(o, 'path');
      const raws = url ? pathsOf(url, node) : null;
      if (o.t !== 'obj' || !raws || get(o, 'websocket')) return;
      const method = get(o, 'method');
      const methods = (method?.t === 'arr' ? method.items : [method]).map((x) => (x ? strOf(x) : 'GET').toUpperCase()).map((x) => (x === '*' ? 'ANY' : x));
      const opts = get(o, 'options') ?? get(o, 'config');
      const own = get(o, 'handler') ?? get(opts, 'handler');
      const at0 = node.type === 'object' ? node : n;
      const handler = own ? { val: own, n: (node.type === 'object' ? prop(node, 'handler') : null) ?? at0, mod: env.mod } : null;
      const auth = h.kind === 'hapi' ? get(opts, 'auth') : null;
      for (const x of methods) routes.push({ h, seq: seq++, n: at0, mod: env.mod, method: x, raws, label: `${x.toLowerCase()} ${raws[0]}`, mws: auth ? [] : hooksOf(o, node, env.mod), handler, schema: !!get(get(o, 'schema'), 'body'), auth: auth ? { val: auth, n: at0, mod: env.mod } : null, maybe: [...maybe], config: get(o, 'config') });
    }
    function register(h: Host, vals: Val[], nodes: Node[], env: Env) {
      const opts = vals[1] ?? null;
      const pre = get(opts, 'prefix') ?? get(get(opts, 'routes'), 'prefix');
      const prefix = pre ? strOf(pre) : '';
      const when = under;
      const run = (v: Val, under: string, shared = false): void => {
        if (v.t === 'plugin') return run(v.of, under, true);
        if (v.t === 'arr') return v.items.forEach((x) => run(x, under, shared));
        if (v.t === 'either') { const { cond } = v; return v.items.forEach((x) => when(cond, () => run(x, under, shared))); }
        if (v.t === 'obj') { const x = get(v, 'register') ?? get(v, 'plugin') ?? get(v, 'default'); if (x && x !== v) run(x, under, shared); return; }
        if (v.t !== 'fn') return;
        // A plugin wrapped in fastify-plugin adds to the instance that registers it; any other gets a scope of its own.
        if (shared || (h.kind === 'fastify' && v.ref.mod.root.text.includes('skip-override'))) { inline++; invoke(v, [inst(h), opts ?? none]); inline--; return; }
        const child = newHost(h.kind, false);
        child.mounts.push({ parent: h, seq: seq++, prefixes: [under], maybe: [...maybe] });
        invoke(v, [inst(child), opts ?? none]);
      };
      const p = vals[0];
      if (p?.t !== 'pkg') { if (p) run(p, prefix); return; }
      if (/^(@fastify|fastify)[/-]bearer-auth$/.test(p.name)) return void event(h, null, [{ val: p, n: nodes[0], mod: env.mod }], { late: true });
      if (/^(@fastify|fastify)[/-]autoload$/.test(p.name)) {
        // Every file under the folder is a plugin; its sub-folders are its prefix.
        const dir = path.resolve(path.dirname(env.mod.file), strOf(get(opts, 'dir') ?? none).replace(/^\{(__)?dirname\}\/?/, './'));
        const more = get(get(opts, 'options'), 'prefix');
        for (const m of [...mods.values()].filter((x) => x.file.startsWith(dir + path.sep)).sort((a, b) => a.file.localeCompare(b.file))) {
          const sub = path.relative(dir, path.dirname(m.file)).split(path.sep).filter(Boolean).map((x) => x.replace(/^_(?=\w)/, ':'));
          run(imported(m.file, 'default') ?? none, joinPath(more ? strOf(more) : prefix, sub.join('/')));
        }
      }
    }

    /** Hands the request on: calls next() with nothing, or is a login check from a package. */
    function passes(x: Mw): boolean {
      if (x.val.t === 'fn') { const next = paramNames(x.val.ref.node).at(-1); const b = x.val.ref.node.childForFieldName('body'); return !!next && !!b && descendSelf(b, 'call_expression').some((c) => c.childForFieldName('function')!.text === next && !argsOf(c).length); }
      return (x.val.t === 'expr' || x.val.t === 'pkg') && !/\bhandler|controller/i.test(x.n.text) && byName(x.n.text, x.val.t === 'expr' ? x.val.n.text : '').v === 'yes';
    }

    // Files nobody loads first (the program itself), then the ones only loaded in a way that was not followed.
    const wanted = new Set([...mods.values()].flatMap((m) => [...m.root.text.matchAll(/(?:require\(\s*|from\s+|import\s*\(?\s*)['"](\.[^'"]*)['"]/g)].map((x) => resolveRequire(m.file, x[1])).filter((f) => f !== m.file)));
    for (const m of [...mods.values()].filter((x) => !wanted.has(x.file))) runModule(m);
    flush();
    for (const m of mods.values()) runModule(m);
    flush();
    orphans();
    flush();
    frozen = true;
    budget = 4_000_000;
    return { routes, hosts, loads, visited, peek: ev, moduleEnv, passes, prefixOf, get, strOf, str, parentOf, member, construct, decorated: new Set([...mods.values()].flatMap((m) => [...m.root.text.matchAll(/\bdecorate\(\s*['"](\w+)['"]/g)].map((x) => x[1]))) };

    /** Routes in functions nothing was seen to call, and on objects that could not be traced to an app or a router. */
    function orphans() {
      const kind: Host['kind'] = 'express' in deps || '@nestjs/core' in deps ? 'express' : 'fastify' in deps ? 'fastify' : 'koa' in deps ? 'koa' : 'express';
      const HOSTISH = /app|server|router|route|api|fastify|instance/i;
      for (const m of mods.values()) {
        const routeLike = (c: Node) => {
          const f = c.childForFieldName('function'), a = argsOf(c);
          if (f?.type !== 'member_expression' || visited.has(at(c, m)) || !ROUTE_VERBS.has(f.childForFieldName('property')!.text) || a.length < 2 || !isStr(a[0]) || !/^(\/|\*$)/.test(strVal(a[0])!)) return false;
          const obj = f.childForFieldName('object')!;
          // axios.post('/orders', body) has the shape of a route; so has a client made by axios.create().
          const from = (x: string) => HTTP_LIBS.has((m.requires.get(x) ?? '').replace(/^pkg:/, ''));
          if (from(obj.text) || from(/^\w+/.exec(lastDecl(m, obj.text, c)?.text ?? '')?.[0] ?? '')) return false;
          const last = a.at(-1)!;
          return !((last.type === 'object' && !prop(last, 'handler')) || isStr(last)) || HOSTISH.test(obj.text);
        };
        const left = () => calls(m.root).filter(routeLike);
        const tried = new Set<string>();
        for (let todo = left(); todo.length; todo = left()) {
          const c = todo[0];
          let outer: Node | null = null;
          for (let p = c.parent; p; p = p.parent) if (FN_NODE.has(p.type)) outer = p;
          if (outer && !tried.has(at(outer, m))) {
            tried.add(at(outer, m));
            const given = (fn: Node) => paramNames(fn).map((x, i): Val => (HOSTISH.test(x ?? '') || todo.some((t) => t.childForFieldName('function')!.childForFieldName('object')!.text === x) ? inst(newHost(kind, false)) : paramNodes(fn)[i] ? expr(paramNodes(fn)[i], moduleEnv(m)) : none));
            const cls = outer.type === 'method_definition' ? enclosingClass(outer) : null;
            const ctor = cls?.childForFieldName('body')!.namedChildren.find((x) => x.type === 'method_definition' && x.childForFieldName('name')!.text === 'constructor');
            const me = cls ? construct({ t: 'class', node: cls, env: moduleEnv(m) }, ctor ? given(ctor) : []) : null;
            budget = Math.max(budget, 5000);
            if (!visited.has(at(c, m))) invoke({ t: 'fn', ref: { node: outer, mod: m }, env: moduleEnv(m), self: me }, given(outer));
            continue;
          }
          const obj = c.childForFieldName('function')!.childForFieldName('object')!.text;
          const h = newHost(kind, false);
          budget = Math.max(budget, 5000);
          for (const x of calls(m.root)) {
            const f = x.childForFieldName('function');
            if (f?.type !== 'member_expression' || f.childForFieldName('object')!.text !== obj || visited.has(at(x, m))) continue;
            const p = f.childForFieldName('property')!.text;
            if (p === 'use' || p === 'addHook' || routeLike(x)) hostCall(h, p, x, argsOf(x), moduleEnv(m));
          }
          visited.add(at(c, m));
        }
      }
    }
  }

  /** The routes of the graph with their full paths and what is known about the login checks in front of each. */
  function httpRoutes(g: Graph): Found[] {
    // app.all('/admin/*', requireAuth): a route whose last function hands the request on works as middleware.
    const soft = new Set<Reg>();
    for (const r of g.routes) if (r.h.kind === 'express' && r.handler && g.passes(r.handler)) {
      r.h.events.push({ seq: r.seq, pats: r.raws, exact: true, method: r.method === 'ANY' ? undefined : r.method, mws: [...r.mws, r.handler], maybe: r.maybe });
      const answers = r.handler.val.t === 'fn' && /\bres(ponse)?\b[\s\S]{0,40}?\.(json|send|render|end|sendFile|pipe)\(/.test(r.handler.val.ref.node.text) && judge(r.handler, { full: '/', rel: '/', method: 'ANY', mode: 'express' }).v === 'no';
      const later = g.routes.some((x) => x !== r && x.h === r.h && x.seq > r.seq && x.raws.some((p) => r.raws.includes(p)) && (r.method === 'ANY' || x.method === r.method));
      if (later || (!answers && (r.method === 'ANY' || r.raws.some((p) => p.includes('*'))))) soft.add(r);
    }
    for (const h of g.hosts) h.events.sort((a, b) => a.seq - b.seq);
    /** Fastify adds an instance's hooks to its own routes whatever the order, and to the plugins loaded after them. */
    const runs = (h: Host, u: Use, s: number, route: boolean) => (h.kind === 'hapi' ? true : h.kind !== 'fastify' ? u.seq < s : route || u.seq < s || (!u.late && !g.loads.some((l) => l > s && l < u.seq)));
    /** `met`: conditions under which the route exists at all; a check under the same ones is there whenever it is. */
    const chains = (h: Host, s: number, route: boolean, met: Cond[], above: Host[] = []): Chain[] => {
      const itemsOf = (k: Host, base: string, cut: string, pick: (u: Use) => boolean): Item[] => k.events.filter(pick).flatMap((u) => u.mws.map((mw) => ({ mw, use: u, base, kind: k.kind, cut, cond: u.maybe.filter((c) => !met.includes(c)).map((c) => c.text).join(' and ') || null })));
      const own = (base: string, up: Chain | null, cut: string, aside: Item[]): Chain => {
        const prefix = joinPath(base, h.prefix);
        return { prefix, cut, aside, lost: up ? up.lost : !h.app, root: up?.root ?? h, order: [...(up?.order ?? []), s], items: [...(up?.items ?? []), ...itemsOf(h, prefix, cut, (u) => runs(h, u, s, route))] };
      };
      const from = h.mounts.filter((x) => x.parent !== h && !above.includes(x.parent));
      if (!from.length) return [own('', null, '', [])];
      return from.flatMap((x) => chains(x.parent, x.seq, false, [...met, ...x.maybe], [...above, h]).flatMap((c) => x.prefixes.map((p) => {
        const at = (q: string) => joinPath(c.prefix, normPath(plain(q)));
        // Express goes through every router mounted earlier on the way here, and runs what they use().
        const aside = h.kind !== 'express' ? [] : g.hosts.filter((k) => k !== h && k.kind === 'express').flatMap((k) => k.mounts.filter((y) => y.parent === x.parent && y.seq < x.seq).flatMap((y) => y.prefixes.flatMap((q) => itemsOf(k, at(q), c.cut, () => true))));
        return own(at(p), c, x.cut ? at(p) : c.cut, [...c.aside, ...aside]);
      }))).slice(0, 40);
    };
    const guarded = g.hosts.flatMap((h) => h.events.flatMap((u) => u.mws.map((mw) => ({ mw, h })))).filter(({ mw, h }) => judge(mw, { full: '/{?}', rel: '/{?}', method: 'ANY', mode: h.kind }).v !== 'no');
    const out: Found[] = [];
    const all = g.routes.filter((r) => !soft.has(r)).flatMap((r) => chains(r.h, r.seq, true, r.maybe).flatMap((c) => {
      // Mounted somewhere the graph lost: the file's own mount prefix, if one was seen, still holds.
      const prefix = c.lost && !r.h.mounts.length ? joinPath(g.prefixOf.get(r.mod.file) ?? '', c.prefix) : c.prefix;
      return r.raws.flatMap((raw) => spelled(raw).map((x) => ({ r, c, prefix, raw, full: joinPath(prefix, x) })));
    }));
    type One = (typeof all)[number];
    const first = (a: One, b: One) => { for (let i = 0; ; i++) { const [x, y] = [a.c.order[i], b.c.order[i]]; if (x !== y || x == null) return (x ?? 0) < (y ?? 0); } };
    const served = new Map<string, One[]>();
    for (const x of all) served.set(x.full, [...(served.get(x.full) ?? []), x]);
    const shape = (x: One) => x.full.replace(PARAMS, '{}').toLowerCase();
    const checked = new Map<One, Found>();
    for (const one of all) {
      const { r, c, prefix, raw, full } = one;
      const mode = r.h.kind, given = new Map<string, any>(), leaks = new Set<string>();
      // '/users/signup' has a route of its own: '/users/:id' does not get it. Express takes the first that fits, Fastify the exact one.
      const taken = (rel: string): boolean | 'other' => {
        const has = [rel, joinPath(prefix, rel)].flatMap((p) => served.get(p) ?? []).filter((x) => x.r !== r);
        return has.some((x) => (x.r.method === r.method || x.r.method === 'ANY') && (mode === 'fastify' || first(x, one))) || (has.length ? 'other' : false);
      };
      const seen: Req = { full, rel: full, method: r.method, mode, given, taken, leaks, config: r.config };
      const found: Verdict[] = [];
      const add = (mw: Mw, rel: string, cond: string | null, cov: boolean | null, md: Req['mode'], own = false) => {
        const go = () => judge(mw, { ...seen, rel, mode: md, own });
        const v = cond || cov === null ? perhaps(seen, go) : go();
        if (v.v === 'yes' && cov === null) found.push({ ...v, v: 'unsure', why: `whether ${v.name} applies to this path could not be read` });
        else if (v.v !== 'no' && cond) found.push({ ...v, v: 'unsure', why: `${v.name} is only added when ${cond}` });
        else found.push(v);
      };
      const strategy = r.h.kind === 'hapi' && r.auth;
      for (const i of c.items) {
        if (i.use.strategy && strategy) continue;
        // Any of the paths will do; one that may cover it counts only when no other surely does.
        const covs = (i.use.pats ?? ['']).map((p) => ({ p, cov: covers(i, p, full, r.method, { raw, ...seen }) }));
        const hit = covs.find((x) => x.cov) ?? covs.find((x) => x.cov === null);
        if (!hit) continue;
        const rel = i.kind === 'koa' && !i.use.cut ? strip(full, i.cut) : i.use.exact || hit.p.startsWith('re:') ? strip(full, i.base) : strip(full, joinPath(i.base, hit.p));
        add(i.mw, rel, i.cond, hit.cov, i.use.strategy ? 'hapi' : i.kind);
      }
      if (strategy) add(r.auth!, full, null, true, 'hapi');
      const inner = mode === 'koa' ? strip(full, c.cut) : strip(full, prefix);
      for (const mw of r.mws) add(mw, inner, null, true, mode, true);
      const h = r.handler ? handlerOf(r.handler) : null;
      if (h?.wrapped) { const v = judge(r.handler!, { ...seen, rel: inner, own: true, target: h.ref }); if (v.v !== 'no' || v.why) found.push(v); }
      if (!found.some((v) => v.v === 'yes')) {
        const by = c.aside.map((i) => ({ i, p: (i.use.pats ?? ['']).find((p) => covers(i, p, full, r.method, { raw, ...seen })) })).filter((x) => x.p != null && !x.i.cond).map(({ i, p }) => judge(i.mw, { ...seen, given: new Map(given), rel: strip(full, i.use.exact || p!.startsWith('re:') ? i.base : joinPath(i.base, p!)) })).find((v) => v.v === 'yes');
        if (by) found.push({ ...by, v: 'unsure', why: `the only check on the way is ${by.name} of another router, mounted earlier at the same path; it runs first today, and stops doing so when the order or the path of the mounts changes` });
      }
      if (c.lost && !found.some((v) => v.v !== 'no')) {
        const outside = guarded.find((x) => x.h !== r.h);
        if (outside) found.push({ v: 'unsure', name: label(outside.mw), text: '', why: `where this router is mounted could not be followed, so whether ${label(outside.mw)} runs before it is not known`, cite: ctx.cite(outside.mw.mod.file, outside.mw.n) });
      }
      // decode(token) into req.user, then a check that req.user is set: anybody can write that token.
      found.forEach((v, i) => { const by = v.v === 'yes' && v.trusts ? found.slice(0, i).find((x) => x.forges) : null; if (by) found[i] = { ...v, v: 'unsure', why: `${v.name} trusts the user that ${by.name} sets, and nothing was found that checks the credential it comes from` }; });
      out.push({ r, full, handler: h?.ref ?? null, verdicts: found, req: { ...seen, rel: inner } });
      checked.set(one, out.at(-1)!);
    }
    const held = (x: Found) => x.verdicts.some((v) => v.v === 'yes');
    const doubt = (x: Found, why: (name: string) => string) => { x.verdicts = x.verdicts.map((v) => (v.v === 'yes' ? { ...v, v: 'unsure', why: why(v.name) } : v)); };
    const alike = new Map<string, One[]>();
    for (const x of all) alike.set(shape(x), [...(alike.get(shape(x)) ?? []), x]);
    for (const same of alike.values()) for (const x of same) {
      const mine = checked.get(x)!;
      if (!held(mine)) continue;
      for (const y of same) {
        const other = checked.get(y)!;
        if (x === y || held(other) || (x.r.method !== y.r.method && x.r.method !== 'ANY' && y.r.method !== 'ANY')) continue;
        // Served twice, once without the check: which one answers depends on what is asked first.
        if (y.full === x.full && y.r.method === x.r.method) doubt(mine, (name) => `this path is registered more than once, and ${name} does not run before all of them`);
        else if (y.c.root !== x.c.root || first(y, x)) doubt(mine, (name) => `${y.r.method} ${y.full} (${ctx.rel(y.r.mod.file)}:${y.r.n.startPosition.row + 1}) matches the same requests and ${name} does not run before it`);
      }
    }
    // The file order the endpoints were always listed in.
    const order = new Map([...mods.keys()].map((f, i) => [f, i]));
    return out.map((x, i) => ({ x, i })).sort((a, b) => order.get(a.x.r.mod.file)! - order.get(b.x.r.mod.file)! || a.x.r.seq - b.x.r.seq || a.i - b.i).map(({ x }) => x);
  }
  /**
   * A yes-or-no question about a path whose parameters can hold anything: null when the answer depends on them. `words`
   * are the values that matter to the question.
   */
  function across(s: string, words: string[], r: Pick<Req, 'taken' | 'leaks'> | null, f: (x: string) => boolean): boolean | null {
    const slots = s.match(PARAMS)?.length ?? 0;
    if (!slots) return f(s);
    const vals = [...new Set(['1', 'x-y', 'abc', 'Ab_9.z', ...words.filter(Boolean)])].slice(0, slots > 1 ? 14 : 60);
    const fill = (xs: string[]) => { let i = 0; return s.replace(PARAMS, () => xs[i++]); };
    const tries = slots === 1 ? vals.map((a) => [a]) : slots === 2 ? vals.flatMap((a) => vals.map((b) => [a, b])) : vals.flatMap((a) => [Array(slots).fill(a), ...Array.from({ length: slots }, (_x, i) => Array.from({ length: slots }, (_y, j) => (i === j ? a : '1')))]);
    const base = f(fill(Array(slots).fill('1')));
    for (const t of tries) {
      const x = fill(t);
      if (f(x) === base) continue;
      const own = r?.taken?.(x);
      if (!own) return null;
      if (own === 'other') r!.leaks?.add(x);
    }
    return base;
  }
  /** Whether two paths are the same one. */
  function samePath(a: string, b: string, r: Pick<Req, 'taken' | 'leaks'> | null): boolean | null {
    if (a === b) return true;
    const [p, q] = PARAM.test(a) ? [a, b] : [b, a];
    if (!PARAM.test(p)) return false;
    const [x, y] = [p.split('/'), q.split('/')];
    if (x.length !== y.length || x.some((s, i) => !PARAM.test(s) && !PARAM.test(y[i]) && s !== y[i])) return false;
    return PARAM.test(q) ? null : across(p, y, r, (s) => s === q);
  }
  /** Whether middleware added at `pat` runs before a path. Null when that depends on a parameter or cannot be read. */
  function covers(i: Pick<Item, 'use' | 'base'>, pat: string, full: string, method: string, at: { raw?: string } & Pick<Req, 'taken' | 'leaks'> = {}): boolean | null {
    if (i.use.method && i.use.method !== method) return false;
    const segs = (p: string) => p.split('/').filter(Boolean);
    const base = segs(i.base), have = segs(full);
    if (base.some((b, k) => have[k] == null || (b.toLowerCase() !== have[k].toLowerCase() && !/^\{\w+\}$/.test(b) && !b.startsWith('*')))) return false;
    if (pat.startsWith('re:')) { const re = regexOf({ text: pat.slice(3) }); return re ? across(strip(full, i.base), wordsOf(re), at, (x) => re.test(x)) : null; }
    // ':id(\\d+)' takes numbers only; '{ADMIN_PATH}' is a value nobody could read, unlike ':id', which takes anything.
    const only: string[] = [];
    const mark = (p: string) => p.replace(/\{(\/:\w+)\}/g, '$1?').replace(/(:\w+)\(((?:[^()]|\([^()]*\))*)\)/g, (_a, k, c) => `${k}<${only.push(c.replace(/\\\\/g, '\\')) - 1}>`).replace(/\{([\w?]+)\}/g, '~$1~');
    const open = /\{\/\*\w*\}$/;
    const want = segs(normPath(plain(mark(pat.replace(open, '')))));
    const mine = at.raw && !at.raw.startsWith('re:') ? segs(normPath(plain(mark(at.raw)))) : [];
    let sure = true;
    for (const [j, w] of want.entries()) {
      const k = base.length + j, h = have[k];
      // '/admin/*' needs something after the slash; '/*' also takes the root.
      if (/^(\*\w*|\(\.\*\)|\{\*\w+\}|\{\w+\}\*|\*\*)$/.test(w)) return h == null && j > 0 ? false : sure ? true : null;
      const hole = /~([\w?]+)~/.exec(w);
      if (hole) {
        if (h === w.replace(/~([\w?]+)~/g, '{$1}') && !/^(\?|get)$/.test(hole[1])) continue;
        // It may stand for any number of segments: what follows it has to be somewhere in the path.
        const rest = want.slice(j + 1).filter((x) => /^[\w.-]+$/.test(x));
        return rest.every((x) => have.slice(k).some((y) => y.toLowerCase() === x.toLowerCase() || PARAM.test(y))) ? null : false;
      }
      const loose = /^\{\w+\}(<\d+>)?\?$/.test(w);
      if (h == null) return loose ? (sure ? true : null) : false;
      const c = /^\{\w+\}<(\d+)>\??$/.exec(w);
      if (c) {
        // The route's own segment carries the same limit.
        const own = mine[k - (have.length - mine.length)] ?? '', his = /<(\d+)>/.exec(own)?.[1];
        if (his && only[Number(his)] === only[Number(c[1])]) continue;
        const re = regexOf({ text: `/^(?:${only[Number(c[1])]})$/` }), fits = re ? across(h, wordsOf(re), null, (x) => re.test(x)) : null;
        if (fits === false) return false;
        if (fits === null) sure = false;
        continue;
      }
      if (/[*?+()[\]]/.test(w) && !loose) {
        // '/api*' and '/api(.*)'
        const head = /^([\w-]*)(\*|\(\.\*\))$/.exec(w)?.[1];
        return head == null ? null : h.toLowerCase().startsWith(head.toLowerCase());
      }
      if (loose || /^\{\w+\}$/.test(w) || w.toLowerCase() === h.toLowerCase()) continue;
      return false;
    }
    return i.use.exact && !open.test(pat) && want.length !== have.length - base.length ? false : sure ? true : null;
  }
  /** Runs `f` for a middleware that may not be there: what it leaves on the request is then not known either. */
  function perhaps<T>(r: Req, f: () => T): T {
    const was = new Map(r.given ?? []), v = f();
    for (const [k, x] of r.given ?? []) if (was.get(k) !== x) r.given!.set(k, UNK);
    return v;
  }
  /** `full` as a router mounted at `base` sees it. */
  function strip(full: string, base: string) { return `/${full.split('/').filter(Boolean).slice(normPath(base).split('/').filter((x) => x && !/^\*/.test(x)).length).join('/')}`; }

  // ---------------- what a login check lets through ----------------

  function label(x: Mw) { return FN_NODE.has(x.n.type) ? 'inline middleware' : x.n.text.replace(/\s+/g, ' ').slice(0, 80); }
  /** The function a route ends in, looking inside a wrapper such as asyncHandler(...). */
  function handlerOf(x: Mw): { ref: FnRef; wrapped: boolean } | null {
    const inner = (n: Node, env: Env, depth = 0): FnVal | null => {
      if (n.type !== 'call_expression' || depth > 4 || /\.bind$/.test(n.childForFieldName('function')!.text)) return null;
      for (const a of argsOf(n).reverse()) {
        const v = a.type === 'call_expression' ? inner(a, env, depth + 1) ?? graph!.peek(a, env) : graph!.peek(a, env);
        if (v.t === 'fn') return v;
        const f = resolveFn(a, env.mod, mods);
        if (f) return { t: 'fn', ref: f, env: graph!.moduleEnv(f.mod) };
      }
      return null;
    };
    const w = x.n.type === 'call_expression' ? inner(x.n, x.val.t === 'expr' ? x.val.env : graph!.moduleEnv(x.mod)) : x.val.t === 'expr' ? inner(x.val.n, x.val.env) : null;
    if (w) return { ref: w.ref, wrapped: true };
    if (x.val.t === 'fn') {
      // exports.create = catchAsync(async (req, res) => ...): the closure calls the function it was given.
      const { env, ref } = x.val, held = [...env.vars].find(([k, v]) => v.t === 'fn' && env.up && new RegExp(`\\b${k}\\(`).test(ref.node.text))?.[1];
      return held?.t === 'fn' ? { ref: held.ref, wrapped: true } : { ref, wrapped: false };
    }
    const f = resolveFn(x.val.t === 'expr' ? x.val.n : x.n, x.val.t === 'expr' ? x.val.env.mod : x.mod, mods);
    return f ? { ref: f, wrapped: false } : null;
  }
  /** Code from outside the repository: its name and options are all there is to go by. */
  function byName(name: string, text: string): Pick<Verdict, 'v' | 'why'> {
    const all = `${name} ${text}`, head = text.split('(')[0] || name;
    if (/\b(cookieParser|cookie-parser)\b/.test(head)) return { v: 'no', why: '' };
    if (/\b(express-bearer-token|bearerToken)\b/.test(`${name} ${head}`)) return { v: 'no', why: 'it only copies the token onto the request' };
    if (/authenticate\(\s*\[?\s*['"]session['"]\s*\]?\s*[,)]/.test(all)) return { v: 'no', why: LOADS };
    if (/^passport\.(initialize|session)\b/.test(head) || /\bcookieSession\b/.test(head)) return { v: 'no', why: LOADS };
    if (/\w*[rR]equired\s*:\s*false|['"]anonymous['"]|\bpassthrough\s*:\s*true|\bmode\s*:\s*['"](try|optional)['"]|optional/i.test(all) || /WithAuth\b|clerkMiddleware/.test(head)) return { v: 'no', why: 'it lets callers without credentials through' };
    if (NOT_GUARD.test(head) || /author(?!i[sz])|rout(er|es?)\b|controller|handler/i.test(head)) return { v: 'no', why: '' };
    if (GUARD_NAME.test(head) || GUARD_NAME.test(name) || /isLogged|signedIn|checkUser|(require|ensure|verify|check)\w*session/i.test(head)) return { v: 'yes', why: '' };
    return { v: 'no', why: /session/i.test(head) ? LOADS : '' };
  }
  function judge(x: Mw, r: Req, depth = 0): Verdict {
    const name = label(x);
    const cite = () => ctx.cite(x.mod.file, x.n);
    const say = (v: Verdict['v'], why = '', text = x.n.text): Verdict => ({ v, name, text, why, cite: v === 'no' && !why ? null : cite() });
    const v = x.val;
    if (depth > 6) return say('unsure', `${name} could not be followed`);
    const each = (items: Val[]) => items.map((y) => (v.t === 'arr' ? (f: () => Verdict) => f() : (f: () => Verdict) => perhaps(r, f))(() => judge({ ...x, val: y, n: y.t === 'expr' ? y.n : x.n, mod: y.t === 'expr' ? y.env.mod : x.mod }, r, depth + 1)));
    if (r.mode === 'hapi') {
      // server.auth.default('jwt') / options: { auth: 'jwt' | false | { strategy, mode } }
      const s = v.t === 'obj' ? strategyOf(v) : v.t === 'expr' && v.n.type === 'false' ? { name: '', off: true } : { name: graph!.strOf(v), off: false };
      return s.off ? say('no') : { ...say('yes', '', s.name), name: `auth strategy ${s.name}` };
    }
    switch (v.t) {
      case 'none': case 'host': case 'str': case 'route': case 'hapi': return say('no');
      case 'arr': { const all = each(v.items); return { ...(all.find((y) => y.v === 'yes') ?? all.find((y) => y.v === 'unsure') ?? all.find((y) => y.why) ?? say('no')), name }; }
      case 'any': {
        // fastify.auth([a, b]): any one of them lets the caller in, unless told to need all.
        const all = v.items.map((y) => judge(y, r, depth + 1));
        const pick = v.all ? all.find((y) => y.v === 'yes') ?? all.find((y) => y.v === 'unsure') : all.find((y) => y.v === 'no') ?? all.find((y) => y.v === 'unsure') ?? all[0];
        return pick ? { ...pick, name: v.items.map(label).join(' or ').slice(0, 120), text: all.map((y) => y.text).join('\n') } : say('no');
      }
      case 'either': {
        const all = each(v.items);
        return all.every((y) => y.v === 'yes') ? { ...all[0], name } : all.every((y) => y.v === 'no') ? say('no') : say('unsure', `${name} depends on ${v.cond}`);
      }
      case 'plugin': return judge({ ...x, val: v.of }, r, depth + 1);
      case 'mount': return judge({ ...x, val: v.of }, r, depth + 1);
      case 'class': case 'obj': return GUARD_NAME.test(name) ? say('unsure', `${name} could not be followed`) : say('no');
      case 'pkg': { const b = SESSION_PKG.test(`pkg:${v.name}`) ? { v: 'no' as const, why: LOADS } : byName(v.path.join('.') || v.name, v.path.join('.') || name); return b.v === 'yes' && !outside(v.name) ? say('unsure', `what ${name} checks could not be read`) : say(b.v, b.why && `${name} runs before this route, but ${b.why}`); }
      case 'fn': return judgeFn(x, v, r, name, say);
    }
    // An expression: a call to a package's factory, or a name that led nowhere.
    if (v.n.type === 'spread_element') return say('unsure', `what ${name} adds could not be read`);
    const n = v.n, env = v.env, runs = (why: string) => why && `${name} runs before this route, but ${why}`;
    if (n.type === 'call_expression') {
      const f = n.childForFieldName('function')!, args = argsOf(n);
      // requireAuth.unless({ path: [...] })
      if (f.type === 'member_expression' && f.childForFieldName('property')!.text === 'unless') {
        const obj = f.childForFieldName('object')!;
        const g = judge({ val: graph!.peek(obj, env), n: obj, mod: env.mod }, r, depth + 1);
        const out = g.v === 'no' ? false : unless(args[0] ?? null, env, r);
        return out === true ? { ...say('no', `${obj.text.slice(0, 60)} leaves this path out (unless)`) } : out === null ? say('unsure', `whether ${obj.text.slice(0, 60)} leaves this path out (unless) could not be read`) : { ...g, name };
      }
      if (/\.(allowedMethods|static)$/.test(f.text)) return say('no');
      const c = graph!.peek(f, env);
      const from = c.t === 'pkg' && outside(c.name) ? c.name : c.t === 'pkg' ? null : rootPkg(f, env);
      if (from != null) {
        if (SESSION_PKG.test(`pkg:${from}`)) return say('no', runs(/cookie-parser|fastify\/cookie/.test(from) ? '' : LOADS));
        const b = byName(c.t === 'pkg' && !c.path.length ? from : f.text, n.text);
        // auth(config) with { authRequired: false } in config, or a value only known when it runs.
        for (const a of b.v === 'yes' ? args : []) {
          const o = graph!.peek(a, env);
          for (const [k, x] of o.t === 'obj' ? o.props : []) if (/required$|^passthrough$/i.test(k)) {
            const t = x.t === 'expr' ? x.n.text : '';
            if (t === (k === 'passthrough' ? 'true' : 'false')) return say('no', runs('it lets callers without credentials through'));
            if (t !== 'true' && t !== 'false') return say('unsure', `whether ${name} requires a login is set by ${k}, which could not be read`);
          }
          if (o.t === 'expr' && a.type === 'identifier' && /openid-connect|jwt/.test(from)) return say('unsure', `the options of ${name} could not be read`);
        }
        if (b.v === 'yes' || b.why) return say(b.v, runs(b.why));
        // asyncHandler(requireAuth), compose([a, b]): what counts is what is inside.
        const inside = args.filter((a) => !/^(object|string|number)$/.test(a.type)).map((a) => judge({ val: graph!.peek(a, env), n: a, mod: env.mod }, r, depth + 1)).filter((y) => y.v !== 'no' || y.why);
        const hit = inside.find((y) => y.v === 'yes') ?? inside[0];
        return !hit ? say('no') : hit.v === 'yes' && /\b(any|or|some|either|oneOf)\b/i.test(f.text) && inside.length < args.length ? say('unsure', `${name} accepts more than one way in`) : { ...hit, name };
      }
      if (!GUARD_NAME.test(f.text) || NOT_GUARD.test(f.text)) {
        const inside = args.filter((a) => /^(identifier|member_expression|call_expression|array)$/.test(a.type)).map((a) => judge({ val: graph!.peek(a, env), n: a, mod: env.mod }, r, depth + 1)).find((y) => y.v !== 'no');
        return inside ? say('unsure', `what ${name} does with ${inside.name} could not be read`) : say('no');
      }
      return say('unsure', `what ${name} checks could not be read`);
    }
    const from = rootPkg(n, env);
    if (from != null) { const b = byName(n.text, n.text); return say(b.v, runs(b.why)); }
    const f = resolveFn(n, env.mod, mods);
    if (f) return judgeFn(x, { t: 'fn', ref: f, env: graph!.moduleEnv(f.mod) }, r, name, say);
    return byName(n.text, name).v === 'yes' ? say('unsure', `what ${name} checks could not be read`) : say('no');
  }
  /** A package the service depends on, as opposed to a path alias of its own code. */
  function outside(name: string) { return (name.startsWith('@') ? name.split('/').slice(0, 2).join('/') : name.split('/')[0]) in deps; }
  /** The package an expression starts from (passport.authenticate -> passport), or null when it is this service's own code. */
  function rootPkg(n: Node, env: Env): string | null {
    let o = n;
    while (o.type === 'member_expression' || o.type === 'call_expression' || o.type === 'non_null_expression') o = (o.childForFieldName('object') ?? o.childForFieldName('function') ?? o.namedChildren[0])!;
    const v = o.type === 'identifier' ? graph!.peek(o, env) : null;
    // const auth = new Keycloak(...): an object the package made.
    if (v?.t === 'expr' && v.n !== o && /^(new_expression|call_expression)$/.test(v.n.type)) { const c = v.n.childForFieldName('constructor') ?? v.n.childForFieldName('function')!; const p = graph!.peek(c, v.env); return p.t === 'pkg' ? (outside(p.name) ? p.name : null) : rootPkg(c, v.env); }
    // A decorator of the Fastify instance that no code here adds comes from a plugin.
    if (v?.t === 'host') return v.h.kind === 'fastify' && n.type === 'member_expression' && !graph!.decorated.has(n.childForFieldName('property')!.text) ? 'fastify' : null;
    return v?.t === 'pkg' && outside(v.name) ? v.name : null;
  }
  function strategyOf(v: Val): { name: string; off: boolean } {
    const s = graph!.get(v, 'strategy') ?? graph!.get(v, 'strategies'), mode = graph!.get(v, 'mode');
    return { name: s?.t === 'arr' ? s.items.map(graph!.strOf).join(', ') : s ? graph!.strOf(s) : 'default', off: !!mode && /^(try|optional)$/.test(graph!.strOf(mode)) };
  }
  function judgeFn(x: Mw, f: FnVal, r: Req, name: string, tell: (v: Verdict['v'], why?: string, text?: string) => Verdict): Verdict {
    // (err, req, res, next): only runs once something failed.
    if (r.mode === 'express' && paramNodes(f.ref.node).length === 4) return tell('no');
    const c = bodyCheck({ ...f.ref, env: f.env }, r.mode === 'nest');
    const say: typeof tell = (...a) => ({ ...tell(...a), forges: !!c.claimed, trusts: c.by === 'session' && !/\bsession\??\.\w+/.test(c.text) && /\b(user|auth|account)\b/.test(c.text) });
    const way = anonymous(f, r);
    // No credential is refused. A made-up one has to be as well.
    const bad = way.end !== 'open' ? anonymous(f, { ...r, bad: true }) : null;
    const knows = !!c.knows || ((way.proof || (!!bad?.proof && bad.end !== 'open')) && !c.claimed);
    const own = fnName(f.ref.node) ?? '';
    const guardish = !NOT_GUARD.test(`${name} ${own}`) && (GUARD_NAME.test(name) || GUARD_NAME.test(own));
    if (r.given && way.end !== 'closed') for (const [k, v] of way.wrote) r.given.set(k, v);
    if (knows && way.end === 'closed') {
      const end = bad!.end;
      if (end === 'closed') return say('yes', '', c.text);
      if (NOT_GUARD.test(`${name} ${own}`)) return say('no');
      return end === 'open' ? say('no', `${name} runs before this route, but it only looks at the credential: nothing was found that checks it, so a made-up one gets through`) : say('unsure', `${name} asks for a credential, but whether it refuses a made-up one could not be read`);
    }
    const matters = c.knows || guardish;
    // Open here and shut for a path nobody names: the check leaves this one out.
    if (way.end === 'open' && matters && r.full !== '/{?}' && anonymous(f, { ...r, full: '/{?}', rel: '/{?}', method: 'POST', meta: undefined, config: null }).end !== 'open') return say('no', `${name} lets this route through without a check`);
    if (knows && matters) {
      if (way.end === 'open') return say('no', `${name} runs before this route, but it lets callers without credentials through`);
      return NOT_GUARD.test(`${name} ${own}`) ? say('no') : say('unsure', `${name} runs before this route, but whether it refuses callers without credentials here could not be read`);
    }
    if (way.end === 'open') return say('no', c.why && `${name} runs before this route, but ${c.why}`);
    if (way.end === 'maybe' && (way.remote || guardish)) return say('unsure', `what ${name} checks could not be read`);
    if (c.why && c.why !== LOADS) return say('no', `${name} runs before this route, but ${c.why}`);
    return guardish ? say('unsure', `what ${name} checks could not be read`) : say('no');
  }
  /** express-unless: true when the options leave this request out, null when they cannot be read. */
  function unless(o: Node | null, env: Env, r: Req): boolean | null {
    const v = o ? graph!.peek(o, env) : null;
    if (v?.t !== 'obj') return FN_NODE.has(o?.type ?? '') || v ? null : false;
    const list = (k: string) => { const x = graph!.get(v, k); return !x ? [] : x.t === 'arr' ? x.items : [x]; };
    let unsure = [...v.props.keys()].some((k) => !/^(path|method|useOriginalUrl)$/.test(k));
    const methods = (xs: Val[]) => xs.map((x) => graph!.strOf(x).toUpperCase());
    if (list('method').length) { const ms = methods(list('method')); if (ms.includes(r.method)) return true; if (r.method === 'ANY') unsure = true; }
    const orig = graph!.get(v, 'useOriginalUrl'), off = orig?.t === 'expr' && orig.n.type === 'false';
    if (orig && !off && !(orig.t === 'expr' && orig.n.type === 'true')) unsure = true;
    const url = off ? r.rel : r.full;
    const arr = graph!.get(v, 'path');
    if (arr?.t === 'arr' && arr.open) unsure = true;
    for (const p of list('path')) {
      const at = p.t === 'obj' ? graph!.get(p, 'url') ?? graph!.get(p, 'path') : p;
      const only = p.t === 'obj' ? graph!.get(p, 'methods') ?? graph!.get(p, 'method') : null;
      let hit: boolean | null = null;
      if (at?.t === 'expr' && at.n.type === 'regex') { const re = regexOf(at.n); hit = re ? across(url, wordsOf(re), r, (x) => re.test(x)) : null; } else if (at) { const s = graph!.strOf(at); hit = s.includes('{') ? null : samePath(url, s.replace(/(.)\/$/, '$1'), r); }
      if (hit !== false && only) { const ms = methods(only.t === 'arr' ? only.items : [only]); hit = !ms.includes(r.method) && r.method !== 'ANY' ? false : r.method === 'ANY' ? null : hit; }
      if (hit) return true;
      if (hit === null) unsure = true;
    }
    return unsure ? null : false;
  }

  /**
   * Walks a middleware as a caller nobody knows: credentials are missing (or, with `bad`, made up), checks fail, and the
   * path and method are the route's. `wrote`: what it leaves on the request for the next one. `end`: the request gets through, is turned away, or it depends on something that could not be read.
   */
  function anonymous(f: FnVal, r: Req): { end: 'open' | 'maybe' | 'closed'; proof: boolean; /** It hands the credential to something that was not read. */ remote: boolean; wrote: Map<string, any> } {
    type Scope = { vars: Map<string, any>; up: Scope | null; env: Env; self: any };
    type Fn = { fn: FnRef; sc: Scope };
    class End { constructor(public k: 'ret' | 'throw' | 'stop' | 'break', public v: any = ABS) {} }
    let steps = 30000, depth = 0, unsure = false, sent = false, pass = 0 as number, proof = false, remote = false, lost = false, hard = 0, thrown = 0;
    let rets: any[][] = [], status: number | null = 200;
    const wrote = new Map<string, any>(r.given ?? []);
    let onMeta: any = null, onStart: any = null;
    const rpc = r.mode === 'grpc';
    /** A credential as this caller sends it. */
    const CREDENTIAL = r.bad ? TOK : ABS, made = (v: any) => v === TOK || v === FORGED;
    const T = (v: any): boolean | null => (v === UNK ? null : v === ABS ? false : typeof v === 'symbol' || typeof v === 'object' ? v !== null : !!v);
    /** How a promise ended: 2 for sure, 1 perhaps. */
    type Settled = { yes: number; no: number };
    const settle = (g: { settle: 'yes' | 'no'; st: Settled }) => { g.st[g.settle] = Math.max(g.st[g.settle], unsure ? 1 : 2); return ABS; };
    const isFn = (v: any): v is Fn => !!v && typeof v === 'object' && 'fn' in v;
    const throws = () => new End('throw');
    const through = () => { pass = Math.max(pass, unsure || sent ? 1 : 2); return new End('stop'); };
    /** Runs each branch of something undecided. What follows is undecided too when one of them ended. */
    const fork = (...runs: (() => any)[]) => {
      const was = unsure, ends: End[] = [], vals: any[] = [], st = status, after: (number | null)[] = [];
      for (const run of runs) {
        unsure = true;
        status = st;
        try { vals.push(run()); after.push(status); } catch (e) {
          if (!(e instanceof End)) throw e;
          ends.push(e);
          if (e.k === 'throw') thrown++;
          if (e.k === 'throw' || e.k === 'stop') hard++;
        }
      }
      status = after.length && after.every((x) => x === after[0]) ? after[0] : after.length ? null : st;
      if (ends.length === runs.length) {
        const ret = ends.filter((e) => e.k === 'ret');
        if (!ret.length) throw ends.find((e) => e.k === 'break') ?? ends[0];
        throw new End('ret', ret.every((e) => T(e.v) === T(ret[0].v)) ? ret[0].v : UNK);
      }
      for (const e of ends) if (e.k === 'ret') rets.at(-1)?.push(e.v);
      unsure = ends.length ? true : was;
      return vals.length === runs.length && vals.every((v) => v === vals[0]) ? vals[0] : UNK;
    };
    const fresh = (up: Scope): Scope => ({ vars: new Map(), up, env: up.env, self: up.self });
    const callFn = (g: Fn, args: any[]): any => {
      if (r.target && g.fn.mod === r.target.mod && g.fn.node.startIndex === r.target.node.startIndex) throw through();
      if (++depth > 14) { depth--; lost = true; return UNK; }
      const sc = fresh(g.sc), was = unsure, h0 = hard;
      paramNodes(g.fn.node).forEach((p, i) => { const rest = restOf(p); if (rest) sc.vars.set(rest, args.slice(i)); else bindS(p, i < args.length ? args[i] : ABS, sc); });
      const body = g.fn.node.childForFieldName('body');
      rets.push([]);
      let v: any = ABS;
      try {
        if (body?.type === 'statement_block') run(body, sc);
        else if (body) v = val(body, sc);
      } catch (e) {
        if (!(e instanceof End)) throw e;
        if (e.k !== 'ret') {
          // On another branch it returned before it got here: whoever called it goes on.
          const early = rets.pop()!;
          depth--;
          if (!early.length) throw e;
          unsure = true;
          hard++;
          if (e.k === 'throw') thrown++;
          return early.every((x) => T(x) === T(early[0])) ? early[0] : UNK;
        }
        v = e.v;
      }
      const other = rets.pop()!;
      depth--;
      // Which value came back is what was undecided, not whether the call came back.
      if (hard === h0) unsure = was;
      return other.every((x) => T(x) === T(v)) ? v : UNK;
    };
    const bindS = (p: Node, v: any, sc: Scope): void => {
      if (p.type === 'required_parameter' || p.type === 'optional_parameter') return bindS(p.childForFieldName('pattern') ?? p.namedChildren[0], v, sc);
      if (p.type === 'assignment_pattern' || p.type === 'object_assignment_pattern') return bindS(p.childForFieldName('left')!, v === ABS && !CRED.test(p.childForFieldName('left')!.text) ? val(p.childForFieldName('right')!, sc) : v, sc);
      if (/^(identifier|shorthand_property_identifier_pattern)$/.test(p.type)) { sc.vars.set(p.text, v); return; }
      if (p.type === 'object_pattern') for (const c of p.namedChildren) {
        if (c.type === 'rest_pattern') { bindS(c.namedChildren[0], UNK, sc); continue; }
        const got = prop0(v, (c.childForFieldName('key') ?? c.childForFieldName('left') ?? c).text);
        bindS(c.type === 'pair_pattern' ? c.childForFieldName('value')! : c, got, sc);
      }
      if (p.type === 'array_pattern') p.namedChildren.forEach((c, i) => bindS(c, Array.isArray(v) ? v[i] ?? ABS : v === ABS || made(v) ? v : UNK, sc));
    };
    /** A Val of the start-up walk as a value here. */
    const lift = (v: Val | null, d = 0): any => {
      if (!v || d > 6) return UNK;
      if (v.t === 'fn') return { fn: v.ref, sc: { vars: new Map(), up: null, env: v.env, self: v.self ? { val: v.self } : null } };
      if (v.t === 'str') return v.s;
      if (v.t === 'arr') return [...v.items.map((x) => lift(x, d + 1)), ...(v.open ? [UNK] : [])];
      if (v.t === 'obj' || v.t === 'class') return { val: v };
      if (v.t === 'host') return { val: v };
      if (v.t !== 'expr' || v.n.type === 'identifier' && !look0(v)) return UNK;
      if (++depth > 40) { depth--; return UNK; }
      try { return val(v.n, { vars: new Map(), up: null, env: v.env, self: null }); } finally { depth--; }
    };
    const look0 = (v: Extract<Val, { t: 'expr' }>) => (graph!.peek(v.n, v.env) as any).n !== v.n;
    const find = (name: string, sc: Scope): any => {
      for (let s: Scope | null = sc; s; s = s.up) if (s.vars.has(name)) return s.vars.get(name);
      if (name === 'undefined') return ABS;
      const v = graph!.peek({ type: 'identifier', text: name } as Node, sc.env);
      if (v.t !== 'expr' || v.n.text !== name) return lift(v);
      const f = namedFn(name, sc.env.mod);
      return f ? { fn: f, sc: { vars: new Map(), up: null, env: graph!.moduleEnv(f.mod), self: null } } : UNK;
    };
    const secret = (k: string) => CRED.test(k) && !NOT_CRED.test(k);
    const WHO = /^(user|auth|account|currentUser|userId|user_id|uid|identity|principal|member|admin|sub|claims)$/i;
    const pattern = () => r.full.replace(/\{(\w+)\}/g, ':$1');
    /** The name a field of the request is remembered under: req.user, session.userId. */
    const slotOf = (o: any, k: string): string | null => (o === REQ || o === CTX ? `req.${k}` : o?.bag && o.bag !== 'route' ? `${o.bag}.${k}` : null);
    const write = (o: any, k: string, v: any) => {
      if ((o === CTX || o === RES) && /^(status|statusCode)$/.test(k)) status = typeof v === 'number' ? v : null;
      const slot = slotOf(o, k);
      // What an unverified token says stays as good as no user: the check that goes by it is told apart by `forges`.
      if (slot && v !== FORGED) { const was = prop0(o, k); wrote.set(slot, unsure && T(was) !== T(v) ? UNK : v); }
    };
    const prop0 = (o: any, k: string): any => {
      if (o === ABS || o === UNK || o === FORGED) return o;
      if (o === TOK) return k === 'length' ? UNK : TOK;
      const slot = slotOf(o, k);
      if (slot && wrote.has(slot)) { if (WHO.test(k)) proof = true; return wrote.get(slot); }
      if (o === REQ || o === CTX) {
        if (/^(path|url|pathname|_parsedUrl|nextUrl)$/.test(k)) return k === '_parsedUrl' ? REQ : r.mode === 'express' || r.mode === 'koa' ? r.rel : r.full;
        if (k === 'originalUrl') return r.full;
        // The route's own pattern, as the code spells it.
        if (/^(routerPath|_matchedRoute)$/.test(k)) return pattern();
        if (k === 'baseUrl') return r.full.endsWith(r.rel) ? r.full.slice(0, r.full.length - r.rel.length) : UNK;
        if (k === 'method') return r.method === 'ANY' ? UNK : r.method;
        if (k === 'metadata' && (rpc || r.mode === 'nest')) return { bag: 'headers' };
        if (rpc && k === 'request') return { bag: 'body' };
        if (/^(request|req|raw)$/.test(k)) return REQ;
        if (/^(response|res)$/.test(k)) return RES;
        if (k === 'routeOptions' || k === 'route' || (k === 'context' && r.mode === 'fastify')) return { bag: 'route' };
        if (k === 'routeConfig') return prop0({ bag: 'route' }, 'config');
        if (/^(headers|header|cookies|signedCookies|query|body|params|session|state)$/.test(k)) return { bag: k };
        if (WHO.test(k)) proof = true;
        return WHO.test(k) ? ABS : secret(k) ? CREDENTIAL : UNK;
      }
      if (o === RES && (k === 'context' || k === 'routeOptions')) return { bag: 'route' };
      if (o === RES) return k === 'locals' ? { bag: 'state' } : UNK;
      if (o === EXEC) return UNK;
      if (typeof o === 'string' || Array.isArray(o)) return k === 'length' ? o.length : /^\d+$/.test(k) ? o[Number(k)] ?? ABS : UNK;
      if (o instanceof Map) return o.has(k) ? o.get(k) : ABS;
      if (o?.bag === 'route') {
        if (k === 'config') return r.config === undefined ? UNK : r.config?.t === 'obj' ? new Map([...r.config.props].map(([a, b]) => [a, lift(b)])) : r.config ? UNK : new Map();
        return k === 'url' || k === 'path' ? pattern() : UNK;
      }
      if ((o?.bag === 'session' || o?.bag === 'state') && WHO.test(k)) proof = true;
      if (o?.bag) return o.bag === 'session' ? (/^(id|cookie|save|destroy|regenerate)$/.test(k) ? UNK : ABS) : secret(k) ? (o.bag === 'state' ? ABS : CREDENTIAL) : /^(body|params|query)$/.test(o.bag) || !WHO.test(k) ? UNK : r.bad && /^(headers|header|cookies)$/.test(o.bag) ? FORGED : ABS;
      if (o?.val) return lift(graph!.get(o.val, k));
      return UNK;
    };
    const METHODS = /^(startsWith|endsWith|includes|indexOf|lastIndexOf|test|match|some|every|find|has|filter|map|toLowerCase|toUpperCase|trim|split|slice|substring|substr|replace|concat|join|at|exec|forEach|toString)$/;
    const onValue = (o: any, p: string, a: any[]): any => {
      if (a.some((x) => x === UNK) && !(Array.isArray(o) && isFn(a[0]))) return UNK;
      if (o instanceof RegExp && p === 'exec' && made(a[0])) return a[0];
      if (o instanceof RegExp) { const hit = typeof a[0] === 'string' ? across(a[0], wordsOf(o), here, (x) => o.test(x)) : a[0] === ABS ? false : null; return hit === null ? UNK : p === 'exec' ? (hit ? YES : ABS) : hit; }
      if (Array.isArray(o)) {
        if (isFn(a[0])) {
          const got = o.map((x, i) => { const v = callFn(a[0], [x, i, o]); return { x, v, t: T(v) }; });
          if (p === 'some') return got.some((g) => g.t) ? true : got.some((g) => g.t === null) ? UNK : false;
          if (p === 'every') return got.some((g) => g.t === false) ? false : got.some((g) => g.t === null) ? UNK : true;
          if (p === 'find') return got.find((g) => g.t)?.x ?? (got.some((g) => g.t === null) ? UNK : ABS);
          return p === 'map' ? got.map((g) => g.v) : p === 'filter' && got.every((g) => g.t !== null) ? got.filter((g) => g.t).map((g) => g.x) : UNK;
        }
        const has = a[0] === ABS ? false : o.includes(a[0]) && !made(a[0]) ? true : o.some((x) => x === UNK || (typeof x === 'string' && typeof a[0] === 'string' && samePath(x, a[0], here) === null)) ? UNK : false;
        if (made(a[0]) && o.length) proof = true;
        if (p === 'includes' || p === 'has') return has;
        if (p === 'indexOf') return has === UNK ? UNK : o.indexOf(a[0]);
        return p === 'concat' ? o.concat(...a) : UNK;
      }
      if (typeof o !== 'string' || a.some((x) => typeof x === 'symbol' || isFn(x))) return UNK;
      if ((p === 'match' || p === 'includes') && a[0] instanceof RegExp) { const hit = across(o, wordsOf(a[0]), here, (x) => a[0].test(x)); return hit === null ? UNK : hit ? YES : ABS; }
      if (/^(startsWith|endsWith|includes)$/.test(p) && typeof a[0] === 'string' && PARAM.test(o)) return across(o, a[0].split('/'), here, (x) => (x as any)[p](...a)) ?? UNK;
      if (a.some((x) => x instanceof RegExp)) return o === '' && /^replace/.test(p) ? '' : UNK;
      try { return (o as any)[p === 'has' ? 'includes' : p](...a) ?? ABS; } catch { return UNK; }
    };
    const here = { taken: r.taken, leaks: r.leaks };
    const carries = (v: any, d = 0): boolean => v instanceof Map && d < 4 && [...v.values()].some((x) => x === ABS || made(x) || carries(x, d + 1));
    const TRANSFORMS = /^(from|toString|trim|split|slice|substring|substr|replace|replaceAll|toLowerCase|toUpperCase|String|atob|btoa|(de|en)codeURI(Component)?|shift|pop|at|concat|join|normalize)$/;
    const LOOKUP = /^(find|lookup|load|select|h?get|fetch)(?!.*(payload|claim|decode|client|From))/i, SILENT = /^is_?jwt$|^(log|audit|track|record|trace|debug|info|warn|error|emit|metric|set|store|save|add|push)|strong|strength|format|^(is|has|includes|exec|test|match|startsWith|endsWith)(?![a-z])/i;
    /** A made-up credential handed to code outside the repository. */
    const handed = (name: string, text: string, vals: any[], cbs: Fn[]): any => {
      const like = vals.includes(FORGED) ? FORGED : TOK;
      if (TRANSFORMS.test(name)) return like;
      if (/captcha/i.test(text)) return UNK;
      if (CHECKS.test(name) && !/decode|origin|e-?mail|\bis_?jwt$/i.test(text)) {
        if (cbs.length) { cbs.forEach((g) => callFn(g, /verif/i.test(name) ? [YES, ABS] : [ABS, ABS, ABS])); return UNK; }
        if (EXTERNAL_THROWS.test(name) && !/^(is|has|can|check)/.test(name)) throw throws();
        return ABS;
      }
      if (/decode|parse|unpack|unseal/i.test(name)) return FORGED;
      if (SILENT.test(name)) return UNK;
      // It may fail, it may not.
      unsure = true; remote = true; hard++;
      const none = LOOKUP.test(name);
      cbs.forEach((g) => callFn(g, none ? [ABS, ABS, ABS] : paramNodes(g.fn.node).map(() => UNK)));
      return none ? ABS : UNK;
    };
    const EXTERNAL_THROWS = /verif|authenticat|authori[sz]|^(ensure|require|assert)/i;

    const call = (n: Node, sc: Scope): any => {
      const f = n.childForFieldName('function')!, nodes = argsOf(n), mod = sc.env.mod;
      const ref = (g: FnRef): Fn => ({ fn: g, sc: { vars: new Map(), up: null, env: (g as any).env ?? graph!.moduleEnv(g.mod), self: sc.self } });
      let o: any = null, p = '';
      if (f.type === 'member_expression') {
        p = f.childForFieldName('property')!.text;
        const obj = f.childForFieldName('object')!;
        if (p === 'then' || p === 'catch' || p === 'finally') {
          const cb = (i: number, v: any) => { const g = nodes[i] ? val(nodes[i], sc) : null; if (g === NEXT) { if (T(v) === false) throw through(); throw new End('stop'); } return isFn(g) ? callFn(g, [v]) : v; };
          let v: any;
          try { v = val(obj, sc); } catch (e) {
            if (!(e instanceof End) || e.k !== 'throw' || (p === 'then' && !nodes[1]) || p === 'finally') throw e;
            return cb(p === 'then' ? 1 : 0, YES);
          }
          return p === 'then' ? cb(0, v) : v;
        }
        if (obj.type === 'super') return superCall(n, p, sc);
        // this.reflector.getAllAndOverride(IS_PUBLIC, [context.getHandler(), context.getClass()])
        if (/reflector/i.test(obj.text) && /^get/.test(p)) { const v = r.meta && nodes[0] ? r.meta(nodes[0], sc.env) : null; return v ? lift(v) : ABS; }
        o = val(obj, sc);
        if (o === EXEC || (o === UNK && /^(getRequest|getContext)$/.test(p))) return p === 'getResponse' ? RES : /^(getRequest|getContext)$/.test(p) ? REQ : EXEC;
        if (o === RES || (o === CTX && /^(throw|assert|redirect|unauthorized|forbidden)$/.test(p))) return respond(p, nodes, sc);
        if (rpc && o === REQ) {
          if (p === 'getPath') return r.full;
          if (/^(emit|destroy)$/.test(p) && (p === 'destroy' || strVal(nodes[0]) === 'error')) throw new End('stop');
          if (/^(write|end|on|once|pipe|sendUnaryData)$/.test(p)) throw through();
        }
        // Metadata.get() gives a list; getMap() all of it.
        if (o?.bag === 'headers' && (rpc || r.mode === 'nest')) {
          if (p === 'get') { const k = val(nodes[0], sc); return typeof k === 'string' ? prop0(o, k.toLowerCase()) : UNK; }
          if (p === 'getMap' || p === 'toJSON') return o;
        }
        if (rpc && p === 'sendStatus') { sent = true; return ABS; }
        if (rpc && /^with(OnReceiveMetadata|Start)$/.test(p)) { const g = val(nodes[0], sc); if (p === 'withStart') onStart = g; else onMeta = g; return UNK; }
        if (o === REQ || o === CTX) {
          if (/^(get|header)$/.test(p)) { const k = strVal(nodes[0]) ?? ''; return secret(k) ? prop0({ bag: 'headers' }, k.toLowerCase()) : UNK; }
          if (p === 'isAuthenticated') { proof = true; return false; }
          if (p === 'isUnauthenticated') { proof = true; return true; }
          if (CHECKS.test(p) || /jwtVerify|jwtDecode/.test(p)) { if (/decode/i.test(p)) return r.bad ? FORGED : ABS; proof = true; throw throws(); }
          return UNK;
        }
        if (o === ABS) { nodes.forEach((a) => val(a, sc)); return ABS; }
        if (made(o)) { nodes.forEach((a) => val(a, sc)); return TRANSFORMS.test(p) || p === 'match' ? o : UNK; }
        if (o === NEXT) { if (p === 'bind') return NEXT; throw through(); }
        if (isFn(o) && /^(bind|call|apply)$/.test(p)) return p === 'bind' ? o : callFn(o, nodes.slice(1).map((a) => val(a, sc)));
        if ((typeof o === 'string' || Array.isArray(o) || o instanceof RegExp) && METHODS.test(p)) return onValue(o, p, nodes.map((a) => val(a, sc)));
        const own = o?.val ? prop0(o, p) : UNK;
        if (isFn(own)) return callFn(own, nodes.map((a) => val(a, sc)));
      } else if (f.type === 'identifier') {
        const g = find(f.text, sc);
        // callback(error) refuses, callback(null, reply) answers.
        if (g === ANSWER) { const t = T(nodes[0] ? val(nodes[0], sc) : ABS); if (t === false) throw through(); if (t === null) pass = Math.max(pass, 1); throw new End('stop'); }
        if (g === LISTEN) {
          const l = nodes[0] ? val(nodes[0], sc) : ABS, on = l instanceof Map ? l.get('onReceiveMetadata') : onMeta;
          if (!isFn(on)) { if (l === UNK && !onMeta) unsure = true; throw through(); }
          callFn(on, [{ bag: 'headers' }, NEXT]);
          throw new End('stop');
        }
        if (g === NEXT && rpc) throw through();
        if (g === NEXT) {
          const a = nodes[0] ? val(nodes[0], sc) : ABS;
          // next('route') goes on to the next route, past this one's handler; next('router') leaves the router and all its routes.
          if (r.mode === 'koa' || T(a) === false || (a === 'route' && !r.own)) throw through();
          // next(e) with an e that may be nothing.
          if (T(a) === null) pass = Math.max(pass, 1);
          throw new End('stop');
        }
        if (g?.settle) return settle(g);
        if (isFn(g)) return callFn(g, nodes.map((a) => val(a, sc)));
        if (f.text === 'Boolean') return T(val(nodes[0], sc)) ?? UNK;
        if (/^(String|decodeURI(Component)?)$/.test(f.text)) return val(nodes[0], sc);
      } else if (f.type === 'call_expression' || f.type === 'parenthesized_expression') {
        const vals = nodes.map((a) => val(a, sc));
        // passport.authenticate('jwt', cb)(req, res, next): another middleware, run from here.
        if (f.type === 'call_expression') if (CHECKS.test(f.childForFieldName('function')!.text)) for (const a of argsOf(f)) { const cb = val(a, sc); if (isFn(cb)) { proof = true; callFn(cb, [ABS, ABS, ABS]); throw new End('stop'); } }
        const g = f.type === 'call_expression' && !vals.includes(NEXT) ? val(f, sc) : null;
        if (isFn(g)) return callFn(g, vals);
        return vals.includes(NEXT) ? handOn(f, vals, sc) : UNK;
      }
      const vals = nodes.map((a) => val(a, sc));
      const local = calleeOf(n, mod) ?? (() => { const v = graph!.peek(f, sc.env); return v.t === 'fn' ? { ...v.ref, env: v.env } : null; })();
      if (local) return callFn(ref(local), vals);
      const name = p || f.text;
      if (/^Object\.assign$/.test(f.text) && vals[1] instanceof Map) { for (const [k, v] of vals[1]) write(vals[0], k, v); return vals[0]; }
      const cbs = vals.filter(isFn), gone = vals.includes(ABS) || vals[0] === '', // (req.headers.authorization || '').slice(7): the missing credential, as text
        given = gone || vals.some((v) => v === REQ || v === CTX || v === EXEC);
      if (vals.includes(NEXT)) return handOn(f, vals, sc);
      if (vals[0] === '' && /^(from|atob|trim|String)$/.test(name)) return '';
      if (vals.some(made)) return handed(name, f.text, vals, cbs);
      if (/decode/i.test(name)) return gone ? ABS : UNK;
      const check = CHECKS.test(name) && !/origin|captcha|e-?mail/i.test(f.text);
      if ((check && (given || cbs.length)) || (gone && !CARRIES.test(name))) {
        if (cbs.length) { cbs.forEach((g) => callFn(g, /verif/i.test(name) ? [YES, ABS] : [ABS, ABS, ABS])); return UNK; }
        if (EXTERNAL_THROWS.test(name) && !/^(is|has|can|check)/.test(name)) throw throws();
        return ABS;
      }
      if (given && !gone && (secret(name) || /user|session|auth|account/i.test(name))) return r.bad && !/user|session|account/i.test(name) ? TOK : ABS;
      cbs.forEach((g) => { const go = () => callFn(g, paramNodes(g.fn.node).map(() => UNK)); if (/^(on|once|addListener)$/.test(p)) fork(go, () => ABS); else go(); });
      // A request that carries the credential to whoever checks it: it may fail.
      if (vals.some((v) => carries(v)) && !/^(log|info|warn|error|debug|trace|set|assign)$/.test(name)) { unsure = true; remote = true; hard++; }
      return UNK;
    };
    /** (req, res, next) handed to another middleware. */
    const handOn = (f: Node, vals: any[], sc: Scope): never => {
      const g = val(f, sc);
      if (isFn(g)) { callFn(g, vals); throw new End('stop'); }
      const v = graph!.peek(f, sc.env);
      const j = judge({ val: v, n: f, mod: sc.env.mod }, { ...r, target: undefined }, 3);
      if (j.v === 'yes') { proof = true; throw new End('stop'); }
      if (j.v === 'unsure') unsure = true;
      throw through();
    };
    const respond = (p: string, nodes: Node[], sc: Scope): any => {
      if (p === 'throw') throw throws();
      if (p === 'assert') { const t = T(val(nodes[0], sc)); if (t === false) throw throws(); if (t === null) fork(() => { throw throws(); }, () => ABS); return ABS; }
      const sent0 = nodes.map((a) => (FN_NODE.has(a.type) ? null : val(a, sc)));
      if (/^(status|code|writeHead|sendStatus)$/.test(p)) status = typeof sent0[0] === 'number' ? sent0[0] : null;
      if (/^(json|send|end|sendStatus|redirect|render|unauthorized|forbidden|sendFile|jsonp|badRequest)$/.test(p)) {
        if (r.handler) {
          // The first answer is the answer: is it one a stranger gets anything from?
          if ((status ?? 0) >= 400 || /^(unauthorized|forbidden|badRequest)$/.test(p)) throw new End('stop');
          if (p === 'redirect') { if (/log-?in|sign-?in|auth|sso/i.test(nodes.at(-1)?.text ?? '')) throw new End('stop'); unsure = true; }
          if (status === null) unsure = true;
          throw through();
        }
        // Fastify stops at the reply; Express goes on if the code does.
        if (r.mode === 'fastify') throw new End('stop');
        sent = true;
      }
      return RES;
    };
    const superCall = (n: Node, p: string, sc: Scope): any => {
      const cls = enclosingClass(n), up = cls ? graph!.parentOf({ t: 'class', node: cls, env: graph!.moduleEnv(sc.env.mod) }) : null;
      const m = up?.t === 'class' ? graph!.member(up, p, null) : null;
      if (m?.t === 'fn') return callFn({ fn: m.ref, sc: { vars: new Map(), up: null, env: m.env, self: sc.self } }, argsOf(n).map((a) => val(a, sc)));
      const h = cls ? heritage(cls) : null;
      if (p === 'handleRequest') { proof = true; throw throws(); }
      if (p !== 'canActivate' || !h) return UNK;
      const b = guardBase(cls!, sc.env.mod);
      if (b.v === 'yes') { proof = true; throw throws(); }
      return b.v === 'no' ? true : UNK;
    };
    const compare = (op: string, a: any, b: any): any => {
      const not = op.startsWith('!');
      if (made(a) || made(b)) {
        const x = made(a) ? b : a, own = made(a) ? a : b;
        if (x === ABS || x === null) return not;
        // Compared with something of the server's own: that is a check.
        if (x !== own) proof = true;
        // The same thing sent twice is equal; what a token claims can be anything; a guess is not the secret.
        return own === FORGED || x === FORGED ? UNK : (x === TOK) !== not;
      }
      if (a === ABS || b === ABS) {
        const x = a === ABS ? b : a;
        const same = x === ABS || (x === null && op.length === 2);
        // A missing credential is not equal to whatever it is compared with.
        return same !== not;
      }
      if (a === UNK || b === UNK) return UNK;
      if (typeof a === 'symbol' || typeof b === 'symbol' || typeof a === 'object' || typeof b === 'object') return a === null || b === null ? (a === b) !== not : UNK;
      const eq = typeof a === 'string' && typeof b === 'string' ? samePath(a, b, here) : a === b;
      return eq === null ? UNK : eq !== not;
    };
    const val = (n: Node, sc: Scope): any => {
      if (--steps < 0) { lost = true; return UNK; }
      switch (n.type) {
        case 'parenthesized_expression': case 'as_expression': case 'non_null_expression': case 'satisfies_expression': case 'await_expression': return n.namedChildren[0] ? val(n.namedChildren[0], sc) : UNK;
        case 'string': return strVal(n);
        case 'template_string': { let s = ''; for (const c of n.children) { if (c.type === 'template_substitution') { const v = val(c.namedChildren[0], sc); if (typeof v !== 'string' && typeof v !== 'number') return v === ABS || made(v) ? v : UNK; s += v; } } return n.namedChildren.some((c) => c.type === 'template_substitution') ? n.text.slice(1, -1).replace(/\$\{([^}]*)\}/g, (_a, x) => String(val(n.namedChildren.find((c) => c.text === `\${${x}}`)!.namedChildren[0], sc))) : strVal(n) ?? s; }
        case 'number': return Number(n.text);
        case 'true': return true;
        case 'false': return false;
        case 'null': return null;
        case 'undefined': return ABS;
        case 'regex': return regexOf(n) ?? UNK;
        case 'array': return n.namedChildren.filter((c) => c.type !== 'comment').flatMap((c) => { if (c.type !== 'spread_element') return [val(c, sc)]; const v = val(c.namedChildren[0], sc); return Array.isArray(v) ? v : [UNK]; });
        case 'object': { const o = new Map<string, any>(); for (const p of n.namedChildren) { if (p.type === 'pair') o.set(p.childForFieldName('key')!.text.replace(/['"]/g, ''), val(p.childForFieldName('value')!, sc)); else if (p.type === 'shorthand_property_identifier') o.set(p.text, find(p.text, sc)); else if (p.type === 'method_definition') o.set(p.childForFieldName('name')!.text, { fn: { node: p, mod: sc.env.mod }, sc }); } return o; }
        case 'identifier': return find(n.text, sc);
        case 'this': return sc.self ?? UNK;
        case 'member_expression': {
          if (/^process\.env\b/.test(n.text)) return UNK;
          const o = val(n.childForFieldName('object')!, sc), k = n.childForFieldName('property')!.text;
          return prop0(o, k);
        }
        case 'subscript_expression': {
          const o = val(n.childForFieldName('object')!, sc), i = val(n.childForFieldName('index')!, sc);
          return typeof i === 'string' || typeof i === 'number' ? prop0(o, String(i)) : o === ABS ? ABS : UNK;
        }
        case 'unary_expression': {
          const op = n.childForFieldName('operator')?.text ?? n.children[0].text, v = val(n.childForFieldName('argument') ?? n.namedChildren[0], sc);
          if (op === '!') { const t = T(v); return t === null ? UNK : !t; }
          if (op === '-') return typeof v === 'number' ? -v : UNK;
          return op === 'typeof' ? (v === TOK ? 'string' : v === ABS ? 'undefined' : typeof v === 'string' ? 'string' : UNK) : op === 'void' ? ABS : UNK;
        }
        case 'binary_expression': {
          const op = n.childForFieldName('operator')!.text, l = n.childForFieldName('left')!, right = n.childForFieldName('right')!;
          const a = val(l, sc);
          if (op === '&&' || op === '||') {
            const t = T(a);
            if (t === (op === '||')) return a;
            if (t !== null) return val(right, sc);
            let b: any = UNK;
            fork(() => { b = val(right, sc); return ABS; }, () => ABS);
            return T(b) === (op === '||') ? b : UNK;
          }
          if (op === '??') return a === ABS || a === null ? val(right, sc) : a;
          const b = val(right, sc);
          if (/^[!=]==?$/.test(op)) return compare(op, a, b);
          if (op === 'in') return b?.bag && typeof a === 'string' && secret(a) ? !!r.bad : UNK;
          if (op === '+') return typeof a === 'string' && typeof b === 'string' ? a + b : [a, b].includes(FORGED) ? FORGED : a === TOK || b === TOK || ((a === ABS || b === ABS) && (typeof a === 'string' || typeof b === 'string')) ? TOK : UNK;
          if (/^[<>]=?$/.test(op)) return a === ABS || b === ABS ? false : typeof a === 'number' && typeof b === 'number' ? (op === '<' ? a < b : op === '>' ? a > b : op === '<=' ? a <= b : a >= b) : UNK;
          return UNK;
        }
        case 'ternary_expression': {
          const t = T(val(n.childForFieldName('condition')!, sc)), yes = n.childForFieldName('consequence')!, no = n.childForFieldName('alternative')!;
          return t === null ? fork(() => val(yes, sc), () => val(no, sc)) : val(t ? yes : no, sc);
        }
        case 'assignment_expression': {
          const v = val(n.childForFieldName('right')!, sc), l = n.childForFieldName('left')!;
          if (l.type === 'identifier') { let s: Scope | null = sc; while (s && !s.vars.has(l.text)) s = s.up; const to = s ?? sc; const was = to.vars.get(l.text);
            // let token; if (header.startsWith('Bearer ')) token = header.slice(7): what a caller can get into it is the made-up token.
            to.vars.set(l.text, unsure && to.vars.has(l.text) && was !== v && !(v === TOK && (was === ABS || was === '' || was === null)) ? UNK : v); }
          else if (l.type === 'member_expression') write(val(l.childForFieldName('object')!, sc), l.childForFieldName('property')!.text, v);
          else if (l.type === 'subscript_expression' && strVal(l.childForFieldName('index'))) write(val(l.childForFieldName('object')!, sc), strVal(l.childForFieldName('index'))!, v);
          return v;
        }
        case 'augmented_assignment_expression': {
          const l = n.childForFieldName('left')!, op = n.childForFieldName('operator')?.text ?? '', was = val(l, sc), t = op === '??=' ? (was === UNK ? null : was !== ABS && was !== null) : T(was);
          if (!/^(\|\||&&|\?\?)=$/.test(op)) { val(n.childForFieldName('right')!, sc); return UNK; }
          if (t !== null && t === (op !== '&&=')) return was;
          const v = t === null ? UNK : val(n.childForFieldName('right')!, sc);
          if (l.type === 'member_expression') write(val(l.childForFieldName('object')!, sc), l.childForFieldName('property')!.text, v);
          else if (l.type === 'identifier') { let s: Scope | null = sc; while (s && !s.vars.has(l.text)) s = s.up; (s ?? sc).vars.set(l.text, v); }
          return v;
        }
        case 'new_expression': {
          const ctor = n.childForFieldName('constructor')!.text, a = (n.childForFieldName('arguments')?.namedChildren ?? []).map((x) => val(x, sc));
          if (ctor === 'Set' && Array.isArray(a[0])) return a[0];
          // An interceptor's answer: what it does with the metadata decides, and without a responder the call goes on.
          if (rpc && /ServerInterceptingCall$/.test(ctor)) {
            const start = a[1] instanceof Map ? a[1].get('start') : onStart;
            if (!isFn(start)) { if (a.length > 1 && !(a[1] instanceof Map)) unsure = true; throw through(); }
            callFn(start, [LISTEN]);
            throw new End('stop');
          }
          if (ctor === 'URL') return typeof a[0] === 'string' ? new Map([['pathname', a[0]]]) : UNK;
          if (ctor === 'Promise' && isFn(a[0])) {
            const st: Settled = { yes: 0, no: 0 };
            try { callFn(a[0], [{ settle: 'yes', st }, { settle: 'no', st }]); } catch (e) { if (!(e instanceof End)) throw e; if (e.k === 'throw') st.no = 2; }
            if (st.no === 2 && !st.yes) throw throws();
            if (st.yes !== 2 || st.no) { unsure = true; hard++; if (st.no) thrown++; }
            return UNK;
          }
          return ctor === 'Set' || ctor === 'Map' || ctor === 'RegExp' ? UNK : YES;
        }
        case 'call_expression': return call(n, sc);
        case 'sequence_expression': return n.namedChildren.map((c) => val(c, sc)).at(-1);
      }
      return FN_NODE.has(n.type) ? { fn: { node: n, mod: sc.env.mod }, sc } : UNK;
    };
    const attempt = (n: Node, sc: Scope): void => {
      const h = n.childForFieldName('handler'), was = thrown;
      const caught = () => { if (!h) return; const s = fresh(sc), p = h.childForFieldName('parameter'); if (p) bindS(p, YES, s); run(h.childForFieldName('body')!, s); };
      try { run(n.childForFieldName('body')!, sc); } catch (e) {
        if (!(e instanceof End)) throw e;
        if (e.k !== 'throw' || !h) { if (h && thrown > was) try { fork(caught, () => ABS); } catch (x) { if (!(x instanceof End)) throw x; } throw e; }
        caught();
        return;
      }
      if (thrown > was) fork(caught, () => ABS);
    };
    const run = (n: Node, sc: Scope): void => {
      if (--steps < 0) { lost = true; return; }
      switch (n.type) {
        case 'statement_block':
          for (const c of n.namedChildren) if (c.type === 'function_declaration') sc.vars.set(c.childForFieldName('name')!.text, { fn: { node: c, mod: sc.env.mod }, sc });
          n.namedChildren.forEach((c) => run(c, sc));
          return;
        case 'expression_statement': val(n.namedChildren[0], sc); return;
        case 'lexical_declaration': case 'variable_declaration': for (const d of n.namedChildren) if (d.type === 'variable_declarator') bindS(d.childForFieldName('name')!, d.childForFieldName('value') ? val(d.childForFieldName('value')!, sc) : ABS, sc); return;
        case 'return_statement': throw new End('ret', n.namedChildren[0] ? val(n.namedChildren[0], sc) : ABS);
        case 'throw_statement': throw throws();
        case 'break_statement': case 'continue_statement': throw new End('break');
        case 'else_clause': n.namedChildren.forEach((c) => run(c, sc)); return;
        case 'if_statement': {
          const t = T(val(n.childForFieldName('condition')!, sc)), yes = n.childForFieldName('consequence')!, no = n.childForFieldName('alternative');
          if (t === null) fork(() => run(yes, sc), () => no && run(no, sc));
          else if (t) run(yes, sc);
          else if (no) run(no, sc);
          return;
        }
        case 'try_statement': {
          const fin = n.childForFieldName('finalizer')?.namedChildren[0];
          if (fin) { let end: unknown = null; try { attempt(n, sc); } catch (e) { end = e; } run(fin, sc); if (end) throw end; return; }
          return attempt(n, sc);
        }
        case 'for_in_statement': {
          const list = val(n.childForFieldName('right')!, sc), left = n.childForFieldName('left')!, body = n.childForFieldName('body')!;
          const once = (v: any) => { try { bindS(left, v, sc); run(body, sc); } catch (e) { if (!(e instanceof End) || e.k !== 'break') throw e; } };
          if (Array.isArray(list)) list.forEach(once); else fork(() => once(list === ABS ? ABS : UNK), () => undefined);
          return;
        }
        case 'for_statement': case 'while_statement': case 'do_statement': fork(() => { try { run(n.childForFieldName('body')!, sc); } catch (e) { if (!(e instanceof End) || e.k !== 'break') throw e; } }, () => undefined); return;
        case 'switch_statement': {
          const v = val(n.childForFieldName('value')!, sc), cases = n.childForFieldName('body')!.namedChildren;
          const from = (i: number) => () => { try { for (const c of cases.slice(i)) for (const s of c.namedChildren) if (/statement|declaration/.test(s.type)) run(s, sc); } catch (e) { if (!(e instanceof End) || e.k !== 'break') throw e; } };
          const keys = cases.map((c) => (c.childForFieldName('value') ? val(c.childForFieldName('value')!, sc) : null));
          if (typeof v === 'symbol' || keys.includes(UNK) || (typeof v === 'string' && keys.some((k) => typeof k === 'string' && samePath(v, k, here) === null))) { fork(...cases.map((_c, i) => from(i)), () => undefined); return; }
          const i = keys.indexOf(v), d = cases.findIndex((c) => c.type === 'switch_default');
          if (i >= 0 || d >= 0) from(i >= 0 ? i : d)();
          return;
        }
      }
      if (/_statement$/.test(n.type) && n.type !== 'empty_statement') lost = true;
    };
    const n = paramNodes(f.ref.node).length;
    const given = r.user ? [ABS, ABS, ABS] : r.handler && r.mode === 'nest' ? paramNodes(f.ref.node).map((p) => (/@Req(uest)?\(/.test(p.text) ? REQ : /@Res(ponse)?\(/.test(p.text) ? RES : /@Headers\(\s*['"]authorization/i.test(p.text) ? CREDENTIAL : UNK)) : r.mode === 'nest' ? [EXEC] : r.mode === 'koa' ? [CTX, NEXT] : rpc ? (r.handler || r.target ? [REQ, ANSWER] : [new Map([['path', r.full]]), UNK]) : [REQ, RES, NEXT];
    const top: Fn = { fn: f.ref, sc: { vars: new Map(), up: null, env: f.env, self: f.self ? { val: f.self } : null } };
    try {
      const v = callFn(top, given);
      if (r.handler) {
        if ((status ?? 0) >= 400) return { end: lost ? 'maybe' : 'closed', proof, remote, wrote };
        // Nothing was seen to answer: something else may.
        if (r.mode === 'express' || r.mode === 'hapi' || rpc || status === null) unsure = true;
        through();
      } else
      if (rpc) { unsure = true; through(); } else
      // An async Fastify hook lets the request in by returning; a Nest guard by returning true.
      if (r.mode === 'fastify' && n < 3) through();
      if (r.user) through();
      else if (r.mode === 'nest') { const t = T(v); if (t === null) unsure = true; if (t !== false) through(); }
    } catch (e) {
      if (!(e instanceof End)) return { end: 'maybe', proof, remote, wrote };
      // The walk of an async hook ended early only on one of its branches.
      if (r.mode === 'nest' && !r.handler && e.k === 'stop') through();
    }
    return { end: pass === 2 ? 'open' : pass === 1 ? 'maybe' : lost ? 'maybe' : 'closed', proof, remote, wrote };
  }

  // ---------------- NestJS controllers ----------------

  /** A decorator with what it is made of: @Auth('admin') = applyDecorators(UseGuards(...), SetMetadata(...)) gives both. */
  function flatDeco(v: Val, depth = 0): Deco[] {
    if (v.t !== 'expr' || v.n.type !== 'call_expression' || depth > 5) return [];
    const f = v.n.childForFieldName('function')!, c = graph!.peek(f, v.env);
    const name = c.t === 'pkg' ? c.path.at(-1) ?? c.name : f.text.split('.').pop()!;
    if (name === 'applyDecorators') return argsOf(v.n).flatMap((a) => flatDeco(graph!.peek(a, v.env), depth + 1));
    return [{ name, n: v.n, env: v.env, made: c.t === 'expr' && /createDecorator$/.test(c.n.childForFieldName('function')?.text ?? '') ? c.n : null, outside: c.t === 'pkg' }];
  }
  function decosOf(n: Node, m: Mod): Deco[] { return decoratorsOf(n).flatMap((d) => {
    const x = d.namedChildren[0], env = graph!.moduleEnv(m);
    const all = x ? flatDeco(graph!.peek(x, env)) : [];
    return all.length || !x ? all : [{ name: decoName(d).split('.').pop()!, n: x, env, made: null, outside: false }];
  }); }
  function argVal(d: Deco, i: number): Val | null { const a = d.n.type === 'call_expression' ? argsOf(d.n)[i] : null; return a ? graph!.peek(a, d.env) : null; };
  /** What tells one metadata key from another: its text, or the decorator it was made with. */
  function metaKey(v: Val | null) { return !v ? '' : v.t === 'expr' && v.n.type === 'call_expression' ? `${v.env.mod.file}:${v.n.startIndex}` : `'${graph!.strOf(v)}`; }

  function guardVerdict(x: Mw, r: Req, decos: Deco[]): Verdict {
    const name = label(x).replace(/^new\s+(\w+)[\s\S]*$/, '$1');
    const say = (v: Verdict['v'], why = '', text = x.n.text): Verdict => ({ v, name, text, why, cite: v === 'no' && !why ? null : ctx.cite(x.mod.file, x.n) });
    const cls = x.val.t === 'class' ? x.val : x.val.t === 'obj' ? x.val.cls ?? null : null;
    const me = cls ? graph!.construct(cls, []) : null;
    const can = cls ? graph!.member(cls, 'canActivate', me) : null;
    if (can?.t === 'fn') return judgeFn({ ...x, val: can }, can, r, name, say);
    const base = cls ? guardBase(cls.node, cls.env.mod) : judge(x, r);
    const open = decos.find((d) => PUBLIC.test(d.name));
    if (base.v === 'yes' && open) return open.outside ? say('no', `${name} lets this route through without a check (@${open.name})`) : say('unsure', `whether ${name} honours @${open.name} could not be read`);
    return { ...base, name, cite: base.v === 'no' && !base.why ? null : ctx.cite(x.mod.file, x.n) };
  }
  /** The guard a class extends: AuthGuard('jwt'), or another guard of the service. */
  function guardBase(cls: Node, m: Mod, depth = 0): Verdict {
    const h = heritage(cls), name = cls.childForFieldName('name')?.text ?? 'guard';
    const none = (v: Verdict['v'], why = ''): Verdict => ({ v, name, text: '', why, cite: null });
    if (!h || depth > 5) return GUARD_NAME.test(name) && !NOT_GUARD.test(name) ? none('unsure', `what ${name} checks could not be read`) : none('no');
    const up = graph!.peek(h, graph!.moduleEnv(m));
    const of = up.t === 'class' ? graph!.member(up, 'canActivate', null) : null;
    const nest: Req = { full: '/{?}', rel: '/{?}', method: 'ANY', mode: 'nest' };
    const b = up.t === 'class' ? (of?.t === 'fn' ? judgeFn({ val: of, n: h, mod: m }, of, nest, name, (v, why = '', text = '') => ({ v, name, text, why, cite: null })) : guardBase(up.node, up.env.mod, depth + 1)) : judge({ val: up, n: h, mod: m }, nest);
    if (b.v !== 'yes') return b;
    // handleRequest decides what happens to a caller Passport did not recognise.
    const hr = graph!.member({ t: 'class', node: cls, env: graph!.moduleEnv(m) }, 'handleRequest', null);
    if (hr?.t !== 'fn') return b;
    const end = anonymous(hr, { ...nest, user: true }).end;
    return end === 'closed' ? b : end === 'open' ? none('no', `${name} lets callers without credentials through (handleRequest)`) : none('unsure', `whether ${name} refuses callers without credentials (handleRequest) could not be read`);
  }

  function nestRoutes(): NestRoute[] {
    const NEST: Record<string, string> = { Get: 'GET', Post: 'POST', Put: 'PUT', Patch: 'PATCH', Delete: 'DELETE', All: 'ANY', Sse: 'GET', Head: 'HEAD', Options: 'OPTIONS' };
    const g = graph!, out: NestRoute[] = [];
    const list = (v: Val | null): Val[] => (!v ? [] : v.t === 'arr' ? v.items : [v]);
    /** VersioningType.URI, RequestMethod.GET, VERSION_NEUTRAL: the last name. */
    const word = (v: Val | null) => (v?.t === 'pkg' ? v.path.at(-1) ?? '' : v?.t === 'expr' ? /(\w+)$/.exec(v.n.text)?.[1] ?? '' : '');
    const ver = (v: Val) => (word(v) === 'VERSION_NEUTRAL' ? '' : g.strOf(v));
    const under = new Map<string, string>();
    const idOf = (c: ClassVal) => `${c.env.mod.file}:${c.node.startIndex}`;
    type Guard = { mw: Mw; /** Why it may not be there. */ why: string | null; /** Not there: said, but no check. */ out?: boolean };
    interface App { prefix: string; exempt: Val[]; version: string | null; byDefault: string[]; guards: Guard[]; events: Use[]; base: Cond[]; dir: string; /** Modules it is made of, with the condition each is imported under. */ mods: Map<string, string | null>; controllers: Set<string>; /** Every import could be followed. */ whole: boolean }
    const seenGuards = new Set<number>();
    const guardIn = (o: Node, m: Mod): Mw | null => { const x = prop(o, 'useClass') ?? prop(o, 'useExisting') ?? prop(o, 'useValue') ?? prop(o, 'useFactory'); return x ? { val: g.peek(x, g.moduleEnv(m)), n: x, mod: m } : null; };
    const setup = (a: App, p: string, n: Node, env: Env, why: string | null) => {
      const x = argsOf(n);
      if (p === 'setGlobalPrefix' && x[0]) { a.prefix = g.str(x[0], env); a.exempt.push(...list(x[1] ? g.get(g.peek(x[1], env), 'exclude') : null)); }
      if (p === 'enableVersioning') {
        const o = x[0] ? g.peek(x[0], env) : null, type = g.get(o, 'type'), pre = g.get(o, 'prefix');
        if (!type || word(type) === 'URI') a.version = pre ? (pre.t === 'expr' && pre.n.type === 'false' ? '' : g.strOf(pre)) : 'v';
        a.byDefault = list(g.get(o, 'defaultVersion')).map(ver);
      }
      if (p === 'useGlobalGuards') for (const y of x) a.guards.push({ mw: { val: g.peek(y, env), n: y, mod: env.mod }, why });
    };
    /** Goes through a module and what it imports, the way Nest does when it starts the application. */
    const compose = (a: App, root: Val | null) => {
      const lists = (o: Val | null, cond: string | null) => { visit(g.get(o, 'imports'), cond); provide(g.get(o, 'providers'), cond); for (const c of flatten(g.get(o, 'controllers'))) if (c.t === 'class') a.controllers.add(idOf(c)); };
      const flatten = (v: Val | null): Val[] => (!v ? [] : v.t === 'arr' || v.t === 'either' ? v.items.flatMap(flatten) : [v]);
      const provide = (v: Val | null, cond: string | null): void => {
        if (v?.t === 'arr') return v.items.forEach((x) => provide(x, cond));
        if (v?.t === 'either') return v.items.forEach((x) => provide(x, v.cond));
        if (v?.t !== 'obj' || !v.n || word(g.get(v, 'provide')) !== 'APP_GUARD') return;
        const m = [...mods.values()].find((x) => x.root.id === rootOf(v.n!).id), mw = m ? guardIn(v.n, m) : null;
        if (mw) { seenGuards.add(v.n.id); a.guards.push({ mw, why: cond && `is only added when ${cond}` }); }
      };
      const visit = (v: Val | null, cond: string | null): void => {
        if (!v || v.t === 'none') return;
        if (v.t === 'arr') return v.items.forEach((x) => visit(x, cond));
        if (v.t === 'either') return v.items.forEach((x) => visit(x, v.cond));
        if (v.t === 'obj' && !v.cls) { visit(g.get(v, 'module'), cond); return lists(v, cond); }
        if (v.t === 'class') {
          const id = idOf(v);
          if (a.mods.has(id) && (a.mods.get(id) === null || cond)) return;
          a.mods.set(id, cond);
          for (const d of decosOf(v.node, v.env.mod)) if (d.name === 'Module') lists(argVal(d, 0), cond);
          return;
        }
        if (v.t === 'pkg' && outside(v.name)) return;
        if (v.t === 'expr' && v.n.type === 'call_expression') {
          const f = v.n.childForFieldName('function')!, of = argsOf(v.n)[0];
          if (f.text === 'forwardRef' && of?.type === 'arrow_function') return visit(g.peek(of.childForFieldName('body')!, v.env), cond);
          if (rootPkg(f, v.env)) return;
        } else if (v.t === 'expr' && rootPkg(v.n, v.env)) return;
        a.whole = false;
      };
      // An import that leads nowhere: the one class of that name.
      const named = root?.t === 'expr' && root.n.type === 'identifier' ? [...mods.values()].flatMap((m) => ['class_declaration', 'class'].flatMap((t) => descend(m.root, t)).filter((c) => c.childForFieldName('name')?.text === root.n.text).map((node): Val => ({ t: 'class', node, env: g.moduleEnv(m) }))) : [];
      visit(named.length === 1 ? named[0] : root, null);
      if (!root) a.whole = false;
    };
    const apps = g.hosts.filter((h) => h.nest).map((h): App => {
      const a: App = { prefix: '', exempt: [], version: null, byDefault: [], guards: [], events: h.events, base: h.nest!.base, dir: path.dirname(h.nest!.mod.file), mods: new Map(), controllers: new Set(), whole: true };
      for (const c of h.nest!.calls) { const cond = c.maybe.filter((x) => !a.base.includes(x)).map((x) => x.text).join(' and '); setup(a, c.p, c.n, c.env, cond ? `is only added when ${cond}` : null); }
      compose(a, h.nest!.root);
      return a;
    });
    const lone: App = { prefix: '', exempt: [], version: null, byDefault: [], guards: [], events: [], base: [], dir: '', mods: new Map(), controllers: new Set(), whole: false };
    const consumers: { mw: Mw; on: Val[]; not: Val[]; cond: string | null; in: string | null }[] = [];
    for (const m of mods.values()) {
      const env = g.moduleEnv(m);
      for (const c of calls(m.root)) {
        const f = c.childForFieldName('function'), p = f?.type === 'member_expression' ? f.childForFieldName('property')!.text : '', a = argsOf(c);
        // Made on something that could not be traced to an application: it may be any of them, or never happen.
        if (/^(setGlobalPrefix|enableVersioning|useGlobalGuards)$/.test(p) && !g.visited.has(`${m.file}:${c.startIndex}`)) for (const x of apps.length ? apps : [lone]) if (p === 'useGlobalGuards' || (p === 'setGlobalPrefix' ? !x.prefix : x.version == null)) setup(x, p, c, env, 'is added by code that could not be followed to where the application starts');
        // consumer.apply(AuthMiddleware).exclude('health').forRoutes('*')
        if (p === 'forRoutes') {
          let o: Node | null = f!.childForFieldName('object'); const not: Val[] = [];
          const cls = enclosingClass(c);
          for (; o?.type === 'call_expression'; o = o.childForFieldName('function')!.childForFieldName('object')) {
            const k = o.childForFieldName('function')!.childForFieldName('property')?.text;
            if (k === 'exclude') not.push(...argsOf(o).flatMap((x) => list(g.peek(x, env))));
            if (k === 'apply') for (const x of argsOf(o)) consumers.push({ mw: { val: g.peek(x, env), n: x, mod: m }, on: a.flatMap((y) => list(g.peek(y, env))), not, cond: condAbove(c), in: cls && `${m.file}:${cls.startIndex}` });
          }
        }
        if (/^RouterModule\.(register|forRoutes)$/.test(f?.text ?? '') && a[0]) {
          const walk = (v: Val, base: string): void => { for (const x of list(v)) { const at = joinPath(base, g.get(x, 'path') ? g.strOf(g.get(x, 'path')!) : ''), mod = g.get(x, 'module') ?? (x.t === 'class' ? x : null); if (mod?.t === 'class') for (const d of decosOf(mod.node, mod.env.mod)) if (d.name === 'Module') for (const k of list(g.get(argVal(d, 0), 'controllers'))) if (k.t === 'class') under.set(idOf(k), at); const kids = g.get(x, 'children'); if (kids) walk(kids, at); } };
          walk(g.peek(a[0], env), '');
        }
      }
      // An APP_GUARD in a module no application was seen to import.
      for (const o of descend(m.root, 'object')) if (/(^|\.)APP_GUARD$/.test(prop(o, 'provide')?.text ?? '') && !seenGuards.has(o.id)) {
        const mw = guardIn(o, m);
        if (mw) for (const x of apps.length ? apps : [lone]) x.guards.push(x.whole ? { mw, why: 'is provided as APP_GUARD by a module the application does not import', out: true } : { mw, why: 'is provided as APP_GUARD, and whether the application imports the module it is in could not be followed' });
      }
    }
    /** The applications that serve a controller. One that no module names is taken to belong to the nearest. */
    const homes = (id: string, file: string): App[] => {
      const named = apps.filter((a) => a.controllers.has(id));
      if (named.length || apps.length < 2) return named.length ? named : apps.length ? apps : [lone];
      const near = apps.filter((a) => file.startsWith(a.dir + path.sep));
      if (near.length === 1) return near;
      return [{ ...lone, guards: apps.flatMap((a) => a.guards.map((x) => ({ ...x, why: x.why ?? 'belongs to one of several applications, and which of them serves this controller could not be followed' }))) }];
    };
    for (const m0 of mods.values()) for (const cls of [...descend(m0.root, 'class_declaration'), ...descend(m0.root, 'abstract_class_declaration'), ...descend(m0.root, 'class')]) {
      const direct = decosOf(cls, m0), ctl = direct.find((d) => d.name === 'Controller');
      if (!ctl) continue;
      // Nest finds the routes of the classes it extends too; the nearest method of a name wins, and so does the nearest decorator.
      const line: ClassVal[] = [{ t: 'class', node: cls, env: g.moduleEnv(m0) }];
      for (let up = g.parentOf(line[0]); up?.t === 'class' && line.length < 6; up = g.parentOf(up)) line.push(up);
      const own = [...direct];
      for (const c of line.slice(1)) { const names = new Set(own.map((d) => d.name)); own.push(...decosOf(c.node, c.env.mod).filter((d) => !names.has(d.name))); }
      const methods = new Map<string, { md: Node; m: Mod }>();
      for (const c of line) for (const x of c.node.childForFieldName('body')!.namedChildren) if (x.type === 'method_definition' && !methods.has(x.childForFieldName('name')!.text)) methods.set(x.childForFieldName('name')!.text, { md: x, m: c.env.mod });
      const arg = argVal(ctl, 0), isObj = arg?.t === 'obj';
      const bases = isObj ? list(g.get(arg, 'path')).map(g.strOf) : list(arg).map(g.strOf);
      const versions = isObj ? list(g.get(arg, 'version')).map(ver) : [];
      const id = `${m0.file}:${cls.startIndex}`;
      for (const { md, m } of methods.values()) for (const app of homes(id, m0.file)) {
        const { version } = app, global = app.prefix;
        const mine = decosOf(md, m);
        // @GrpcMethod('Quotes', 'GetQuote'), or ts-proto's @QuotesControllerMethods() on the class. HTTP middleware does not
        // see these calls, and neither do global guards when the HTTP app only connects a microservice.
        const mark = mine.find((x) => /^Grpc(Method|StreamMethod|StreamCall)$/.test(x.name)), whole = mark ? null : own.map((x) => /^(\w+)ControllerMethods$/.exec(x.name)?.[1]).find(Boolean);
        if (mark || whole) {
          const mName = md.childForFieldName('name')!.text, text = (v: Val | null) => (v ? g.strOf(v) : ''), first = mark ? text(argVal(mark, 0)) : '';
          const sName = whole ?? (first || cls.childForFieldName('name')?.text || '');
          const def = servedBy(ctx, sName, [...methods.keys()], m.file), said = mark && text(argVal(mark, 1)), asked = said || mName[0].toUpperCase() + mName.slice(1), n = rpcName(def, asked) ?? (mark ? asked : null);
          if (n && !/[{}]/.test(sName + n)) {
            const full = `/${def.full}/${n}`, decos = [...mine, ...own], text0 = [...mods.values()].map((x) => x.root.text).join('\n');
            const metas = (key0: Node, env: Env): Val | null => { const key = metaKey(g.peek(key0, env)); for (const x of decos) { if (x.name === 'SetMetadata' && metaKey(argVal(x, 0)) === key) return argVal(x, 1); if (x.made && metaKey({ t: 'expr', n: x.made, env: g.moduleEnv(x.env.mod) }).split(':').pop() === key.split(':').pop()) return argVal(x, 0) ?? { t: 'str', s: 'set' }; } return null; };
            const req: Req = { full, rel: full, method: 'POST', mode: 'nest', meta: metas, given: new Map() }, found: Verdict[] = [];
            const hybrid = /\.connectMicroservice\b/.test(text0) && !/inheritAppConfig\s*:\s*true/.test(text0);
            for (const x of app.guards) { const v = guardVerdict(x.mw, req, decos); found.push(hybrid ? { ...v, v: 'no', why: v.v === 'no' ? '' : `${v.name} is a global guard of the HTTP application, and connectMicroservice() is called without inheritAppConfig, so it does not run for gRPC` } : x.why && v.v !== 'no' ? { ...v, v: x.out ? 'no' : 'unsure', why: `${v.name} ${x.why}` } : v); }
            for (const x of [...own, ...mine].filter((k) => k.name === 'UseGuards')) for (const a of argsOf(x.n)) found.push(guardVerdict({ val: g.peek(a, x.env), n: a, mod: x.env.mod }, req, []));
            out.push({ m, md, at: mark ? decoratorsOf(md).find((x) => decoName(x) === mark.name) ?? md : md, method: 'POST', full, verdicts: found, req, symbol: `${cls.childForFieldName('name')?.text ?? 'controller'}.${mName}`, pipes: decos.some((x) => x.name === 'UsePipes' && /ValidationPipe/.test(x.n.text)), rpc: { fields: rpcFields(def, n) } });
          }
        }
        for (const d of mine.filter((x) => NEST[x.name] && x.outside)) {
          const method = NEST[d.name], vs = mine.find((x) => x.name === 'Version');
          const picked = vs ? list(argVal(vs, 0)).map(ver) : versions.length ? versions : app.byDefault;
          const decos = [...mine, ...own];
          const metas = (keep: Deco[]) => (n: Node, env: Env): Val | null => {
            const key = metaKey(g.peek(n, env));
            for (const x of keep) {
              if (x.name === 'SetMetadata' && metaKey(argVal(x, 0)) === key) return argVal(x, 1);
              if (x.made && metaKey({ t: 'expr', n: x.made, env: g.moduleEnv(x.env.mod) }).split(':').pop() === key.split(':').pop()) return argVal(x, 0) ?? { t: 'str', s: 'set' };
            }
            return null;
          };
          for (const base of bases.length ? bases : ['']) for (const sub of list(argVal(d, 0)).length ? list(argVal(d, 0)).map(g.strOf) : ['']) for (const v of version != null && picked.length ? picked : ['']) for (const tail of spelled(joinPath(joinPath(under.get(id) ?? '', base), sub))) {
            const local = joinPath('', tail);
            const free = app.exempt.some((x) => { const p = x.t === 'obj' ? g.get(x, 'path') : x; return !!p && covers({ base: '', use: { seq: 0, pats: null, mws: [], maybe: [], exact: true } }, g.strOf(p), local, method) === true; });
            const full = joinPath(joinPath(free ? '' : global, version != null && v ? `/${version}${v}` : ''), local);
            const req: Req = { full, rel: full, method, mode: 'nest', meta: metas(decos), given: new Map() };
            const found: Verdict[] = [];
            // Middleware runs before guards, global guards before the controller's own.
            for (const u of app.events) {
              const p = (u.pats ?? ['']).map((x) => ({ x, cov: covers({ base: '', use: u }, x, full, method) })).sort((a, b) => Number(b.cov === true) - Number(a.cov === true)).find((y) => y.cov !== false);
              const cond = u.maybe.filter((x) => !app.base.includes(x)).map((x) => x.text).join(' and ');
              for (const mw of p ? u.mws : []) { const go = () => judge(mw, { ...req, meta: undefined, rel: strip(full, plain(p!.x)), mode: 'express' }), j = cond || p!.cov === null ? perhaps(req, go) : go(); found.push(j.v === 'yes' && (p!.cov === null || cond) ? { ...j, v: 'unsure', why: cond ? `${j.name} is only added when ${cond}` : `whether ${j.name} applies to this path could not be read` } : j); }
            }
            for (const c of consumers) {
              const hits = (xs: Val[], sub: boolean) => {
                let unsure = false;
                for (const x of xs) {
                  if (x.t === 'class') { if (`${x.env.mod.file}:${x.node.startIndex}` === id) return true; continue; }
                  const p = x.t === 'obj' ? g.get(x, 'path') : x, k = x.t === 'obj' ? g.get(x, 'method') : null;
                  const only = k ? word(k) || '?' : 'ALL';
                  const at = p ? g.strOf(p) : '{?}';
                  const mk = (exact: boolean) => covers({ base: '', use: { seq: 0, pats: null, mws: [], maybe: [], exact } }, at.replace(/^\*$/, '/*'), local, method);
                  const on = at.includes('{?}') || only === '?' ? null : only !== 'ALL' && only !== method ? false : mk(true) === false && sub && mk(false) ? null : mk(true);
                  if (on) return true;
                  if (on === null) unsure = true;
                }
                return unsure ? null : false;
              };
              const on = hits(c.on, true), off = hits(c.not, false);
              if (on === false || off === true) continue;
              const within = c.in && app.mods.has(c.in) ? app.mods.get(c.in)! : c.in && app.whole ? false : 'its module is loaded, which could not be followed';
              if (within === false) continue;
              const cond = [c.cond, within].filter(Boolean).join(' and ');
              const k = c.mw.val.t === 'class' ? c.mw.val : null, use = k ? g.member(k, 'use', g.construct(k, [])) : null;
              const go = () => judge(use ? { ...c.mw, val: use } : c.mw, { ...req, meta: undefined, mode: 'express' });
              const j = cond || on === null || off === null ? perhaps(req, go) : go();
              found.push(j.v === 'yes' && (on === null || off === null) ? { ...j, v: 'unsure', why: `whether ${j.name} applies to this path could not be read` } : j.v !== 'no' && cond ? { ...j, v: 'unsure', why: `${j.name} is only added when ${cond}` } : j);
            }
            for (const x of app.guards) { const go = () => guardVerdict(x.mw, req, decos), v = x.why ? perhaps(req, go) : go(); if (!x.out || v.v !== 'no') found.push(x.why && v.v !== 'no' ? { ...v, v: x.out ? 'no' : 'unsure', why: `${v.name} ${x.why}` } : v); }
            for (const x of [...own, ...mine].filter((k) => k.name === 'UseGuards')) for (const a of argsOf(x.n)) found.push(guardVerdict({ val: g.peek(a, x.env), n: a, mod: x.env.mod }, req, []));
            out.push({ m, md, at: decoratorsOf(md).find((x) => decoName(x) === d.name) ?? md, method, full, verdicts: found, req, symbol: `${cls.childForFieldName('name')?.text ?? 'controller'}.${md.childForFieldName('name')!.text}`, pipes: decos.some((x) => x.name === 'UsePipes' && /ValidationPipe/.test(x.n.text)) });
          }
        }
      }
    }
    // Two applications serving one path, only one of them behind the check.
    for (const x of out) if (x.verdicts.some((v) => v.v === 'yes') && out.some((y) => y.full === x.full && y.method === x.method && !y.verdicts.some((v) => v.v === 'yes' || v.v === 'unsure'))) x.verdicts = x.verdicts.map((v) => (v.v === 'yes' ? { ...v, v: 'unsure', why: `this path is served more than once, and ${v.name} does not run before all of them` } : v));
    return out;
  }
  /** Request fields a Nest handler declares: @Body() dto: CreateOrder, @Query('page'), @Param('id'). */
  function nestFields(md: Node, m: Mod, fields: Map<string, any>): boolean {
    let checked = false;
    paramNodes(md).forEach((p) => {
      for (const d of descend(p, 'decorator')) {
        const loc = ({ Body: 'body', Query: 'query', Param: 'path' } as Record<string, string>)[decoName(d)];
        if (!loc) continue;
        const one = d.namedChildren[0]?.type === 'call_expression' ? strVal(argsOf(d.namedChildren[0])[0]) : null;
        if (one) { fields.set(`${loc}.${one}`, { name: one, location: loc, ...(loc === 'path' ? { required: true } : {}) }); continue; }
        const type = /(\w+)/.exec(p.childForFieldName('type')?.text ?? '')?.[1];
        const t = type ? classNamed(type, m) : null;
        for (const f of t?.node.childForFieldName('body')?.namedChildren ?? []) if (FIELD.test(f.type)) { fields.set(`${loc}.${fieldName(f)}`, { name: fieldName(f), location: loc }); if (decoratorsOf(f).length) checked = true; }
      }
    });
    return checked;
  }
  function classNamed(name: string, m: Mod): { node: Node; mod: Mod } | null {
    const v = graph?.peek({ type: 'identifier', text: name } as Node, graph.moduleEnv(m));
    return v?.t === 'class' ? { node: v.node, mod: v.env.mod } : null;
  }
  /** this.orders.create(...) where the constructor takes `private orders: OrdersService`. */
  function injected(fn: Node, m: Mod): FnRef | null {
    const o = fn.childForFieldName('object')!, cls = enclosingClass(fn);
    if (!graph || !cls || o.type !== 'member_expression' || o.childForFieldName('object')!.type !== 'this') return null;
    const field = o.childForFieldName('property')!.text, body = cls.childForFieldName('body')!.namedChildren;
    const ctor = body.find((x) => x.type === 'method_definition' && x.childForFieldName('name')!.text === 'constructor');
    const p = (ctor ? paramNodes(ctor).find((_x, i) => paramNames(ctor)[i] === field) : null) ?? body.find((x) => FIELD.test(x.type) && fieldName(x) === field);
    const t = /:\s*(\w+)/.exec(p?.childForFieldName('type')?.text ?? '')?.[1], c = t ? classNamed(t, m) : null;
    const f = c ? graph.member({ t: 'class', node: c.node, env: graph.moduleEnv(c.mod) }, fn.childForFieldName('property')!.text, null) : null;
    return f?.t === 'fn' ? f.ref : null;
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
    if (!n || depth > 12) return '{?}';
    const at: Held = { n, m, given };
    const of = (h: Held | null, name: string): string => {
      if (h?.key != null) return h.n.text === 'process.env' ? `\${env:${h.key}}` : `{${h.key}}`;
      if (!h || OPAQUE.test(h.n.type)) return `{${name}}`;
      const v = inside(h.given, () => evalJs(h.n, h.m, mods, depth + 1));
      return v === '{?}' ? `{${name}}` : v;
    };
    if (/^(identifier|shorthand_property_identifier|member_expression|call_expression)$/.test(n.type)) {
      const s = values.setting(at);
      if (s?.key) {
        const d = s.def ? evalJs(s.def, m, mods, depth + 1) : '';
        return `\${${s.env ? 'env' : 'cfg'}:${s.key}${d && !/[{}]/.test(d) ? `:${d}` : ''}}`;
      }
    }
    switch (n.type) {
      case 'string':
        return strVal(n) ?? '';
      case 'number':
        return n.text;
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
          const env = /^\$\{((?:env|cfg):[^}:]+)\}$/.exec(lv);
          return env ? (/\}/.test(rv) && env[1].startsWith('cfg') ? lv : `\${${env[1]}:${rv}}`) : lv.startsWith('{') ? rv : lv;
        }
        return `{${n.text.slice(0, 20)}}`;
      }
      case 'member_expression': {
        const t = n.text;
        const env = /^process\.env\.(\w+)$/.exec(t);
        if (env) return `\${env:${env[1]}}`;
        const p = n.childForFieldName('property')!.text;
        return of(values.member(at, depth), p);
      }
      case 'subscript_expression': {
        const env = /^process\.env\[['"](\w+)['"]\]$/.exec(n.text);
        return env ? `\${env:${env[1]}}` : `{${n.text.slice(0, 20)}}`;
      }
      case 'identifier':
      case 'shorthand_property_identifier':
        return of(values.lookup(at, depth), n.text);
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
        // A local helper with one plain result: getServiceURL('orders').
        const v = of(values.returned(at, depth), '');
        return v && !/^\{[^}]*\}$/.test(v) ? v : `{${fn.split('.').pop()}}`;
      }
      default:
        return `{${n.text.replace(/\W/g, '').slice(0, 20) || '?'}}`;
    }
  }
}

/** Values with no text of their own. */
const OPAQUE = /^(object|array|function|function_expression|arrow_function|function_declaration|class|class_declaration|new_expression|regex)$/;
export const CLASS = /^(class|class_declaration|abstract_class_declaration)$/;
export const FIELD = /^(public_)?field_definition$/;
export const fieldName = (f: Node) => (f.childForFieldName('name') ?? f.childForFieldName('property'))?.text;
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

/** Values a middleware sees that are not plain data. `ABS`: a credential that was not sent. `UNK`: not known. */
const UNK = Symbol('unknown'), ABS = Symbol('absent'), YES = Symbol('something'), REQ = Symbol('req'), RES = Symbol('res'), NEXT = Symbol('next'), CTX = Symbol('ctx'), /** gRPC: the callback of a unary call, and what takes an interceptor's listener. */ ANSWER = Symbol('answer'), LISTEN = Symbol('listen'), EXEC = Symbol('execution context');
/** A made-up credential, and what is read out of one without checking it: whatever its sender likes. */
const TOK = Symbol('made-up credential'), FORGED = Symbol('forged claims');
/** Decorators that open a route: @Public(), @SkipAuth(). */
const PARAM = /\{\w+\}/, PARAMS = /\{\w+\}/g;
/** Words a regular expression spells out. */
const wordsOf = (re: RegExp) => re.source.replace(/\\[a-zA-Z]/g, ' ').match(/[A-Za-z0-9][\w-]*/g) ?? [];
const PUBLIC = /^((is_?)?public(route|api)?|unprotected|(skip|no|without|bypass|disable)_?(jwt_?)?auth\w*|allow_?(anonymous|unauthori[sz]ed\w*)|anonymous)$/i;
/** The name of a rest parameter. */
const restOf = (p: Node): string | null => { const r = p.type === 'rest_pattern' ? p : p.childForFieldName('pattern'); return r?.type === 'rest_pattern' ? r.namedChildren[0]?.text ?? null : null; };
const regexOf = (n: { text: string }): RegExp | null => { const x = /^\/(.*)\/(\w*)$/s.exec(n.text); try { return x ? new RegExp(x[1], x[2].replace('g', '')) : null; } catch { return null; } };
export const enclosingClass = (n: Node): Node | null => { for (let p = n.parent; p; p = p.parent) if (CLASS.test(p.type)) return p; return null; };
const rootOf = (n: Node): Node => { let r = n; while (r.parent) r = r.parent; return r; };
/** The condition a statement runs under, inside its own function: an if around it, or one before it that returns. */
function condAbove(n: Node): string | null {
  const returns = (x: Node): boolean => x.type === 'return_statement' || (!FN_NODE.has(x.type) && x.namedChildren.some(returns));
  for (let c = n, p = n.parent; p && !FN_NODE.has(c.type) && !CLASS.test(c.type); c = p, p = p.parent) {
    const cond = p.type === 'if_statement' || p.type === 'ternary_expression' ? p.childForFieldName('condition')! : p.type === 'binary_expression' && /^(&&|\|\||\?\?)$/.test(p.childForFieldName('operator')?.text ?? '') ? p.childForFieldName('left')! : p.type === 'switch_case' ? p.childForFieldName('value')! : null;
    if (cond && cond.id !== c.id) return cond.text.replace(/\s+/g, ' ').replace(/^\((.*)\)$/, '$1').slice(0, 80);
    if (p.type === 'statement_block') for (const s of p.namedChildren) { if (s.id === c.id) break; if (returns(s)) return `the code before it does not return (line ${s.startPosition.row + 1})`; }
  }
  return null;
}
/** What a class extends. */
function heritage(cls: Node): Node | null {
  const h = cls.namedChildren.find((c) => c.type === 'class_heritage');
  const x = h?.namedChildren.find((c) => c.type === 'extends_clause') ?? h;
  return x && x.namedChildren[0]?.type !== 'implements_clause' ? x.namedChildren[0] ?? null : null;
}
/** A route path without what Express, Fastify and hapi let a parameter carry: ':id(\\d+)' -> ':id', '{path*}' -> '*'. */
function plain(p: string): string {
  if (p.startsWith('re:')) {
    // A regular expression: the part before its first special character, then anything.
    const src = p.replace(/^re:\/\^?/, '').replace(/\/\w*$/, '').replace(/\\\//g, '/').replace(/\\([-.])/g, '$1');
    const whole = /^([\w\-./]*)(?:\$)?$/.exec(src)?.[1];
    return whole != null && src.endsWith('$') ? whole : `${/^[\w\-./]*/.exec(src)![0].replace(/[^/]*$/, '')}*`;
  }
  return p.replace(/(:\w+)\((?:[^()]|\([^()]*\))*\)/g, '$1').replace(/:\w+\*/g, '*').replace(/(:\w+)\+/g, '$1').replace(/\{\w+\*\d*\}|\{\*\w+\}|\*\w+/g, '*').replace(/\(\.\*\)/g, '*');
}
/** The paths a pattern with an optional last part stands for: '/users/:id?' -> '/users' and '/users/{id}'. */
function spelled(raw: string): string[] {
  const p = plain(raw).replace(/\{(\/[^{}]*)\}/g, '$1?').replace(/\{(\w+)\?\}/g, ':$1?');
  const both = /^(.*)\/:(\w+)\?$/.exec(p);
  return (both ? [both[1] || '/', `${both[1]}/:${both[2]}`] : [p.replace(/(:\w+)\?/g, '$1')]).map(normPath);
}

// ---------------- identity checks ----------------

/** A value that proves who the caller is. */
const CRED = /token|jwt|passw|secret|api[-_]?key|authorization|^sid$|session_?id|signature|credential|ticket|cookie/i;
const NOT_CRED = /bucket|limit|count/i;
const CHECKS = /verif|authenticat|authori[sz]|introspect|timingSafeEqual|^(check|ensure|require|is)_?(auth|login|logged|token|session|jwt)|validate_?(token|session|jwt|user|credentials|auth)|^(getToken|getSession|getServerSession|getUser)$/i;
/** Calls that move a credential around without checking it. */
const CARRIES = /^(next|cb|done|callback|resolve|reject|set|add|push|join|emit|send|delete|del|fetch|axios|get|post|put|to|in|log|info|warn|error|debug|trace|decode|parse|parseCookie|parseCookies|split|slice|substring|replace|trim|startsWith|endsWith|match|test|toString|toLowerCase|decodeURIComponent|encodeURIComponent|String|Boolean|Number|assign|stringify|from|json|atob|btoa|is(String|Empty|Nil|Undefined|Null|JWT|Blank|NaN))$/;
/** Calls that look at a credential for another reason: how strong or well-formed it is, or to write it down. */
const NOT_CHECK = /strong|strength|format|captcha|(^|\.)(audit|track|record)\w*$/i;
const REFUSES = /\bnext\(\s*[^)\s]|\bdisconnect\(|\.(close|terminate|destroy)\(|\bthrow\b|\breject\(|\b(cb|done|callback|fn)\(\s*(false|null|new Error|err)|\b40[13]\b|\bredirect\(|\bUNAUTHENTICATED\b|\bPERMISSION_DENIED\b/;
/** The server's own record of who logged in: a session's fields, or the user a login library put on the request. */
const IDENTITY = /\bsession\??\.\w+|\b(req|request)\??\.(user|auth|userId|account|currentUser)\b|\b(state|locals)\??\.(user|auth|account)\b|\bisAuthenticated\(/;
const GUARD_NAME = /auth|jwt|login|verif|guard|protect|ensure|token/i;
const NOT_GUARD = /origin|captcha|limit|throttl|bucket|csrf|cors|log(ger|ging)/i;
const SESSION_PKG = /^pkg:(express-session|cookie-session|cookie-parser|koa-session|@fastify\/(session|cookie))$/;
const LOADS = 'it only loads a session and lets anonymous callers through';

// ---------------- socket syntax ----------------

const newSocketSignals = () => ({ session: false, cookie: false, authHeader: false, jwtVerify: false, why: '', validators: new Set<string>() });
const bindKey = (fn: Node, m: Mod, name: string) => `${m.file}:${fn.startIndex}:${name}`;
const isWsClient = (nx: Node, m: Mod) => {
  const c = nx.childForFieldName('constructor')?.text ?? '';
  return (c === 'WebSocket' && !/^\//.test(m.requires.get(c) ?? '')) || (m.requires.get(c) === 'pkg:ws' && !/Server$/.test(m.imported.get(c) ?? c));
};
export function paramNodes(fn: Node): Node[] {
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

/** compilerOptions.paths and baseUrl of tsconfig.json, as prefixes and the folders they stand for. */
function pathAliases(ctx: Ctx, dir: string): [string, string][] {
  const f = nearest(ctx, dir, 'tsconfig.json');
  const text = f ? read(f) : '';
  const base = f ? path.resolve(path.dirname(f), /"baseUrl"\s*:\s*"([^"]*)"/.exec(text)?.[1] ?? '.') : dir;
  const paths = /"paths"\s*:\s*\{([^}]*)\}/.exec(text)?.[1] ?? '';
  return [...[...paths.matchAll(/"([^"*]+)(\*?)"\s*:\s*\[\s*"([^"*]+)\*?"/g)].map((x): [string, string] => [x[1], path.resolve(base, x[3])]), ['', base]];
}
function indexModule(file: string, root: Node, dir: string, aliases: [string, string][] = []): Mod {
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
    const alias = /^[@~]\//.test(src) ? [path.join(dir, src.slice(2)), path.join(dir, 'src', src.slice(2))].map((b) => resolveRequire(path.join(dir, 'x'), b)).find(Boolean) : src.startsWith('.') ? null : aliases.filter(([p]) => src.startsWith(p) && (p || /\w\//.test(src))).map(([p, to]) => resolveRequire(file, path.join(to, src.slice(p.length)))).find(Boolean) ?? null;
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

export function requireTarget(val: Node, file: string): string | null {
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
export function prop(obj: Node, key: string): Node | null {
  for (const p of obj.namedChildren) {
    if (p.type === 'pair' && p.childForFieldName('key')!.text.replace(/['"]/g, '') === key) return p.childForFieldName('value');
    if (p.type === 'shorthand_property_identifier' && p.text === key) return p;
  }
  return null;
}
export function lastDecl(m: Mod, name: string, before: Node): Node | null {
  const cands = m.decls.get(name) ?? [];
  let best: Node | null = null;
  for (const c of cands) if (c.startIndex < before.startIndex) best = c;
  return best ?? cands[0] ?? null;
}
