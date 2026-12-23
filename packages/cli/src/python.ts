/**
 * Python language pack (Flask, FastAPI, Django / Django REST framework).
 *
 *  - services: folders whose requirements / pyproject / Pipfile / setup files name a web framework, or with manage.py;
 *    also workers (Celery, Kafka, pika, boto3 SQS, Redis pub/sub, APScheduler, schedule) that have a consumer or job
 *  - endpoints: @app.route / @bp.get / @router.post decorators with Blueprint url_prefix, register_blueprint and
 *    include_router prefixes; add_url_rule and Flask-RESTful add_resource; Django urlpatterns (path, re_path, include,
 *    DRF routers) with function views, class-based views and viewsets
 *  - call chains: handler -> local functions, imported functions, methods of classes the handler instantiates or
 *    receives (Depends, typed parameters, self attributes), depth 4; collecting requests / httpx / aiohttp calls,
 *    SQL, SQLAlchemy and Django ORM models, pymongo collections, Redis, Kafka, AMQP, SQS, SNS, Redis pub/sub and Celery publishes
 *  - message consumers (kafka-python / confluent / aiokafka, pika, boto3 receive loops, Redis pub/sub, Celery tasks) and
 *    scheduled jobs (Celery beat, periodic_task, APScheduler, schedule) walked into their handlers like routes
 *  - WebSocket endpoints: FastAPI / Starlette / Flask-Sock / Quart / Sanic routes, Django Channels consumers, aiohttp and
 *    Tornado handlers, Flask-SocketIO and python-socketio events (path "<namespace> <event>"), and websockets.serve; what
 *    they push to clients is WebSocket_Publish. Who may connect is judged by what the code does (judge(), below)
 *  - request fields: request.json / form / args, Django request.POST / GET / data, FastAPI parameters and Pydantic bodies
 *  - auth: decorators (login_required, jwt_required, permission_classes ...), FastAPI Depends / Security and router
 *    dependencies, before_request hooks, DRF default permission classes, tokens and sessions read in the handler
 *  - validation: Pydantic, marshmallow, DRF serializers, Django forms, WTForms, jsonschema
 */
import path from 'node:path';
import { declaredFor, nearest, socketAt } from './node.ts';
import { grpcClients, looseCalls, parseProto, servedBy, rpcFields, DENIES, UNREAD, type GrpcClients } from './grpc.ts';
import { Ctx, underCall, parserFor, read, walkFiles, exists, joinPath, normPath, HTTP_VERBS, type Node } from './common.ts';
import { Stores, Reacher, emitSteps, constantFacts, unresolvedTopic, authOf, validationOf, engineOf, routePath, newSignals, SQL_RE, AUTH_NAME, type Step, type AuthSignals } from './pack.ts';

const MANIFESTS = /^(requirements[\w.-]*\.txt|pyproject\.toml|Pipfile|setup\.py|setup\.cfg|manage\.py)$/;
const FRAMEWORKS: [RegExp, string][] = [[/\bfastapi\b/i, 'fastapi'], [/\bdjango\b/i, 'django'], [/\bflask\b/i, 'flask'], [/\bstarlette\b/i, 'starlette']];
/** Dependencies that make a folder a worker service even without a web framework. */
const WORKER_DEPS = /\b(celery|kafka-python|confluent-kafka|aiokafka|pika|aio-pika|boto3|apscheduler|schedule|redis|rq|dramatiq|websockets|flask-socketio|python-socketio|grpcio)\b/i;
/** Frameworks read for their WebSocket handlers only: a service when it has one. */
const SOCKET_DEPS = /\b(tornado|sanic|quart|aiohttp)\b/i;
const HTTP_LIBS = /^(requests|httpx|aiohttp|urllib\.request|urllib3)$/;
const HTTP_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'request', 'urlopen', 'fetch', 'options']);
const MONGO_OPS = new Set(['find', 'find_one', 'insert_one', 'insert_many', 'update_one', 'update_many', 'delete_one', 'delete_many', 'aggregate', 'count_documents', 'replace_one', 'find_one_and_update', 'find_one_and_delete', 'bulk_write', 'distinct']);
const REDIS_OPS = /^(get|set|setex|setnx|hget|hset|hgetall|hdel|delete|expire|incr|decr|lpush|rpush|lpop|rpop|sadd|srem|smembers|zadd|zrange|exists|mget|mset)$/;
const ORM_WRITE = /^(create|update|delete|get_or_create|update_or_create|bulk_create|bulk_update|add|add_all|merge|insert|save|remove)$/;
const DRF_ACTIONS: Record<string, [string, boolean]> = { list: ['GET', false], create: ['POST', false], retrieve: ['GET', true], update: ['PUT', true], partial_update: ['PATCH', true], destroy: ['DELETE', true] };

interface PyClass { name: string; node: Node; file: string; bases: string[]; methods: Map<string, Node>; attrs: Map<string, Node>; annotations: Map<string, string> }
interface PyMod {
  file: string;
  dotted: string;
  root: Node;
  imports: Map<string, { mod: string; name: string | null }>; // local name -> module (dotted, maybe relative-resolved) and imported symbol
  functions: Map<string, Node>;
  classes: Map<string, PyClass>;
  assigns: Map<string, Node[]>;
}
type Resolved = { kind: 'func'; node: Node; mod: PyMod; cls?: PyClass } | { kind: 'class'; cls: PyClass; mod: PyMod } | { kind: 'module'; mod: PyMod } | { kind: 'value'; node: Node; mod: PyMod } | { kind: 'ext'; name: string };

// ---------------------------------------------------------------- tree helpers
function descend(n: Node, type: string | string[], out: Node[] = []): Node[] {
  const types = Array.isArray(type) ? type : [type];
  for (const c of n.namedChildren) {
    if (types.includes(c.type)) out.push(c);
    descend(c, types, out);
  }
  return out;
}
const posArgs = (call: Node) => (call.childForFieldName('arguments')?.namedChildren ?? []).filter((a) => a.type !== 'keyword_argument' && a.type !== 'comment' && a.type !== 'dictionary_splat' && a.type !== 'list_splat');
function kwArg(call: Node, name: string): Node | null {
  for (const a of call.childForFieldName('arguments')?.namedChildren ?? []) if (a.type === 'keyword_argument' && a.childForFieldName('name')?.text === name) return a.childForFieldName('value');
  return null;
}
/** A plain string literal's value (implicit concatenation included); null for f-strings with interpolations. */
export function pyLit(n: Node | null | undefined): string | null {
  if (!n) return null;
  if (n.type === 'concatenated_string') {
    const parts = n.namedChildren.map(pyLit);
    return parts.every((p) => p != null) ? parts.join('') : null;
  }
  if (n.type !== 'string' || n.namedChildren.some((c) => c.type === 'interpolation')) return null;
  const content = n.namedChildren.filter((c) => c.type === 'string_content' || c.type === 'escape_sequence').map((c) => c.text).join('');
  if (n.namedChildren.some((c) => c.type === 'string_content' || c.type === 'escape_sequence') || /^[a-zA-Z]*("""|'''|"|')/.test(n.text)) return content;
  return null;
}
const strList = (n: Node | null | undefined): string[] => (n && (n.type === 'list' || n.type === 'tuple' || n.type === 'set') ? n.namedChildren.map(pyLit).filter((x): x is string => x != null) : []);
const snake = (s: string) => s.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
const fnName = (fn: Node) => fn.childForFieldName('name')?.text ?? '';
const decoratorsOf = (fn: Node): Node[] => (fn.parent?.type === 'decorated_definition' ? fn.parent.namedChildren.filter((c) => c.type === 'decorator') : []);
const decoExpr = (d: Node) => d.namedChildren[0];

export async function scanPython(ctx: Ctx, taken: Set<string>) {
  const manifestFiles = walkFiles(ctx.root, (f) => MANIFESTS.test(path.basename(f)), (d) => /[\\/](venv|env|__pycache__|site-packages|node_modules)$/.test(d));
  const byDir = new Map<string, { fw: string; deps: string; manifest: string; name?: string }>();
  for (const f of manifestFiles) {
    const dir = path.dirname(f);
    if (taken.has(dir)) continue;
    let text = '';
    try {
      text = path.basename(f) === 'manage.py' ? 'django' : read(f);
    } catch {
      continue;
    }
    const cur = byDir.get(dir);
    const deps = `${cur?.deps ?? ''}\n${text}`;
    const fw = FRAMEWORKS.find(([re]) => re.test(deps))?.[1] ?? (WORKER_DEPS.test(deps) || SOCKET_DEPS.test(deps) ? 'worker' : undefined);
    if (fw) byDir.set(dir, { fw, deps, manifest: cur?.manifest ?? f });
  }
  for (const d of declaredFor(ctx, new Set([...taken, ...byDir.keys()]), 'py', /^py/i)) {
    const near = ['requirements.txt', 'pyproject.toml', 'Pipfile', 'setup.py'].map((n) => nearest(ctx, d.dir, n)).filter((x): x is string => !!x).sort((a, b) => b.length - a.length)[0];
    const deps = near ? read(near) : '';
    const files = walkFiles(d.dir, (f) => f.endsWith('.py'));
    // The manifest may be shared with the rest of the repo: a framework counts only if this folder imports it.
    const uses = (fw: string) => (near && path.dirname(near) === d.dir) || files.some((f) => new RegExp(`^\\s*(from|import)\\s+${fw.split(/\W/)[0]}`, 'mi').test(read(f)));
    byDir.set(d.dir, { fw: d.framework ?? FRAMEWORKS.find(([re, fw]) => re.test(deps) && uses(fw))?.[1] ?? 'python', deps, manifest: near ?? files[0], name: d.name });
  }
  const consts = constantFacts(ctx, walkFiles(ctx.root, (f) => f.endsWith('.py'), (d) => /[\\/](tests?|venv|\.?env|__pycache__|site-packages|node_modules|\.git)$/.test(d)), 'python', read);
  if (!byDir.size && !consts.length) return null;
  const parser = await parserFor('python');
  const out = { services: [] as any[], endpoints: [] as any[], outbound_calls: [] as any[], datastores: [] as any[], routing_facts: [] as any[], stats: { python_services: 0, py_files: 0 } as Record<string, number>, reach: null as any, dirs: [] as string[] };
  out.routing_facts.push(...consts);
  const reacher = new Reacher();
  const dirs = [...byDir.keys()];

  for (const [dir, info] of byDir) {
    const nested = dirs.filter((d) => d !== dir && d.startsWith(dir + path.sep));
    const files = walkFiles(dir, (f) => f.endsWith('.py') && !/(^|[\\/])(test_[^\\/]*|[^\\/]*_test|conftest)\.py$/.test(f), (d) => nested.includes(d) || /[\\/](tests?|venv|env|__pycache__|site-packages|migrations|docs)$/.test(d));
    out.stats.py_files += files.length;
    const svc = info.name ?? ctx.declared.find((d) => d.dir === dir)?.name ?? path.basename(dir === ctx.root ? ctx.root : dir);
    const because = info.fw === 'worker' ? (WORKER_DEPS.exec(info.deps) ?? SOCKET_DEPS.exec(info.deps))?.[0].toLowerCase() : info.fw;
    const deps = info.deps.toLowerCase();
    // ---- index modules
    const mods = new Map<string, PyMod>(); // file -> module
    const byDotted = new Map<string, PyMod | null>(); // every dotted suffix -> module (null when ambiguous)
    for (const f of files) {
      try {
        const root = parser.parse(read(f)).rootNode;
        const rel = path.relative(dir, f).replace(/\.py$/, '').split(path.sep);
        if (rel.at(-1) === '__init__') rel.pop();
        const m = indexModule(f, rel.join('.'), root);
        mods.set(f, m);
        for (let i = 0; i < rel.length; i++) {
          const k = rel.slice(i).join('.');
          if (!k) continue;
          if (i === 0 || !byDotted.has(k)) byDotted.set(k, byDotted.has(k) && i > 0 ? null : m);
          else if (byDotted.get(k) !== m && i > 0) byDotted.set(k, null);
        }
      } catch {
        /* unparsable */
      }
    }
    const allClasses = new Map<string, PyClass[]>();
    for (const m of mods.values()) for (const c of m.classes.values()) (allClasses.get(c.name) ?? allClasses.set(c.name, []).get(c.name)!).push(c);
    const modOf = (c: PyClass) => mods.get(c.file)!;
    const settingsMods = [...mods.values()].filter((m) => /(^|\.)settings(\.\w+)?$|(^|\.)config$/.test(m.dotted));

    const service: any = {
      name: svc, repo: ctx.repo, repo_path: ctx.rel(dir) || '.', language: 'Python', framework: info.fw === 'django' && /djangorestframework/.test(deps) ? 'django-rest-framework' : info.fw,
      detected_by: info.name ? 'declared in .strataview.yml' : path.basename(info.manifest) === 'manage.py' ? 'manage.py (Django)' : `${path.basename(info.manifest)} depends on ${because}`,
      aliases: [svc], runtime: { platform: exists(path.join(dir, 'Dockerfile')) ? 'Docker' : null, port: null }, secret_management: [], citations: [ctx.citeLine(info.manifest, 1)],
    };
    if (/front-?end|gateway|bff|web|ui/i.test(svc)) service.consumer_type = /bff/i.test(svc) ? 'BFF' : 'Gateway';
    out.services.push(service);
    out.dirs.push(dir);
    out.stats.python_services++;
    const stores = new Stores(svc);
    let rpcs: GrpcClients | null = null;
    const grpcOut = () => (rpcs ??= grpcClients({ ctx, lang: 'python', files: [...mods.values()], str: (n, f) => { let fn = n.parent; while (fn && fn.type !== 'function_definition') fn = fn.parent; return pyStr(n, mods.get(f)!, 0, fn ?? undefined); } }));
    const sqlEngine = engineOf(deps.match(/psycopg2?|asyncpg|pymysql|mysqlclient|mysql-connector|aiomysql|pyodbc|cx_oracle|sqlite/)?.[0] ?? '') ?? (/sqlalchemy|django/.test(deps) ? 'SQL' : 'SQL');
    let ormEngine = sqlEngine;

    // ---- resolution
    const modByName = (dotted: string): PyMod | null => byDotted.get(dotted) ?? null;
    const absImport = (m: PyMod, mod: string): string => {
      if (!mod.startsWith('.')) return mod;
      const dots = /^\.+/.exec(mod)![0].length;
      const pkg = m.dotted.split('.');
      const isInit = path.basename(m.file) === '__init__.py';
      const base = pkg.slice(0, Math.max(0, pkg.length - (isInit ? dots - 1 : dots)));
      return [...base, mod.slice(dots)].filter(Boolean).join('.');
    };
    function resolveIdent(m: PyMod, name: string, depth = 0): Resolved | null {
      if (depth > 6) return null;
      if (m.functions.has(name)) return { kind: 'func', node: m.functions.get(name)!, mod: m };
      if (m.classes.has(name)) return { kind: 'class', cls: m.classes.get(name)!, mod: m };
      const imp = m.imports.get(name);
      if (imp) {
        const target = absImport(m, imp.mod);
        if (imp.name == null) {
          const tm = modByName(target);
          return tm ? { kind: 'module', mod: tm } : { kind: 'ext', name: target };
        }
        const sub = modByName(`${target}.${imp.name}`);
        if (sub) return { kind: 'module', mod: sub };
        const tm = modByName(target);
        if (tm && tm !== m) return resolveIdent(tm, imp.name, depth + 1) ?? { kind: 'ext', name: `${target}.${imp.name}` };
        return { kind: 'ext', name: `${target}.${imp.name}` };
      }
      const a = m.assigns.get(name);
      if (a?.length) return { kind: 'value', node: a.at(-1)!, mod: m };
      return null;
    }
    function resolve(m: PyMod, n: Node | null | undefined, depth = 0): Resolved | null {
      if (!n || depth > 6) return null;
      // The grammar reads *rooms.routing.urls as (*rooms).routing.urls.
      if (n.type === 'list_splat') return resolve(m, n.namedChildren[0], depth + 1);
      if (n.type === 'identifier') return resolveIdent(m, n.text, depth);
      if (n.type === 'attribute') {
        const obj = resolve(m, n.childForFieldName('object'), depth + 1);
        const attr = n.childForFieldName('attribute')?.text ?? '';
        if (!obj) return null;
        const sub = (name: string): Resolved | null => { const s = modByName(name); return s ? { kind: 'module', mod: s } : null; };
        if (obj.kind === 'module') return resolveIdent(obj.mod, attr, depth + 1) ?? sub(`${obj.mod.dotted}.${attr}`);
        if (obj.kind === 'class') {
          const meth = methodOf(obj.cls, attr);
          return meth ? { kind: 'func', node: meth.node, mod: modOf(meth.cls), cls: meth.cls } : null;
        }
        // import rooms.routing binds "rooms", which is no module of its own without an __init__.py.
        if (obj.kind === 'ext') return sub(`${obj.name}.${attr}`) ?? { kind: 'ext', name: `${obj.name}.${attr}` };
      }
      return null;
    }
    /** Method lookup through locally defined base classes. */
    function methodOf(c: PyClass, name: string, depth = 0): { node: Node; cls: PyClass } | null {
      if (c.methods.has(name)) return { node: c.methods.get(name)!, cls: c };
      if (depth > 4) return null;
      for (const b of c.bases) {
        const bc = classByName(modOf(c), b);
        const r = bc && bc !== c ? methodOf(bc, name, depth + 1) : null;
        if (r) return r;
      }
      return null;
    }
    function classByName(m: PyMod, name: string): PyClass | null {
      const last = name.split('.').pop()!;
      const r = name.includes('.') ? null : resolveIdent(m, name);
      if (r?.kind === 'class') return r.cls;
      const cands = allClasses.get(last) ?? [];
      return cands.length === 1 ? cands[0] : null;
    }
    const qualName = (m: PyMod, n: Node | null | undefined): string => {
      if (!n) return '';
      if (n.type === 'identifier') {
        const imp = m.imports.get(n.text);
        return imp ? `${absImport(m, imp.mod)}${imp.name ? '.' + imp.name : ''}` : n.text;
      }
      if (n.type === 'attribute') return `${qualName(m, n.childForFieldName('object'))}.${n.childForFieldName('attribute')?.text}`;
      if (n.type === 'call') return qualName(m, n.childForFieldName('function')) + '()';
      return n.text;
    };

    /** Evaluates a string expression: literals, f-strings, concatenation, %-format, .format, env lookups, constants, settings. */
    function pyStr(n: Node | null | undefined, m: PyMod, depth = 0, scope?: Node): string {
      if (!n || depth > 8) return '{?}';
      const lit = pyLit(n);
      if (lit != null) return lit;
      switch (n.type) {
        case 'string':
          return n.namedChildren.map((c) => (c.type === 'interpolation' ? pyStr(c.childForFieldName('expression') ?? c.namedChildren[0], m, depth + 1, scope) : c.type === 'string_content' || c.type === 'escape_sequence' ? c.text : '')).join('');
        case 'concatenated_string':
          return n.namedChildren.map((c) => pyStr(c, m, depth + 1, scope)).join('');
        case 'parenthesized_expression':
          return pyStr(n.namedChildren[0], m, depth + 1, scope);
        case 'binary_operator': {
          const op = n.childForFieldName('operator')?.text;
          const l = n.childForFieldName('left');
          const r = n.childForFieldName('right');
          if (op === '+') return pyStr(l, m, depth + 1, scope) + pyStr(r, m, depth + 1, scope);
          if (op === '%') {
            const items = r?.type === 'tuple' ? r.namedChildren : [r];
            let i = 0;
            return pyStr(l, m, depth + 1, scope).replace(/%[sdrf]/g, () => (items[i] ? pyStr(items[i++], m, depth + 1, scope) : ''));
          }
          return `{${n.text.slice(0, 20)}}`;
        }
        case 'boolean_operator': {
          const l = pyStr(n.childForFieldName('left'), m, depth + 1, scope);
          const r = pyStr(n.childForFieldName('right'), m, depth + 1, scope);
          const env = /^\$\{env:([^}:]+)\}$/.exec(l);
          return env ? `\${env:${env[1]}:${r}}` : l.startsWith('{') ? r : l;
        }
        case 'subscript': {
          const v = n.childForFieldName('value')?.text ?? '';
          const k = pyLit(n.childForFieldName('subscript') ?? n.namedChildren[1]);
          if (/^os\.environ$|^environ$/.test(v) && k) return `\${env:${k}}`;
          if (/config$/i.test(v) && k) return `\${cfg:${k}}`;
          return `{${k ?? n.text.slice(0, 20)}}`;
        }
        case 'call': {
          const fn = n.childForFieldName('function')!;
          const ft = fn.text;
          const a = posArgs(n);
          if (/^(os\.environ\.get|os\.getenv|getenv|environ\.get|config|env|env\.str|decouple\.config)$/.test(ft) && pyLit(a[0])) {
            const def = a[1] ?? kwArg(n, 'default');
            return `\${env:${pyLit(a[0])}${def && def.text !== 'None' ? ':' + pyStr(def, m, depth + 1, scope) : ''}}`;
          }
          if (fn.type === 'attribute' && fn.childForFieldName('attribute')?.text === 'format') {
            const tmpl = pyStr(fn.childForFieldName('object'), m, depth + 1, scope);
            let i = 0;
            return tmpl.replace(/\{(\w*)[^}]*\}/g, (_x, k) => {
              if (!k) return a[i] ? pyStr(a[i++], m, depth + 1, scope) : '{}';
              if (/^\d+$/.test(k)) return a[Number(k)] ? pyStr(a[Number(k)], m, depth + 1, scope) : `{${k}}`;
              const kv = kwArg(n, k);
              return kv ? pyStr(kv, m, depth + 1, scope) : `{${k}}`;
            });
          }
          if (/^(str|text|urljoin)$/.test(ft) || /\.(strip|lower|rstrip)$/.test(ft)) return a.length > 1 ? a.map((x) => pyStr(x, m, depth + 1, scope)).join('/').replace(/([^:])\/+/g, '$1/') : pyStr(a[0] ?? (fn.type === 'attribute' ? fn.childForFieldName('object') : null), m, depth + 1, scope);
          return `{${ft.split('.').pop()}}`;
        }
        case 'identifier': {
          if (scope) {
            const local = localAssign(scope, n.text, n);
            if (local) return pyStr(local, m, depth + 1, scope);
          }
          const r = resolveIdent(m, n.text);
          if (r?.kind === 'value') return pyStr(r.node, r.mod, depth + 1);
          return `{${n.text}}`;
        }
        case 'attribute': {
          const obj = n.childForFieldName('object')!;
          const attr = n.childForFieldName('attribute')!.text;
          if (/^(settings|config|Config|app\.config|current_app\.config)$/.test(obj.text)) {
            for (const sm of settingsMods) {
              const v = sm.assigns.get(attr) ?? [...sm.classes.values()].map((c) => c.attrs.get(attr)).filter(Boolean) as Node[];
              if (v?.length) return pyStr(v.at(-1)!, sm, depth + 1);
            }
            return `\${cfg:${attr}}`;
          }
          if (obj.text === 'self' && scope) {
            const cls = enclosingClass(scope);
            const v = cls?.attrs.get(attr);
            if (v) return pyStr(v, modOf(cls!), depth + 1);
          }
          const r = resolve(m, obj);
          if (r?.kind === 'module') {
            const v = r.mod.assigns.get(attr);
            if (v?.length) return pyStr(v.at(-1)!, r.mod, depth + 1);
          }
          if (r?.kind === 'class') {
            const v = r.cls.attrs.get(attr);
            if (v) return pyStr(v, r.mod, depth + 1);
          }
          return `{${attr}}`;
        }
        case 'dictionary':
        case 'list':
          return `{${n.type}}`;
      }
      return `{${n.text.replace(/\W/g, '').slice(0, 20) || '?'}}`;
    }
    function enclosingClass(n: Node): PyClass | null {
      for (let p: Node | null = n; p; p = p.parent)
        if (p.type === 'class_definition') {
          const name = p.childForFieldName('name')?.text ?? '';
          for (const m of mods.values()) {
            const c = m.classes.get(name);
            if (c && c.node.id === p.id) return c;
          }
        }
      return null;
    }

    // ---- connections and Django settings
    for (const m of mods.values()) {
      for (const call of descend(m.root, 'call')) {
        const q = qualName(m, call.childForFieldName('function'));
        const a = posArgs(call);
        const cite = ctx.cite(m.file, call);
        let engine: string | null = null;
        let url: string | null = null;
        if (/(^|\.)create_(async_)?engine$/.test(q)) {
          url = pyStr(a[0] ?? kwArg(call, 'url'), m);
          engine = engineOf(url.split(':')[0]) ?? sqlEngine;
          ormEngine = engine;
        } else if (/^(psycopg2?|pymysql|mysql\.connector|asyncpg|aiomysql|sqlite3|pyodbc|cx_Oracle)\.(connect|create_pool)$/.test(q)) engine = engineOf(q) ?? 'SQL';
        else if (/(^|\.)(MongoClient|AsyncIOMotorClient)$/.test(q)) engine = 'MongoDB';
        else if (/^redis(\.asyncio)?\.(Redis|StrictRedis|from_url)$|(^|\.)(Redis|StrictRedis)$/.test(q) && /redis/.test(deps)) engine = 'Redis';
        if (!engine) continue;
        if (!url && a[0] && !/^(host|password)$/.test(a[0].text)) url = pyStr(a[0], m);
        stores.connect(engine, cite, { url, host: kwArg(call, 'host') ? pyStr(kwArg(call, 'host'), m) : null, password: kwArg(call, 'password') ?? kwArg(call, 'passwd') ? pyStr(kwArg(call, 'password') ?? kwArg(call, 'passwd'), m) : null, tls: kwArg(call, 'ssl')?.text === 'True' || kwArg(call, 'sslmode') ? true : null });
      }
      for (const asg of descend(m.root, 'assignment')) {
        const left = asg.childForFieldName('left')?.text ?? '';
        const right = asg.childForFieldName('right');
        if (/SQLALCHEMY_DATABASE_URI['"]?\]?$|DATABASE_URL$/.test(left) && right) {
          const url = pyStr(right, m);
          const engine = engineOf(url.split(':')[0]) ?? sqlEngine;
          ormEngine = engine;
          stores.connect(engine, ctx.cite(m.file, asg), { url });
        }
        if (left === 'DATABASES' && right?.type === 'dictionary') {
          const def = right.namedChildren.find((p) => p.type === 'pair' && pyLit(p.childForFieldName('key')) === 'default')?.childForFieldName('value');
          if (def?.type === 'dictionary') {
            const get = (k: string) => def.namedChildren.find((p) => p.type === 'pair' && pyLit(p.childForFieldName('key')) === k)?.childForFieldName('value') ?? null;
            const eng = pyStr(get('ENGINE'), m);
            ormEngine = engineOf(eng) ?? 'SQL';
            stores.connect(ormEngine, ctx.cite(m.file, asg), { host: get('HOST') ? pyStr(get('HOST'), m) : null, password: get('PASSWORD') ? pyStr(get('PASSWORD'), m) : null });
          }
        }
      }
    }
    // DRF defaults
    let drfGlobalAuth: string[] = [];
    let drfScheme: string | null = null;
    for (const sm of settingsMods) {
      const rf = sm.assigns.get('REST_FRAMEWORK')?.at(-1);
      if (rf?.type !== 'dictionary') continue;
      const perm = rf.namedChildren.find((p) => p.type === 'pair' && pyLit(p.childForFieldName('key')) === 'DEFAULT_PERMISSION_CLASSES')?.childForFieldName('value');
      const authc = rf.namedChildren.find((p) => p.type === 'pair' && pyLit(p.childForFieldName('key')) === 'DEFAULT_AUTHENTICATION_CLASSES')?.childForFieldName('value');
      drfGlobalAuth = strList(perm).map((s) => s.split('.').pop()!).filter((s) => !/AllowAny/.test(s));
      if (/jwt|simplejwt/i.test(authc?.text ?? '')) drfScheme = 'JWT_Custom';
      else if (/Session/i.test(authc?.text ?? '')) drfScheme = 'Session_Cookie';
    }

    // ---- ORM models
    const tableOf = (c: PyClass): string | null => {
      if (!/Model|Base|SQLModel|Document|declarative/i.test(c.bases.join(' ')) && !c.attrs.has('__tablename__')) {
        // a subclass of a local model class
        const base = c.bases.map((b) => classByName(modOf(c), b)).find(Boolean);
        return base && base !== c ? tableOf(base) : null;
      }
      const t = c.attrs.get('__tablename__');
      if (t && pyLit(t)) return pyLit(t);
      const meta = c.node.childForFieldName('body')?.namedChildren.find((x) => x.type === 'class_definition' && x.childForFieldName('name')?.text === 'Meta');
      const dbt = meta ? descend(meta, 'assignment').find((a) => a.childForFieldName('left')?.text === 'db_table') : null;
      if (dbt) return pyLit(dbt.childForFieldName('right')) ?? snake(c.name);
      return snake(c.name);
    };
    const modelFields = (c: PyClass) => [...c.annotations.keys(), ...[...c.attrs.entries()].filter(([, v]) => /Column|Field|models\.\w+Field|mapped_column|relationship/.test(v.text)).map(([k]) => k)].filter((k, i, a) => !k.startsWith('_') && a.indexOf(k) === i).map((name) => ({ name }));

    // ---- who may open a socket
    type PyFn = { node: Node; mod: PyMod; cls: PyClass | null };
    const paramsOf = (fn: Node): { name: string; node: Node }[] => (fn.childForFieldName('parameters')?.namedChildren ?? []).map((p) => ({ name: (p.type === 'identifier' ? p : p.childForFieldName('name') ?? p.namedChildren[0])?.text ?? '', node: p })).filter((p) => p.name && !/^(self|cls)$/.test(p.name));
    /** database_sync_to_async(self.save)(text), async_to_sync(layer.group_send)(...): the function that really runs. */
    const unwrapped = (call: Node): Node => {
      const f = call.childForFieldName('function')!;
      return f.type === 'call' && /(^|\.)(database_sync_to_async|sync_to_async|async_to_sync)$/.test(f.childForFieldName('function')?.text ?? '') ? posArgs(f)[0] ?? f : f;
    };
    /** The local function a call runs: a function, a method of a known class, or a class's __init__. */
    function targetOf(call: Node, fn: Node, m: PyMod, cls: PyClass | null): PyFn | null {
      const f = unwrapped(call);
      const r = resolve(m, f);
      if (r?.kind === 'func') return { node: r.node, mod: r.mod, cls: r.cls ?? null };
      if (r?.kind === 'class') {
        const init = methodOf(r.cls, '__init__');
        return init ? { node: init.node, mod: modOf(init.cls), cls: r.cls } : null;
      }
      if (f.type !== 'attribute') return null;
      const c = classOfExpr(f.childForFieldName('object')!, fn, m, cls);
      const meth = c ? methodOf(c, f.childForFieldName('attribute')!.text) : null;
      return meth ? { node: meth.node, mod: modOf(meth.cls), cls: c } : null;
    }
    const WHO_KEY = `["']_?\\w*(?:user|uid|account|auth|login|email|logged)\\w*["']`;
    const SESSION_USER = new RegExp(`^(?:[\\w.]*\\bsession|[\\w.]*scope\\[["']session["']\\])(?:\\[\\s*${WHO_KEY}\\s*\\]|\\.get\\(\\s*${WHO_KEY}[^)]*\\))$|^${WHO_KEY}\\s+(?:not\\s+)?in\\s+[\\w.]*session$`, 'i');
    const flow: FlowLang<PyFn> = {
      body: (h) => h.node.childForFieldName('body'),
      nested: /^(function_definition|decorated_definition|lambda|class_definition)$/,
      loop: /^(while_statement|for_statement)$/,
      call: 'call',
      throws: true,
      hard: () => /\braise\b|\babort\(|\bdisconnect\(|(?:^|[^\w.])close\(|\.send_error\(|websocket\.close|\b(?:\w*(?:ws|websocket|sock|socket|conn|client)\w*|self|super\(\))\.close\(/i,
      assigns: (n) => {
        const l = n.type === 'assignment' ? n.childForFieldName('left') : n.type === 'named_expression' ? n.childForFieldName('name') : null;
        const v = l ? n.childForFieldName(n.type === 'assignment' ? 'right' : 'value') : null;
        // user = verify(token) or Guest(): the fallback decides nothing.
        return l && v ? { names: /pattern|tuple/.test(l.type) ? l.namedChildren.map((x) => x.text) : [l.text], value: v, open: v.type === 'boolean_operator' && /\bor\s+(?!None\b|False\b)/.test(v.text) } : null;
      },
      args: (c) => (c.childForFieldName('arguments')?.namedChildren ?? []).map((a) => (a.type === 'keyword_argument' ? a.childForFieldName('value')! : a)),
      callee: (c, h) => targetOf(c, h.node, h.mod, h.cls),
      bind: (c, to) => {
        const ps = paramsOf(to.node).map((p) => p.name);
        return [...posArgs(c).map((a, i): [string, Node] => [ps[i] ?? '', a]), ...(c.childForFieldName('arguments')?.namedChildren ?? []).filter((a) => a.type === 'keyword_argument').map((a): [string, Node] => [a.childForFieldName('name')!.text, a.childForFieldName('value')!])].filter(([p]) => p);
      },
      split: (cond) => {
        const c = bare(cond);
        if (c.type !== 'boolean_operator') return { op: null, parts: [c] };
        const op = c.childForFieldName('operator')!.text as 'and' | 'or';
        const flat = (n: Node): Node[] => { const x = bare(n); return x.type === 'boolean_operator' && x.childForFieldName('operator')!.text === op ? [...flat(x.childForFieldName('left')!), ...flat(x.childForFieldName('right')!)] : [x]; };
        return { op, parts: flat(c) };
      },
      negative: function neg(n0: Node): boolean {
        const n = bare(n0), t = n.text;
        if (n.type === 'not_operator') return !neg(n.childForFieldName('argument')!);
        if (n.type === 'boolean_operator') return neg(n.childForFieldName('left')!) && neg(n.childForFieldName('right')!);
        if (n.type === 'comparison_operator') return /\bis\s+(None|False)$|==\s*(None|False|40[13])$|\bnot\s+in\b|\bis\s+not\s+True$/.test(t) || (/!=/.test(t) && !/!=\s*(None|False|40[13])$/.test(t)) || (/AnonymousUser/.test(t) && !/!=|is\s+not/.test(t));
        return /\.is_anonymous(\(\))?$|^isinstance\([\s\S]*AnonymousUser/.test(t);
      },
      reads: (n) => {
        if (/^(os\.(environ|getenv)|(self\.)?settings\b|(self\.|app\.|current_app\.)?config\b)/.test(n.text) && n.type !== 'string') return false;
        if (n.type !== 'string') return undefined;
        const at = n.parent?.type === 'argument_list' ? n.parent.parent?.childForFieldName('function')?.text ?? '' : '';
        return CRED.test(n.text) && (n.parent?.type === 'subscript' || /\.(get|getone|getlist|getall|pop|get_(query_)?argument|get_cookie)$/.test(at));
      },
      identity: (n, h) => {
        if (n.type !== 'attribute' && n.type !== 'subscript' && n.type !== 'call' && n.type !== 'comparison_operator' && n.type !== 'identifier') return null;
        const t = n.text;
        if (/^(self\.)?((request|websocket|ws|conn)\.user|scope\[["']user["']\]|scope\.get\(["']user["'][^)]*\))$/.test(t)) return 'user';
        if (t === 'current_user') return /flask_login|quart_auth|flask_security/.test(h.mod.imports.get(t)?.mod ?? '') ? 'user' : null;
        if (t === 'self.current_user') return h.cls && isTornadoSocket(h.cls) ? tornadoUser(h.cls) : null;
        if (/^self\.get_(secure|signed)_cookie\(/.test(t)) return 'session';
        return SESSION_USER.test(t) ? 'session' : null;
      },
      equal: (n) => (n.type === 'comparison_operator' && /==|!=|\bin\b/.test(n.text) ? n.namedChildren : null),
      constant: (n) => /^(string|integer|float|none|true|false)$/.test(n.type),
      literal: (n, h) => { const v = /^(identifier|attribute)$/.test(n.type) ? resolve(h.mod, n) : null; return v?.kind === 'value' ? pyLit(v.node) ?? (/^(integer|float)$/.test(v.node.type) ? v.node.text : null) : null; },
      catches: (n, body) => {
        for (let p = n.parent, c = n; p && p.id !== body.id; c = p, p = p.parent)
          // with contextlib.suppress(PyJWTError): whatever goes wrong, the code below runs.
          if (p.type === 'with_statement' && c.id === p.childForFieldName('body')?.id && p.namedChildren.some((x) => x.type === 'with_clause' && /\bsuppress\(/.test(x.text))) return [null];
          else
          if (p.type === 'try_statement' && c.id === p.childForFieldName('body')?.id) return p.namedChildren.filter((x) => /^except/.test(x.type)).map((x) => x.namedChildren.at(-1)!);
        return null;
      },
      shortCircuit: (n) => n.type === 'boolean_operator' || n.type === 'conditional_expression',
      through: (style, h) => {
        if (style !== 'mw') return /\.accept\(|\.prepare\(/;
        const names = new Set<string>(['handler', 'call_next', 'get_response']);
        for (let p: Node | null = h.node; p; p = p.parent) if (p.type === 'function_definition') for (const x of paramsOf(p)) names.add(x.name);
        return new RegExp(`super\\(\\)\\.__call__\\(|\\bself\\.\\w*(?:app|inner|handler|application)\\w*\\(|\\b(?:${[...names].filter((x) => /^\w+$/.test(x) && !/^(send|receive)$/.test(x)).join('|')})\\(`);
      },
    };
    function bare(n: Node): Node { return n.type === 'parenthesized_expression' && n.namedChildren[0] ? bare(n.namedChildren[0]) : n; }
    const check = (h: PyFn, style: Style, full?: string, o: { given?: string[]; who?: [string, By][] } = {}) => judge(flow, h, style, { full, ...o });
    /** The function that runs per call inside a decorator, a decorator factory or a dependency factory. */
    const innermost = (fn: Node): Node => { const d = descend(fn.childForFieldName('body') ?? fn, 'function_definition').at(-1); return d ?? fn; };
    /** Decorators that wrap the function a route registers: those written below the route decorator `at`. */
    function decoProofs(fn: Node, m: PyMod, at: Node | null, full?: string): Proof[] {
      const all = decoratorsOf(fn);
      return all.slice(at ? all.findIndex((x) => x.id === at.id) + 1 : 0).flatMap((d): Proof[] => {
        const e = decoExpr(d), f = e?.type === 'call' ? e.childForFieldName('function') : e;
        const name = f?.text ?? '';
        if (!name || /(^|\.)(route|websocket|websocket_route|on|event|database_sync_to_async|sync_to_async|staticmethod|classmethod|wraps)$/.test(name)) return [];
        const roles = /role|admin|permission|staff|superuser|scope/i.test(e!.text) ? [e!.text.slice(0, 80)] : [];
        const r = resolve(m, f);
        if (r?.kind === 'func') return [{ v: check({ node: innermost(r.node), mod: r.mod, cls: r.cls ?? null }, 'mw', full), name, roles }];
        if (/(^|\.)authenticated$/.test(name)) { const c = enclosingClass(fn); if (c && isTornadoSocket(c)) { const by = tornadoUser(c); return [{ v: by ? { ...NO_VERDICT, by } : { ...NO_VERDICT, why: 'get_current_user() takes the caller\'s word for who they are' }, name, roles }]; } }
        return [{ v: namedGuard(name, e!.text), name, roles }];
      });
    }
    /** FastAPI dependencies of a function: what each proves, and the parameters that carry a credential or a checked caller. */
    function depProofs(fn: Node, m: PyMod, depth = 0): { proofs: Proof[]; given: string[]; who: [string, By][] } {
      const out: { proofs: Proof[]; given: string[]; who: [string, By][] } = { proofs: [], given: [], who: [] };
      if (depth > 4) return out;
      for (const p of paramsOf(fn)) {
        const isDep = (n: Node) => [...(n.type === 'call' ? [n] : []), ...descend(n, 'call')].find((c) => /(^|\.)(Depends|Security)$/.test(c.childForFieldName('function')?.text ?? ''));
        let call = isDep(p.node), home = m;
        if (!call) {
          // user: CurrentUser, where CurrentUser = Annotated[User, Depends(get_current_user)]
          const t = p.node.childForFieldName('type')?.text ?? '';
          const a = /^\w+$/.test(t) ? resolveIdent(m, t) : null;
          if (a?.kind === 'value') { call = isDep(a.node); home = a.mod; }
        }
        const x = call ? posArgs(call)[0] : null;
        if (!x) continue;
        const v = depVerdict(x, home, depth, p.name, out);
        if (v) out.proofs.push(v);
      }
      return out;
    }
    function depVerdict(x: Node, m: PyMod, depth = 0, param = '', out?: { given: string[]; who: [string, By][] }): Proof | null {
      const f = x.type === 'call' ? x.childForFieldName('function')! : x;
      const r = resolve(m, f);
      const name = f.text;
      let h: PyFn | null = null;
      if (r?.kind === 'func') h = { node: x.type === 'call' ? innermost(r.node) : r.node, mod: r.mod, cls: r.cls ?? null };
      else if (r?.kind === 'class' || (r?.kind === 'value' && r.node.type === 'call')) {
        const c = r.kind === 'class' ? r.cls : (resolve(r.mod, r.node.childForFieldName('function')) as any)?.cls as PyClass | undefined;
        const meth = c ? methodOf(c, r.kind === 'class' && x.type !== 'call' ? '__init__' : '__call__') : null;
        if (meth) h = { node: meth.node, mod: modOf(meth.cls), cls: c! };
        else {
          // OAuth2PasswordBearer and the like hand over the token they find; nothing has looked at it yet.
          if (/OAuth2|HTTPBearer|HTTPBasic|APIKey/.test(r.kind === 'value' ? r.node.text : name)) out?.given.push(param);
          return null;
        }
      }
      if (!h) return r?.kind === 'value' ? null : { v: namedGuard(name, x.text), name };
      const inner = depProofs(h.node, h.mod, depth + 1);
      const v = check(h, 'helper', undefined, inner);
      const up = v.by ? null : inner.proofs.find((p) => p.v.by) ?? inner.proofs.find((p) => p.v.maybe);
      const best = up ? up.v : v;
      if (!best.by && v.proves) out?.who.push([param, v.proves]);
      return { v: best, name, roles: /role|admin|permission|scope/i.test(x.text) ? [x.text.slice(0, 80)] : [] };
    }
    function isTornadoSocket(c: PyClass, depth = 0): boolean {
      return depth < 5 && c.bases.some((b) => { if (/(^|\.)WebSocketHandler$/.test(b) && /tornado/.test(qualOf(modOf(c), b))) return true; const p = classByName(modOf(c), b); return !!p && p !== c && isTornadoSocket(p, depth + 1); });
    }
    function qualOf(m: PyMod, dotted: string): string { const [h, ...t] = dotted.split('.'), i = m.imports.get(h); return i ? [absImport(m, i.mod), i.name, ...t].filter(Boolean).join('.') : dotted; }
    /** What get_current_user() rests on. Without one, tornado treats every caller as a stranger. */
    function tornadoUser(c: PyClass): By | null {
      const g = methodOf(c, 'get_current_user');
      return g ? check({ node: g.node, mod: modOf(g.cls), cls: c }, 'helper').proves : 'session';
    }

    // ---- Django Channels: ProtocolTypeRouter / URLRouter in asgi.py or routing.py
    /** user: this middleware fills scope["user"]. */
    type Layer = Proof & { user?: boolean };
    interface ChannelRoute { path: string; cls: PyClass; mod: PyMod; at: Node; proofs: Layer[]; mounted: boolean }
    const channelRoutes: ChannelRoute[] = [];
    /** Middleware around a consumer: it refuses by itself, or only fills scope["user"] for the consumer to look at. */
    const FILLS = /scope\[["']user["']\]\s*=[^=]|["']user["']\s*:|\bdict\([^)]*\buser\s*=/;
    function channelLayer(m: PyMod, call: Node): Layer | null {
      const f = call.childForFieldName('function')!;
      const q = qualName(m, f), name = f.text.split('.').pop()!;
      if (/^channels\.(auth|sessions)\./.test(q) || /^(Allowed\w*)?OriginValidator$|^AllowedHostsOriginValidator$/.test(name)) return { v: { ...NO_VERDICT, why: /Origin/.test(name) ? 'it only checks the Origin header, which any client outside a browser can set' : 'it only loads the session, and lets visitors who never signed in through' }, name, user: /^AuthMiddleware/.test(name) };
      let r = resolve(m, f);
      if (r?.kind === 'value' && /^(identifier|attribute)$/.test(r.node.type)) r = resolve(r.mod, r.node);
      if (r?.kind === 'class') {
        const user = FILLS.test(r.cls.node.text);
        const meth = methodOf(r.cls, '__call__') ?? methodOf(r.cls, 'resolve_scope');
        if (meth) return { v: check({ node: meth.node, mod: modOf(meth.cls), cls: r.cls }, 'mw'), name, user };
      }
      if (r?.kind === 'func') return { v: check({ node: innermost(r.node), mod: r.mod, cls: null }, 'mw'), name, user: FILLS.test(r.node.text) };
      // Packaged token middleware usually fills scope["user"] and leaves refusing to the consumer.
      return /auth|jwt|token|user/i.test(name) ? { v: { ...NO_VERDICT, maybe: 'it is not in this repository, so whether it refuses unknown callers cannot be seen' }, name } : null;
    }
    const seenRouters = new Set<number>();
    /** What is added to a list later: routes.append(path(...)), routes.extend([...]), routes.insert(0, ...). */
    const later = new Map<number, { node: Node; mod: PyMod }[]>();
    for (const m of mods.values()) for (const c of descend(m.root, 'call')) {
      const f = c.childForFieldName('function')!, v = f.type === 'attribute' && /^(append|extend|insert)$/.test(f.childForFieldName('attribute')!.text) ? resolve(m, f.childForFieldName('object')) : null;
      const x = v?.kind === 'value' && v.node.type !== 'call' ? posArgs(c).at(-1) : null;
      if (x) (later.get((v as any).node.id) ?? later.set((v as any).node.id, []).get((v as any).node.id)!).push({ node: x, mod: m });
    }
    function visitChannels(m: PyMod, n: Node | null | undefined, prefix: string, proofs: Layer[], mounted: boolean, at: Node | null, depth = 0) {
      if (!n || depth > 14) return;
      if (n.type === 'list' || n.type === 'tuple' || n.type === 'binary_operator' || n.type === 'list_splat' || n.type === 'parenthesized_expression') return n.namedChildren.forEach((x) => visitChannels(m, x, prefix, proofs, mounted, at, depth + 1));
      if (n.type === 'identifier' || n.type === 'attribute') {
        const r = resolve(m, n);
        if (r?.kind === 'value') {
          // routes = [...]; routes += [...]: every piece of the list.
          const all = [...r.mod.assigns.values()].find((x) => x.some((y) => y.id === r.node.id)) ?? [r.node];
          for (const v of [...all.map((node) => ({ node, mod: r.mod })), ...(later.get(r.node.id) ?? [])]) visitChannels(v.mod, v.node, prefix, proofs, mounted, at && v.mod === m ? at : null, depth + 1);
        }
        else if (r?.kind === 'class' && at) channelRoutes.push({ path: prefix, cls: r.cls, mod: m, at, proofs, mounted });
        return;
      }
      if (n.type !== 'call') return;
      const f = n.childForFieldName('function')!, name = f.text.split('.').pop()!;
      const a = posArgs(n);
      if (/^(path|re_path|url)$/.test(name)) {
        const raw = pyLit(a[0]);
        if (raw == null) { expected++; return; }
        return visitChannels(m, a[1], joinPath(prefix, name === 'path' ? raw : socketRegex(raw)), proofs, mounted, n, depth + 1);
      }
      if (name === 'as_asgi') return visitChannels(m, f.childForFieldName('object'), prefix, proofs, mounted, at, depth + 1);
      if (name === 'ProtocolTypeRouter') {
        const d = a[0]?.type === 'dictionary' ? a[0] : (resolve(m, a[0]) as any)?.node as Node | undefined;
        for (const p of d?.namedChildren ?? []) if (p.type === 'pair' && pyLit(p.childForFieldName('key')) === 'websocket') visitChannels(m, p.childForFieldName('value'), prefix, proofs, true, at, depth + 1);
        return;
      }
      if (name === 'URLRouter') { seenRouters.add(n.id); return visitChannels(m, a[0], prefix, proofs, mounted, null, depth + 1); }
      const layer = channelLayer(m, n);
      const next = layer ? [...proofs, layer] : proofs;
      // TokenAuthStack = lambda inner: TokenAuth(AuthMiddlewareStack(inner)), or a function returning the same.
      const r = resolve(m, f);
      const made = r?.kind === 'value' && r.node.type === 'lambda' ? r.node.childForFieldName('body') : r?.kind === 'func' ? descend(r.node, 'return_statement').map((x) => x.namedChildren[0]).find((x) => x?.type === 'call') : null;
      const stack = r && made ? [...(made.type === 'call' ? [made] : []), ...descend(made, 'call')].map((c) => channelLayer((r as any).mod, c)).filter((x): x is Proof => !!x) : [];
      for (const x of a) visitChannels(m, x, prefix, [...(stack.length ? proofs : next), ...stack], mounted, at, depth + 1);
    }
    /** A regular expression route as a path: named groups by name, others by the handler's parameters. */
    function socketRegex(s: string, params: string[] = []): string {
      let i = 0;
      return s.replace(/^\^/, '').replace(/\$$/, '').replace(/\/\?$/, '').replace(/\((?:\?P<(\w+)>)?((?:[^()\\]|\\.|\([^)]*\))*)\)/g, (all, name, inner) => (/^\?:/.test(inner) && !name ? all : `{${name ?? params[i] ?? `arg${i + 1}`}}${(i++, '')}`)).replace(/\\(.)/g, '$1');
    }
    let expected = 0;
    if (/\bchannels\b/.test(deps)) {
      const routersIn = (m: PyMod, re: RegExp) => descend(m.root, 'call').filter((c) => re.test(c.childForFieldName('function')?.text ?? ''));
      for (const m of mods.values()) for (const c of routersIn(m, /(^|\.)ProtocolTypeRouter$/)) visitChannels(m, c, '', [], true, null);
      for (const m of mods.values()) for (const c of routersIn(m, /(^|\.)URLRouter$/)) if (!seenRouters.has(c.id)) {
        // The outermost call around it holds its middleware.
        let top = c;
        for (let p = c.parent; p && (p.type === 'argument_list' || p.type === 'call'); p = p.parent) if (p.type === 'call') top = p;
        visitChannels(m, top, '', [], false, null);
      }
      for (const m of mods.values()) if (m.assigns.has('websocket_urlpatterns')) for (const { node: v, mod: vm } of [...m.assigns.get('websocket_urlpatterns')!.map((node) => ({ node, mod: m })), ...(later.get(m.assigns.get('websocket_urlpatterns')!.at(-1)!.id) ?? [])]) {
        const had = channelRoutes.length;
        if (!channelRoutes.some((r) => r.mod === vm && r.at.startIndex >= v.startIndex && r.at.endIndex <= v.endIndex)) visitChannels(vm, v, '', [{ v: { ...NO_VERDICT, maybe: 'no URLRouter that mounts these routes was found, so the middleware around them is not known' }, name: 'websocket_urlpatterns' }], false, null);
        if (channelRoutes.length === had) continue;
      }
    }
    /** group_send(group, {"type": "chat.message"}) runs chat_message() of the consumers in the group, which pushes to the client. */
    const groupTopic = (type: string, group: string, cls: PyClass | null, sock: string | null): string => {
      const meth = type.replace(/\./g, '_');
      if (sock && cls && methodOf(cls, meth)) return `${sock} ${type}`;
      const at = [...new Set(channelRoutes.filter((r) => methodOf(r.cls, meth)).map((r) => normPath(routePath(r.path))))];
      return at.length === 1 ? `${at[0]} ${type}` : `${group} ${type}`;
    };

    // ---- routers: Flask app / Blueprint, FastAPI app / APIRouter
    type Dep = { node: Node; mod: PyMod };
    interface Router { key: string; kind: 'flask' | 'fastapi'; prefix: string; deps: string[]; depNodes: Dep[]; parents: { key: string; prefix: string | null; deps: string[]; depNodes: Dep[] }[]; hooks: string[] }
    const routers = new Map<string, Router>();
    const routerKey = (m: PyMod, n: Node | null): string | null => {
      if (!n) return null;
      if (n.type === 'identifier') {
        if (m.assigns.has(n.text) && routers.has(`${m.file}#${n.text}`)) return `${m.file}#${n.text}`;
        const imp = m.imports.get(n.text);
        if (imp) {
          const target = absImport(m, imp.mod);
          const tm = imp.name ? modByName(target) : null;
          if (tm && routers.has(`${tm.file}#${imp.name}`)) return `${tm.file}#${imp.name}`;
          // `from .users import router as users_router`, or a module re-exporting it
          if (tm) return routerKey(tm, { type: 'identifier', text: imp.name } as any);
        }
        return null;
      }
      if (n.type === 'attribute') {
        const r = resolve(m, n.childForFieldName('object'));
        const attr = n.childForFieldName('attribute')!.text;
        if (r?.kind === 'module' && routers.has(`${r.mod.file}#${attr}`)) return `${r.mod.file}#${attr}`;
      }
      return null;
    };
    const depNodes = (list: Node | null): Node[] => (list ? descend(list, 'call').filter((c) => /^(Depends|Security)$/.test(c.childForFieldName('function')?.text ?? '')).map((c) => posArgs(c)[0]).filter(Boolean) : []);
    /** get_session and the like hand out a database session. Nothing but the word "session" then says login, so the function itself has to turn somebody away. */
    const databaseSession = (dep: Node, m: PyMod): boolean => {
      if (!/session/i.test(dep.text) || AUTH_NAME.test(dep.text.replace(/session/gi, '')) || /requir|check|valid/i.test(dep.text)) return false;
      const r = resolve(m, dep);
      return r?.kind !== 'func' || !/HTTPException|\babort\(|\braise\s+\w*(Auth|Unauth|Credential|Permission|Forbidden|HTTP)\w*|\b40[13]\b/.test(r.node.text);
    };
    const depNames = (list: Node | null, m: PyMod): string[] => depNodes(list).filter((d) => !databaseSession(d, m)).map((d) => d.text).filter(Boolean);
    for (const m of mods.values())
      for (const asg of m.root.namedChildren.filter((c) => c.type === 'expression_statement').map((c) => c.namedChildren[0]).filter((c) => c?.type === 'assignment')) {
        const name = asg.childForFieldName('left')?.text ?? '';
        const right = asg.childForFieldName('right');
        if (right?.type !== 'call' || !/^\w+$/.test(name)) continue;
        const q = qualName(m, right.childForFieldName('function'));
        const kind = /(^|\.)(Flask|Blueprint|APIFlask|Quart)$/.test(q) ? 'flask' : /(^|\.)(FastAPI|APIRouter|Starlette)$/.test(q) ? 'fastapi' : null;
        if (!kind) continue;
        const prefix = pyLit(kwArg(right, kind === 'flask' ? 'url_prefix' : 'prefix')) ?? (kind === 'fastapi' ? pyLit(kwArg(right, 'root_path')) ?? '' : '');
        routers.set(`${m.file}#${name}`, { key: `${m.file}#${name}`, kind, prefix: kind === 'fastapi' && /FastAPI$/.test(q) ? '' : prefix, deps: depNames(kwArg(right, 'dependencies'), m), depNodes: depNodes(kwArg(right, 'dependencies')).map((node) => ({ node, mod: m })), parents: [], hooks: [] });
      }
    for (const m of mods.values())
      for (const call of descend(m.root, 'call')) {
        const fn = call.childForFieldName('function');
        if (fn?.type !== 'attribute') continue;
        const meth = fn.childForFieldName('attribute')!.text;
        if (meth !== 'register_blueprint' && meth !== 'include_router' && !(meth === 'blueprint' && /\bsanic\b/.test(deps))) continue;
        const parent = routerKey(m, fn.childForFieldName('object'));
        const child = routerKey(m, posArgs(call)[0] ?? kwArg(call, 'router') ?? kwArg(call, 'blueprint'));
        if (!child || !routers.has(child)) continue;
        routers.get(child)!.parents.push({ key: parent ?? '', prefix: pyLit(kwArg(call, meth === 'include_router' ? 'prefix' : 'url_prefix')), deps: depNames(kwArg(call, 'dependencies'), m), depNodes: depNodes(kwArg(call, 'dependencies')).map((node) => ({ node, mod: m })) });
      }
    // before_request hooks that check auth
    for (const m of mods.values())
      for (const fnNode of descend(m.root, 'function_definition'))
        for (const d of decoratorsOf(fnNode)) {
          const e = decoExpr(d);
          const t = e?.type === 'call' ? e.childForFieldName('function') : e;
          if (t?.type !== 'attribute' || !/^before_(app_)?request$/.test(t.childForFieldName('attribute')!.text)) continue;
          const rk = routerKey(m, t.childForFieldName('object'));
          const body = fnNode.childForFieldName('body')?.text ?? '';
          if (rk && (AUTH_NAME.test(fnName(fnNode)) || /abort\(\s*401|Unauthorized|jwt|verify_jwt|Authorization|current_user|login/i.test(body))) routers.get(rk)!.hooks.push(fnName(fnNode));
        }
    const fullPrefix = (key: string, seen = new Set<string>()): string => {
      const r = routers.get(key);
      if (!r || seen.has(key)) return '';
      seen.add(key);
      const p = r.parents[0];
      if (!p) return r.prefix;
      const own = r.kind === 'flask' ? p.prefix ?? r.prefix : joinPath(p.prefix ?? '', r.prefix);
      return joinPath(fullPrefix(p.key, seen), own);
    };
    /** Every dependency declared on a router, its parents and where it is included. */
    const routerDeps = (key: string, seen = new Set<string>()): Dep[] => {
      const r = routers.get(key);
      if (!r || seen.has(key)) return [];
      seen.add(key);
      return [...r.depNodes, ...r.parents.flatMap((p) => [...p.depNodes, ...routerDeps(p.key, seen)])];
    };
    const routerGuards = (key: string, seen = new Set<string>()): string[] => {
      const r = routers.get(key);
      if (!r || seen.has(key)) return [];
      seen.add(key);
      return [...r.deps, ...r.hooks, ...r.parents.flatMap((p) => [...p.deps, ...routerGuards(p.key, seen)])].filter((d) => AUTH_NAME.test(d));
    };

    // ---- endpoints
    const seen = new Set<string>();
    /** `authn`: what the connection proved, for a message sent over it. */
    interface SocketOpts { event: string | null; authn?: any; any?: boolean; handshake?: boolean; proofs?: Proof[]; style?: Style; more?: PyFn[]; payload?: string[]; none?: string }
    const addEndpoint = (o: { method: string; path: string; fn: Node | null; mod: PyMod; cls?: PyClass | null; cite: any; symbol: string; guards: string[]; anonymous?: boolean; scheme?: string | null; fastapi?: boolean; roles?: string[]; socket?: SocketOpts; grpc?: { fields: any[]; proofs: Proof[]; mapped: any; cert: boolean } }) => {
      expected++;
      const full = normPath(routePath(o.path || '/'));
      const at = o.socket?.event ? `${full} ${o.socket.event}` : full;
      const key = `${svc}|${o.method}|${at}`;
      if (seen.has(key)) return;
      seen.add(key);
      const fields = new Map<string, any>();
      const signals = newSignals();
      const steps: Step[] = [];
      if (o.fn && o.fastapi) fastapiParams(o.fn, o.mod, full, fields, signals, o.guards);
      if (o.fn) walk(o.fn, o.mod, o.cls ?? null, key, steps, fields, signals, new Set(), 0);
      for (const x of o.socket?.more ?? []) walk(x.node, x.mod, x.cls, key, steps, fields, signals, new Set(), 0);
      if (o.fn && o.socket) for (const x of [o.fn, ...(o.socket.more ?? []).map((y) => y.node)]) messageFields(x, o.socket.event, fields, o.socket.payload);
      for (const p of [...full.matchAll(/\{(\w+)\}/g)].map((x) => x[1])) if (!fields.has(`path.${p}`)) fields.set(`path.${p}`, { name: p, location: 'path', required: true });
      const ep: any = {
        key, service: svc, protocol: o.socket ? 'WebSocket' : o.grpc ? 'gRPC' : 'REST', method: o.method, path: at, ...(o.socket?.any ? { any_path: true } : {}), ...(o.socket?.handshake ? { handshake: true } : {}),
        handler: { file: ctx.rel(o.mod.file), symbol: o.fn ? o.symbol : null, ...(o.fn ? { line_start: o.fn.startPosition.row + 1, line_end: o.fn.endPosition.row + 1 } : {}) },
        citations: [o.cite], request_schema: [...fields.values()],
      };
      if (o.grpc) { ep.request_schema = o.grpc.fields; ep.citations.push(o.grpc.mapped); }
      Object.assign(ep, authOf(o.cite, { route: o.guards, global: [], anonymous: o.anonymous, scheme: o.scheme, signals, roles: o.roles, socket: !!o.socket }));
      ep.input_validation = validationOf(o.cite, signals.validators, ep.request_schema, !!o.socket);
      if (o.socket) {
        const s = o.socket, h = o.fn ? { node: o.fn, mod: o.mod, cls: o.cls ?? null } : null;
        const d = o.fn && o.fastapi ? depProofs(o.fn, o.mod) : null;
        const own = socketAuth(o.cite, [...(s.proofs ?? []), ...(d?.proofs ?? []), ...(h ? [{ v: check(h, s.style ?? 'fn', full, d ?? {}) }] : [])], s.none ?? 'No check found when the socket connects');
        if (s.event && own.authn.mechanism !== 'None') own.authn.notes = 'Checked inside the message handler; the connection itself is not covered by it';
        // A message is sent over a connection that was checked (or not) when it opened.
        const inherits = s.event && s.authn && (own.authn.mechanism === 'None' || (own.authn.mechanism === 'Unknown' && s.authn.mechanism !== 'None'));
        const roles = own.authz.rules ?? o.roles;
        Object.assign(ep, inherits ? { authn: s.authn, authz: { ...own.authz, model: s.authn.mechanism === 'None' ? 'None' : 'Unknown' } } : own);
        if (roles?.length && ep.authn.mechanism !== 'None') ep.authz = { ...ep.authz, model: 'RBAC', rules: roles };
      }
      if (o.grpc) {
        Object.assign(ep, socketAuth(o.cite, o.grpc.proofs, 'No interceptor or token check found for this method'));
        if (o.grpc.cert && ep.authn.mechanism === 'None') ep.authn = { ...ep.authn, mechanism: 'mTLS_Client_Cert', notes: 'The server only takes connections with a client certificate' };
      }
      ep.execution_steps = emitSteps(svc, key, steps, stores, out.outbound_calls);
      out.endpoints.push(ep);
    };
    const decoGuards = (fn: Node, m: PyMod | null = null): { guards: string[]; roles: string[]; anonymous: boolean; deps: string[] } => {
      const guards: string[] = [];
      const roles: string[] = [];
      let anonymous = false;
      const deps: string[] = [];
      for (const d of decoratorsOf(fn)) {
        const e = decoExpr(d);
        const name = (e?.type === 'call' ? e.childForFieldName('function')?.text : e?.text) ?? '';
        if (/permission_classes$/.test(name) && e?.type === 'call') {
          const list = posArgs(e)[0]?.text ?? '';
          if (/AllowAny/.test(list)) anonymous = true;
          else guards.push(...list.replace(/[[\]()\s]/g, '').split(',').filter(Boolean));
          continue;
        }
        if (/(^|\.)(route|get|post|put|delete|patch|api_route|api_view|require_http_methods|require_(GET|POST|safe))$/.test(name)) {
          if (e?.type === 'call') deps.push(...(m ? depNames(kwArg(e, 'dependencies'), m) : []));
          continue;
        }
        if (AUTH_NAME.test(name) || /required$/.test(name)) {
          guards.push(name);
          if (/role|admin|permission|staff|superuser/i.test(e?.text ?? '')) roles.push(e!.text.slice(0, 80));
        }
      }
      return { guards, roles, anonymous, deps: deps.filter((d) => AUTH_NAME.test(d)) };
    };

    /** Message fields of a socket handler: an event's payload argument, or what receive_json / json.loads returned. */
    const messageFields = (fn: Node, event: string | null, fields: Map<string, any>, payload: string[] = []) => {
      const text = fn.childForFieldName('body')?.text ?? '';
      const read_ = (v: string) => [...text.matchAll(new RegExp(`\\b${v}\\s*(?:\\[\\s*['"](\\w+)['"]\\s*\\]|\\.get\\(\\s*['"](\\w+)['"])`, 'g'))].map((x) => x[1] ?? x[2]);
      const add = (name: string) => fields.set(`message.${name}`, { name, location: 'message' });
      if (event)
        for (const p of fn.childForFieldName('parameters')?.namedChildren ?? []) {
          const name = (p.type === 'identifier' ? p : p.childForFieldName('name') ?? p.namedChildren[0])?.text ?? '';
          if (!name || /^(self|sid|environ|args|kwargs)$/.test(name)) continue;
          const used = read_(name);
          (used.length ? used : [name]).forEach(add);
        }
      else {
        for (const x of text.matchAll(/(\w+)[ \t]*(?::[ \t]*[\w.[\], ]+)?=\s*(?:(?:await\s+)?[\w.]+\.receive_json\(|(?:u|or|simple)?json\.loads\(|(?:\w+\.)*json_decode\(|(?:msg|message)\.json\(\))/g)) read_(x[1]).forEach(add);
        for (const p of paramsOf(fn)) if (payload.includes(p.name)) read_(p.name).forEach(add);
      }
    };
    /** Everything a socket route needs besides its path: what ran before it, and the other functions of its handler class. */
    interface SocketReg { path: string; m: PyMod; at: Node; h: PyFn; style: Style; proofs?: Proof[]; more?: PyFn[]; symbol?: string; payload?: string[]; any?: boolean; none?: string }
    const addSocket = (r: SocketReg) => addEndpoint({ method: 'WS', path: r.path, fn: r.h.node, mod: r.h.mod, cls: r.h.cls, cite: ctx.cite(r.m.file, r.at), symbol: r.symbol ?? `${r.h.cls ? r.h.cls.name : r.h.mod.dotted}.${fnName(r.h.node)}`, guards: [], socket: { event: null, proofs: r.proofs, style: r.style, more: r.more, payload: r.payload, any: r.any, none: r.none } });
    const methodsOf = (c: PyClass, names: string[]): PyFn[] => names.map((n) => methodOf(c, n)).filter((x): x is { node: Node; cls: PyClass } => !!x).map((x) => ({ node: x.node, mod: modOf(x.cls), cls: c }));
    /** A handler class: `first` is what runs when the socket opens. Without it, the framework accepts everyone. */
    const addSocketClass = (c: PyClass, first: string[], rest: string[], r: Omit<SocketReg, 'h' | 'symbol' | 'more'>) => {
      const open = methodsOf(c, first), more = methodsOf(c, rest);
      const own = open.flatMap((h) => decoProofs(h.node, h.mod, null));
      const proofs = [...(r.proofs ?? []), ...own, ...open.slice(1).map((h) => ({ v: check(h, r.style, normPath(routePath(r.path))) }))];
      if (!open.length && !more.length) { expected++; return; }
      const h = open[0] ?? more[0];
      addSocket({ ...r, h, style: open.length ? r.style : 'connect', proofs, more: [...open.slice(1), ...(open.length ? more : more.slice(1))], symbol: `${c.name}.${fnName(h.node)}` });
    };
    /** Sanic writes <name:type> where Flask writes <type:name>. */
    const sanicPath = (p: string) => (/\bsanic\b/.test(deps) ? p.replace(/<(\w+):[^>]+>/g, '<$1>') : p);
    /** Functions whose decorators match, with the decorator's receiver. */
    const hooked = (re: RegExp) => [...mods.values()].flatMap((m) => descend(m.root, 'function_definition').flatMap((fn) => decoratorsOf(fn).flatMap((d) => {
      const e = decoExpr(d), f = e?.type === 'call' ? e.childForFieldName('function') : e;
      return f?.type === 'attribute' && re.test(f.childForFieldName('attribute')!.text) ? [{ fn, m, on: f.childForFieldName('object')!, attr: f.childForFieldName('attribute')!.text, args: e!.type === 'call' ? posArgs(e!) : [] }] : [];
    })));
    const valueOf = (m: PyMod, n: Node | null | undefined): { node: Node; mod: PyMod } | null => { const r = resolve(m, n); return r?.kind === 'value' ? r : null; };
    /** A route path: a literal, or a module constant or a concatenation of them. Null when it is only known at run time. */
    function pathOf(m: PyMod, n: Node | null | undefined, depth = 0): string | null {
      if (!n || depth > 5) return null;
      if (pyLit(n) != null) return pyLit(n);
      if (n.type === 'parenthesized_expression') return pathOf(m, n.namedChildren[0], depth + 1);
      if (n.type === 'binary_operator' && n.childForFieldName('operator')?.text === '+') { const l = pathOf(m, n.childForFieldName('left'), depth + 1), r = pathOf(m, n.childForFieldName('right'), depth + 1); return l != null && r != null ? l + r : null; }
      if (n.type === 'string') { const parts = n.namedChildren.filter((c) => /^(interpolation|string_content|escape_sequence)$/.test(c.type)).map((c) => (c.type === 'interpolation' ? pathOf(m, c.childForFieldName('expression') ?? c.namedChildren[0], depth + 1) : c.text)); return parts.every((p) => p != null) ? parts.join('') : null; }
      const v = /^(identifier|attribute)$/.test(n.type) ? valueOf(m, n) : null;
      return v ? pathOf(v.mod, v.node, depth + 1) : null;
    }
    /** The prefixes a Starlette route is reached under: Mount("/api", routes=[...]), Mount("/api", app=Router(routes=[...])), app.mount("/api", sub). */
    function mountsOf(m: PyMod, n: Node, depth = 0): string[] {
      let prefix = '', top = n;
      for (let c: Node = n, p = n.parent; p; c = p, p = p.parent) {
        if (/statement$|^block$|^module$|^assignment$/.test(p.type)) break;
        top = p;
        if (p.type !== 'call') continue;
        const name = p.childForFieldName('function')?.text ?? '';
        if (/(^|\.)Mount$|\.mount$/.test(name)) prefix = joinPath(pathOf(m, posArgs(p)[0] ?? kwArg(p, 'path')) ?? '{prefix}', prefix);
        // routes.append(WebSocketRoute(...)) belongs where the list goes.
        const list = /\.(append|extend|insert)$/.test(name) ? valueOf(m, p.childForFieldName('function')!.childForFieldName('object')) : null;
        if (list && depth < 5) return mountsOf(list.mod, list.node, depth + 1).map((x) => joinPath(x, prefix));
      }
      if (depth > 4 || top.parent?.type !== 'assignment') return [prefix];
      // chat = Router(routes=[...]) or routes = [...], used by name in another call.
      const v = top.parent.childForFieldName('right')!, found: string[] = [];
      const uses = [...mods.values()].flatMap((o) => descend(o.root, ['identifier', 'attribute']).filter((x) => x.parent!.type !== 'attribute' && x.parent!.childForFieldName('name')?.startIndex !== x.startIndex && valueOf(o, x)?.node.id === v.id && x.startIndex !== top.parent!.childForFieldName('left')!.startIndex).map((x) => ({ o, x })));
      for (const { o, x } of uses) {
        const call = x.parent!.type === 'keyword_argument' ? x.parent!.parent!.parent! : x.parent!.type === 'argument_list' ? x.parent!.parent! : null;
        const name = call?.childForFieldName('function')?.text ?? '';
        const mounted = /(^|\.)(Mount|Router|Starlette|FastAPI)$|\.mount$/.test(name) || /^(list|list_splat|binary_operator)$/.test(x.parent!.type);
        if (mounted) found.push(...mountsOf(o, x, depth + 1));
      }
      return found.length ? [...new Set(found.map((x) => joinPath(x, prefix)))] : [prefix];
    }
    const madeBy = (v: { node: Node; mod: PyMod } | null, re: RegExp) => v?.node.type === 'call' && re.test(qualName(v.mod, v.node.childForFieldName('function')));
    /** Functions that run before every request of the app or blueprint a socket route hangs on. */
    function hookProofs(m: PyMod, obj: Node, full: string, lib: 'flask' | 'quart' | 'sanic'): Proof[] {
      const here = valueOf(m, obj);
      const re = lib === 'sanic' ? /^(middleware|on_request)$/ : lib === 'quart' ? /^before_(app_)?websocket$/ : /^before_(app_)?request$/;
      return hooked(re).filter((k) => !(k.attr === 'middleware' && k.args.length && pyLit(k.args[0]) !== 'request')).filter((k) => {
        const v = valueOf(k.m, k.on);
        return !v || v.node.id === here?.node.id || /_app_/.test(k.attr) || madeBy(v, /(^|\.)(Flask|APIFlask|Quart|Sanic)$/);
      }).map((k) => ({ v: check({ node: k.fn, mod: k.m, cls: null }, 'hook', full), name: fnName(k.fn) }));
    }
    /** What stands in front of a function route: FastAPI dependencies, before_request hooks and decorators below the route. */
    function routeProofs(m: PyMod, fn: Node, d: Node, rk: string | null, full: string, obj: Node): Proof[] {
      const v = valueOf(m, obj);
      const sockArg = v && madeBy(v, /(^|\.)Sock$/) ? posArgs(v.node)[0] ?? null : null;
      // Flask-Sockets answers before Flask sees the request, so its hooks do not run.
      const lib = madeBy(v, /(^|\.)(Sockets|FastAPI|APIRouter|Starlette)$/) || routers.get(rk ?? '')?.kind === 'fastapi' ? null : /\bsanic\b/.test(deps) ? 'sanic' : /\bquart\b/.test(deps) ? 'quart' : 'flask';
      const list = (rk ? routerDeps(rk) : []).map((x) => depVerdict(x.node, x.mod)).filter((x): x is Proof => !!x);
      const e = decoExpr(d);
      const own = e?.type === 'call' && kwArg(e, 'dependencies') ? depNodes(kwArg(e, 'dependencies')).map((x) => depVerdict(x, m)).filter((x): x is Proof => !!x) : [];
      return [...list, ...own, ...(lib ? hookProofs(sockArg ? v!.mod : m, sockArg ?? obj, full, lib) : []), ...decoProofs(fn, m, d, full)];
    }

    function socketLibraries() {
      // Django Channels
      for (const r of channelRoutes) {
        const handlers = [...r.cls.methods].filter(([, fn]) => { const p = paramsOf(fn); return p.length === 1 && /^(event|message|msg|evt)$/.test(p[0].name); }).map(([n]) => n);
        // The innermost middleware that fills scope["user"] has the last word on who the caller is.
        const fills = [...r.proofs].reverse().find((p) => p.user);
        const token = fills ? (fills.v.proves && fills.v.proves !== 'user' ? fills : undefined) : r.proofs.find((p) => p.v.proves && p.v.proves !== 'user');
        addSocketClass(r.cls, ['connect', 'websocket_connect'], ['receive', 'receive_json', 'websocket_receive', 'disconnect', ...handlers.filter((x) => !/^(connect|websocket_\w+|receive(_json)?|disconnect)$/.test(x))], {
          path: r.path, m: r.mod, at: r.at, style: 'accept', payload: ['content'],
          // scope["user"] is as good as the middleware that filled it.
          proofs: r.proofs,
          none: 'No check found when the socket connects: the consumer accepts everyone',
        });
        const ep = out.endpoints.find((e) => e.key === `${svc}|WS|${normPath(routePath(r.path))}`);
        if (ep?.authn.mechanism === 'Session_Cookie' && !ep.authn.issuer_or_verifier) {
          if (!r.mounted && r.proofs.some((p) => p.name === 'websocket_urlpatterns')) Object.assign(ep, { authn: { ...ep.authn, mechanism: 'Unknown', notes: 'The consumer refuses anonymous users, but no URLRouter that mounts it was found, so what tells who the user is cannot be seen' }, authz: { model: 'Unknown', source: 'parser' } });
          else if (fills && !token && !/^AuthMiddleware/.test(fills.name ?? '')) Object.assign(ep, { authn: { ...ep.authn, mechanism: 'Unknown', notes: `The consumer refuses anonymous users, but ${fills.name} sets who the user is and was not seen to verify it` }, authz: { model: 'Unknown', source: 'parser' } });
          else if (token) Object.assign(ep.authn, { mechanism: token.v.proves === 'jwt' ? 'JWT_Custom' : 'Custom_Middleware', issuer_or_verifier: token.name, notes: `The consumer refuses callers ${token.name} did not identify` });
          else if (!r.proofs.some((p) => /^(AuthMiddlewareStack|AuthMiddleware|SessionMiddlewareStack)$/.test(p.name ?? '')) && r.proofs.every((p) => !p.v.maybe)) Object.assign(ep, { authn: { ...ep.authn, mechanism: 'Unknown', notes: 'The consumer refuses anonymous users, but the middleware that would tell who the user is was not found or does not check a token' }, authz: { model: 'Unknown', source: 'parser' } });
          else if (r.proofs.some((p) => p.v.maybe) && !r.proofs.some((p) => /^AuthMiddleware/.test(p.name ?? ''))) Object.assign(ep.authn, { mechanism: 'Custom_Middleware', issuer_or_verifier: r.proofs.find((p) => p.v.maybe)!.name, notes: 'The consumer refuses callers this middleware did not identify' });
        }
      }
      // Starlette: WebSocketRoute("/ws", endpoint) under Mount("/api", routes=[...]); FastAPI / Starlette add_websocket_route()
      if (/starlette|fastapi/.test(deps)) for (const m of mods.values()) {
        const endpoint = (n: Node | null | undefined, path: string, at: Node, proofs: Proof[]) => {
          const r = resolve(m, n);
          if (r?.kind === 'class') addSocketClass(r.cls, ['on_connect', '__call__'].slice(0, 1), ['on_receive', 'on_disconnect'], { path, m, at, style: 'accept', payload: ['data'], proofs });
          else if (r?.kind === 'func') { const d = depProofs(r.node, r.mod); addSocket({ path, m, at, h: { node: r.node, mod: r.mod, cls: r.cls ?? null }, style: 'fn', proofs: [...proofs, ...decoProofs(r.node, r.mod, null), ...d.proofs] }); }
          else expected++;
        };
        for (const c of descend(m.root, 'call')) {
          const f = c.childForFieldName('function')!, a = posArgs(c);
          if (/(^|\.)WebSocketRoute$/.test(f.text)) {
            const raw = pathOf(m, a[0] ?? kwArg(c, 'path'));
            if (raw == null) { expected++; continue; }
            for (const prefix of mountsOf(m, c)) endpoint(a[1] ?? kwArg(c, 'endpoint'), joinPath(prefix, raw), c, []);
          } else if (f.type === 'attribute' && /^add_(api_)?websocket_route$/.test(f.childForFieldName('attribute')!.text)) {
            const raw = pathOf(m, a[0] ?? kwArg(c, 'path')), rk = routerKey(m, f.childForFieldName('object'));
            if (raw == null) expected++;
            else endpoint(a[1] ?? kwArg(c, 'route') ?? kwArg(c, 'endpoint'), joinPath(rk ? fullPrefix(rk) : '', raw), c, (rk ? routerDeps(rk) : []).map((x) => depVerdict(x.node, x.mod)).filter((x): x is Proof => !!x));
          }
        }
        for (const cn of descend(m.root, 'class_definition')) for (const d of decoratorsOf(cn)) {
          const e = decoExpr(d), f = e?.type === 'call' ? e.childForFieldName('function') : null;
          const raw = f?.type === 'attribute' && f.childForFieldName('attribute')!.text === 'websocket_route' ? pyLit(posArgs(e!)[0]) : null, rk = raw != null ? routerKey(m, f!.childForFieldName('object')) : null;
          if (raw != null) endpoint(cn.childForFieldName('name'), joinPath(rk ? fullPrefix(rk) : '', raw), d, []);
        }
      }
      // Sanic: app.add_websocket_route(handler, "/feed")
      if (/\bsanic\b/.test(deps)) for (const m of mods.values()) for (const c of descend(m.root, 'call')) {
        const f = c.childForFieldName('function')!;
        if (f.type !== 'attribute' || f.childForFieldName('attribute')!.text !== 'add_websocket_route') continue;
        const [hn, pn] = posArgs(c), r = resolve(m, hn), lit = pyLit(pn ?? kwArg(c, 'uri')), raw = lit == null ? null : sanicPath(lit), obj = f.childForFieldName('object')!, rk = routerKey(m, obj);
        if (raw == null || r?.kind !== 'func') { expected++; continue; }
        const path = joinPath(rk ? fullPrefix(rk) : '', raw);
        addSocket({ path, m, at: c, h: { node: r.node, mod: r.mod, cls: null }, style: 'fn', proofs: [...hookProofs(m, obj, normPath(routePath(path)), 'sanic'), ...decoProofs(r.node, r.mod, null)] });
      }
      if (/\baiohttp\b/.test(deps)) aiohttpSockets();
      // Tornado: (r"/ws/(\w+)", Handler), url(...), URLSpec(...), Rule(PathMatches(...), Handler)
      if (/\btornado\b/.test(deps)) for (const m of mods.values()) for (const n of descend(m.root, ['tuple', 'call'])) {
        const items = n.type === 'tuple' ? n.namedChildren : /(^|\.)(url|URLSpec|Rule)$/.test(n.childForFieldName('function')?.text ?? '') ? posArgs(n) : [];
        const r = items.length >= 2 && /^(identifier|attribute)$/.test(items[1].type) ? resolve(m, items[1]) : null;
        if (r?.kind !== 'class' || !isTornadoSocket(r.cls)) continue;
        const raw = pyLit(items[0].type === 'call' ? posArgs(items[0])[0] : items[0]);
        if (raw == null) { expected++; continue; }
        const open = methodOf(r.cls, 'open');
        addSocketClass(r.cls, ['prepare', 'get', 'open'], ['on_message', 'on_close'], { path: socketRegex(raw, open ? paramsOf(open.node).map((p) => p.name) : []), m, at: n, style: 'connect', payload: ['message'] });
      }
    }
    /** aiohttp: a handler that prepares a web.WebSocketResponse, on the application (and its middlewares) that routes to it. */
    function aiohttpSockets() {
      type App = { node: Node; mod: PyMod };
      const isApp = (v: { node: Node; mod: PyMod } | null) => madeBy(v, /(^|\.)web\.Application$|^aiohttp\.web\.Application$/);
      const calls = [...mods.values()].flatMap((m) => descend(m.root, 'call').map((c) => ({ c, m, attr: c.childForFieldName('function')?.type === 'attribute' ? c.childForFieldName('function')!.childForFieldName('attribute')!.text : '', obj: c.childForFieldName('function')?.childForFieldName('object') ?? null })));
      const apps = calls.filter((x) => isApp({ node: x.c, mod: x.m })).map((x): App => ({ node: x.c, mod: x.m }));
      const appOf = (m: PyMod, n: Node | null | undefined, depth = 0): App | null => {
        if (!n || depth > 5) return null;
        if (n.type === 'attribute' && n.childForFieldName('attribute')!.text === 'router') return appOf(m, n.childForFieldName('object'), depth + 1);
        if (isApp({ node: n, mod: m })) return { node: n, mod: m };
        const fn = enclosing(m, n)?.node ?? null;
        const local = fn && n.type === 'identifier' ? localAssign(fn, n.text, n) : null;
        if (local) return appOf(m, local, depth + 1);
        if (fn && n.type === 'identifier') {
          // def setup_routes(app): ... called with the application
          const i = paramsOf(fn).findIndex((p) => p.name === n.text);
          if (i >= 0) { for (const x of calls) { const r = resolve(x.m, x.c.childForFieldName('function')); if (r?.kind === 'func' && r.node.id === fn.id) return appOf(x.m, posArgs(x.c)[i], depth + 1); } return null; }
        }
        const v = valueOf(m, n);
        if (v) return appOf(v.mod, v.node, depth + 1);
        // app = make_app()
        const made = n.type === 'call' ? resolve(m, n.childForFieldName('function')) : null;
        return made?.kind === 'func' ? descend(made.node, 'return_statement').map((x) => appOf(made.mod, x.namedChildren[0], depth + 1)).find(Boolean) ?? null : null;
      };
      const subs = calls.filter((x) => x.attr === 'add_subapp').map((x) => ({ prefix: pyLit(posArgs(x.c)[0]) ?? '', app: appOf(x.m, posArgs(x.c)[1]), parent: appOf(x.m, x.obj) }));
      const layers = (a: App): { h: PyFn | null; name: string }[] => {
        const lists = [{ n: kwArg(a.node, 'middlewares'), m: a.mod }, ...calls.filter((x) => /^(append|extend)$/.test(x.attr) && /\.middlewares$/.test(x.obj?.text ?? '') && appOf(x.m, x.obj!.childForFieldName('object'))?.node.id === a.node.id).map((x) => ({ n: posArgs(x.c)[0] as Node | null, m: x.m }))];
        return lists.flatMap(({ n, m }) => { const v = n?.type === 'identifier' ? valueOf(m, n) : null; const l = v ?? (n ? { node: n, mod: m } : null); return !l ? [] : (l.node.type === 'list' ? l.node.namedChildren : [l.node]).map((x) => { const f = x.type === 'call' ? x.childForFieldName('function')! : x, r = resolve(l.mod, f); return { h: r?.kind === 'func' ? { node: x.type === 'call' ? innermost(r.node) : r.node, mod: r.mod, cls: null } : null, name: f.text }; }); });
      };
      const mount = (a: App | null, depth = 0): { prefix: string; layers: { h: PyFn | null; name: string }[] } => {
        if (!a || depth > 4) return { prefix: '', layers: [] };
        const s = subs.find((x) => x.app?.node.id === a.node.id), up = s ? mount(s.parent, depth + 1) : { prefix: '', layers: [] };
        return { prefix: s ? joinPath(up.prefix, s.prefix) : '', layers: [...up.layers, ...layers(a)] };
      };
      const upgrades = (h: PyFn, depth = 0): boolean => {
        const b = h.node.childForFieldName('body');
        return !!b && (/\bWebSocketResponse\(/.test(b.text) || (depth < 2 && descend(b, 'call').some((c) => { const t = targetOf(c, h.node, h.mod, h.cls); return !!t && upgrades(t, depth + 1); })));
      };
      const reg = (m: PyMod, at: Node, raw: string | null, hn: Node | null | undefined, fn: PyFn | null, app: App | null) => {
        const r = fn ? null : resolve(m, hn);
        const viewGet = r?.kind === 'class' ? methodOf(r.cls, 'get') : null;
        const h = fn ?? (r?.kind === 'func' ? { node: r.node, mod: r.mod, cls: r.cls ?? null } : viewGet ? { node: viewGet.node, mod: modOf(viewGet.cls), cls: (r as any).cls } : hn ? methodRef(m, hn) : null);
        if (!h || !upgrades(h)) return;
        if (raw == null) { expected++; return; }
        const on = app ?? (apps.length === 1 ? apps[0] : null), mt = mount(on);
        const path = joinPath(mt.prefix, raw), full = normPath(routePath(path));
        const lost: Proof[] = !on && apps.some((a) => layers(a).length) ? [{ v: { ...NO_VERDICT, maybe: 'which application this route belongs to could not be followed, so its middlewares are not known' }, name: 'web.Application' }] : [];
        addSocket({ path, m, at, h, style: 'fn', proofs: [...mt.layers.map((l) => ({ v: l.h ? check(l.h, 'mw', full) : namedGuard(l.name), name: l.name })), ...decoProofs(h.node, h.mod, fn ? at : null, full), ...lost] });
      };
      /** self.on_ws or handlers.on_ws given as a route handler. */
      const methodRef = (m: PyMod, n: Node): PyFn | null => {
        const e = n.type === 'attribute' ? enclosing(m, n) : null, c = e ? classOfExpr(n.childForFieldName('object')!, e.node, m, e.cls) : null, x = c ? methodOf(c, n.childForFieldName('attribute')!.text) : null;
        return x ? { node: x.node, mod: modOf(x.cls), cls: c } : null;
      };
      for (const { c, m, attr, obj } of calls) {
        const a = posArgs(c), off = attr === 'add_route' || attr === 'route' ? 1 : 0;
        // app.router.add_resource("/ws").add_route("GET", handler), or the resource kept in a variable first
        const kept = attr === 'add_route' && obj ? (obj.type === 'identifier' ? (() => { const e = enclosing(m, obj), l = e ? localAssign(e.node, obj.text, obj) : null; return l ? { node: l, mod: m } : valueOf(m, obj); })() : { node: obj, mod: m }) : null;
        const resource = kept?.node.type === 'call' && /\.add_resource$/.test(kept.node.childForFieldName('function')?.text ?? '') ? kept : null;
        if (/^add_(get|route|view)$/.test(attr) && !resource) reg(m, c, pathOf(m, a[off]), a[off + 1] ?? kwArg(c, 'handler'), null, appOf(m, obj));
        else if (attr === 'add_route' && resource) reg(m, c, pathOf(m, posArgs(resource.node)[0] ?? kwArg(resource.node, 'path')), a[1] ?? kwArg(c, 'handler'), null, appOf(resource.mod, resource.node.childForFieldName('function')!.childForFieldName('object')));
        // app.add_routes([web.get("/ws", handler)])
        else if (/^(get|route|view)$/.test(attr) && /(^|\.)web$/.test(qualName(m, obj))) {
          let to: App | null = null;
          for (let p = c.parent; p; p = p.parent) if (p.type === 'call' && /\.add_routes$/.test(p.childForFieldName('function')?.text ?? '')) to = appOf(m, p.childForFieldName('function')!.childForFieldName('object'));
          reg(m, c, pathOf(m, a[off]), a[off + 1], null, to);
        }
      }
      for (const m of mods.values()) for (const fn of descend(m.root, 'function_definition')) for (const d of decoratorsOf(fn)) {
        const e = decoExpr(d), f = e?.type === 'call' ? e.childForFieldName('function') : null;
        const attr = f?.type === 'attribute' ? f.childForFieldName('attribute')!.text : '';
        const table = /^(get|route)$/.test(attr) ? valueOf(m, f!.childForFieldName('object')) : null;
        if (!madeBy(table, /(^|\.)RouteTableDef$/)) continue;
        const use = calls.find((x) => x.attr === 'add_routes' && valueOf(x.m, posArgs(x.c)[0])?.node.id === table!.node.id);
        reg(m, d, pathOf(m, posArgs(e!)[attr === 'route' ? 1 : 0]), null, { node: fn, mod: m, cls: enclosingClass(fn) }, use ? appOf(use.m, use.obj) : null);
      }
    }


    if (/\bgrpc/.test(deps)) grpcServers();
    /** gRPC: add_QuotesServicer_to_server(Quotes(), server), one endpoint per method, guarded by the server's interceptors. */
    function grpcServers() {
      const around = (n: Node): Node => { for (let p = n.parent; p; p = p.parent) if (p.type === 'function_definition') return p; let r = n; while (r.parent) r = r.parent; return r; };
      const every = [...mods.values()].flatMap((m) => descend(m.root, 'call').map((c) => ({ c, m, f: c.childForFieldName('function')?.text ?? '' })));
      const servers = every.filter((x) => /^grpc(\.aio)?\.server$/.test(x.f));
      const valueAt = (n: Node, m: PyMod): Node | null => (n.type !== 'identifier' ? n : localAssign(around(n), n.text, n) ?? (() => { const r = resolveIdent(m, n.text); return r?.kind === 'value' ? r.node : null; })());
      const vars = (fn: Node, re: RegExp) => descend(fn, 'assignment').filter((a) => re.test(a.childForFieldName('right')?.text ?? '')).map((a) => a.childForFieldName('left')!.text).filter((x) => /^\w+$/.test(x));
      const RPC = /\.(?:unary|stream)_(?:unary|stream)\b/;
      /** What the general reading of a handler does not know about gRPC: how it refuses, and what lets a call on. */
      const lang: FlowLang<PyFn> = {
        ...flow,
        hard: (style) => new RegExp(`${flow.hard(style).source}|set_code\\([^)]*(?:UNAUTHENTICATED|PERMISSION_DENIED)\\)[\\s\\S]*\\breturn\\b`, 'i'),
        through: (style, h) => {
          if (style !== 'mw') return /(?!)/;
          // Fetching the handler does not run it: returning it does.
          if (fnName(h.node) === 'intercept_service') return new RegExp(`\\breturn\\s+(?:await\\s+)?(?:continuation\\(|(?:${['continuation', ...vars(h.node, /\bcontinuation\(/)].join('|')})\\b)`);
          let top = h.node;
          for (let p: Node | null = h.node; p; p = p.parent) if (p.type === 'function_definition') top = p;
          return new RegExp(`${flow.through(style, h).source}|\\.(?:unary|stream)_(?:unary|stream)\\(|\\b(?:${['behaviou?r', ...vars(top, RPC)].join('|')})\\(`);
        },
      };
      const say = (v: Verdict, text: string): Verdict => (!v.by && !v.maybe && (!v.why || /^it reads a credential/.test(v.why)) && DENIES.test(text) ? { ...NO_VERDICT, maybe: UNREAD } : v);
      const look = (h: PyFn, style: Style, full: string) => judge(lang, h, style, { full });
      const intercepted = (c: PyClass, kind: string | undefined, full: string): Verdict => {
        const at = methodOf(c, 'intercept_service') ?? methodOf(c, 'intercept');
        if (!at) return say(NO_VERDICT, c.node.text);
        // The method and what it uses of its class: a refusal made in __init__ and never returned refuses nobody.
        const code = [at.node.text, ...[...new Set([...at.node.text.matchAll(/\bself\.(\w+)/g)].map((x) => x[1]))].map((x) => methodOf(c, x)?.node.text ?? (c.attrs.has(x) ? methodOf(c, '__init__')?.node.text : '') ?? '')].join('\n');
        const h = { node: at.node, mod: modOf(at.cls), cls: c }, v = look(h, 'mw', full);
        if (v.by || v.maybe) return v;
        // The check may sit in the function the interceptor puts around the method.
        for (const fn of descend(at.node, 'function_definition')) {
          const w = look({ ...h, node: fn }, 'mw', full);
          if (!w.by) { if (w.maybe) return w; continue; }
          const kinds = [...new Set([...fn.text.matchAll(/\.((?:unary|stream)_(?:unary|stream))\b/g)].map((x) => x[1]))];
          if (kinds.length && kinds.length < 4 && !(kind && kinds.includes(kind))) return { ...NO_VERDICT, ...(kind ? { why: `it only covers ${kinds.join(', ')} methods` } : { maybe: `it only covers ${kinds.join(', ')} methods` }) };
          for (const x of descend(at.node, 'if_statement')) {
            const cond = x.childForFieldName('condition')!, out = x.childForFieldName('consequence')!;
            if (x.startIndex > fn.startIndex || !lang.through('mw', h).test(out.text) || /\bNone\b/.test(cond.text) || RPC.test(cond.text)) continue;
            const on = pathTest(cond.text, full);
            if (on === true) return { ...NO_VERDICT, why: 'the check found does not run for this path' };
            if (on === null) return { ...NO_VERDICT, maybe: `callers are let through first when ${cond.text.replace(/\s+/g, ' ').slice(0, 80)}` };
          }
          return w;
        }
        return say(v, code);
      };
      /** The interceptors of a server, or what could not be followed about them. */
      const interceptors = (n: Node | null, m: PyMod, depth = 0): { n: Node; m: PyMod }[] | null => {
        if (!n) return [];
        if (n.type === 'list' || n.type === 'tuple') return n.namedChildren.filter((x) => x.type !== 'comment').map((x) => ({ n: x, m }));
        if (n.type === 'identifier' && depth < 3) {
          const more = descend(around(n), 'call').filter((c) => c.childForFieldName('function')?.text === `${n.text}.append` && c.startIndex < n.startIndex);
          const v = valueAt(n, m), base = v && v.id !== n.id ? interceptors(v, m, depth + 1) : null;
          return base && !more.length ? base : null;
        }
        return n.type === 'none' ? [] : null;
      };
      for (const { c, m, f } of every) {
        const name = /(?:^|\.)add_(\w+?)Servicer_to_server$/.exec(f)?.[1], a = posArgs(c);
        const what = a[0] ?? kwArg(c, 'servicer'), on = a[1] ?? kwArg(c, 'server');
        if (!name || !what) continue;
        const fn = around(c), v = valueAt(what, m) ?? what;
        const impl = classOfExpr(v, fn, m, null) ?? instanceClass(v, fn, m, null, 0) ?? classOfExpr(what, fn, m, null) ?? (() => { const l = [...allClasses.values()].flat().filter((x) => x.bases.some((b) => new RegExp(`(^|\\.)${name}Servicer$`).test(b))); return l.length === 1 ? l[0] : null; })();
        const names = new Map<string, { node: Node; cls: PyClass }>();
        for (let k = impl, d = 0; k && d < 5; k = k.bases.map((b) => classByName(modOf(k!), b)).find((x) => x && x !== k) ?? null, d++) for (const [n, node] of k.methods) if (!names.has(n)) names.set(n, { node, cls: k });
        const def = servedBy(ctx, name, [...names.keys()], m.file);
        const found = [...names].filter(([n, x]) => (def.methods.size ? def.methods.has(n) : /^[A-Z]/.test(n) && paramsOf(x.node).length === 2));
        // A health check or reflection service from the library is no gap.
        if (found.length || !/^(Health|ServerReflection)$/.test(name)) expected += def.methods.size ? Math.max(0, def.methods.size - found.length) : found.length ? 0 : 1;
        const made = on ? valueAt(on, m) : null, srv = servers.find((x) => x.c.id === made?.id) ?? (servers.length === 1 ? servers[0] : null);
        const list = srv ? interceptors(kwArg(srv.c, 'interceptors'), srv.m) : null;
        const ports = srv ? every.filter((x) => x.m === srv.m && /\.add_(in)?secure_port$/.test(x.f)) : [];
        const cert = ports.length > 0 && ports.every((x) => /\.add_secure_port$/.test(x.f)) && every.some((x) => x.m === srv!.m && /(^|\.)ssl_server_credentials$/.test(x.f) && (kwArg(x.c, 'require_client_auth') ?? posArgs(x.c)[2])?.text === 'True');
        for (const [n, x] of found) {
          const full = `/${def.full}/${n}`, mod = modOf(x.cls), h = { node: x.node, mod, cls: impl };
          const proofs = !list ? [{ v: { ...NO_VERDICT, maybe: srv ? 'its interceptors could not be followed' : 'the grpc.server() this service is added to was not found' }, unseen: true, name: 'grpc.server' }]
            : list.map((i): Proof => {
              const e = i.n.type === 'identifier' ? valueAt(i.n, i.m) ?? i.n : i.n, k = classOfExpr(e, around(i.n), i.m, null) ?? instanceClass(e, around(i.n), i.m, null, 0), label = (e.type === 'call' ? e.childForFieldName('function')!.text : e.text).slice(0, 80);
              return { v: k ? intercepted(k, def.methods.get(n)?.kind, full) : e.type === 'call' ? namedGuard(label, e.text) : { ...NO_VERDICT, maybe: 'this interceptor could not be followed' }, unseen: !k && e.type !== 'call', name: k?.name ?? label, note: 'gRPC interceptor' };
            });
          proofs.push(...decoProofs(x.node, mod, null, full).map((p) => ({ ...p, note: 'Decorator on the method' })));
          addEndpoint({ method: 'POST', path: full, fn: x.node, mod, cls: impl, cite: ctx.cite(mod.file, x.node), symbol: `${impl!.name}.${n}`, guards: [], grpc: { fields: rpcFields(def, n), proofs: [...proofs, { v: say(look(h, 'fn', full), x.node.text), note: 'Checked inside the method' } as Proof], mapped: ctx.cite(m.file, c), cert } });
        }
      }
    }
    // Flask / FastAPI decorators
    for (const m of mods.values())
      for (const fn of descend(m.root, 'function_definition'))
        for (const d of decoratorsOf(fn)) {
          const e = decoExpr(d);
          if (e?.type !== 'call') continue;
          const f = e.childForFieldName('function');
          if (f?.type !== 'attribute') continue;
          const verb = f.childForFieldName('attribute')!.text;
          const ws = /^(websocket|websocket_route)$/.test(verb) || (verb === 'route' && madeBy(valueOf(m, f.childForFieldName('object')), /(^|\.)Sock(ets)?$/));
          if (!ws && !/^(route|get|post|put|delete|patch|api_route|head|options)$/.test(verb)) continue;
          // Flask-Sock: Sock(bp) or @sock.route("/x", bp=bp) puts the route on a blueprint.
          const sockV = verb === 'route' && ws ? valueOf(m, f.childForFieldName('object')) : null;
          const rk = sockV ? (kwArg(e, 'bp') ? routerKey(m, kwArg(e, 'bp')) : routerKey(sockV.mod, posArgs(sockV.node)[0] ?? null)) : routerKey(m, f.childForFieldName('object'));
          const r = rk ? routers.get(rk) : null;
          if (!r && !ws && !/^(app|bp|blueprint|router|api|\w+_(bp|router|blueprint))$/.test(f.childForFieldName('object')!.text)) continue;
          const lit = pyLit(posArgs(e)[0] ?? kwArg(e, 'path') ?? kwArg(e, 'rule') ?? kwArg(e, 'uri'));
          const raw = ws && lit != null ? sanicPath(lit) : lit;
          if (raw == null) continue;
          const methods = verb === 'route' || verb === 'api_route' ? strList(kwArg(e, 'methods')).map((x) => x.toUpperCase()) : [verb.toUpperCase()];
          const g = decoGuards(fn, m);
          const prefix = rk ? fullPrefix(rk) : '';
          const guards = [...g.guards, ...g.deps, ...(rk ? routerGuards(rk) : [])];
          const cls = enclosingClass(fn);
          const sockProofs = ws ? routeProofs(m, fn, d, r?.kind === 'fastapi' ? rk : null, normPath(routePath(joinPath(prefix, raw))), kwArg(e, 'bp') ?? f.childForFieldName('object')!) : [];
          for (const method of ws ? ['WS'] : methods.length ? methods : ['GET']) addEndpoint({ ...(ws ? { socket: { event: null, proofs: sockProofs } } : {}), method, path: joinPath(prefix, raw), fn, mod: m, cls, cite: ctx.cite(m.file, d), symbol: `${m.dotted}.${fnName(fn)}`, guards, roles: g.roles, anonymous: g.anonymous, fastapi: r?.kind === 'fastapi' || /fastapi/.test(info.fw) });
        }
    socketEvents();
    // add_url_rule / add_resource
    const classMethods = (c: PyClass) => HTTP_VERBS.filter((v) => methodOf(c, v.toLowerCase())).map((v) => ({ method: v, fn: methodOf(c, v.toLowerCase())! }));
    const classGuards = (c: PyClass) => {
      const guards: string[] = [];
      let anonymous = false;
      const dec = c.attrs.get('decorators') ?? c.attrs.get('method_decorators');
      if (dec) guards.push(...dec.text.replace(/[[\]()\s]/g, '').split(',').filter((x) => AUTH_NAME.test(x) || /required/.test(x)));
      const perm = c.attrs.get('permission_classes');
      if (perm) {
        if (/AllowAny/.test(perm.text)) anonymous = true;
        else guards.push(...perm.text.replace(/[[\]()\s]/g, '').split(',').filter(Boolean));
      }
      const authc = c.attrs.get('authentication_classes');
      guards.push(...c.bases.filter((b) => /LoginRequired|PermissionRequired|UserPassesTest|Auth/.test(b)));
      return { guards, anonymous, scheme: /JWT/i.test(authc?.text ?? '') ? 'JWT_Custom' : null };
    };
    for (const m of mods.values())
      for (const call of descend(m.root, 'call')) {
        const f = call.childForFieldName('function');
        if (f?.type !== 'attribute') continue;
        const meth = f.childForFieldName('attribute')!.text;
        if (meth === 'add_url_rule') {
          const raw = pyLit(posArgs(call)[0]);
          const view = kwArg(call, 'view_func') ?? posArgs(call)[2];
          if (raw == null || !view) continue;
          const rk = routerKey(m, f.childForFieldName('object'));
          const prefix = rk ? fullPrefix(rk) : '';
          const vr = resolve(m, view.type === 'call' ? view.childForFieldName('function')?.childForFieldName('object') : view);
          if (vr?.kind === 'class') {
            const cg = classGuards(vr.cls);
            for (const { method, fn } of classMethods(vr.cls)) addEndpoint({ method, path: joinPath(prefix, raw), fn: fn.node, mod: modOf(fn.cls), cls: vr.cls, cite: ctx.cite(m.file, call), symbol: `${vr.cls.name}.${method.toLowerCase()}`, guards: [...cg.guards, ...decoGuards(fn.node).guards, ...(rk ? routerGuards(rk) : [])], anonymous: cg.anonymous });
          } else if (vr?.kind === 'func') {
            const methods = strList(kwArg(call, 'methods')).map((x) => x.toUpperCase());
            for (const method of methods.length ? methods : ['GET']) addEndpoint({ method, path: joinPath(prefix, raw), fn: vr.node, mod: vr.mod, cite: ctx.cite(m.file, call), symbol: fnName(vr.node), guards: [...decoGuards(vr.node).guards, ...(rk ? routerGuards(rk) : [])] });
          }
        } else if (meth === 'add_resource') {
          const [res, ...paths] = posArgs(call);
          const vr = resolve(m, res);
          if (vr?.kind !== 'class') continue;
          const cg = classGuards(vr.cls);
          for (const p of paths.map(pyLit).filter((x): x is string => x != null))
            for (const { method, fn } of classMethods(vr.cls)) addEndpoint({ method, path: p, fn: fn.node, mod: modOf(fn.cls), cls: vr.cls, cite: ctx.cite(m.file, call), symbol: `${vr.cls.name}.${method.toLowerCase()}`, guards: [...cg.guards, ...decoGuards(fn.node).guards] });
        }
      }

    /** True for a Flask-SocketIO or python-socketio server object. */
    function isSocketServer(m: PyMod, n: Node | null | undefined): boolean {
      const r = n ? resolve(m, n) : null;
      return r?.kind === 'value' && r.node.type === 'call' && /(^|\.)SocketIO$|^socketio\.(Async)?Server$/.test(qualName(r.mod, r.node.childForFieldName('function')));
    }
    /** @socketio.on('event', namespace='/x'), @sio.event, on_event(), Namespace classes, and websockets.serve(). */
    function socketEvents() {
      type Reg = { event: string; fn: Node; mod: PyMod; cls: PyClass | null; at: Node };
      const byNs = new Map<string, Reg[]>();
      const add = (ns: string, r: Reg) => (byNs.get(ns) ?? byNs.set(ns, []).get(ns)!).push(r);
      if (/socketio/.test(deps)) for (const m of mods.values()) {
        for (const fn of descend(m.root, 'function_definition'))
          for (const d of decoratorsOf(fn)) {
            const e = decoExpr(d);
            const f = e?.type === 'call' ? e.childForFieldName('function') : e;
            const attr = f?.type === 'attribute' ? f.childForFieldName('attribute')!.text : '';
            if (!/^(on|event)$/.test(attr) || !isSocketServer(m, f!.childForFieldName('object'))) continue;
            const event = attr === 'event' ? fnName(fn) : pyStr(posArgs(e!)[0], m);
            add((e!.type === 'call' && kwArg(e!, 'namespace') ? pyStr(kwArg(e!, 'namespace'), m) : null) ?? '/', { event, fn, mod: m, cls: null, at: d });
          }
        for (const call of descend(m.root, 'call')) {
          const f = call.childForFieldName('function');
          const attr = f?.type === 'attribute' ? f.childForFieldName('attribute')!.text : '';
          if (!/^(on_event|on_namespace|register_namespace)$/.test(attr) || !isSocketServer(m, f!.childForFieldName('object'))) continue;
          const [a0, a1] = posArgs(call);
          if (attr === 'on_event') {
            const h = resolve(m, a1);
            if (h?.kind === 'func') add(kwArg(call, 'namespace') ? pyStr(kwArg(call, 'namespace'), m) : '/', { event: pyStr(a0, m), fn: h.node, mod: h.mod, cls: null, at: call });
          } else if (a0?.type === 'call') {
            const c = resolve(m, a0.childForFieldName('function'));
            if (c?.kind === 'class') for (const [name, fn] of c.cls.methods) if (name.startsWith('on_')) add(posArgs(a0)[0] ? pyStr(posArgs(a0)[0], m) : '/', { event: name.slice(3), fn, mod: modOf(c.cls), cls: c.cls, at: fn });
          }
        }
      }
      for (const [ns, regs] of byNs) {
        const conn = regs.find((r) => r.event === 'connect');
        const at = conn ?? regs[0];
        const sym = (r: Reg) => `${r.cls ? r.cls.name : r.mod.dotted}.${fnName(r.fn)}`;
        addEndpoint({ method: 'WS', path: ns, fn: conn?.fn ?? null, mod: at.mod, cls: at.cls, cite: ctx.cite(at.mod.file, at.at), symbol: sym(at), guards: [], socket: { event: null, handshake: true, style: 'connect', proofs: conn ? decoProofs(conn.fn, conn.mod, conn.cls ? null : conn.at) : [] } });
        const authn = out.endpoints.find((e) => e.key === `${svc}|WS|${normPath(routePath(ns))}`)?.authn;
        for (const r of regs) if (!/^(connect|disconnect|connect_error)$/.test(r.event)) {
          const g = decoGuards(r.fn);
          addEndpoint({ method: 'WS', path: ns, fn: r.fn, mod: r.mod, cls: r.cls, cite: ctx.cite(r.mod.file, r.at), symbol: sym(r), guards: g.guards, roles: g.roles.length ? g.roles : undefined, socket: { event: r.event, authn, proofs: decoProofs(r.fn, r.mod, r.cls ? null : r.at) } });
        }
      }
      if (/\bwebsockets\b/.test(deps)) for (const m of mods.values()) for (const call of descend(m.root, 'call')) {
        if (!/^websockets(\.\w+)*\.serve$/.test(qualName(m, call.childForFieldName('function')))) continue;
        const h = resolve(m, posArgs(call)[0]);
        // process_request answers the handshake before the handler sees the connection.
        const before = ['process_request', 'create_protocol'].flatMap((k): Proof[] => {
          const v = kwArg(call, k), r = v ? resolve(m, v) : null;
          return r?.kind === 'func' ? [{ v: check({ node: r.node, mod: r.mod, cls: null }, 'hook'), name: v!.text }] : v?.type === 'call' && /basic_auth(_protocol_factory)?$/.test(qualName(m, v.childForFieldName('function'))) ? [{ v: { ...NO_VERDICT, by: 'basic' }, name: 'basic_auth' }] : [];
        });
        if (h?.kind === 'func') addEndpoint({ method: 'WS', path: '/', fn: h.node, mod: h.mod, cls: h.cls ?? null, cite: ctx.cite(m.file, call), symbol: `${h.mod.dotted}.${fnName(h.node)}`, guards: [], socket: { event: null, any: true, proofs: before } });
      }
    }

    // Django urlpatterns
    const urlMods = [...mods.values()].filter((m) => m.assigns.has('urlpatterns'));
    if (urlMods.length) {
      const included = new Set<PyMod>();
      const includeTarget = (m: PyMod, call: Node): PyMod | null | 'router' => {
        const a = posArgs(call)[0];
        if (!a) return null;
        if (/\.urls$/.test(a.text) && a.type === 'attribute') return 'router';
        const s = pyLit(a.type === 'tuple' ? a.namedChildren[0] : a);
        if (s) return modByName(s) ?? modByName(s.split('.').slice(1).join('.'));
        const r = resolve(m, a);
        return r?.kind === 'module' ? r.mod : null;
      };
      for (const m of urlMods) for (const c of descend(m.assigns.get('urlpatterns')!.at(-1)!, 'call')) if (/(^|\.)include$/.test(c.childForFieldName('function')?.text ?? '')) {
        const t = includeTarget(m, c);
        if (t && t !== 'router') included.add(t);
      }
      const djangoRegex = (s: string) => s.replace(/^\^/, '').replace(/\$$/, '').replace(/\(\?P<(\w+)>[^)]*\)/g, '{$1}').replace(/\\/g, '');
      const visitUrls = (m: PyMod, prefix: string, depth: number) => {
        if (depth > 5) return;
        for (const n of m.assigns.get('urlpatterns') ?? [])
          for (const call of (n.type === 'list' || n.type === 'binary_operator' ? descend(n, 'call') : []).filter((c) => /^(path|re_path|url)$/.test(c.childForFieldName('function')?.text ?? '') && c.parent?.parent?.type !== 'call')) {
            const [route, view] = posArgs(call);
            const raw = pyLit(route);
            if (raw == null || !view) continue;
            const p = joinPath(prefix, call.childForFieldName('function')!.text === 'path' ? raw : djangoRegex(raw));
            if (view.type === 'call' && /(^|\.)include$/.test(view.childForFieldName('function')?.text ?? '')) {
              const t = includeTarget(m, view);
              if (t === 'router') drfRouter(m, view, p);
              else if (t) visitUrls(t, p, depth + 1);
              continue;
            }
            djangoView(m, view, p, call);
          }
        // urlpatterns = [...] + router.urls, urlpatterns += router.urls
        const extra = [...(m.assigns.get('urlpatterns') ?? []), ...descend(m.root, 'augmented_assignment').filter((a) => a.childForFieldName('left')?.text === 'urlpatterns').map((a) => a.childForFieldName('right')!)];
        for (const n of extra)
          for (const at of [n, ...descend(n, 'attribute')].filter((x) => x.type === 'attribute' && x.childForFieldName('attribute')?.text === 'urls' && x.parent?.type !== 'argument_list' && x.parent?.type !== 'call'))
            drfRouter(m, at, prefix);
      };
      const djangoView = (m: PyMod, view: Node, p: string, call: Node) => {
        const isAsView = view.type === 'call' && /as_view$/.test(view.childForFieldName('function')?.text ?? '');
        const target = resolve(m, isAsView ? view.childForFieldName('function')!.childForFieldName('object') : view);
        const cite = ctx.cite(m.file, call);
        if (target?.kind === 'class') {
          const cg = classGuards(target.cls);
          const drf = /APIView|GenericAPIView|ViewSet|ListAPIView|CreateAPIView|RetrieveAPIView|ListCreateAPIView|RetrieveUpdateDestroyAPIView/.test(target.cls.bases.join(' '));
          const ms = classMethods(target.cls);
          for (const { method, fn } of ms) addEndpoint({ method, path: p, fn: fn.node, mod: modOf(fn.cls), cls: target.cls, cite, symbol: `${target.cls.name}.${method.toLowerCase()}`, guards: [...cg.guards, ...decoGuards(fn.node).guards, ...(drf && !cg.anonymous && !cg.guards.length ? drfGlobalAuth : [])], anonymous: cg.anonymous, scheme: cg.scheme ?? (drf ? drfScheme : null) });
          if (!ms.length) addEndpoint({ method: 'ANY', path: p, fn: target.cls.node, mod: target.mod, cls: target.cls, cite, symbol: target.cls.name, guards: cg.guards, anonymous: cg.anonymous });
        } else if (target?.kind === 'func') {
          const g = decoGuards(target.node);
          let methods: string[] = [];
          let drf = false;
          for (const d of decoratorsOf(target.node)) {
            const e = decoExpr(d);
            const name = (e?.type === 'call' ? e.childForFieldName('function')?.text : e?.text) ?? '';
            if (/api_view$/.test(name) && e?.type === 'call') {
              methods = strList(posArgs(e)[0]).map((x) => x.toUpperCase());
              drf = true;
            } else if (/require_http_methods$/.test(name) && e?.type === 'call') methods = strList(posArgs(e)[0]).map((x) => x.toUpperCase());
            else if (/require_(GET|POST)$/.test(name)) methods = [name.slice(-4).replace('_', '').toUpperCase()];
            else if (/require_safe$/.test(name)) methods = ['GET'];
          }
          for (const method of methods.length ? methods : ['ANY']) addEndpoint({ method, path: p, fn: target.node, mod: target.mod, cite, symbol: `${target.mod.dotted}.${fnName(target.node)}`, guards: [...g.guards, ...(drf && !g.anonymous && !g.guards.length ? drfGlobalAuth : [])], anonymous: g.anonymous, roles: g.roles, scheme: drf ? drfScheme : null });
        }
      };
      const drfRouter = (m: PyMod, include: Node, prefix: string) => {
        const routerObj = include.type === 'attribute' ? include.childForFieldName('object') : posArgs(include)[0]?.childForFieldName('object');
        const routerName = routerObj?.text ?? '';
        const rm = (resolve(m, routerObj) as any)?.mod as PyMod | undefined;
        const home = rm && rm !== m && !m.assigns.has(routerName) ? rm : m;
        for (const c of descend(home.root, 'call')) {
          const f = c.childForFieldName('function');
          if (f?.type !== 'attribute' || f.childForFieldName('attribute')!.text !== 'register') continue;
          const [pfx, vs] = posArgs(c);
          const raw = pyLit(pfx);
          const target = resolve(home, vs);
          if (raw == null || target?.kind !== 'class') continue;
          const cls = target.cls;
          const cg = classGuards(cls);
          const base = cls.bases.join(' ');
          const actions = /ModelViewSet/.test(base) && !/ReadOnly/.test(base) ? Object.keys(DRF_ACTIONS) : /ReadOnlyModelViewSet/.test(base) ? ['list', 'retrieve'] : Object.keys(DRF_ACTIONS).filter((a) => methodOf(cls, a));
          for (const a of actions) {
            const [method, detail] = DRF_ACTIONS[a];
            const fn = methodOf(cls, a);
            addEndpoint({ method, path: joinPath(prefix, `${raw}${detail ? '/{pk}' : ''}`), fn: fn?.node ?? cls.node, mod: fn ? modOf(fn.cls) : target.mod, cls, cite: ctx.cite(home.file, c), symbol: `${cls.name}.${a}`, guards: [...cg.guards, ...(fn ? decoGuards(fn.node).guards : []), ...(!cg.anonymous && !cg.guards.length ? drfGlobalAuth : [])], anonymous: cg.anonymous, scheme: cg.scheme ?? drfScheme });
          }
          // @action(detail=True, methods=['post'])
          for (const [name, fn] of cls.methods)
            for (const d of decoratorsOf(fn)) {
              const e = decoExpr(d);
              if (e?.type !== 'call' || !/(^|\.)action$/.test(e.childForFieldName('function')?.text ?? '')) continue;
              const detail = kwArg(e, 'detail')?.text === 'True';
              const ms = strList(kwArg(e, 'methods')).map((x) => x.toUpperCase());
              const sub = pyLit(kwArg(e, 'url_path')) ?? name;
              for (const method of ms.length ? ms : ['GET']) addEndpoint({ method, path: joinPath(prefix, `${raw}${detail ? '/{pk}' : ''}/${sub}`), fn, mod: target.mod, cls, cite: ctx.cite(target.mod.file, d), symbol: `${cls.name}.${name}`, guards: [...cg.guards, ...decoGuards(fn).guards, ...(!cg.anonymous && !cg.guards.length ? drfGlobalAuth : [])], anonymous: cg.anonymous || decoGuards(fn).anonymous, scheme: cg.scheme ?? drfScheme });
            }
        }
      };
      for (const m of urlMods.filter((u) => !included.has(u))) visitUrls(m, '', 0);
    }

    // ---- message consumers and scheduled jobs: walked into their handlers like routes
    type Handler = { node: Node; mod: PyMod; cls: PyClass | null };
    const funcOf = (m: PyMod, n: Node | null | undefined): Handler | null => {
      if (!n) return null;
      if (n.type === 'lambda') return { node: n, mod: m, cls: null };
      const r = resolve(m, n);
      return r?.kind === 'func' ? { node: r.node, mod: r.mod, cls: r.cls ?? null } : null;
    };
    const enclosing = (m: PyMod, n: Node): Handler | null => {
      let fnNode: Node | null = null;
      for (let p = n.parent; p; p = p.parent) {
        if (!fnNode && p.type === 'function_definition') fnNode = p;
        else if (fnNode && p.type === 'class_definition') return { node: fnNode, mod: m, cls: m.classes.get(p.childForFieldName('name')?.text ?? '') ?? null };
      }
      return fnNode ? { node: fnNode, mod: m, cls: null } : null;
    };
    socketLibraries();
    const addTriggered = (m: PyMod, protocol: string, topic: string, h: Handler | null, at: Node, extra: Record<string, any> = {}, pre: Step[] = []) => {
      if (!topic || (unresolvedTopic(topic) && protocol !== 'Scheduled')) return;
      expected++;
      const key = `${svc}|N/A|${topic}`;
      if (seen.has(key)) return;
      seen.add(key);
      const steps: Step[] = [...pre];
      if (h) walk(h.node, h.mod, h.cls, key, steps, new Map(), newSignals(), new Set(), 0);
      const job = protocol === 'Scheduled';
      out.endpoints.push({
        key, service: svc, protocol, method: 'N/A', path: topic, ...extra,
        handler: h ? { file: ctx.rel(h.mod.file), symbol: `${h.cls ? h.cls.name + '.' : ''}${h.node.childForFieldName('name')?.text ?? 'lambda'}`, line_start: h.node.startPosition.row + 1, line_end: h.node.endPosition.row + 1 } : { file: ctx.rel(m.file), symbol: null },
        authn: { mechanism: 'N/A', notes: job ? "Scheduled job; runs with the service's own identity" : `Message consumer${h || pre.length ? '' : '; the handler could not be resolved, so its steps are not in the model'}`, source: 'parser' },
        authz: { model: 'N/A', source: 'parser' }, input_validation: { library: 'N/A', source: 'parser' },
        citations: [ctx.cite(m.file, at)], execution_steps: emitSteps(svc, key, steps, stores, out.outbound_calls),
      });
    };
    const symbolOf = (h: Handler | null, m: PyMod, at: Node) => (h ? `${h.cls ? h.cls.name + '.' : ''}${h.node.childForFieldName('name')?.text ?? `${m.dotted}:${at.startPosition.row + 1}`}` : `${m.dotted}:${at.startPosition.row + 1}`);
    const kwText = (call: Node) => (call.childForFieldName('arguments')?.namedChildren ?? []).filter((x) => x.type === 'keyword_argument').map((x) => x.text.replace(/\s+/g, '')).join(', ');
    for (const m of mods.values()) {
      for (const call of descend(m.root, 'call')) {
        const fnN = call.childForFieldName('function');
        const q = qualName(m, fnN);
        const attr = fnN?.type === 'attribute' ? fnN.childForFieldName('attribute')!.text : '';
        const pa = posArgs(call);
        // kafka-python / aiokafka: KafkaConsumer('topic', ...) read in the enclosing function's loop.
        if (/(^|\.)(KafkaConsumer|AIOKafkaConsumer)$/.test(q)) {
          const ts = pa.filter((x) => x.type !== 'list').map((x) => pyStr(x, m));
          for (const t of [...ts, ...strList(kwArg(call, 'topics'))]) addTriggered(m, 'Kafka_Consumer', t, enclosing(m, call), call);
          continue;
        }
        // confluent-kafka / kafka-python: consumer.subscribe(['topic'])
        if (attr === 'subscribe' && /kafka/.test(deps) && pa[0]?.type === 'list') {
          for (const t of strList(pa[0]).length ? strList(pa[0]) : pa[0].namedChildren.map((x) => pyStr(x, m))) addTriggered(m, 'Kafka_Consumer', t, enclosing(m, call), call);
          continue;
        }
        // pika: channel.basic_consume(queue=..., on_message_callback=cb)
        if (attr === 'basic_consume') {
          addTriggered(m, 'RabbitMQ_Consumer', pyStr(kwArg(call, 'queue') ?? pa[0], m), funcOf(m, kwArg(call, 'on_message_callback') ?? pa[1]), call);
          continue;
        }
        // boto3 receive loop: the enclosing function handles the messages.
        if (attr === 'receive_message' && kwArg(call, 'QueueUrl')) {
          addTriggered(m, 'SQS_Consumer', pyStr(kwArg(call, 'QueueUrl'), m), enclosing(m, call), call);
          continue;
        }
        // Redis pub/sub: pubsub.subscribe('ch', other=handler) / psubscribe('cache.*'); without handlers, the listen loop's function.
        if (/^p?subscribe$/.test(attr) && /redis/.test(deps) && pa[0]?.type !== 'list') {
          const pattern = attr === 'psubscribe';
          const regs: [string, Handler | null][] = pa.map((x) => [pyStr(x, m), enclosing(m, call)]);
          for (const k of (call.childForFieldName('arguments')?.namedChildren ?? [])) {
            if (k.type === 'keyword_argument') regs.push([k.childForFieldName('name')!.text, funcOf(m, k.childForFieldName('value'))]);
            if (k.type === 'dictionary_splat' && k.namedChildren[0]?.type === 'dictionary')
              for (const pr of k.namedChildren[0].namedChildren.filter((x) => x.type === 'pair')) regs.push([pyStr(pr.childForFieldName('key'), m), funcOf(m, pr.childForFieldName('value'))]);
          }
          for (const [c, h] of regs) addTriggered(m, 'Redis_Consumer', c, h, call, pattern && /[*?[]/.test(c) ? { topic_pattern: true } : {});
          continue;
        }
        // APScheduler: scheduler.add_job(func, 'cron', minute='*/5')
        if (attr === 'add_job' && /apscheduler/.test(deps) && pa[0]) {
          const h = funcOf(m, pa[0]);
          addTriggered(m, 'Scheduled', symbolOf(h, m, call), h, call, { schedule: `${pyLit(pa[1]) ?? pyLit(kwArg(call, 'trigger')) ?? 'trigger'} ${kwText(call).replace(/(^|, )(trigger|id|name|replace_existing|args|kwargs)=[^,]*/g, '')}`.trim() });
          continue;
        }
        // schedule: schedule.every(10).minutes.do(job)
        if (attr === 'do' && /\bevery\(/.test(fnN!.text) && pa[0]) {
          const h = funcOf(m, pa[0]);
          addTriggered(m, 'Scheduled', symbolOf(h, m, call), h, call, { schedule: fnN!.childForFieldName('object')!.text.replace(/^\w+\./, '').replace(/\s+/g, '') });
        }
      }
      // Decorated functions: Celery tasks and periodic tasks, APScheduler @scheduled_job.
      for (const fn of descend(m.root, 'function_definition'))
        for (const d of decoratorsOf(fn)) {
          const e = decoExpr(d);
          const name = (e?.type === 'call' ? e.childForFieldName('function')?.text : e?.text) ?? '';
          const h = enclosingCls(m, fn);
          if (/(^|\.)(task|shared_task)$/.test(name) && /celery/.test(deps)) addTriggered(m, 'Celery_Consumer', taskName(fn, m), h, d);
          else if (/(^|\.)periodic_task$/.test(name) && e?.type === 'call') addTriggered(m, 'Scheduled', symbolOf(h, m, d), h, d, { schedule: kwArg(e, 'run_every')?.text ?? 'schedule not resolved' });
          else if (/(^|\.)scheduled_job$/.test(name) && e?.type === 'call') addTriggered(m, 'Scheduled', symbolOf(h, m, d), h, d, { schedule: `${pyLit(posArgs(e)[0]) ?? 'trigger'} ${kwText(e)}`.trim() });
        }
      // Celery beat: beat_schedule = { 'name': { 'task': 'pkg.tasks.x', 'schedule': crontab(...) } }
      for (const asg of descend(m.root, 'assignment')) {
        if (!/(^|\.)(beat_schedule|CELERY_BEAT_SCHEDULE|CELERYBEAT_SCHEDULE)$/.test(asg.childForFieldName('left')?.text ?? '')) continue;
        const dict = asg.childForFieldName('right');
        if (dict?.type !== 'dictionary') continue;
        for (const pr of dict.namedChildren.filter((x) => x.type === 'pair')) {
          const v = pr.childForFieldName('value');
          if (v?.type !== 'dictionary') continue;
          const get = (k: string) => v.namedChildren.find((x) => x.type === 'pair' && pyLit(x.childForFieldName('key')) === k)?.childForFieldName('value') ?? null;
          const task = pyStr(get('task'), m);
          const cite = ctx.cite(m.file, pr);
          addTriggered(m, 'Scheduled', `beat:${pyLit(pr.childForFieldName('key')) ?? task}`, null, pr, { schedule: get('schedule')?.text.replace(/\s+/g, ' ') ?? 'schedule not resolved' }, [{ kind: 'publish', protocol: 'Celery_Publish', topic: task, summary: `Celery ${task}`, citation: cite }]);
        }
      }
    }
    if (!seen.size && !info.name && (info.fw === 'worker' || dirs.some((d) => byDir.get(d)!.name && d.startsWith(dir + path.sep)))) {
      // Worker dependencies but no consumer or job: a library or script folder, not a service. Likewise a folder whose
      // code all belongs to services declared inside it.
      out.services.pop();
      out.dirs.pop();
      out.stats.python_services--;
      continue;
    }
    if (info.fw === 'worker' && !WORKER_DEPS.test(info.deps)) service.framework = because;
    if (info.fw === 'worker' && out.endpoints.some((e) => e.service === svc && e.protocol === 'gRPC')) service.framework = 'gRPC';
    service.coverage = { expected_endpoints: expected, extracted_endpoints: seen.size, estimated: false };
    out.outbound_calls.push(...looseCalls(svc, grpcOut().rest()));
    out.datastores.push(...stores.list());

    /** Celery's name for a task: the decorator's name=, else "<module>.<function>". */
    function taskName(fn: Node, m: PyMod): string {
      for (const d of decoratorsOf(fn)) {
        const e = decoExpr(d);
        if (e?.type === 'call' && /(^|\.)(task|shared_task)$/.test(e.childForFieldName('function')?.text ?? '')) {
          const n = pyLit(kwArg(e, 'name'));
          if (n) return n;
        }
      }
      return `${m.dotted}.${fn.childForFieldName('name')?.text}`;
    }
    function isTask(fn: Node) {
      return decoratorsOf(fn).some((d) => /(^|\.)(task|shared_task)$/.test((decoExpr(d)?.type === 'call' ? decoExpr(d).childForFieldName('function')?.text : decoExpr(d)?.text) ?? ''));
    }
    function enclosingCls(m: PyMod, fn: Node) {
      for (let p = fn.parent; p; p = p.parent) if (p.type === 'class_definition') return { node: fn, mod: m, cls: m.classes.get(p.childForFieldName('name')?.text ?? '') ?? null };
      return { node: fn, mod: m, cls: null };
    }

    // ---------------------------------------------------------------- handler walk
    function fastapiParams(fn: Node, m: PyMod, full: string, fields: Map<string, any>, signals: AuthSignals, guards: string[]) {
      for (const p of fn.childForFieldName('parameters')?.namedChildren ?? []) {
        const name = (p.type === 'identifier' ? p : p.childForFieldName('name') ?? p.namedChildren[0])?.text ?? '';
        const type = p.childForFieldName('type')?.text ?? '';
        const def = p.childForFieldName('value');
        const all = `${type} ${def?.text ?? ''}`;
        if (/^(self|cls|request|req|response|background_tasks|db|session)$/.test(name) || /Request|Response|BackgroundTasks|WebSocket/.test(type)) continue;
        const dep = /(Depends|Security)\(\s*([\w.]*)/.exec(all);
        if (dep) {
          if ((AUTH_NAME.test(dep[2]) && !databaseSession(depNodes(p)[0] ?? ({ type: 'identifier', text: dep[2] } as any), m)) || /OAuth2|HTTPBearer|APIKey/.test(all)) {
            guards.push(dep[2] || name);
            const dr = resolve(m, { type: 'identifier', text: dep[2] } as any);
            if (dr?.kind === 'func' && /jwt|decode|token/i.test(dr.node.text)) signals.jwt = true;
          }
          continue;
        }
        if (full.includes(`{${name}}`)) fields.set(`path.${name}`, { name, location: 'path', required: true });
        else if (/Header\(/.test(all)) continue;
        else if (/Query\(/.test(all)) fields.set(`query.${name}`, { name, location: 'query' });
        else {
          const t = /^(?:Annotated\[)?\s*([A-Z]\w*)/.exec(type)?.[1];
          const cls = t ? classByName(m, t) : null;
          if (cls && /BaseModel|Schema|SQLModel/.test(cls.bases.join(' ') + baseChain(cls))) {
            for (const f of cls.annotations.keys()) fields.set(`body.${f}`, { name: f, location: 'body', type: cls.annotations.get(f) });
            signals.validators.add('pydantic');
          } else if (/Body\(|Form\(|File\(/.test(all)) fields.set(`body.${name}`, { name, location: 'body' });
          else if (!t || /^(int|str|float|bool|UUID|date|datetime|Optional|List)$/.test(t)) fields.set(`query.${name}`, { name, location: 'query' });
        }
      }
    }
    function baseChain(c: PyClass, depth = 0): string {
      if (depth > 4) return '';
      return c.bases.map((b) => {
        const bc = classByName(modOf(c), b);
        return bc && bc !== c ? `${bc.bases.join(' ')} ${baseChain(bc, depth + 1)}` : '';
      }).join(' ');
    }
    /** The value last assigned to `name` inside `scope` before `before`. */
    function localAssign(scope: Node, name: string, before: Node): Node | null {
      let best: Node | null = null;
      for (const a of descend(scope, ['assignment', 'with_item', 'named_expression'])) {
        if (a.startIndex >= before.startIndex) continue;
        if (a.type === 'assignment' && a.childForFieldName('left')?.text === name) best = a.childForFieldName('right');
        if (a.type === 'named_expression' && a.childForFieldName('name')?.text === name) best = a.childForFieldName('value');
        if (a.type === 'with_item') {
          const v = a.childForFieldName('value') ?? a.namedChildren[0];
          if (v?.type === 'as_pattern' && v.namedChildren.at(-1)?.text === name) best = v.namedChildren[0];
        }
      }
      return best;
    }
    function paramType(fn: Node, name: string): string | null {
      for (const p of fn.childForFieldName('parameters')?.namedChildren ?? []) {
        const pn = (p.type === 'identifier' ? p : p.childForFieldName('name') ?? p.namedChildren[0])?.text;
        if (pn !== name) continue;
        const t = p.childForFieldName('type')?.text ?? '';
        const dep = /Depends\(\s*(\w+)/.exec(p.text);
        if (dep && !t) return dep[1];
        return /^(?:Annotated\[)?\s*([A-Z]\w*)/.exec(t)?.[1] ?? null;
      }
      return null;
    }
    /** The class of a receiver expression: self, a local instance, a typed parameter, a self attribute, a module-level instance. */
    function classOfExpr(e: Node, fn: Node, m: PyMod, cls: PyClass | null, depth = 0): PyClass | null {
      if (depth > 3) return null;
      if (e.type === 'identifier') {
        if (e.text === 'self' || e.text === 'cls') return cls;
        const pt = paramType(fn, e.text);
        if (pt) {
          const c = classByName(m, pt);
          if (c) return c;
          const pr = resolveIdent(m, pt); // Depends(get_service) -> the function's return annotation or returned class
          if (pr?.kind === 'func') return returnedClass(pr.node, pr.mod);
        }
        const v = localAssign(fn, e.text, e);
        if (v) return instanceClass(v, fn, m, cls, depth + 1);
        const r = resolveIdent(m, e.text);
        if (r?.kind === 'value') return instanceClass(r.node, null, r.mod, null, depth + 1);
        return null;
      }
      if (e.type === 'attribute' && e.childForFieldName('object')?.text === 'self' && cls) {
        const attr = e.childForFieldName('attribute')!.text;
        const v = cls.attrs.get(attr);
        if (v) {
          const init = methodOf(cls, '__init__');
          return instanceClass(v, init?.node ?? null, modOf(cls), cls, depth + 1);
        }
        const ann = cls.annotations.get(attr);
        return ann ? classByName(modOf(cls), ann) : null;
      }
      return null;
    }
    function instanceClass(v: Node, fn: Node | null, m: PyMod, cls: PyClass | null, depth: number): PyClass | null {
      if (v.type === 'call') {
        const r = resolve(m, v.childForFieldName('function'));
        if (r?.kind === 'class') return r.cls;
        if (r?.kind === 'func') return returnedClass(r.node, r.mod);
      }
      if (v.type === 'identifier' && fn) {
        const pt = paramType(fn, v.text);
        if (pt) return classByName(m, pt);
      }
      if (v.type === 'identifier' || v.type === 'attribute') return fn ? classOfExpr(v, fn, m, cls, depth + 1) : null;
      return null;
    }
    function returnedClass(fn: Node, m: PyMod): PyClass | null {
      const ret = fn.childForFieldName('return_type')?.text;
      if (ret) {
        const c = classByName(m, /([A-Z]\w*)/.exec(ret)?.[1] ?? '');
        if (c) return c;
      }
      for (const r of descend(fn, 'return_statement')) {
        const e = r.namedChildren[0];
        if (e?.type === 'call') {
          const rr = resolve(m, e.childForFieldName('function'));
          if (rr?.kind === 'class') return rr.cls;
        }
      }
      return null;
    }
    function modelOf(e: Node | null | undefined, fn: Node, m: PyMod, cls: PyClass | null): PyClass | null {
      if (!e) return null;
      if (e.type === 'identifier' || e.type === 'attribute') {
        const r = resolve(m, e);
        if (r?.kind === 'class' && tableOf(r.cls)) return r.cls;
        if (e.type === 'identifier') {
          const c = classOfExpr(e, fn, m, cls);
          if (c && tableOf(c)) return c;
        }
      }
      if (e.type === 'call') return modelOf(e.childForFieldName('function'), fn, m, cls);
      return null;
    }

    function walk(fn: Node, m: PyMod, cls: PyClass | null, epKey: string, steps: Step[], fields: Map<string, any>, signals: AuthSignals, visiting: Set<string>, depth: number) {
      const sig = `${m.file}:${fn.startIndex}`;
      if (visiting.has(sig) || depth > 4) return;
      visiting.add(sig);
      reacher.mark(ctx, m.file, fn, epKey);
      const body = fn.childForFieldName('body') ?? fn;
      const text = body.text;
      // request fields
      const reqVars = new Set<string>();
      for (const a of descend(body, 'assignment')) if (/^request\.(get_json\(.*\)|json|data|form|POST)$/.test(a.childForFieldName('right')?.text ?? '')) reqVars.add(a.childForFieldName('left')!.text);
      for (const mm of text.matchAll(/request\.(json|form|args|values|files|POST|GET|data|query_params)\s*(?:\[\s*['"](\w+)['"]\s*\]|\.get\(\s*['"](\w+)['"])/g)) {
        const loc = /^(args|GET|query_params)$/.test(mm[1]) ? 'query' : 'body';
        const name = mm[2] ?? mm[3];
        if (!fields.has(`${loc}.${name}`)) fields.set(`${loc}.${name}`, { name, location: loc });
      }
      for (const v of reqVars) for (const mm of text.matchAll(new RegExp(`\\b${v}\\s*(?:\\[\\s*['"](\\w+)['"]\\s*\\]|\\.get\\(\\s*['"](\\w+)['"])`, 'g'))) {
        const name = mm[1] ?? mm[2];
        if (!fields.has(`body.${name}`)) fields.set(`body.${name}`, { name, location: 'body' });
      }
      if (/request\.(headers|META)[\s\S]{0,12}(Authorization|HTTP_AUTHORIZATION)/i.test(text)) signals.authHeader = true;
      if (/\bjwt\.decode\s*\(|verify_jwt_in_request|decode_token|get_jwt_identity/.test(text)) signals.jwt = true;
      const sock = socketAt(epKey);
      if (/\bsession\s*\[|\bsession\.get\(|request\.session|current_user|request\.user\.is_authenticated/.test(text)) signals.session = true;
      if (/request\.(cookies|COOKIES)/.test(text)) signals.cookie = true;
      if (/\.is_valid\s*\(/.test(text)) signals.validators.add(/serializer/i.test(text) ? 'DRF serializer' : 'Django forms');
      if (/validate_on_submit\s*\(/.test(text)) signals.validators.add('WTForms');
      if (/\bSchema\(\)?[\s\S]{0,40}\.(load|validate)\s*\(|schema\.load\s*\(/i.test(text)) signals.validators.add('marshmallow');
      if (/jsonschema\.validate|\bvalidate\(\s*instance=/.test(text)) signals.validators.add('jsonschema');
      if (/\.(model_validate|parse_obj)\s*\(/.test(text)) signals.validators.add('pydantic');

      for (const call of descend(body, 'call')) {
        const f = unwrapped(call);
        const a = posArgs(call);
        const cite = ctx.cite(m.file, call);
        const attr = f.type === 'attribute' ? f.childForFieldName('attribute')!.text : '';
        const recv = f.type === 'attribute' ? f.childForFieldName('object')! : null;
        const q = qualName(m, f);
        // A connection this code opened: what it sends goes to that server, not to its own clients.
        if (/^(ws_connect|create_connection|WebSocketApp|connect|websocket_connect)$/.test(attr || q.split('.').pop()!) && (attr === 'ws_connect' || /^websockets?(\.\w+)*\.(connect|create_connection|WebSocketApp)$|^tornado\.websocket\.websocket_connect$/.test(q))) {
          const url = pyStr(a[0] ?? kwArg(call, 'url') ?? kwArg(call, 'uri'), m, 0, fn);
          steps.push({ kind: 'call', protocol: 'WebSocket', method: 'WS', url, summary: `Connect ${url}`, citation: cite, forwardsAuth: /request\.headers|scope\[/.test(kwArg(call, 'headers')?.text ?? kwArg(call, 'extra_headers')?.text ?? '') });
          continue;
        }
        const opened = recv?.type === 'identifier' && sock != null ? localAssign(fn, recv.text, call) : null;
        if (opened && /\b(ws_connect|websockets?(\.\w+)*\.(connect|create_connection)|websocket_connect)\(/.test(opened.text) && /^send/.test(attr)) continue;
        // Django Channels: group_send() reaches every consumer in the group
        if (a[1] && (attr === 'group_send' || (attr === 'send' && /channel_layer/.test(recv!.text)))) {
          const ev = a[1].type === 'identifier' ? localAssign(fn, a[1].text, call) ?? a[1] : a[1];
          const pair = (k: string) => ev.namedChildren.find((p) => p.type === 'pair' && pyLit(p.childForFieldName('key')) === k)?.childForFieldName('value');
          const topic = groupTopic(ev.type === 'dictionary' && pair('type') ? pyStr(pair('type'), m, 0, fn) : '{type}', pyStr(a[0], m, 0, fn), cls, sock);
          steps.push({ kind: 'publish', protocol: 'WebSocket_Publish', topic, summary: `Push ${topic} to connected clients`, citation: cite, fields: ev.type === 'dictionary' ? ev.namedChildren.filter((p) => p.type === 'pair').map((p) => ({ name: pyLit(p.childForFieldName('key')) ?? p.childForFieldName('key')!.text })).filter((x) => x.name !== 'type') : [] });
          continue;
        }
        // Consumers and tornado handlers write to their own client: self.send(text_data=...), self.write_message(...)
        if (sock != null && ((cls && recv?.text === 'self' && /^(send|send_json)$/.test(attr) && !methodOf(cls, attr)) || attr === 'write_message' || /^(send_str|send_fragment)$/.test(attr))) {
          const v = kwArg(call, 'text_data') ?? kwArg(call, 'bytes_data') ?? kwArg(call, 'content') ?? a[0] ?? null;
          const sent = v?.type === 'call' ? posArgs(v)[0] ?? null : v;
          steps.push({ kind: 'publish', protocol: 'WebSocket_Publish', topic: sock, summary: `Push ${sock} to connected clients`, citation: cite, fields: sent?.type === 'dictionary' ? sent.namedChildren.filter((p) => p.type === 'pair').map((p) => ({ name: pyLit(p.childForFieldName('key')) ?? p.childForFieldName('key')!.text })) : [] });
          continue;
        }
        // Pushes to connected clients: emit() / socketio.emit(), websocket.send_json(), websockets' ws.send()
        const server = attr === 'emit' && isSocketServer(m, recv);
        if (a[0] && (server || /^flask_socketio\.(emit|send)$/.test(q) || (sock != null && cls && recv?.text === 'self' && attr === 'emit') || (sock != null && (/^(send_text|send_json|send_bytes)$/.test(attr) || (attr === 'send' && /^(ws|websocket|sock|socket|conn|connection|client)$/i.test(recv!.text)))))) {
          const named = attr === 'emit' || /\.(emit|send)$/.test(q) && !recv;
          const ns = kwArg(call, 'namespace') ? pyStr(kwArg(call, 'namespace'), m, 0, fn) : server ? '/' : sock ?? '/';
          const topic = named ? `${ns} ${q.endsWith('flask_socketio.send') ? 'message' : pyStr(a[0], m, 0, fn)}` : ns;
          const sent = (named ? a[1] : a[0])?.type === 'call' ? posArgs((named ? a[1] : a[0])!)[0] : named ? a[1] : a[0];
          steps.push({ kind: 'publish', protocol: 'WebSocket_Publish', topic, summary: `Push ${topic} to connected clients`, citation: cite, fields: sent?.type === 'dictionary' ? sent.namedChildren.filter((p) => p.type === 'pair').map((p) => ({ name: pyLit(p.childForFieldName('key')) ?? p.childForFieldName('key')!.text })) : [] });
          continue;
        }
        const rpc = grpcOut().step(call, m.file);
        if (rpc) { steps.push(...rpc); continue; }
        // HTTP clients
        const recvLib = recv ? qualName(m, recv) : '';
        const recvVal = recv?.type === 'identifier' ? localAssign(fn, recv.text, call) ?? (resolveIdent(m, recv.text) as any)?.node ?? null : null;
        const isClient = recv && (HTTP_LIBS.test(recvLib) || /^(requests|httpx|aiohttp)\./.test(recvLib) || (recvVal && /(Session|Client|AsyncClient|ClientSession|PoolManager)\(/.test(recvVal.text)) || /^(client|session|http|http_client|sess)$/i.test(recv.text));
        if ((isClient && HTTP_METHODS.has(attr)) || /^(urllib\.request\.)?urlopen$/.test(q)) {
          let method = attr === 'request' ? pyStr(a[0], m, 0, fn).toUpperCase() : /^(urlopen|fetch)$/.test(attr || q) ? 'GET' : attr.toUpperCase();
          const urlNode = attr === 'request' ? a[1] ?? kwArg(call, 'url') : a[0] ?? kwArg(call, 'url');
          if (/^\{/.test(method)) method = 'GET';
          const url = pyStr(urlNode, m, 0, fn);
          const bodyNode = kwArg(call, 'json') ?? kwArg(call, 'data');
          const bodyFields = bodyNode?.type === 'dictionary' ? bodyNode.namedChildren.filter((p) => p.type === 'pair').map((p) => ({ name: pyLit(p.childForFieldName('key')) ?? p.childForFieldName('key')!.text })) : [];
          const headers = kwArg(call, 'headers')?.text ?? '';
          const forwardsAuth = /request\.headers|Authorization/i.test(headers) && /request|token/i.test(headers);
          steps.push({ kind: 'call', protocol: 'REST', method, url, summary: `${method} ${url}`, citation: cite, forwardsAuth, fields: bodyFields });
          continue;
        }
        // SQL
        if (/^(execute|executemany|raw|fetch|fetchrow|fetchval|fetch_all|fetch_one|execute_sql|exec_driver_sql)$/.test(attr) && a[0]) {
          const argNode = a[0].type === 'call' && /(^|\.)text$/.test(a[0].childForFieldName('function')?.text ?? '') ? posArgs(a[0])[0] : a[0];
          const sql = pyStr(argNode, m, 0, fn);
          const mm = SQL_RE.exec(sql);
          if (mm) {
            steps.push({ kind: 'db', engine: attr === 'raw' ? ormEngine : sqlEngine === 'SQL' ? ormEngine : sqlEngine, container: mm[2], op: /^select/i.test(mm[1]) ? 'read' : 'write', summary: sql.replace(/\s+/g, ' ').slice(0, 120), citation: cite });
            continue;
          }
        }
        // ORM: Model.query..., Model.objects..., session.query(Model), select(Model), session.add(obj)
        const chain = f.text;
        const qm = /^([A-Z]\w*)\.(query|objects)\b/.exec(chain);
        if (qm) {
          const model = modelOf({ type: 'identifier', text: qm[1] } as any, fn, m, cls) ?? (classByName(m, qm[1]) ? classByName(m, qm[1]) : null);
          if (model) {
            const ops = [...chain.matchAll(/\.(\w+)\s*\(/g)].map((x) => x[1]).concat(attr);
            steps.push({ kind: 'db', engine: ormEngine, container: tableOf(model), op: ops.some((o) => ORM_WRITE.test(o)) ? 'write' : 'read', summary: `${qm[1]}.${qm[2]}.${attr}`, citation: cite, fields: modelFields(model) });
            continue;
          }
        }
        if ((attr === 'query' || /(^|\.)select$/.test(q)) && a[0]) {
          const model = modelOf(a[0], fn, m, cls);
          if (model) {
            const parentText = call.parent?.parent?.text ?? '';
            steps.push({ kind: 'db', engine: ormEngine, container: tableOf(model), op: /\.(delete|update)\s*\(/.test(parentText) ? 'write' : 'read', summary: `query ${model.name}`, citation: cite, fields: modelFields(model) });
            continue;
          }
        }
        if (/^(add|delete|merge|add_all|save|insert)$/.test(attr) && recv && /session|db|objects/i.test(recv.text) && a[0]) {
          const model = modelOf(a[0].type === 'identifier' ? localAssign(fn, a[0].text, call) ?? a[0] : a[0], fn, m, cls);
          if (model) {
            steps.push({ kind: 'db', engine: ormEngine, container: tableOf(model), op: 'write', summary: `${attr} ${model.name}`, citation: cite, fields: modelFields(model) });
            continue;
          }
        }
        // pymongo: db.users.find_one(), db['users'].insert_one(), coll = db.get_collection('x')
        if (MONGO_OPS.has(attr) && recv && /mongo|motor|beanie/.test(deps)) {
          let coll: string | null = null;
          if (recv.type === 'attribute') coll = recv.childForFieldName('attribute')!.text;
          else if (recv.type === 'subscript') coll = pyLit(recv.childForFieldName('subscript') ?? recv.namedChildren[1]);
          else if (recv.type === 'identifier') {
            const v = localAssign(fn, recv.text, call) ?? (resolveIdent(m, recv.text) as any)?.node;
            if (v?.type === 'subscript') coll = pyLit(v.childForFieldName('subscript') ?? v.namedChildren[1]);
            else if (v?.type === 'attribute') coll = v.childForFieldName('attribute')!.text;
            else if (v?.type === 'call' && /get_collection$/.test(v.childForFieldName('function')?.text ?? '')) coll = pyLit(posArgs(v)[0]);
          }
          if (coll) {
            steps.push({ kind: 'db', engine: 'MongoDB', container: coll, op: /^(insert|update|delete|replace|find_one_and|bulk)/.test(attr) ? 'write' : 'read', summary: `${coll}.${attr}`, citation: cite });
            continue;
          }
        }
        // Redis
        if (/redis/.test(deps) && recv && /redis|cache|^r$|rdb|^rd$/i.test(recv.text) && REDIS_OPS.test(attr) && a[0]) {
          const k = pyStr(a[0], m, 0, fn).replace(/\{[^}]*\}/g, '*');
          steps.push({ kind: 'db', engine: 'Redis', container: k, op: /^(get|hget|hgetall|smembers|zrange|exists|mget|lpop|rpop)$/.test(attr) ? 'read' : 'write', summary: `${attr} ${k}`, citation: cite });
          continue;
        }
        // boto3 SQS / SNS
        if (/^send_message(_batch)?$/.test(attr) && kwArg(call, 'QueueUrl')) {
          const t = pyStr(kwArg(call, 'QueueUrl'), m, 0, fn);
          steps.push({ kind: 'publish', protocol: 'SQS_Publish', topic: t, summary: `SQS ${t}`, citation: cite });
          continue;
        }
        if (/^publish(_batch)?$/.test(attr) && (kwArg(call, 'TopicArn') || kwArg(call, 'TargetArn'))) {
          const t = pyStr(kwArg(call, 'TopicArn') ?? kwArg(call, 'TargetArn'), m, 0, fn);
          steps.push({ kind: 'publish', protocol: 'SNS_Publish', topic: t, summary: `SNS ${t}`, citation: cite });
          continue;
        }
        // Redis pub/sub
        if (attr === 'publish' && /redis/.test(deps) && a.length >= 2) {
          const t = pyStr(a[0], m, 0, fn);
          steps.push({ kind: 'publish', protocol: 'Redis_Publish', topic: t, summary: `Redis PUBLISH ${t}`, citation: cite });
          continue;
        }
        // Celery: task.delay(...) / task.apply_async(...) / app.send_task('name')
        if ((attr === 'delay' || attr === 'apply_async') && recv && /celery/.test(deps)) {
          const r = resolve(m, recv);
          if (r?.kind === 'func' && isTask(r.node)) {
            const t = taskName(r.node, r.mod);
            steps.push({ kind: 'publish', protocol: 'Celery_Publish', topic: t, summary: `Celery ${t}`, citation: cite });
            continue;
          }
        }
        if (attr === 'send_task' && a[0] && /celery/.test(deps)) {
          const t = pyStr(a[0], m, 0, fn);
          steps.push({ kind: 'publish', protocol: 'Celery_Publish', topic: t, summary: `Celery ${t}`, citation: cite });
          continue;
        }
        // Publishing
        if (/^(send|send_and_wait|produce)$/.test(attr) && recv && /producer|kafka/i.test(recv.text) && a[0]) {
          const t = pyStr(a[0], m, 0, fn);
          steps.push({ kind: 'publish', protocol: 'Kafka_Produce', topic: t, summary: `Kafka ${t}`, citation: cite });
          continue;
        }
        if (attr === 'basic_publish') {
          const t = pyStr(kwArg(call, 'routing_key') ?? a[1] ?? kwArg(call, 'exchange'), m, 0, fn);
          steps.push({ kind: 'publish', protocol: 'RabbitMQ_Publish', topic: t, summary: `AMQP ${t}`, citation: cite });
          continue;
        }
        // Recurse: local / imported functions, class methods
        const target = targetOf(call, fn, m, cls);
        if (target) underCall(call, () => walk(target.node, target.mod, target.cls, epKey, steps, fields, signals, visiting, depth + 1));
      }
      visiting.delete(sig);
    }
  }
  out.reach = reacher.reach();
  return out;
}

// ---------------------------------------------------------------- who may open a socket
/**
 * Whether the code that accepts a WebSocket finds out who is calling and turns strangers away: shared by the Python, Go
 * and C# packs. Names prove nothing inside the repository; a function counts when it verifies a token, key or session,
 * a decision hangs on the result, and that decision refuses. A check that runs only under some condition is `maybe`.
 */
export type By = 'jwt' | 'header' | 'session' | 'user' | 'basic';
/**
 * What `return` means where a function runs. fn: it handles the whole connection, so returning ends it. accept: it must
 * accept the socket, so returning before that refuses. connect: the socket is open unless it says otherwise. mw: it
 * wraps the next handler. hook: it runs before the handler and answers in its place. helper: anything called from those.
 */
export type Style = 'fn' | 'accept' | 'connect' | 'mw' | 'hook' | 'helper';
/** by: strangers are refused, on this evidence. proves: its result depends on a verification. maybe / why: what stood in the way. */
export interface Verdict { by: By | null; proves: By | null; maybe: string; why: string }
export const NO_VERDICT: Verdict = { by: null, proves: null, maybe: '', why: '' };
/** The parts of a language the judgement needs. H: a function with whatever its pack needs to resolve names in it. */
export interface FlowLang<H> {
  body(h: H): Node | null;
  nested: RegExp;
  loop: RegExp;
  call: string;
  /** Exceptions end the caller too. */
  throws: boolean;
  /** Ends the connection or the request, wherever it is written. */
  hard(style: Style): RegExp;
  /** `open`: the value also has a fallback that nothing vouches for. */
  assigns(n: Node): { names: string[]; value: Node; open?: boolean } | null;
  /** Where a declaration is visible, when that is less than the whole function. */
  scope?(assign: Node): Node | null;
  /** The use a variable has to be put to before it says anything: Go's jwt.Parse returns a token even when it is forged. */
  only?(name: string, value: Node): RegExp | null;
  /** The call's own word on the credential is thrown away: token, _ := jwt.Parse(...). */
  dropped?(call: Node): boolean;
  /** The value of a named constant that is written in the code. */
  literal?(n: Node, h: H): string | null;
  args(call: Node): Node[];
  callee(call: Node, h: H): H | null;
  /** Parameter name -> argument. */
  bind(call: Node, to: H): [string, Node][];
  split(cond: Node): { op: 'and' | 'or' | null; parts: Node[] };
  /** The condition part holds when the caller is NOT known. */
  negative(n: Node): boolean;
  /** Whether an expression reads a credential from the handshake; undefined: look inside. */
  reads(n: Node, h: H): boolean | undefined;
  /** The login state a framework keeps for the caller. */
  identity(n: Node, h: H): By | null;
  equal(n: Node): Node[] | null;
  constant(n: Node): boolean;
  /** Bodies of the handlers that catch what `n` throws, or null when nothing does. */
  catches(n: Node, body: Node): (Node | null)[] | null;
  shortCircuit(n: Node): boolean;
  /** What lets the caller on: accepting the socket, or calling the next handler. */
  through(style: Style, h: H): RegExp;
}
export const CRED = /token|jwt|passw|secret|api[-_]?key|authorization|session_?id|signature|credential|ticket|cookie|bearer|x-key/i;
const NOT_CRED = /bucket|limit|(?<!ac)count|captcha|csrf|xsrf|cursor|page_?token|next_?token|cancel|stopping|^cookies$|exception|error|cookie_?jar|tokenize/i;
/** The server's own secrets: comparing with one is a check, handing one to a library is not. */
const OWN_SECRET = /\b(settings|config|configuration|cfg|environ|env|getenv|Getenv|GetEnvironmentVariable|options|opts)\b|^_?[A-Z][A-Z0-9_]+$/i;
/** Constants about the shape of a credential: a prefix, a length or a scheme is no secret. */
const SHAPE = /(?:^|[._])(?:prefix|scheme|len|length|size|name|type|param|field|version|format|alg\w*|count|parts)$|(?:Prefix|Scheme|Len|Length|Size|Name|Type|Param|Field|Version|Format|Alg\w*|Count|Parts)$|(?:^|_)(?:PREFIX|SCHEME|LEN|LENGTH|SIZE|NAME|TYPE|PARAM|FIELD|VERSION|FORMAT|ALG\w*|COUNT|PARTS)$/;
/** Only part of a value: its length, its first characters, its scheme. */
const PART = /^len\(|\.(?:length|count|size\(\))$|\.scheme$|\[\s*0?\s*:[^\]]+\]$|split\w*\([\s\S]*\)\[0\]$|\.substring\(\s*0\s*,/i;
const isOwnSecret = (t: string) => (/^_?[A-Z][A-Z0-9_]+$/.test(t) || (/[.[(]/.test(t) && OWN_SECRET.test(t))) && CRED.test(t) && !SHAPE.test(t);
/** Handed a credential, these count, limit, block or report it; any made-up value passes. */
const NOT_A_CHECK = /limit|throttl|quota|(?:^|[._])rate|bucket|metric|counter|incr|audit|analytic|telemetry|tracing|block|denylist|\bban|revok|(?:or|get)_?(?:create|add|new)|upsert|ensure/i;
/** Looks a credential up: whoever is found is known. */
const LOOKUP = /^_?(?:get|find|fetch|load|look_?up|query|select|resolve|retrieve|exists?|one|first|single|any|scan|scalar|where|exec|raw|hget|hexists|sismember|key_?exists|string_?get|who|identif|sign_?in|log_?in|decrypt|unseal|unsign|redeem|exchange|consume|is_?(?:known|active|registered|logged|member|user))|user|session|account(?!s?_?limit)|principal|claims|identity|member/i;
/** Values that mean "nobody": testing for them is what a refusal does. */
const NOBODY = /^(?:None|nil|null|false|False|default|""|''|string\.Empty)$/;
const JWT_CALL = /\b(jwt|jose|jws|jwk|jwtauth|JwtSecurityTokenHandler|JsonWebTokenHandler|TokenHandler|_?jwt\w*)\b[\s\S]*?\.(\w*(decode|parse|verif|validate)\w*)$|(^|\.)(ValidateToken(Async)?|verify_jwt_in_request|decode_token|get_jwt_identity)$/i;
/** Verification switched off, or left to an argument the scanner does not see. */
const NO_VERIFY = /verify_signature["']?\s*:\s*False|\bverify\s*=\s*False|unverified|ReadJwtToken|\bReadToken\b|SignatureValidator\s*=|RequireSignedTokens\s*=\s*false|InsecureDecode|algorithms?\s*=\s*\[?\s*["']none|\boptions\s*=\s*(?!\{|None)|optional\s*=\s*True/i;
const VERIFIES = /verif|authenticat|authori[sz]e|introspect|compare_?digest|constant_?time|fixed_?time|^decode_?(\w*token|jwt)|(check|valid)\w*?_?(auth|token|cred|passw|session|user|jwt|key|ticket|sig)|require_?(auth|user|login)/i;
const RAISES = /^_?(verif|require|check_?(authorized|permission)|validate_?(token|jwt))/i;
/** Calls that carry a value along, keep it or report it; their result says nothing about who sent it. */
const CARRIES = /^_?(print\w*|str|string|bool|bytes?|len|int|loads?|dumps?|json\w*|r?split\w*|\w?strip|trim\w*|replace|remove\w*|partition|starts_?with|ends_?with|has_?(prefix|suffix)|contains|index\w*|lower|upper|to_?(lower|upper|string|array)\w*|encode\w*|decode\w*|get_?(bytes|string)|parse\w*|url\w*|(un)?quote\w*|(un)?escape\w*|b(ase)?64\w*|from_?base64\w*|sha\d+\w*|md5|(hex)?digest|hash\w*|new\w*|sum\d*|s?printf?|sprint\w*|format\w*|emit|send\w*|write\w*|push\w*|debug|info\w*|warn\w*|err\w*|exception|log\w*|trace\w*|append|add\w*|set\w*|put\w*|save\w*|store\w*|create\w*|insert\w*|update\w*|register\w*|publish\w*|record\w*|track\w*|join\w*|enter\w*|leave\w*|group_\w+|isinstance|type|uuid\w*|(full)?match|search|compile|is_?null_?or\w*|is_?(none|empty)\w*|copy|clone|wait|sleep|gather|cast|min|max|dict|list|tuple|map|filter|sorted|accept\w*|prepare|upgrade\w*|close\w*|disconnect|read\w*|receive\w*|recv|connect\w*|open\w*|[sgh]etattr|locals|with\w*|make|fields|atoi|itoa|\w*scanf?|\w*parse\w*|to_?int\w*|convert\w*|try_?get\w*|(un)?marshal\w*|(de)?serialize\w*|deny\w*|abort\w*|session)$/i;
/** What a branch that turns the caller away may still call. */
const QUIET = /^_?(close|send|write|log|print|err|warn|info|debug|abort|json|string|status|text|header|set|response|respond|http|unauthor|forbid|challenge|redirect|url_for|s?printf|format|new|make|\w*exception|\w*error|disconnect|render|end|finish|flash|get_?bytes|encode|dumps|str$|deny|problem|complete|custom)/i;
const BENIGN = /^\W*(await\s+)?[\w.()]*(IsWebSocketRequest|IsWebSocketUpgrade|is_websocket|can_prepare\([^)]*\)(\.ok)?)[\w()]*\W*$|\[["']type["']\]|\.Method\s*[!=]=|request\.method/i;
const PATHS = /\b(request\.(rel_url\.|url\.)?path|scope\[["']path["']\]|URL\.Path|Request\.Path(\.Value)?|c\.Path\(\)|FullPath\(\)|info\.FullMethod|context\.Method\b|\w*details\.method\b|method_name\b)/;
/** Whether a condition on the request path holds for `full`; null when it is about something else or cannot be read. */
export function pathTest(cond: string, full?: string): boolean | null {
  // path == "/a" || path == "/b"
  if (/\|\||\bor\b/.test(cond) && !/&&|\band\b|["'][^"']*\bor\b[^"']*["']/.test(cond) && !/\bis\s+(?:not\s+)?["']/.test(cond)) {
    const each = cond.replace(/^\(([\s\S]*)\)$/, '$1').split(/\|\||\bor\b/).map((c) => pathTest(c, full));
    return each.includes(true) ? true : each.every((x) => x === false) ? false : null;
  }
  if (!full || !PATHS.test(cond) || /&&|\|\||\band\b|\bor\b/.test(cond)) return null;
  const lits = [...cond.matchAll(/["']([^"']*)["']/g)].map((x) => x[1]).filter((x) => x.startsWith('/'));
  if (!lits.length) return null;
  const same = (a: string) => normPath(routePath(a)).toLowerCase() === full.toLowerCase();
  const hit = /starts_?with/i.test(cond) || /HasPrefix/.test(cond) ? lits.some((l) => full.toLowerCase().startsWith(l.toLowerCase())) : /[!=]=|\bin\b|\.Equals\(|\bis\b/.test(cond) ? lits.some(same) : null;
  return hit == null ? null : /!=|\bnot\b|^\W*!/.test(cond) ? !hit : hit;
}
/** Parts of a function that may be skipped, and cases of a switch. */
const CASE = /^(switch_section|expression_case|type_case|case_clause|default_case)$/;
const ARM = /^(elif_clause|else_clause|except_clause|except_group_clause|catch_clause|finally_clause|switch_section|expression_case|type_case|case_clause|default_case)$/;
const SKIPPED = /^(except_clause|except_group_clause|catch_clause|switch_statement|expression_switch_statement|type_switch_statement|match_statement|select_statement)$/;
/** The strings a case stands for. */
export const caseLabels = (c: Node): string[] => c.namedChildren.filter((x) => /label$|^case_pattern$|^expression_list$/.test(x.type)).flatMap((x) => [...x.text.matchAll(/"([^"]*)"|'([^']*)'/g)].map((y) => y[1] ?? y[2]));
interface Branch { node: Node; cond: Node; cons: Node; alt: Node | null; /** Consequences of the tests tried before this one. */ before: Node[] }
/** if / elif / else as nested tests, for all three grammars. */
function branchesOf(n: Node): Branch[] {
  const cond = n.childForFieldName('condition'), cons = n.childForFieldName('consequence');
  if (!cond || !cons) return [];
  const clauses = n.namedChildren.filter((c) => c.type === 'elif_clause' || c.type === 'else_clause');
  if (!clauses.length) return [{ node: n, cond, cons, alt: n.childForFieldName('alternative'), before: [] }];
  const all = [n, ...clauses.filter((c) => c.type === 'elif_clause')];
  return all.map((x, i) => ({ node: x, cond: x.childForFieldName('condition')!, cons: x.childForFieldName('consequence')!, alt: clauses[i] ?? null, before: all.slice(0, i).map((y) => y.childForFieldName('consequence')!) }));
}
const holds = (outer: Node | null, n: Node) => !!outer && n.startIndex >= outer.startIndex && n.endIndex <= outer.endIndex;
export const calleeName = (c: Node) => (/([A-Za-z_]\w*)\W*$/.exec((c.childForFieldName('function')?.text ?? '').replace(/<[^()]*>$/, ''))?.[1] ?? '');

export function judge<H>(L: FlowLang<H>, h: H, style: Style, o: { full?: string; given?: string[]; who?: [string, By][]; depth?: number; been?: Set<string> } = {}): Verdict {
  const depth = o.depth ?? 0, been = o.been ?? new Set<string>();
  const body = L.body(h);
  const id = body ? `${body.id}` : '';
  if (!body || depth > 3 || been.has(id)) return NO_VERDICT;
  been.add(id);
  const collect = (n: Node, skip: boolean, out: Node[]): Node[] => { for (const c of n.namedChildren) if (!L.nested.test(c.type) && !(skip && L.loop.test(c.type))) { out.push(c); collect(c, skip, out); } return out; };
  /** In a handler that runs the whole connection, what a loop does comes too late to keep anybody out. */
  const nodes = collect(body, style === 'fn', body.type === L.call ? [body] : []);
  const branches = nodes.filter((n) => n.type === 'if_statement').flatMap(branchesOf);
  /** The two never run in one pass: they sit in different arms of the same if. */
  const apart = (a: Node, b: Node) => branches.some((x) => [[a, b], [b, a]].some(([i, o]) => holds(x.cons, i) && holds(x.node, o) && !holds(x.cons, o) && !holds(x.cond, o)));
  /** The nearest part of the function around `n` that may be skipped. */
  const arm = (n: Node): Node | null => { for (let p = n.parent, c = n; p && c.id !== body.id; c = p, p = p.parent) if (ARM.test(c.type) || L.loop.test(p.type) || /^(try|with)_/.test(p.type) || (p.type === 'if_statement' && p.childForFieldName('condition')?.id !== c.id && p.childForFieldName('initializer')?.id !== c.id)) return c; return null; };
  const held = new Set<string>(o.given);
  /** What each assignment leaves in a variable. The last one before a use counts, and those it may not have replaced. */
  const defs = new Map<string, { at: Node | null; by: By | null; only?: RegExp | null; nobody?: boolean; doubt?: string }[]>();
  for (const [n, b] of o.who ?? []) defs.set(n, [{ at: null, by: b }]);
  const reaching = (n: Node) => {
    const all = defs.get(n.text), out: NonNullable<typeof all> = [];
    for (const d of all ? [...all].reverse() : []) {
      if (d.at) {
        const scope = L.scope?.(d.at);
        if (d.at.endIndex > n.startIndex || (scope && !holds(scope, n)) || apart(d.at, n)) continue;
      }
      out.push(d);
      const a = d.at && arm(d.at);
      if (!a || holds(a, n)) break;
    }
    return out.filter((d) => !d.nobody);
  };
  const known = (n: Node): By | null => {
    const ds = reaching(n);
    return ds.length && ds.every((d) => d.by && (!d.only || d.only.test(n.parent?.text ?? ''))) ? ds[0].by : null;
  };
  const helper = new Map<number, Verdict>();
  let read = false;
  const cred = (n: Node): boolean => {
    if (L.nested.test(n.type)) return false;
    const r = L.reads(n, h);
    if (r !== undefined) return r;
    if (held.has(n.text)) return true;
    if (n.type === 'identifier' || n.type === 'field_identifier') return CRED.test(n.text) && !NOT_CRED.test(n.text) && !/^_?[A-Z][A-Z0-9_]+$/.test(n.text);
    if (isOwnSecret(n.text)) return false;
    return n.namedChildren.some(cred);
  };
  /** What a local function finds out about the credential it is handed. */
  const into = (c: Node): Verdict | null => {
    if (helper.has(c.id)) return helper.get(c.id)!;
    const to = L.callee(c, h);
    if (!to) return null;
    helper.set(c.id, NO_VERDICT);
    const b = L.bind(c, to);
    const v = judge(L, to, 'helper', { full: o.full, given: b.filter(([, a]) => cred(a)).map(([p]) => p), who: b.flatMap(([p, a]): [string, By][] => { const w = known(a); return w ? [[p, w]] : []; }), depth: depth + 1, been: new Set(been) });
    helper.set(c.id, v);
    return v;
  };
  /** Calls outside the repository that were handed the credential, and whose names do not say what they do with it. */
  const opaque = new Map<number, string>();
  const external = (c: Node): By | null => {
    const fn = c.childForFieldName('function')?.text ?? '', name = calleeName(c);
    // jwt.NewParser() only makes the parser.
    if (NO_VERIFY.test(c.text) || /^New/.test(name) || L.dropped?.(c)) return null;
    if (JWT_CALL.test(fn)) return 'jwt';
    const args = L.args(c), given = args.some((a) => !/string/.test(a.type) && cred(a)) || cred(c.childForFieldName('function')!.namedChildren[0] ?? c.childForFieldName('function')!);
    if (/origin|captcha|e-?mail/i.test(fn) || NOT_A_CHECK.test(fn)) return null;
    if (VERIFIES.test(name)) return given || args.some((a) => /^(self\.)?(request|req|r|ws|websocket|scope|ctx|context|c|httpContext|environ)$|headers|query/i.test(a.text)) ? (/jwt/i.test(fn) ? 'jwt' : 'header') : null;
    if (!args.some((a) => !/string/.test(a.type) && cred(a)) || CARRIES.test(name) || /^[A-Z]\w*(Error|Exception|Response)$/.test(name) || NOT_CRED.test(name)) return null;
    if (LOOKUP.test(name)) return 'header';
    opaque.set(c.id, `it refuses on the result of ${fn.replace(/\s+/g, ' ').slice(0, 60)}(), which is not in this repository and may not check the credential`);
    return null;
  };
  /** The caller chose this value: it is read from the handshake, or a parameter of the handler that carries the credential. */
  const params = body.parent?.childForFieldName('parameters')?.text ?? '';
  const chosen = (x: Node, d = 0): boolean => {
    const r = L.reads(x, h);
    if (r !== undefined) return r;
    // The server's own settings, whatever the key is called.
    if (d > 6 || isOwnSecret(x.text)) return false;
    if (x.type !== 'identifier') return x.namedChildren.some((c) => chosen(c, d));
    const ds = defs.has(x.text) ? reaching(x).filter((y) => y.at) : [];
    return ds.length ? ds.some((y) => chosen(L.assigns(y.at!)!.value, d + 1)) : style === 'helper' ? !!o.given?.includes(x.text) : cred(x) && new RegExp(`\\b${x.text}\\b`).test(params);
  };
  /** Compares a credential with something the caller does not choose. */
  const compares = (n: Node): boolean => {
    const eq = L.equal(n);
    if (!eq || eq.some((x) => L.constant(x) || PART.test(x.text)) || /\borigin\b/i.test(n.text) || eq.every((x) => chosen(x))) return false;
    const plain = (x: Node) => { const v = L.literal?.(x, h) ?? null; return SHAPE.test(x.text) || (v != null && (!CRED.test(x.text) || /^\W*(bearer|basic|token|jwt|api-?key)?\W*$|^\d+$/i.test(v))); };
    return eq.some((x, i) => (cred(x) || isOwnSecret(x.text)) && eq.every((y, j) => i === j || !plain(y)));
  };
  /** The evidence an expression rests on, or null. */
  const proof = (n: Node): By | null => {
    if (L.nested.test(n.type)) return null;
    const i = L.identity(n, h);
    if (i) return i;
    if (defs.has(n.text)) { const k = known(n); if (k) return k; }
    if (compares(n)) return 'header';
    if (n.type === L.call && NO_VERIFY.test(n.childForFieldName('function')?.text ?? '')) return null;
    if (n.type === L.call) {
      const v = into(n);
      const b = v ? v.by ?? v.proves : external(n);
      if (b) return b;
    }
    for (const c of n.namedChildren) { const b = proof(c); if (b) return b; }
    return null;
  };
  /** Why an expression without evidence may still rest on some. */
  const doubt = (n: Node): string => {
    if (L.nested.test(n.type)) return '';
    if (opaque.has(n.id)) return opaque.get(n.id)!;
    if (defs.has(n.text)) {
      const ds = reaching(n), d = ds.find((x) => x.doubt);
      if (d) return d.doubt!;
      if (ds.some((x) => x.by && !x.only) && !ds.every((x) => x.by)) return `${n.text} is not always the result of the check`;
    }
    for (const c of n.namedChildren) { const d = doubt(c); if (d) return d; }
    return '';
  };
  for (const n of style === 'fn' ? collect(body, false, []) : nodes) {
    const a = L.assigns(n);
    if (!a) continue;
    const b = a.open ? null : proof(a.value), why = b ? '' : a.open ? '' : doubt(a.value);
    for (const x of a.names) (defs.get(x) ?? defs.set(x, []).get(x)!).push({ at: n, by: b, only: b ? L.only?.(x, a.value) : null, nobody: NOBODY.test(a.value.text), doubt: why });
    if (!b && cred(a.value)) a.names.filter((x) => !/^(err|ok|_)$/.test(x)).forEach((x) => held.add(x));
  }
  read = nodes.some(cred);
  const through = L.through(style, h);
  /** Where the caller is let on: accepting the socket or calling the next handler, here or in a function this one calls. */
  const lets = (c: Node, f: H, d: number): boolean => {
    if (L.through(style, f).test(`${c.childForFieldName('function')?.text ?? ''}()`)) return true;
    const to = d < 2 && /^(fn|accept)$/.test(style) ? L.callee(c, f) : null, tb = to && L.body(to);
    return !!tb && tb.id !== body.id && inside(tb).some((x) => x.type === L.call && lets(x, to!, d + 1));
  };
  const inside = (n: Node, out: Node[] = []): Node[] => { for (const c of n.namedChildren) { out.push(c); inside(c, out); } return out; };
  const doors = nodes.filter((n) => (n.type === L.call ? lets(n, h, 0) : n.type === 'return_statement' && through.test(n.text)));
  /** The code of a branch that always runs: no comments, strings only on request, and nothing under a further condition. */
  const cuts = (n: Node, strings: boolean, all: boolean, out: Node[] = []): Node[] => {
    for (const c of n.namedChildren) if (/comment$/.test(c.type) || (!strings && /string/.test(c.type)) || L.nested.test(c.type) || (!all && (c.type === 'if_statement' || SKIPPED.test(c.type) || L.loop.test(c.type)))) out.push(c); else cuts(c, strings, all, out);
    return out;
  };
  const plainly = (n: Node, strings: boolean, all = false): string => {
    let t = '', at = n.startIndex;
    for (const c of cuts(n, strings, all)) { t += `${n.text.slice(at - n.startIndex, c.startIndex - n.startIndex)} `; at = c.endIndex; }
    return t + n.text.slice(at - n.startIndex);
  };
  /** `all`: also what the branch does only sometimes. */
  const refuses = (n: Node | null, all = false): boolean => {
    if (!n) return false;
    if (n.type === 'elif_clause' || n.type === 'if_statement') { const own = branches.filter((b) => b.node.id === n.id); return own.some((b) => (all ? refuses(b.cons, all) || refuses(b.alt, all) : refuses(b.cons) && refuses(b.alt))); }
    // if (json) { return deny() } else { return redirect() }
    if (!all && cuts(n, true, false).some((x) => x.type === 'if_statement' && refuses(x))) return true;
    const code = plainly(n, false, all), t = plainly(n, true, all);
    if (L.hard(style).test(code)) return true;
    if (style === 'helper') return false;
    if (style === 'connect') return /\breturn\s+False\b/.test(code);
    if (through.test(plainly(n, false, true))) return false;
    const denied = /\b40[13]\b|unauthori[sz]ed|forbid|\bredirect\b|status40[13]|access_?denied/i.test(t);
    if (style === 'hook') return /\breturn\b/.test(code) && denied;
    const calls = [n, ...inside(n)].filter((c) => c.type === L.call);
    if (!calls.every((c) => QUIET.test(calleeName(c)))) return false;
    if (/\breturn\b/.test(code)) return style !== 'accept' || !doors.some((d) => d.startIndex < n.startIndex && !apart(d, n));
    // Answers 401 and falls through: refused only when that is all that happens to this caller.
    return denied && doors.length > 0 && doors.every((d) => apart(d, n));
  };
  /** Nothing outside this branch lets the caller on. */
  const onlyWay = (b: Branch) => doors.length > 0 && doors.every((d) => holds(b.cons, d)) && body.text.split(through).length === b.cons.text.split(through).length;
  const others = (b: Branch, at: Node): boolean => (holds(b.cons, at) ? refuses(b.alt) || (!b.alt && onlyWay(b)) : [...b.before, b.cons].every((x) => refuses(x)));
  let by: By | null = null, maybe = '', why = '';
  /** The middleware calls the next handler whatever happens; a check further down comes too late. */
  const passed = nodes.find((n) => n.type === L.call && (style === 'mw' ? through.test(`${n.childForFieldName('function')?.text ?? ''}(`) || /\.Next\(\)$/.test(n.text) : style === 'connect' && /\.Next\(\)$/.test(n.text)) && !branches.some((b) => holds(b.cons, n) || holds(b.alt, n)));
  const found = (at: Node, b: By) => {
    if (passed && passed.endIndex <= at.startIndex) return void (why ||= 'the check found runs after the handler');
    for (let p: Node | null = at; p && p.id !== body.id; p = p.parent) if (CASE.test(p.type)) {
      // switch (context.Request.Path) { case "/ws": ... }: the check covers the sockets of its own case.
      const head = /_statement$/.test(p.parent!.type) ? p.parent! : p.parent!.parent!, on = head.childForFieldName('value') ?? head.childForFieldName('subject') ?? head.namedChildren[0], labels = caseLabels(p);
      if (!labels.length || !PATHS.test(on.text) || !o.full) return void (maybe ||= `it only runs in one case of ${on.text.replace(/\s+/g, ' ').slice(0, 80)}`);
      if (!labels.some((l) => normPath(routePath(l)).toLowerCase() === o.full!.toLowerCase())) return void (why ||= 'the check found does not run for this path');
    }
    for (const x of branches) {
      if (x.node.id === at.id || holds(x.cond, at)) continue;
      const t = pathTest(x.cond.text, o.full);
      if (holds(x.cons, at) || holds(x.alt, at)) {
        if (t != null) { if (t !== holds(x.cons, at)) return void (why ||= 'the check found does not run for this path'); continue; }
        if (BENIGN.test(x.cond.text) || others(x, at)) continue;
        if (x.node.childForFieldName('condition') && cred(x.cond) && !proof(x.cond)) return void (why ||= 'a caller that sends no credential is let through');
        return void (maybe ||= `it only runs when ${x.cond.text.replace(/\s+/g, ' ').slice(0, 80)}`);
      }
      // A way out before the check is reached: if (path is public) return next()
      if (x.node.endIndex > at.startIndex) continue;
      for (const [side, leaves] of [[x.cons, true], [x.alt, false]] as const) {
        if (!side || !(/\breturn\b/.test(side.text) || (style !== 'helper' && through.test(side.text) && style === 'mw')) || refuses(side)) continue;
        if (t != null) { if (t === leaves) return void (why ||= 'the check found does not run for this path'); continue; }
        if (BENIGN.test(x.cond.text)) continue;
        if (cred(x.cond) && !proof(x.cond)) return void (why ||= 'a caller that sends no credential is let through');
        return void (maybe ||= `callers are let through first when ${x.cond.text.replace(/\s+/g, ' ').slice(0, 80)}`);
      }
    }
    by ??= b;
  };
  let seen = false;
  for (const b of branches) {
    const { op, parts } = L.split(b.cond);
    const ps = parts.map((p) => {
      const x = proof(p);
      // An anonymous user object is still an object: only its own flags tell.
      return { by: x === 'user' && !/authenticated|anonymous|\.(id|pk|user_id)\b|IsInRole|HasClaim|UserIdentifier|has_perm|groups/i.test(p.text) ? null : x, neg: L.negative(p) };
    });
    if (!ps.some((p) => p.by)) {
      const d = parts.map(doubt).find(Boolean);
      if (d && (refuses(b.cons) || refuses(b.alt) || (!b.alt && style !== 'helper' && onlyWay(b)))) maybe ||= d;
      continue;
    }
    seen = true;
    const at = b.node, yes = ps.find((p) => p.by && p.neg), no = ps.find((p) => p.by && !p.neg);
    const partial = `it refuses only when all of this holds: ${b.cond.text.replace(/\s+/g, ' ').slice(0, 80)}`;
    if (yes && refuses(b.cons)) op === 'and' && !ps.every((p) => p.by && p.neg) ? (maybe ||= partial) : found(at, yes.by!);
    else if (no && (refuses(b.alt) || (!b.alt && style !== 'helper' && onlyWay(b)))) op === 'or' && !ps.every((p) => p.by && !p.neg) ? (maybe ||= partial) : found(at, no.by!);
    else if ((yes && refuses(b.cons, true) && !through.test(b.cons.text)) || (no && refuses(b.alt, true))) maybe ||= `a caller that fails ${b.cond.text.replace(/\s+/g, ' ').slice(0, 80)} is turned away only under a further condition`;
  }
  if (L.throws)
    for (const c of nodes) {
      if (c.type === 'assert_statement') { const p = c.namedChildren[0]; const x = p ? proof(p) : null; if (x && x !== 'user' && !L.negative(p!)) found(c, x); continue; }
      if (c.type !== L.call) continue;
      const v = into(c), name = calleeName(c), fn = c.childForFieldName('function')?.text ?? '';
      let x: By | null = v?.by ?? null;
      if (v?.maybe) maybe ||= v.maybe;
      if (!v) {
        const e = external(c);
        const used = !/^(expression_statement|await|await_expression|block)$/.test(c.parent?.type ?? '') || /^(await|await_expression)$/.test(c.parent!.type) && c.parent!.parent?.type !== 'expression_statement';
        if (e === 'jwt' && !/Async$/.test(name)) x = e;
        else if (e && /\bobjects\.get$/.test(fn)) x = e;
        else if (e && RAISES.test(name) && !used) x = e;
      }
      if (!x) continue;
      seen = true;
      let skipped = false;
      for (let p = c.parent; p && p.id !== body.id && !/statement$|^block$/.test(p.type); p = p.parent) if (L.shortCircuit(p) && !holds(p.namedChildren[0], c)) skipped = true;
      const catches = L.catches(c, body);
      if (skipped || (catches && !catches.every((k) => refuses(k)))) continue;
      found(c, x);
    }
  if (by === 'header' && /BasicAuth/.test(body.text)) by = 'basic';
  const proves = by ?? nodes.filter((n) => n.type === L.call).map((c) => { const v = into(c); return v ? v.by ?? v.proves : external(c); }).find(Boolean) ?? proof(body);
  if (!by && !maybe) why ||= seen || proves ? 'it never refuses a caller it does not know' : read ? 'it reads a credential and nothing was found that checks it' : /\borigin\b/i.test(body.text) ? 'it only checks the Origin header, which any client outside a browser can set' : /session/i.test(body.text) ? 'it only loads a session, which visitors who never signed in also have' : '';
  return { by, proves, maybe: by ? '' : maybe, why: by ? '' : why };
}

/** One thing that ran before or while the socket opened. `name`: the middleware, dependency or attribute, when it is not the handler. */
export interface Proof { v: Verdict; /** Nothing was found: only that there may be a check. */ unseen?: boolean; name?: string; note?: string; roles?: string[] }
/** Code outside the repository: its name is all there is to go by. */
const EXT_GUARD = /auth|jwt|bearer|login|logged|verif|protect|permission|secur|api_?key|token_?required|require|current_?user|current_?active/i;
export function namedGuard(name: string, call = name): Verdict {
  if (!EXT_GUARD.test(name) || /origin|optional|anonym|cors|csrf|session|oauth2\w*(scheme|bearer)|\binitiali[sz]e/i.test(name) || /optional\s*=\s*True|auto_error\s*=\s*False/.test(call)) return { ...NO_VERDICT, why: /session/i.test(name) ? 'it only loads a session, which visitors who never signed in also have' : /origin/i.test(name) ? 'it only checks the Origin header, which any client outside a browser can set' : '' };
  return { by: /jwt|token|bearer/i.test(name) ? 'jwt' : /login|logged/i.test(name) ? 'session' : 'header', proves: null, maybe: '', why: '' };
}
/** AuthN / AuthZ of a socket from everything that ran before it was accepted: the first thing that refuses strangers counts. */
export function socketAuth(cite: any, proofs: Proof[], none: string, userScheme = 'Session_Cookie'): { authn: any; authz: any } {
  const hit = proofs.find((p) => p.v.by);
  const base = { source: 'parser', citations: [cite] };
  if (hit) {
    const by = hit.v.by!;
    const roles = proofs.flatMap((p) => (p.v.by ? p.roles ?? [] : []));
    const mechanism = by === 'jwt' ? 'JWT_Custom' : by === 'basic' ? 'HTTP_Basic' : by === 'user' ? userScheme : by === 'session' ? 'Session_Cookie' : /api_?key/i.test(hit.name ?? '') ? 'API_Key' : hit.name ? 'Custom_Middleware' : 'Bearer_Header_Custom';
    return {
      authn: { mechanism, ...(hit.name ? { issuer_or_verifier: hit.name.slice(0, 200) } : {}), notes: hit.note ?? (hit.name ? 'Checked before the socket is accepted' : 'Checked while the socket connects'), ...base },
      authz: { model: roles.length ? 'RBAC' : hit.name ? 'Authenticated_Only' : 'Unknown', rules: roles.length ? roles : undefined, ownership_check: 'Unknown', source: 'parser' },
    };
  }
  const say = (p: Proof, x: string) => `${p.name ? `${p.name}: ` : 'Connection handler: '}${x}`;
  const maybe = proofs.filter((p) => p.v.maybe);
  if (maybe.length) return { authn: { mechanism: 'Unknown', notes: `${maybe.every((p) => p.unseen) ? 'It could not be told whether a check runs' : 'A check was found, but it cannot be relied on from the code alone'}. ${maybe.map((p) => say(p, p.v.maybe)).join('. ')}.`, ...base }, authz: { model: 'Unknown', source: 'parser' } };
  const why = [...new Set(proofs.filter((p) => p.v.why).map((p) => say(p, p.v.why)))];
  return { authn: { mechanism: 'None', notes: `${none}${why.length ? `. ${why.join('. ')}` : ''}`, ...base }, authz: { model: 'None', ownership_check: 'Unknown', source: 'parser' } };
}
/** Messages and services of the .proto files in a repo: gRPC servers name their methods and fields there. */
export interface ProtoService { full: string; methods: Map<string, { request: string; streams: boolean }> }
export function protoFiles(files: string[]): { services: Map<string, ProtoService>; fields: Map<string, string[]> } {
  const services = new Map<string, ProtoService>(), fields = new Map<string, string[]>();
  for (const f of files) {
    let t: string;
    try { t = read(f); } catch { continue; }
    const p = parseProto(f, t);
    for (const s of p.services) services.set(s.name, { full: s.full, methods: new Map([...s.methods].map(([m, d]) => [m, { request: d.request!, streams: d.streams }])) });
    for (const [k, v] of p.fields) fields.set(k, v);
  }
  return { services, fields };
}

// ---------------------------------------------------------------- module indexing
function indexModule(file: string, dotted: string, root: Node): PyMod {
  const m: PyMod = { file, dotted, root, imports: new Map(), functions: new Map(), classes: new Map(), assigns: new Map() };
  const top = (n: Node) => (n.type === 'decorated_definition' ? n.childForFieldName('definition') ?? n : n);
  const visit = (stmts: Node[]) => {
    for (const raw of stmts) {
      const n = top(raw);
      if (n.type === 'import_statement') {
        for (const c of n.namedChildren) {
          if (c.type === 'dotted_name') m.imports.set(c.text.split('.')[0], { mod: c.text.split('.')[0], name: null });
          if (c.type === 'aliased_import') m.imports.set(c.childForFieldName('alias')!.text, { mod: c.childForFieldName('name')!.text, name: null });
        }
      } else if (n.type === 'import_from_statement') {
        const mod = n.childForFieldName('module_name')?.text ?? '';
        for (const c of n.namedChildren.slice(1)) {
          if (c.type === 'dotted_name') m.imports.set(c.text, { mod, name: c.text });
          if (c.type === 'aliased_import') m.imports.set(c.childForFieldName('alias')!.text, { mod, name: c.childForFieldName('name')!.text });
        }
      } else if (n.type === 'function_definition') m.functions.set(n.childForFieldName('name')!.text, n);
      else if (n.type === 'class_definition') {
        const c: PyClass = { name: n.childForFieldName('name')!.text, node: n, file, bases: (n.childForFieldName('superclasses')?.namedChildren ?? []).filter((b) => b.type !== 'keyword_argument').map((b) => b.text), methods: new Map(), attrs: new Map(), annotations: new Map() };
        for (const s of n.childForFieldName('body')?.namedChildren ?? []) {
          const d = top(s);
          if (d.type === 'function_definition') {
            c.methods.set(d.childForFieldName('name')!.text, d);
            if (d.childForFieldName('name')!.text === '__init__')
              for (const a of descend(d, 'assignment')) {
                const l = a.childForFieldName('left')?.text ?? '';
                const r = a.childForFieldName('right');
                if (l.startsWith('self.') && r) c.attrs.set(l.slice(5), r);
                if (l.startsWith('self.') && a.childForFieldName('type')) c.annotations.set(l.slice(5), a.childForFieldName('type')!.text);
              }
          }
          if (d.type === 'expression_statement' && d.namedChildren[0]?.type === 'assignment') {
            const a = d.namedChildren[0];
            const l = a.childForFieldName('left')?.text ?? '';
            const r = a.childForFieldName('right');
            const t = a.childForFieldName('type');
            if (t) c.annotations.set(l, t.text);
            if (r) c.attrs.set(l, r);
          }
        }
        m.classes.set(c.name, c);
      } else if (n.type === 'expression_statement' && n.namedChildren[0]?.type === 'assignment') {
        const a = n.namedChildren[0];
        const l = a.childForFieldName('left');
        const r = a.childForFieldName('right');
        if (l?.type === 'identifier' && r) m.assigns.set(l.text, [...(m.assigns.get(l.text) ?? []), r]);
      } else if (n.type === 'expression_statement' && n.namedChildren[0]?.type === 'augmented_assignment') {
        const a = n.namedChildren[0];
        const l = a.childForFieldName('left');
        const r = a.childForFieldName('right');
        if (l?.type === 'identifier' && r) m.assigns.set(l.text, [...(m.assigns.get(l.text) ?? []), r]);
      } else if (n.type === 'if_statement' || n.type === 'try_statement') {
        // imports and definitions guarded by if/try at module level
        visit(descend(n, 'block').flatMap((b) => b.namedChildren));
      }
    }
  };
  visit(root.namedChildren);
  return m;
}
