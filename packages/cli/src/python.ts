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
 *  - WebSocket endpoints: FastAPI / Starlette / Flask-Sock routes, Flask-SocketIO and python-socketio events (path
 *    "<namespace> <event>"), and websockets.serve; what they push to clients is WebSocket_Publish
 *  - request fields: request.json / form / args, Django request.POST / GET / data, FastAPI parameters and Pydantic bodies
 *  - auth: decorators (login_required, jwt_required, permission_classes ...), FastAPI Depends / Security and router
 *    dependencies, before_request hooks, DRF default permission classes, tokens and sessions read in the handler
 *  - validation: Pydantic, marshmallow, DRF serializers, Django forms, WTForms, jsonschema
 */
import path from 'node:path';
import { declaredFor, nearest, socketAt } from './node.ts';
import { Ctx, underCall, parserFor, read, walkFiles, exists, joinPath, normPath, HTTP_VERBS, type Node } from './common.ts';
import { Stores, Reacher, emitSteps, constantFacts, unresolvedTopic, authOf, validationOf, engineOf, routePath, newSignals, SQL_RE, AUTH_NAME, type Step, type AuthSignals } from './pack.ts';

const MANIFESTS = /^(requirements[\w.-]*\.txt|pyproject\.toml|Pipfile|setup\.py|setup\.cfg|manage\.py)$/;
const FRAMEWORKS: [RegExp, string][] = [[/\bfastapi\b/i, 'fastapi'], [/\bdjango\b/i, 'django'], [/\bflask\b/i, 'flask'], [/\bstarlette\b/i, 'starlette']];
/** Dependencies that make a folder a worker service even without a web framework. */
const WORKER_DEPS = /\b(celery|kafka-python|confluent-kafka|aiokafka|pika|aio-pika|boto3|apscheduler|schedule|redis|rq|dramatiq|websockets|flask-socketio|python-socketio)\b/i;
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
    const fw = FRAMEWORKS.find(([re]) => re.test(deps))?.[1] ?? (WORKER_DEPS.test(deps) ? 'worker' : undefined);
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
    const because = info.fw === 'worker' ? WORKER_DEPS.exec(info.deps)?.[0].toLowerCase() : info.fw;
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
      if (n.type === 'identifier') return resolveIdent(m, n.text, depth);
      if (n.type === 'attribute') {
        const obj = resolve(m, n.childForFieldName('object'), depth + 1);
        const attr = n.childForFieldName('attribute')?.text ?? '';
        if (!obj) return null;
        if (obj.kind === 'module') return resolveIdent(obj.mod, attr, depth + 1);
        if (obj.kind === 'class') {
          const meth = methodOf(obj.cls, attr);
          return meth ? { kind: 'func', node: meth.node, mod: modOf(meth.cls), cls: meth.cls } : null;
        }
        if (obj.kind === 'ext') return { kind: 'ext', name: `${obj.name}.${attr}` };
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

    // ---- routers: Flask app / Blueprint, FastAPI app / APIRouter
    interface Router { key: string; kind: 'flask' | 'fastapi'; prefix: string; deps: string[]; parents: { key: string; prefix: string | null; deps: string[] }[]; hooks: string[] }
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
    const depNames = (list: Node | null): string[] => (list ? descend(list, 'call').filter((c) => /^(Depends|Security)$/.test(c.childForFieldName('function')?.text ?? '')).map((c) => posArgs(c)[0]?.text ?? '').filter(Boolean) : []);
    for (const m of mods.values())
      for (const asg of m.root.namedChildren.filter((c) => c.type === 'expression_statement').map((c) => c.namedChildren[0]).filter((c) => c?.type === 'assignment')) {
        const name = asg.childForFieldName('left')?.text ?? '';
        const right = asg.childForFieldName('right');
        if (right?.type !== 'call' || !/^\w+$/.test(name)) continue;
        const q = qualName(m, right.childForFieldName('function'));
        const kind = /(^|\.)(Flask|Blueprint|APIFlask|Quart)$/.test(q) ? 'flask' : /(^|\.)(FastAPI|APIRouter|Starlette)$/.test(q) ? 'fastapi' : null;
        if (!kind) continue;
        const prefix = pyLit(kwArg(right, kind === 'flask' ? 'url_prefix' : 'prefix')) ?? (kind === 'fastapi' ? pyLit(kwArg(right, 'root_path')) ?? '' : '');
        routers.set(`${m.file}#${name}`, { key: `${m.file}#${name}`, kind, prefix: kind === 'fastapi' && /FastAPI$/.test(q) ? '' : prefix, deps: depNames(kwArg(right, 'dependencies')), parents: [], hooks: [] });
      }
    for (const m of mods.values())
      for (const call of descend(m.root, 'call')) {
        const fn = call.childForFieldName('function');
        if (fn?.type !== 'attribute') continue;
        const meth = fn.childForFieldName('attribute')!.text;
        if (meth !== 'register_blueprint' && meth !== 'include_router') continue;
        const parent = routerKey(m, fn.childForFieldName('object'));
        const child = routerKey(m, posArgs(call)[0] ?? kwArg(call, 'router') ?? kwArg(call, 'blueprint'));
        if (!child || !routers.has(child)) continue;
        routers.get(child)!.parents.push({ key: parent ?? '', prefix: pyLit(kwArg(call, meth === 'register_blueprint' ? 'url_prefix' : 'prefix')), deps: depNames(kwArg(call, 'dependencies')) });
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
    const routerGuards = (key: string, seen = new Set<string>()): string[] => {
      const r = routers.get(key);
      if (!r || seen.has(key)) return [];
      seen.add(key);
      return [...r.deps, ...r.hooks, ...r.parents.flatMap((p) => [...p.deps, ...routerGuards(p.key, seen)])].filter((d) => AUTH_NAME.test(d));
    };

    // ---- endpoints
    let expected = 0;
    const seen = new Set<string>();
    /** `authn`: what the connection proved, for a message sent over it. */
    interface SocketOpts { event: string | null; authn?: any; any?: boolean; handshake?: boolean }
    const addEndpoint = (o: { method: string; path: string; fn: Node | null; mod: PyMod; cls?: PyClass | null; cite: any; symbol: string; guards: string[]; anonymous?: boolean; scheme?: string | null; fastapi?: boolean; roles?: string[]; socket?: SocketOpts }) => {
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
      if (o.fn && o.socket) messageFields(o.fn, o.socket.event, fields);
      for (const p of [...full.matchAll(/\{(\w+)\}/g)].map((x) => x[1])) if (!fields.has(`path.${p}`)) fields.set(`path.${p}`, { name: p, location: 'path', required: true });
      const ep: any = {
        key, service: svc, protocol: o.socket ? 'WebSocket' : 'REST', method: o.method, path: at, ...(o.socket?.any ? { any_path: true } : {}), ...(o.socket?.handshake ? { handshake: true } : {}),
        handler: { file: ctx.rel(o.mod.file), symbol: o.fn ? o.symbol : null, ...(o.fn ? { line_start: o.fn.startPosition.row + 1, line_end: o.fn.endPosition.row + 1 } : {}) },
        citations: [o.cite], request_schema: [...fields.values()],
      };
      Object.assign(ep, authOf(o.cite, { route: o.guards, global: [], anonymous: o.anonymous, scheme: o.scheme, signals, roles: o.roles, socket: !!o.socket }));
      ep.input_validation = validationOf(o.cite, signals.validators, ep.request_schema, !!o.socket);
      if (o.socket) asSocket(ep, o.socket.authn);
      ep.execution_steps = emitSteps(svc, key, steps, stores, out.outbound_calls);
      out.endpoints.push(ep);
    };
    const decoGuards = (fn: Node): { guards: string[]; roles: string[]; anonymous: boolean; deps: string[] } => {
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
          if (e?.type === 'call') deps.push(...depNames(kwArg(e, 'dependencies')));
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
    const messageFields = (fn: Node, event: string | null, fields: Map<string, any>) => {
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
      else for (const x of text.matchAll(/(\w+)\s*=\s*(?:await\s+[\w.]+\.receive_json\(|json\.loads\()/g)) read_(x[1]).forEach(add);
    };
    /** A message is sent over a connection that was checked (or not) when it opened. */
    const asSocket = (ep: any, conn?: any) => {
      if (ep.authn.mechanism === 'None') ep.authn = conn ?? { ...ep.authn, notes: 'No check found when the socket connects: no guard, session or token handling' };
      if (ep.authn.mechanism !== 'None' && ep.authz.model === 'None') ep.authz = { ...ep.authz, model: 'Unknown' };
    };

    // Flask / FastAPI decorators
    for (const m of mods.values())
      for (const fn of descend(m.root, 'function_definition'))
        for (const d of decoratorsOf(fn)) {
          const e = decoExpr(d);
          if (e?.type !== 'call') continue;
          const f = e.childForFieldName('function');
          if (f?.type !== 'attribute') continue;
          const verb = f.childForFieldName('attribute')!.text;
          const ws = /^(websocket|websocket_route)$/.test(verb) || (verb === 'route' && /(^|\.)Sock\(/.test((resolve(m, f.childForFieldName('object')) as any)?.node?.text ?? ''));
          if (!ws && !/^(route|get|post|put|delete|patch|api_route|head|options)$/.test(verb)) continue;
          const rk = routerKey(m, f.childForFieldName('object'));
          const r = rk ? routers.get(rk) : null;
          if (!r && !ws && !/^(app|bp|blueprint|router|api|\w+_(bp|router|blueprint))$/.test(f.childForFieldName('object')!.text)) continue;
          const raw = pyLit(posArgs(e)[0] ?? kwArg(e, 'path') ?? kwArg(e, 'rule'));
          if (raw == null) continue;
          const methods = verb === 'route' || verb === 'api_route' ? strList(kwArg(e, 'methods')).map((x) => x.toUpperCase()) : [verb.toUpperCase()];
          const g = decoGuards(fn);
          const prefix = rk ? fullPrefix(rk) : '';
          const guards = [...g.guards, ...g.deps, ...(rk ? routerGuards(rk) : [])];
          const cls = enclosingClass(fn);
          for (const method of ws ? ['WS'] : methods.length ? methods : ['GET']) addEndpoint({ ...(ws ? { socket: { event: null } } : {}), method, path: joinPath(prefix, raw), fn, mod: m, cls, cite: ctx.cite(m.file, d), symbol: `${m.dotted}.${fnName(fn)}`, guards, roles: g.roles, anonymous: g.anonymous, fastapi: r?.kind === 'fastapi' || /fastapi/.test(info.fw) });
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
        addEndpoint({ method: 'WS', path: ns, fn: conn?.fn ?? null, mod: at.mod, cls: at.cls, cite: ctx.cite(at.mod.file, at.at), symbol: sym(at), guards: conn ? decoGuards(conn.fn).guards : [], socket: { event: null, handshake: true } });
        const authn = out.endpoints.find((e) => e.key === `${svc}|WS|${normPath(routePath(ns))}`)?.authn;
        for (const r of regs) if (!/^(connect|disconnect|connect_error)$/.test(r.event)) {
          const g = decoGuards(r.fn);
          addEndpoint({ method: 'WS', path: ns, fn: r.fn, mod: r.mod, cls: r.cls, cite: ctx.cite(r.mod.file, r.at), symbol: sym(r), guards: g.guards, roles: g.roles.length ? g.roles : undefined, socket: { event: r.event, authn } });
        }
      }
      if (/\bwebsockets\b/.test(deps)) for (const m of mods.values()) for (const call of descend(m.root, 'call')) {
        if (!/^websockets(\.\w+)*\.serve$/.test(qualName(m, call.childForFieldName('function')))) continue;
        const h = resolve(m, posArgs(call)[0]);
        if (h?.kind === 'func') addEndpoint({ method: 'WS', path: '/', fn: h.node, mod: h.mod, cls: h.cls ?? null, cite: ctx.cite(m.file, call), symbol: `${h.mod.dotted}.${fnName(h.node)}`, guards: [], socket: { event: null, any: true } });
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
    service.coverage = { expected_endpoints: expected, extracted_endpoints: seen.size, estimated: false };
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
          if (AUTH_NAME.test(dep[2]) || /OAuth2|HTTPBearer|APIKey/.test(all)) {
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

    /** The connection handler compares or looks up a credential and can refuse the caller. Reading one, or a nickname, is no check. */
    function checksCaller(fn: Node, m: PyMod, cls: PyClass | null): boolean {
      const body = fn.childForFieldName('body');
      if (!body || !/\breturn False\b|\braise\b|\bdisconnect\(|\.close\(|\babort\(/.test(body.text)) return false;
      const CRED = /token|jwt|passw|secret|api[-_]?key|authorization|^sid$|session_?id|signature|credential|ticket|cookie/i;
      const held = new Set<string>();
      const cred = (n: Node): boolean => {
        if (/^os\.(environ|getenv)/.test(n.text) || n.type === 'lambda') return false;
        // auth['token'], headers.get('Authorization')
        if (n.type === 'string') return CRED.test(n.text) && (n.parent?.type === 'subscript' || (n.parent?.type === 'argument_list' && /\b(auth|headers|query_params|cookies|args|data)\.get$/.test(n.parent.parent?.childForFieldName('function')?.text ?? '')));
        if (n.type === 'identifier') return held.has(n.text) || (CRED.test(n.text) && !/bucket|limit|count/i.test(n.text));
        return n.namedChildren.some(cred);
      };
      for (const a of descend(body, 'assignment')) { const l = a.childForFieldName('left'), v = a.childForFieldName('right'); if (l?.type === 'identifier' && v && cred(v)) held.add(l.text); }
      const constant = (n: Node) => /^(string|integer|none|true|false)$/.test(n.type);
      if (descend(body, 'comparison_operator').some((c) => /==|!=|\bin\b/.test(c.text) && c.namedChildren.some(cred) && !c.namedChildren.some(constant))) return true;
      return descend(body, 'call').some((c) => {
        const f = c.childForFieldName('function')!;
        const name = f.type === 'attribute' ? f.childForFieldName('attribute')!.text : f.text;
        return !/^(get|print|str|bool|len|int|loads|dumps|split|strip|replace|startswith|lower|emit|send|send_\w+|debug|info|warning|error|exception|append|add|set|join_room|ConnectionRefusedError|\w*(Error|Exception))$/.test(name) && !/origin/i.test(name) && posArgs(c).some(cred);
      });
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
      // On a socket, session['room'] is state kept for the connection, not proof of a login.
      if (sock != null ? /\bsession(\[|\.get\()\s*['"]_?\w*(user|uid|account|auth|login|email)\w*['"]\]?(?!\s*=[^=])|current_user|request\.user\.is_authenticated/i.test(text) : /\bsession\s*\[|\bsession\.get\(|request\.session|current_user|request\.user\.is_authenticated/.test(text)) signals.session = true;
      if (/request\.(cookies|COOKIES)/.test(text)) signals.cookie = true;
      if (sock != null && !depth && checksCaller(fn, m, cls)) signals.authHeader = true;
      if (/\.is_valid\s*\(/.test(text)) signals.validators.add(/serializer/i.test(text) ? 'DRF serializer' : 'Django forms');
      if (/validate_on_submit\s*\(/.test(text)) signals.validators.add('WTForms');
      if (/\bSchema\(\)?[\s\S]{0,40}\.(load|validate)\s*\(|schema\.load\s*\(/i.test(text)) signals.validators.add('marshmallow');
      if (/jsonschema\.validate|\bvalidate\(\s*instance=/.test(text)) signals.validators.add('jsonschema');
      if (/\.(model_validate|parse_obj)\s*\(/.test(text)) signals.validators.add('pydantic');

      for (const call of descend(body, 'call')) {
        const f = call.childForFieldName('function')!;
        const a = posArgs(call);
        const cite = ctx.cite(m.file, call);
        const attr = f.type === 'attribute' ? f.childForFieldName('attribute')!.text : '';
        const recv = f.type === 'attribute' ? f.childForFieldName('object')! : null;
        const q = qualName(m, f);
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
        let target: { node: Node; mod: PyMod; cls: PyClass | null } | null = null;
        const r = resolve(m, f);
        if (r?.kind === 'func') target = { node: r.node, mod: r.mod, cls: r.cls ?? null };
        else if (r?.kind === 'class') {
          const init = methodOf(r.cls, '__init__');
          if (init) target = { node: init.node, mod: modOf(init.cls), cls: r.cls };
        } else if (recv) {
          const c = classOfExpr(recv, fn, m, cls);
          const meth = c ? methodOf(c, attr) : null;
          if (meth) target = { node: meth.node, mod: modOf(meth.cls), cls: c };
        }
        if (target) underCall(call, () => walk(target.node, target.mod, target.cls, epKey, steps, fields, signals, visiting, depth + 1));
      }
      visiting.delete(sig);
    }
  }
  out.reach = reacher.reach();
  return out;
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
