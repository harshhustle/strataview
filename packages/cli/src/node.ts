/**
 * Node.js language pack (Express / Koa / Fastify-style routers).
 *
 *  - services: package.json directories that depend on a web framework
 *  - services: also packages with no web framework that consume queues or run schedules (workers)
 *  - endpoints: <router>.<verb>('/path', ...middleware, handler), with app.use('/prefix', router) mounts;
 *    message consumers (kafkajs, amqplib, sqs-consumer / SQS receive loops, Redis pub/sub, BullMQ workers,
 *    NestJS @EventPattern/@MessagePattern) and scheduled jobs (node-cron, node-schedule, cron, setInterval,
 *    NestJS @Cron/@Interval), each walked into its handler like a route
 *  - call chains: handler -> local helpers -> required local modules (depth 3), collecting
 *    request/axios/fetch/got/superagent calls, SQL/Mongo/Mongoose/Redis operations and Kafka/AMQP/SQS/SNS/Redis/BullMQ publishes
 *  - request fields: req.body.x / req.params.x / req.query.x and destructuring
 *  - auth: route/global middleware names, session/cookie/Authorization header use, jwt.verify
 *  - validation: joi / zod / celebrate / express-validator / ajv usage
 */
import path from 'node:path';
import { Ctx, underCall, conditionField, parserFor, read, walkFiles, exists, joinPath, normPath, type Node, type Citation } from './common.ts';
import type { Fact } from './infra.ts';
import type { Reach } from '@strataview/schema';

const FRAMEWORKS = ['express', 'koa', '@koa/router', 'koa-router', 'fastify', 'restify', 'hapi', '@hapi/hapi', '@nestjs/core'];
const VERBS = new Set(['get', 'post', 'put', 'delete', 'patch', 'del', 'all']);
const HTTP_LIBS = new Set(['request', 'axios', 'got', 'superagent', 'needle', 'node-fetch', 'undici', 'request-promise', 'request-promise-native', 'http', 'https']);
const AUTH_MW = /auth|jwt|token|passport|login|ensure|require(User|Login|Auth)|verify|session|guard|protect|isLogged|checkUser/i;
const VALID_MW = /valid|celebrate|schema|sanitiz|check\(|body\(/i;
/** Dependencies that make a package a worker even without a web framework. */
const WORKER_DEPS = ['kafkajs', 'amqplib', 'amqp-connection-manager', 'sqs-consumer', '@aws-sdk/client-sqs', 'node-cron', 'node-schedule', 'cron', 'bullmq', 'bull', '@nestjs/microservices', '@nestjs/schedule'];
const SQL_RE = /\b(select\b[\s\S]*?\bfrom|insert\s+into|update|delete\s+from)\s+`?([\w.]+)`?/i;

interface Mod {
  file: string;
  root: Node;
  requires: Map<string, string>; // identifier -> resolved local file, or "pkg:<name>"
  decls: Map<string, Node[]>; // variable name -> value nodes
  functions: Map<string, Node>; // function name -> function node
  exportsObj: Node | null;
  exportFns: Map<string, Node>;
}

export async function scanNode(ctx: Ctx, javaDirs: Set<string>) {
  const pkgs = walkFiles(ctx.root, (f) => f.endsWith('package.json')).filter((f) => {
    try {
      const p = JSON.parse(read(f));
      const deps = { ...p.dependencies, ...p.devDependencies };
      return FRAMEWORKS.some((d) => d in deps) || WORKER_DEPS.some((d) => d in deps);
    } catch {
      return false;
    }
  });
  if (!pkgs.length) return null;
  const serviceDirs = pkgs.map((f) => path.dirname(f)).filter((d) => !javaDirs.has(d));
  const jsParser = await parserFor('javascript');
  const tsParser = await parserFor('typescript');
  let deps: Record<string, any> = {};
  let mods = new Map<string, Mod>();
  const out = { services: [] as any[], endpoints: [] as any[], outbound_calls: [] as any[], datastores: [] as any[], routing_facts: [] as Fact[], stats: { node_services: 0, js_files: 0 } as Record<string, number>, reach: { methods: [], beans: [], type_uses: {} } as Reach };
  // Functions each endpoint's call chain reaches (handler -> helpers -> local modules), for binding crypto uses.
  const reachedBy = new Map<string, { file: string; start: number; end: number; eps: Set<string> }>();

  for (const dir of serviceDirs) {
    const pkg = JSON.parse(read(path.join(dir, 'package.json')));
    deps = { ...pkg.dependencies, ...pkg.devDependencies };
    const svc = dir === ctx.root ? String(pkg.name ?? path.basename(dir)) : path.basename(dir);
    const others = serviceDirs.filter((d) => d !== dir && d.startsWith(dir + path.sep));
    const files = walkFiles(
      dir,
      (f) => /\.(c|m)?[jt]s$/.test(f) && !/\.min\.js$|\.d\.ts$|[\\/](test|tests|__tests__|spec)[\\/]|\.(spec|test)\.[jt]s$/.test(f),
      (d) => others.includes(d) || /[\\/](public|static|test|tests|__tests__|spec|docs|scripts|assets|www|client)$/.test(d) && !/[\\/]bin$/.test(d),
    );
    out.stats.js_files += files.length;
    mods = new Map<string, Mod>();
    for (const f of files) {
      try {
        const tree = (f.endsWith('.ts') ? tsParser : jsParser).parse(read(f));
        mods.set(f, indexModule(f, tree.rootNode));
      } catch {
        /* unparsable file */
      }
    }
    const fw = FRAMEWORKS.find((d) => d in deps) ?? 'Node worker';
    const service: any = {
      name: svc, repo: ctx.repo, repo_path: ctx.rel(dir) || '.', language: 'JavaScript', framework: fw.replace(/^@\w+\//, ''),
      aliases: [svc, path.basename(dir), String(pkg.name ?? '')].filter((v, i, a) => v && a.indexOf(v) === i),
      runtime: { platform: exists(path.join(dir, 'Dockerfile')) ? 'Docker' : null, port: null },
      secret_management: [] as any[], citations: [ctx.citeLine(path.join(dir, 'package.json'), 1)],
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
    // Global middleware (app.use(authMiddleware))
    const globalAuth: string[] = [];
    for (const m of mods.values())
      for (const call of calls(m.root)) {
        const fn = call.childForFieldName('function');
        if (fn?.type === 'member_expression' && fn.childForFieldName('property')?.text === 'use') {
          const a = argsOf(call);
          const last = a.at(-1);
          if (last && a.length === 1 && AUTH_MW.test(last.text) && !/cookieParser|bodyParser|session\(\{/i.test(last.text)) globalAuth.push(last.text.slice(0, 60));
        }
      }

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
    /** "<file>:<line>" or the function's own name, for a job's path. */
    const jobName = (m: Mod, h: { node: Node; mod: Mod } | null, at: Node) => fnName(h?.node ?? null) ?? `${path.basename(m.file)}:${at.startPosition.row + 1}`;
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
          const h = resolveFn(args[0], m, mods);
          if (h) addTriggered(m, 'Scheduled', jobName(m, h, call), h, call, { schedule: `every ${evalJs(args[1], m, mods).replace(/^\{(.*)\}$/, '$1')} ms` });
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
    for (const m of mods.values()) {
      const prefix = prefixOf.get(m.file) ?? '';
      for (const call of calls(m.root)) {
        const fn = call.childForFieldName('function');
        if (fn?.type !== 'member_expression') continue;
        const verb = fn.childForFieldName('property')?.text ?? '';
        if (!VERBS.has(verb)) continue;
        const args = argsOf(call);
        if (args.length < 2 || !isStr(args[0])) continue;
        const raw = strVal(args[0])!;
        if (!raw.startsWith('/') && raw !== '*') continue;
        expected++;
        const method = verb === 'del' ? 'DELETE' : verb === 'all' ? 'ANY' : verb.toUpperCase();
        const full = normPath(joinPath(prefix, raw));
        const key = `${svc}|${method}|${full}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const cite = ctx.cite(m.file, call);
        const handlerNode = resolveFn(args.at(-1)!, m, mods);
        const middleware = args.slice(1, -1).map((a) => a.text.slice(0, 80));
        const ep: any = { key, service: svc, protocol: 'REST', method, path: full, handler: { file: ctx.rel(m.file), symbol: handlerNode?.mod.functions.size ? `${verb} ${raw}` : null }, citations: [cite] };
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
        ep.authz = { model: mwAuth.some((x) => /role|admin|permission|scope/i.test(x)) ? 'RBAC' : ep.authn.mechanism === 'None' ? 'None' : 'Unknown', rules: mwAuth.length ? mwAuth : undefined, ownership_check: 'Unknown', source: 'parser' };
        const hasBody = [...fields.values()].some((f) => f.location === 'body');
        const validators = [...signals.validators, ...middleware.filter((x) => VALID_MW.test(x))];
        ep.input_validation = validators.length ? { library: validators[0], validated_surfaces: ['body'], source: 'parser', citations: [cite] } : { library: hasBody ? 'None' : 'N/A', source: 'parser' };
        ep.execution_steps = emitExec(key, steps);
        out.endpoints.push(ep);
      }
      triggeredEntries(m);
    }
    if (!FRAMEWORKS.some((d) => d in deps) && !seen.size) {
      // A package with worker dependencies but no consumer or job found: a library, not a service.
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

  function walkHandler(fnNode: Node, m: Mod, epKey: string, steps: any[], fields: Map<string, any>, signals: any, visiting: Set<string>, depth: number) {
    const sig = `${m.file}:${fnNode.startIndex}`;
    if (visiting.has(sig) || depth > 3) return;
    visiting.add(sig);
    const file = ctx.rel(m.file), start = fnNode.startPosition.row + 1;
    const r = reachedBy.get(`${file}:${start}`) ?? reachedBy.set(`${file}:${start}`, { file, start, end: fnNode.endPosition.row + 1, eps: new Set() }).get(`${file}:${start}`)!;
    r.eps.add(epKey);
    const params = fnNode.childForFieldName('parameters')?.namedChildren.map((p) => p.text) ?? (fnNode.childForFieldName('parameter') ? [fnNode.childForFieldName('parameter')!.text] : []);
    const reqName = depth === 0 ? params[0] ?? 'req' : 'req';
    const body = fnNode.childForFieldName('body') ?? fnNode;
    // request fields
    for (const me of descend(body, 'member_expression')) {
      const t = me.text;
      const mm = new RegExp(`^${reqName}\\.(body|params|query|headers)\\.(\\w+)`).exec(t);
      if (mm && me.parent?.type !== 'member_expression') {
        const loc = mm[1] === 'params' ? 'path' : mm[1] === 'headers' ? 'header' : mm[1];
        if (loc === 'header' && /authorization/i.test(mm[2])) signals.authHeader = true;
        if (!fields.has(`${loc}.${mm[2]}`) && loc !== 'header') fields.set(`${loc}.${mm[2]}`, { name: mm[2], location: loc });
      }
      if (new RegExp(`^${reqName}\\.session\\b`).test(t)) signals.session = true;
      if (new RegExp(`^${reqName}\\.(signedC|c)ookies\\b`).test(t)) signals.cookie = true;
    }
    for (const d of descend(body, 'variable_declarator')) {
      const name = d.childForFieldName('name');
      const val = d.childForFieldName('value')?.text ?? '';
      const mm = new RegExp(`^${reqName}\\.(body|params|query)$`).exec(val);
      if (mm && name?.type === 'object_pattern') for (const p of name.namedChildren) {
        const n = (p.childForFieldName('key') ?? p).text.split(/[:=]/)[0].trim();
        if (n) fields.set(`${mm[1]}.${n}`, { name: n, location: mm[1] === 'params' ? 'path' : mm[1] });
      }
    }
    for (const call of calls(body)) {
      const fn = call.childForFieldName('function')!;
      const fnText = fn.text;
      const args = argsOf(call);
      const cite = ctx.cite(m.file, call);
      const head = fn.type === 'member_expression' ? fn.childForFieldName('object')!.text.split('.')[0] : fnText;
      const prop0 = fn.type === 'member_expression' ? fn.childForFieldName('property')!.text : '';
      const lib = m.requires.get(head);
      if (/jwt\.verify|jsonwebtoken|jose\.jwtVerify/.test(fnText)) signals.jwtVerify = true;
      if (/(^|\.)(validate|validateAsync|parse|safeParse)$/.test(fnText) && /joi|zod|schema|yup|ajv/i.test(fnText + [...m.requires.values()].join())) signals.validators.add(/zod/.test([...m.requires.values()].join()) ? 'zod' : /joi/.test([...m.requires.values()].join()) ? 'joi' : 'schema');
      if (/^(req|request)\.get$/.test(fnText) && args[0] && /authorization/i.test(args[0].text)) signals.authHeader = true;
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
      if (fn.type === 'identifier') target = m.functions.has(fnText) ? { node: m.functions.get(fnText)!, mod: m } : null;
      else if (fn.type === 'member_expression') {
        const file = m.requires.get(head);
        const mod = file && !file.startsWith('pkg:') ? mods.get(file) : null;
        if (mod) {
          const f = mod.exportFns.get(prop0) ?? mod.functions.get(prop0);
          if (f) target = { node: f, mod };
        }
      }
      if (target) underCall(call, () => walkHandler(target.node, target.mod, epKey, steps, fields, signals, visiting, depth + 1));
    }
    visiting.delete(sig);
  }

  function resolveFn(n: Node, m: Mod, mods: Map<string, Mod>): { node: Node; mod: Mod } | null {
    if (['function_expression', 'function', 'arrow_function', 'function_declaration'].includes(n.type)) return { node: n, mod: m };
    if (n.type === 'identifier' && m.functions.has(n.text)) return { node: m.functions.get(n.text)!, mod: m };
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
          const local = lastDecl(m, obj.text, n);
          if (local?.type === 'object') {
            const v = prop(local, p);
            if (v) return evalJs(v, m, mods, depth + 1);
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
        return v && v !== n ? evalJs(v, m, mods, depth + 1) : `{${n.text}}`;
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

// ---------------- module indexing ----------------

function indexModule(file: string, root: Node): Mod {
  const m: Mod = { file, root, requires: new Map(), decls: new Map(), functions: new Map(), exportsObj: null, exportFns: new Map() };
  for (const d of descend(root, 'variable_declarator')) {
    const name = d.childForFieldName('name');
    const val = d.childForFieldName('value');
    if (!name || !val) continue;
    if (name.type === 'identifier') {
      m.decls.set(name.text, [...(m.decls.get(name.text) ?? []), val]);
      const req = requireTarget(val, file);
      if (req) m.requires.set(name.text, req);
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
    const target = src.startsWith('.') ? resolveRequire(file, src) ?? `pkg:${src}` : `pkg:${src}`;
    for (const id of descend(i, 'identifier')) m.requires.set(id.text, target);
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
    const ex = /^(?:module\.)?exports\.(\w+)$/.exec(left);
    if (ex && ['function_expression', 'function', 'arrow_function'].includes(right.type)) m.exportFns.set(ex[1], right);
  }
  return m;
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
  for (const c of [base, `${base}.js`, `${base}.ts`, `${base}.mjs`, `${base}.cjs`, path.join(base, 'index.js'), path.join(base, 'index.ts')]) if (exists(c) && /\.(c|m)?[jt]s$/.test(c)) return c;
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
  return null;
}
function descend(n: Node, type: string, out: Node[] = []): Node[] {
  for (const c of n.namedChildren) {
    if (c.type === type) out.push(c);
    descend(c, type, out);
  }
  return out;
}
function calls(n: Node) {
  return descend(n, 'call_expression');
}
function argsOf(call: Node): Node[] {
  return call.childForFieldName('arguments')?.namedChildren.filter((c) => c.type !== 'comment') ?? [];
}
function isStr(n: Node | undefined) {
  return !!n && (n.type === 'string' || (n.type === 'template_string' && !n.namedChildren.some((c) => c.type === 'template_substitution')));
}
function strVal(n: Node | undefined | null): string | null {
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
