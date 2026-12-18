/**
 * Java / Spring language pack.
 *
 * Deterministic extraction with tree-sitter:
 *  - services: build modules with a @SpringBootApplication class (other modules are libraries)
 *  - endpoints: @RestController/@Controller mappings, @RabbitListener/@KafkaListener/@JmsListener/@SqsListener consumers,
 *    Spring Cloud Stream functions and @StreamListener, Redis pub/sub listeners (Spring Data Redis, Jedis, Redisson),
 *    and scheduled jobs (@Scheduled, Quartz jobs, stream Suppliers)
 *  - call chains: handler -> service -> ... (field types, interface implementations), collecting
 *    RestTemplate/WebClient/Feign calls, Rabbit/Kafka/JMS/SQS/SNS/StreamBridge/Redis publishes and Spring Data repository operations in order
 *  - security: HttpSecurity antMatchers/requestMatchers rules, auth filters, @PreAuthorize/@Secured/@RolesAllowed
 *  - validation: @Valid/@Validated + constraint annotations
 *  - data: datasource/mongo/redis/cassandra config, entities, columns
 */
import path from 'node:path';
import YAML from 'yaml';
import { Ctx, underCall, conditionField, parserFor, read, walkFiles, exists, unwrapType, genericArgs, flatten, parseProperties, springPlaceholders, literalOrDefault, joinPath, normPath, type Node, type Citation } from './common.ts';
import type { Fact } from './infra.ts';
import type { Reach } from '@strataview/schema';

interface Ann { name: string; args: Map<string, Node>; node: Node }
interface JParam { name: string; type: string; annotations: Ann[] }
interface JField { name: string; type: string; annotations: Ann[]; value: Node | null; isStatic: boolean; node: Node }
interface JMethod { name: string; cls: JClass; node: Node; annotations: Ann[]; params: JParam[]; returnType: string; body: Node | null }
interface JClass {
  name: string; file: string; module: string; kind: 'class' | 'interface' | 'enum';
  annotations: Ann[]; superclass: string | null; interfaces: string[];
  fields: Map<string, JField>; methods: JMethod[]; imports: string;
}

const REST_METHODS: Record<string, string | null> = {
  exchange: null, getForObject: 'GET', getForEntity: 'GET', postForObject: 'POST', postForEntity: 'POST', postForLocation: 'POST',
  put: 'PUT', delete: 'DELETE', patchForObject: 'PATCH', execute: null,
};
const MAPPINGS: Record<string, string | null> = { GetMapping: 'GET', PostMapping: 'POST', PutMapping: 'PUT', DeleteMapping: 'DELETE', PatchMapping: 'PATCH', RequestMapping: null };
const REPO_RE = /\b(Jpa|Mongo|Crud|PagingAndSorting|ListCrud|ListPagingAndSorting|Cassandra|Reactive\w*|Redis|Elasticsearch|R2dbc|Couchbase|Neo4j)?Repository\s*</;
const DB_TEMPLATES: Record<string, string> = { MongoTemplate: 'MongoDB', ReactiveMongoTemplate: 'MongoDB', JdbcTemplate: 'SQL', NamedParameterJdbcTemplate: 'SQL', RedisTemplate: 'Redis', StringRedisTemplate: 'Redis', ReactiveRedisTemplate: 'Redis', CassandraTemplate: 'Cassandra', CassandraOperations: 'Cassandra', ElasticsearchTemplate: 'Elasticsearch', ElasticsearchRestTemplate: 'Elasticsearch' };
const CONSTRAINTS = new Set(['NotNull', 'NotBlank', 'NotEmpty', 'Size', 'Min', 'Max', 'Pattern', 'Email', 'Positive', 'PositiveOrZero', 'Negative', 'Past', 'Future', 'Digits', 'DecimalMin', 'DecimalMax', 'Length', 'Range', 'Valid']);
const SECRET_NAME = /(secret|password|passwd|apikey|api_key|privatekey|private_key|signingkey|signing_key|jwtkey|jwt_key|secretkey)/i;
/** A constant whose class or name says it names a topic, queue or similar: exported so other repos' references resolve. */
const MSG_CONST = /topic|queue|exchange|channel|stream|event|destination|subject|binding|routing/i;
const FUNCTIONAL = /^(java\.util\.function\.)?(Consumer|Function|Supplier)$/;

const JDBC_ENGINES: Record<string, string> = { mysql: 'MySQL', postgresql: 'PostgreSQL', mariadb: 'MariaDB', oracle: 'Oracle', sqlserver: 'SQLServer', h2: 'H2', db2: 'DB2' };

const strLit = (n: Node) => {
  const t = n.text;
  if (t.startsWith('"""')) return t.slice(3, -3);
  return t.slice(1, -1).replace(/\\"/g, '"');
};
const baseName = (t: string) => t.replace(/<.*$/s, '').replace(/\[\]$/, '').split('.').pop()!.trim();

function annotationsOf(node: Node): Ann[] {
  const mods = node.children.find((c) => c.type === 'modifiers');
  const out: Ann[] = [];
  for (const a of mods?.children ?? []) {
    if (a.type !== 'annotation' && a.type !== 'marker_annotation') continue;
    const name = baseName(a.childForFieldName('name')?.text ?? '');
    const args = new Map<string, Node>();
    const list = a.childForFieldName('arguments');
    for (const c of list?.namedChildren ?? []) {
      if (c.type === 'element_value_pair') {
        const k = c.childForFieldName('key')?.text;
        const v = c.childForFieldName('value');
        if (k && v) args.set(k, v);
      } else args.set('value', c);
    }
    out.push({ name, args, node: a });
  }
  return out;
}
const hasAnn = (anns: Ann[], ...names: string[]) => anns.find((a) => names.includes(a.name));

function descendants(n: Node, type: string | string[], out: Node[] = []): Node[] {
  const types = Array.isArray(type) ? type : [type];
  for (const c of n.namedChildren) {
    if (types.includes(c.type)) out.push(c);
    descendants(c, types, out);
  }
  return out;
}

export interface JavaScanResult {
  services: any[];
  endpoints: any[];
  outbound_calls: any[];
  datastores: any[];
  routing_facts: Fact[];
  stats: Record<string, number>;
  /** What endpoint call chains reach, so crypto uses in helpers and beans can bind (see bindingIndex). */
  reach: Reach;
}

export async function scanJava(ctx: Ctx): Promise<JavaScanResult | null> {
  const javaFiles = walkFiles(ctx.root, (f) => f.endsWith('.java') && !/[\\/]src[\\/]test[\\/]/.test(f));
  if (!javaFiles.length) return null;
  const parser = await parserFor('java');

  // Build modules (directories with a build file and Java sources).
  const moduleDirs = [
    ...new Set(walkFiles(ctx.root, (f) => /[\\/](pom\.xml|build\.gradle(\.kts)?)$/.test(f)).map((f) => path.dirname(f))),
  ].sort((a, b) => b.length - a.length);
  const moduleOf = (f: string) => moduleDirs.find((d) => f.startsWith(d + path.sep)) ?? ctx.root;

  // Parse and index classes.
  const classes: JClass[] = [];
  const byName = new Map<string, JClass[]>();
  for (const file of javaFiles) {
    const text = read(file);
    const tree = parser.parse(text);
    const imports = text.slice(0, 4000);
    const visit = (n: Node) => {
      for (const c of n.namedChildren) {
        if (c.type === 'class_declaration' || c.type === 'interface_declaration' || c.type === 'enum_declaration' || c.type === 'record_declaration') {
          const cls = toClass(c, file, moduleOf(file), imports);
          classes.push(cls);
          byName.set(cls.name, [...(byName.get(cls.name) ?? []), cls]);
          const body = c.childForFieldName('body');
          if (body) visit(body);
        }
      }
    };
    visit(tree.rootNode);
  }
  const implsOf = new Map<string, JClass[]>();
  for (const c of classes) for (const i of [...c.interfaces, c.superclass ?? ''].filter(Boolean)) implsOf.set(baseName(i), [...(implsOf.get(baseName(i)) ?? []), c]);

  const findClass = (name: string | null, module: string): JClass | null => {
    if (!name) return null;
    const cands = byName.get(baseName(name));
    if (!cands?.length) return null;
    return cands.find((c) => c.module === module) ?? cands[0];
  };

  const appModules = new Set(classes.filter((c) => hasAnn(c.annotations, 'SpringBootApplication', 'EnableAutoConfiguration')).map((c) => c.module));
  const result: JavaScanResult = { services: [], endpoints: [], outbound_calls: [], datastores: [], routing_facts: [], stats: { java_files: javaFiles.length, classes: classes.length }, reach: { methods: [], beans: [], type_uses: {} } };
  // Methods each endpoint's call chain reaches (file:line -> span and endpoint keys) and the types it calls methods on.
  const reachedBy = new Map<string, { file: string; start: number; end: number; eps: Set<string> }>();
  const typeUses = new Map<string, Set<string>>();

  // Messaging constants of every class, services and libraries alike: the linker resolves references from other repos.
  for (const c of classes)
    for (const f of c.fields.values()) {
      if (!f.isStatic || !f.value || baseName(f.type) !== 'String' || !MSG_CONST.test(`${c.name} ${f.name}`)) continue;
      const v = evalStr(f.value, { cls: c });
      if (!v || /[{}]/.test(v)) continue;
      result.routing_facts.push({ key: `constant|${c.name}.${f.name}`, kind: 'constant', scope: null, name: `${c.name}.${f.name}`, value: v, citations: [ctx.cite(c.file, f.node, false)] });
    }

  for (const mod of appModules) {
    const config = loadSpringConfig(mod);
    const appName = literalOrDefault(config.flat['spring.application.name']).value;
    const svc = appName && !appName.includes('${') ? appName : path.basename(mod);
    const contextPath = literalOrDefault(config.flat['server.servlet.context-path'] ?? config.flat['server.context-path']).value ?? '';
    const modClasses = classes.filter((c) => c.module === mod);
    const pom = exists(path.join(mod, 'pom.xml')) ? read(path.join(mod, 'pom.xml')) : exists(path.join(mod, 'build.gradle')) ? read(path.join(mod, 'build.gradle')) : '';
    const security = parseSecurity(modClasses, ctx, findClass, mod, pom);
    const service: any = {
      name: svc,
      repo: ctx.repo,
      repo_path: ctx.rel(mod) || '.',
      language: 'Java',
      framework: /spring-cloud-starter-gateway|spring-cloud-gateway/.test(pom) || config.flat['spring.cloud.gateway.routes.0.id'] || Object.keys(config.flat).some((k) => k.startsWith('spring.cloud.gateway.routes')) ? 'Spring Cloud Gateway' : 'Spring Boot',
      aliases: [svc, path.basename(mod)].filter((v, i, a) => a.indexOf(v) === i),
      runtime: { platform: exists(path.join(mod, 'Dockerfile')) ? 'Docker' : null, port: Number(literalOrDefault(config.flat['server.port']).value) || null },
      security_summary: { authn_filters: security.filters, notes: security.notes },
      secret_management: [] as any[],
      citations: config.files.length ? [ctx.citeLine(config.files[0], 1, null as any)] : [],
    };
    if (service.framework === 'Spring Cloud Gateway') service.consumer_type = 'Gateway';
    result.services.push(service);

    // Config facts (for ${cfg:...} resolution) and gateway routes.
    for (const [k, v] of Object.entries(config.flat)) {
      if (v == null || typeof v === 'object') continue;
      const secret = SECRET_NAME.test(k);
      result.routing_facts.push({ key: `config|${svc}|${k}`, kind: 'config', scope: svc, name: k, value: secret ? '<redacted>' : springPlaceholders(String(v)), citations: [] });
      if (secret && !/datasource|mongodb|redis|cassandra|rabbitmq/.test(k)) {
        const lit = literalOrDefault(String(v));
        if (lit.literal) service.secret_management.push({ secret_type: 'Config_Secret', provider: 'static_config', name: k, has_literal_default: true, citations: config.files[0] ? [ctx.citeLine(config.files[0], config.lineOf(k))] : [] });
      }
    }
    for (let i = 0; config.flat[`spring.cloud.gateway.routes.${i}.uri`] != null; i++) {
      const uri = springPlaceholders(String(config.flat[`spring.cloud.gateway.routes.${i}.uri`]));
      for (let j = 0; config.flat[`spring.cloud.gateway.routes.${i}.predicates.${j}`] != null; j++) {
        const pred = String(config.flat[`spring.cloud.gateway.routes.${i}.predicates.${j}`]);
        const m = /^Path=(.+)$/.exec(pred);
        if (!m) continue;
        for (const p of m[1].split(',')) {
          const host = uri.replace(/^lb:\/\//, 'http://');
          const resolved = host.replace(/\$\{env:[^}:]+:([^}]*)\}/g, '$1');
          result.routing_facts.push({ key: `gateway_route|${svc}|${p.trim()}`, kind: 'gateway_route', scope: svc, name: p.trim(), value: resolved, citations: config.files[0] ? [ctx.citeLine(config.files[0], config.lineOf(p.trim()), `${pred} -> ${uri}`)] : [] });
        }
      }
    }
    // Hard-coded secrets in code of this module (or a library its auth filters come from).
    const filterModules = new Set(security.filterClasses.map((c) => c.module));
    for (const c of classes.filter((c) => c.module === mod || filterModules.has(c.module))) {
      for (const f of c.fields.values()) {
        if (!SECRET_NAME.test(f.name) || !f.value) continue;
        // a literal, or a literal wrapped in encoding calls (e.g. Base64...encodeToString("secret".getBytes())); not env/config lookups
        const lit = f.value.type === 'string_literal' ? f.value : /getenv|getProperty|System\.|@Value/.test(f.value.text) ? null : f.value.descendantsOfType('string_literal')[0];
        if (!lit || strLit(lit).length < 3) continue;
        service.secret_management.push({ secret_type: /sign|jwt/i.test(f.name + c.name) ? 'Signing_Key' : 'Hardcoded_Secret', provider: 'source_code', name: `${c.name}.${f.name}`, has_literal_default: true, citations: [ctx.cite(c.file, f.node, false)] });
      }
    }

    // Datastores from config + entities.
    const stores = buildDatastores(ctx, svc, config, modClasses, classes, mod);
    const repoEntity = (cls: JClass): JClass | null => {
      const ext = cls.interfaces.find((i) => REPO_RE.test(i));
      if (!ext) return null;
      return findClass(genericArgs(ext)[0] ?? null, mod);
    };

    // Endpoint extraction.
    const controllers = modClasses.filter((c) => hasAnn(c.annotations, 'RestController', 'Controller'));
    let expected = 0;
    const seenKeys = new Set<string>();
    const stream = streamConfig(config, pom);
    const ctxt = { ctx, svc, mod, findClass, implsOf, repoEntity, stores, result, stream, flat: config.flat };
    const cfgText = (v: string) => resolveCfg(springPlaceholders(v), config.flat);
    // @Bean factory methods: a crypto object built here belongs to whoever uses the bean.
    for (const cls of modClasses)
      for (const m of cls.methods)
        if (hasAnn(m.annotations, 'Bean') && m.returnType)
          result.reach.beans.push({ file: ctx.rel(cls.file), start: m.node.startPosition.row + 1, end: m.node.endPosition.row + 1, type: `${svc}|${baseName(m.returnType)}` });
    for (const cls of controllers) {
      const prefixAnn = hasAnn(cls.annotations, 'RequestMapping');
      const prefixes = prefixAnn ? annStrings(prefixAnn, ['value', 'path'], cls) : [''];
      for (const m of cls.methods) {
        const mapping = m.annotations.find((a) => a.name in MAPPINGS);
        if (!mapping) continue;
        expected++;
        let methods = MAPPINGS[mapping.name] ? [MAPPINGS[mapping.name]!] : annMethods(mapping);
        if (!methods.length) methods = ['ANY'];
        const paths = annStrings(mapping, ['value', 'path'], cls);
        for (const pre of prefixes.length ? prefixes : ['']) {
          for (const p of paths.length ? paths : ['']) {
            for (const httpMethod of methods) {
              const full = normPath(joinPath(joinPath(contextPath, pre), p));
              const key = `${svc}|${httpMethod}|${full}`;
              if (seenKeys.has(key)) continue;
              seenKeys.add(key);
              result.endpoints.push(buildEndpoint(ctxt, cls, m, key, httpMethod, full, security, mapping));
            }
          }
        }
      }
    }
    // Message consumers.
    for (const cls of modClasses) {
      for (const m of cls.methods) {
        const LISTENERS = ['RabbitListener', 'KafkaListener', 'JmsListener', 'SqsListener', 'StreamListener'];
        // A listener on the method, or on the class with @KafkaHandler / @RabbitHandler methods.
        const l = m.annotations.find((a) => LISTENERS.includes(a.name)) ?? (hasAnn(m.annotations, 'KafkaHandler', 'RabbitHandler') ? cls.annotations.find((a) => LISTENERS.includes(a.name)) : undefined);
        if (!l) continue;
        expected++;
        let topics: string[];
        let proto: string;
        if (l.name === 'StreamListener') {
          // Legacy Spring Cloud Stream: the annotation names a binding (Sink.INPUT is "input").
          const b = (annStrings(l, ['value', 'target'], cls)[0] ?? 'input').replace(/^\{(INPUT|OUTPUT)\}$/, (_a, x: string) => x.toLowerCase());
          topics = stream.dest(b);
          proto = `${stream.binder}_Consumer`;
        } else {
          topics = annStrings(l, ['queues', 'topics', 'destination', 'value', 'queuesToDeclare', 'queueNames'], cls).flatMap((t) => cfgText(t).split(',')).map((t) => t.trim()).filter(Boolean);
          proto = { RabbitListener: 'RabbitMQ_Consumer', KafkaListener: 'Kafka_Consumer', JmsListener: 'JMS_Consumer', SqsListener: 'SQS_Consumer' }[l.name]!;
        }
        for (const t of topics.length ? topics : ['{unknown}']) {
          const key = `${svc}|N/A|${t}`;
          if (seenKeys.has(key)) continue;
          seenKeys.add(key);
          const ep = buildEndpoint(ctxt, cls, m, key, 'N/A', t, null, l);
          ep.protocol = proto;
          ep.authn = { mechanism: 'N/A', notes: 'Message consumer; broker-level authentication not analyzed', source: 'parser' };
          ep.authz = { model: 'N/A', source: 'parser' };
          result.endpoints.push(ep);
        }
      }
    }
    // Redis pub/sub: listener registrations in configuration or startup code. The handler is the listener's
    // onMessage (or the MessageListenerAdapter's delegate method), or the lambda registered.
    for (const cls of modClasses)
      for (const m of cls.methods) {
        if (!m.body) continue;
        const scope = { cls, method: m };
        for (const inv of descendants(m.body, 'method_invocation')) {
          const name = inv.childForFieldName('name')!.text;
          const a = inv.childForFieldName('arguments')?.namedChildren ?? [];
          const objN = inv.childForFieldName('object');
          let regs: { topic: string; pattern: boolean }[] = [];
          let handler: JMethod | null = null;
          if (name === 'addMessageListener' && a.length >= 2) {
            regs = redisTopics(a[1], m, scope);
            handler = listenerHandler(a[0], m, scope, 'onMessage');
          } else if (/^p?subscribe$/.test(name) && a.length >= 2 && /redis\.clients\.jedis|JedisPubSub/.test(m.cls.imports + (typeOf(a[0], scope) ?? ''))) {
            regs = a.slice(1).map((x) => ({ topic: evalStr(x, scope), pattern: name === 'psubscribe' }));
            handler = listenerHandler(a[0], m, scope, name === 'psubscribe' ? 'onPMessage' : 'onMessage');
          } else if (name === 'addListener' && objN) {
            // Redisson: redisson.getTopic("x").addListener(Type.class, (channel, msg) -> ...)
            const src = objN.type === 'identifier' ? findInit(objN, m) ?? objN : objN;
            if (src.type === 'method_invocation' && /^get(Pattern)?Topic$/.test(src.childForFieldName('name')?.text ?? '')) {
              const t = src.childForFieldName('arguments')?.namedChildren[0];
              if (t) regs = [{ topic: evalStr(t, scope), pattern: /Pattern/.test(src.childForFieldName('name')!.text) }];
              handler = a.length ? listenerHandler(a.at(-1)!, m, scope, 'onMessage') : null;
            }
          } else if (name === 'receive' && a.length && /ReactiveRedisMessageListenerContainer/.test(typeOf(objN, scope) ?? objN?.text ?? '')) {
            regs = a.flatMap((x) => redisTopics(x, m, scope));
          }
          for (const r of regs.filter((r) => r.topic && r.topic !== '{?}')) {
            expected++;
            const topic = cfgText(r.topic);
            const key = `${svc}|N/A|${topic}`;
            if (seenKeys.has(key)) continue;
            seenKeys.add(key);
            const at = { name: 'RedisListener', args: new Map(), node: inv } as Ann;
            const ep = handler ? buildEndpoint(ctxt, handler.cls, handler, key, 'N/A', topic, null, at) : { key, service: svc, method: 'N/A', path: topic, handler: { file: ctx.rel(cls.file), symbol: `${cls.name}.${m.name}` }, citations: [ctx.cite(cls.file, inv)], execution_steps: [] };
            Object.assign(ep, triggered('Redis_Consumer'), r.pattern && /[*?[]/.test(topic) ? { topic_pattern: true } : {});
            if (!handler) ep.authn.notes += '; the handler could not be resolved, so its steps are not in the model';
            result.endpoints.push(ep);
          }
        }
      }
    // Spring Cloud Stream functions: Consumer / Function beans consume their "-in-0" binding, a Function publishes its
    // "-out-0" result, and a Supplier is polled by the framework (a scheduled job that publishes).
    if (stream.enabled) {
      const fns: { name: string; kind: string; cls: JClass; m: JMethod; types: string[]; cite: Ann }[] = [];
      for (const cls of modClasses) {
        for (const m of cls.methods) {
          const bean = hasAnn(m.annotations, 'Bean');
          const kind = baseName(m.returnType ?? '');
          if (bean && FUNCTIONAL.test(kind)) fns.push({ name: m.name, kind, cls, m, types: genericArgs(m.returnType), cite: bean });
        }
        const comp = hasAnn(cls.annotations, 'Component', 'Service');
        const impl = cls.interfaces.find((i) => FUNCTIONAL.test(baseName(i)));
        if (comp && impl) {
          const kind = baseName(impl);
          const m = methodsOf(cls, kind === 'Function' ? 'apply' : kind === 'Consumer' ? 'accept' : 'get')[0];
          if (m) fns.push({ name: cls.name[0].toLowerCase() + cls.name.slice(1), kind, cls, m, types: genericArgs(impl), cite: comp });
        }
      }
      const pubProto = `${stream.binder}_${stream.binder === 'Kafka' ? 'Produce' : 'Publish'}`;
      for (const f of fns.filter((f) => !stream.functions || stream.functions.includes(f.name))) {
        expected++;
        const outType = f.kind === 'Function' ? f.types[1] ?? null : f.kind === 'Supplier' ? f.types[0] ?? null : null;
        if (f.kind === 'Supplier') {
          const key = `${svc}|N/A|${f.cls.name}.${f.m.name}`;
          if (seenKeys.has(key)) continue;
          seenKeys.add(key);
          const ep = buildEndpoint(ctxt, f.cls, f.m, key, 'N/A', `${f.cls.name}.${f.m.name}`, null, f.cite);
          const every = cfgText(String(config.flat['spring.cloud.stream.poller.fixed-delay'] ?? config.flat['spring.integration.poller.fixed-delay'] ?? '1000'));
          Object.assign(ep, triggered('Scheduled', `polled by Spring Cloud Stream every ${every} ms`));
          for (const t of stream.dest(`${f.name}-out-0`)) addPublish(ep, f.m, pubProto, t, outType);
          result.endpoints.push(ep);
          continue;
        }
        for (const t of stream.dest(`${f.name}-in-0`)) {
          const key = `${svc}|N/A|${t}`;
          if (seenKeys.has(key)) continue;
          seenKeys.add(key);
          const ep = buildEndpoint(ctxt, f.cls, f.m, key, 'N/A', t, null, f.cite);
          Object.assign(ep, triggered(`${stream.binder}_Consumer`));
          if (f.kind === 'Function') for (const o of stream.dest(`${f.name}-out-0`)) addPublish(ep, f.m, pubProto, o, outType);
          result.endpoints.push(ep);
        }
      }
    }
    // Scheduled jobs: @Scheduled methods and Quartz jobs.
    for (const cls of modClasses) {
      const quartz = cls.interfaces.some((i) => baseName(i) === 'Job') || baseName(cls.superclass ?? '') === 'QuartzJobBean';
      for (const m of cls.methods) {
        const sch = m.annotations.find((a) => a.name === 'Scheduled' || a.name === 'Schedules');
        const qm = quartz && /^(execute|executeInternal)$/.test(m.name) && m.params.length === 1;
        if (!sch && !qm) continue;
        expected++;
        const key = `${svc}|N/A|${cls.name}.${m.name}`;
        if (seenKeys.has(key)) continue;
        seenKeys.add(key);
        const ep = buildEndpoint(ctxt, cls, m, key, 'N/A', `${cls.name}.${m.name}`, null, sch ?? { name: 'Job', args: new Map(), node: m.node });
        Object.assign(ep, triggered('Scheduled', sch ? scheduleOf(sch, cls, cfgText) : 'Quartz job (trigger defined elsewhere)'));
        result.endpoints.push(ep);
      }
    }
    // Background outbound calls (not reached from any endpoint).
    const reached = new Set(result.outbound_calls.filter((c) => c.service === svc).map((c) => c.citations?.[0] && `${c.citations[0].file_path}:${c.citations[0].line_start}`));
    for (const cls of modClasses) {
      for (const m of cls.methods) {
        if (!m.body) continue;
        const steps: any[] = [];
        collectSteps(ctxt, m, null, steps, new Set(), 0, true);
        for (const s of steps) {
          if (!s.call) continue;
          const id = s.call.key.split('@')[0];
          if (reached.has(id)) continue;
          reached.add(id);
          s.call.key = `${svc}|${id}`;
          s.call.source_endpoint = null;
          result.outbound_calls.push(s.call);
        }
      }
    }
    service.coverage = { expected_endpoints: expected, extracted_endpoints: seenKeys.size, estimated: false };
    for (const s of stores.values()) result.datastores.push(s);
  }
  result.stats.services = result.services.length;
  result.reach.methods = [...reachedBy.values()].map((r) => ({ file: r.file, start: r.start, end: r.end, endpoints: [...r.eps] }));
  result.reach.type_uses = Object.fromEntries([...typeUses].map(([t, eps]) => [t, [...eps]]));
  return result;

  // ---------- helpers bound to the index ----------

  /** Fields every message- or schedule-triggered endpoint gets in place of request auth. */
  function triggered(protocol: string, schedule?: string) {
    const job = protocol === 'Scheduled';
    return {
      protocol, ...(job ? { schedule } : {}),
      authn: { mechanism: 'N/A', notes: job ? "Scheduled job; runs with the service's own identity" : 'Message consumer; broker-level authentication not analyzed', source: 'parser' },
      authz: { model: 'N/A', source: 'parser' },
      input_validation: { library: 'N/A', source: 'parser' },
    };
  }
  /** Adds a publish step after an endpoint's own steps (a stream Function's result, a Supplier's output). */
  function addPublish(ep: any, m: JMethod, protocol: string, topic: string, payloadType: string | null) {
    const cite = ep.citations[0];
    const p = publish({ svc: ep.service }, m, ep.key, protocol, topic, payloadType, cite);
    p.call.key = `${p.call.key}#${topic}`;
    const order = (ep.execution_steps?.length ?? 0) + 1;
    p.call.step_order = order;
    result.outbound_calls.push(p.call);
    (ep.execution_steps ??= []).push({ step_order: order, step_type: 'Publish_Event', target_type: 'outbound_call', target_ref: p.call.key, summary: `${p.summary} (function output binding)`, citation: cite });
  }
  /** "cron 0 0 * * *", "every 5000 ms", "5000 ms after the previous run ends" from @Scheduled (config placeholders resolved). */
  function scheduleOf(a: Ann, cls: JClass, cfgText: (v: string) => string): string {
    const inner = a.name === 'Schedules' ? (a.args.get('value')?.descendantsOfType('annotation') ?? []).map((n) => annotationOfNode(n as Node)).filter((x): x is Ann => !!x) : [a];
    const one = (x: Ann) => {
      const v = (k: string) => {
        const n = x.args.get(k) ?? x.args.get(`${k}String`);
        if (!n) return null;
        return cfgText(n.type === 'string_literal' ? strLit(n) : /^[\d_]+L?$/.test(n.text) ? n.text.replace(/[_L]/g, '') : evalStr(n, { cls }));
      };
      const cron = v('cron');
      if (cron) return `cron ${cron}${v('zone') ? ` (${v('zone')})` : ''}`;
      const unit = String(v('timeUnit') ?? 'ms').replace(/^\{|\}$/g, '').replace(/^TimeUnit\./, '').toLowerCase();
      const rate = v('fixedRate');
      if (rate) return `every ${rate} ${unit}`;
      const delay = v('fixedDelay');
      if (delay) return `${delay} ${unit} after the previous run ends`;
      return 'schedule not resolved';
    };
    return inner.map(one).join('; ') || 'schedule not resolved';
  }

  function toClass(n: Node, file: string, module: string, imports: string): JClass {
    const kind = n.type === 'interface_declaration' ? 'interface' : n.type === 'enum_declaration' ? 'enum' : 'class';
    const cls: JClass = {
      name: n.childForFieldName('name')?.text ?? '?', file, module, kind, annotations: annotationsOf(n),
      superclass: n.childForFieldName('superclass')?.namedChildren[0]?.text ?? null,
      interfaces: [], fields: new Map(), methods: [], imports,
    };
    const ifs = n.childForFieldName('interfaces') ?? n.children.find((c) => c.type === 'super_interfaces' || c.type === 'extends_interfaces');
    for (const t of descendants(ifs ?? n, 'type_list').slice(0, 1)) for (const c of t.namedChildren) cls.interfaces.push(c.text);
    const body = n.childForFieldName('body');
    for (const m of body?.namedChildren ?? []) {
      if (m.type === 'field_declaration' || m.type === 'constant_declaration') {
        const type = m.childForFieldName('type')?.text ?? '';
        const mods = m.children.find((c) => c.type === 'modifiers')?.text ?? '';
        for (const d of m.namedChildren.filter((c) => c.type === 'variable_declarator')) {
          const name = d.childForFieldName('name')!.text;
          cls.fields.set(name, { name, type, annotations: annotationsOf(m), value: d.childForFieldName('value'), isStatic: /\bstatic\b/.test(mods) || kind === 'interface', node: m });
        }
      } else if (m.type === 'method_declaration' || m.type === 'constructor_declaration') {
        const params: JParam[] = [];
        for (const p of m.childForFieldName('parameters')?.namedChildren ?? []) {
          if (p.type !== 'formal_parameter' && p.type !== 'spread_parameter') continue;
          params.push({ name: p.childForFieldName('name')?.text ?? p.namedChildren.at(-1)?.text ?? '?', type: p.childForFieldName('type')?.text ?? '', annotations: annotationsOf(p) });
        }
        cls.methods.push({ name: m.childForFieldName('name')?.text ?? '<init>', cls, node: m, annotations: annotationsOf(m), params, returnType: m.childForFieldName('type')?.text ?? 'void', body: m.childForFieldName('body') });
      }
    }
    // record components act like fields
    if (n.type === 'record_declaration')
      for (const p of n.childForFieldName('parameters')?.namedChildren ?? []) {
        const name = p.childForFieldName('name')?.text;
        if (name) cls.fields.set(name, { name, type: p.childForFieldName('type')?.text ?? '', annotations: annotationsOf(p), value: null, isStatic: false, node: p });
      }
    return cls;
  }

  function fieldOf(cls: JClass | null, name: string, depth = 0): JField | null {
    if (!cls || depth > 4) return null;
    return cls.fields.get(name) ?? fieldOf(findClass(cls.superclass, cls.module), name, depth + 1);
  }
  function methodsOf(cls: JClass | null, name: string, depth = 0): JMethod[] {
    if (!cls || depth > 4) return [];
    const own = cls.methods.filter((m) => m.name === name);
    return own.length ? own : methodsOf(findClass(cls.superclass, cls.module), name, depth + 1);
  }

  /** Evaluates a string-ish expression to a template; unknown parts become {name}. */
  function evalStr(n: Node | null, scope: { cls: JClass; method?: JMethod; bind?: Map<string, string> }, depth = 0): string {
    if (!n || depth > 8) return '{?}';
    switch (n.type) {
      case 'string_literal':
        return strLit(n);
      case 'parenthesized_expression':
        return evalStr(n.namedChildren[0], scope, depth + 1);
      case 'binary_expression': {
        const l = n.childForFieldName('left');
        const r = n.childForFieldName('right');
        return evalStr(l, scope, depth + 1) + evalStr(r, scope, depth + 1);
      }
      case 'identifier': {
        const name = n.text;
        if (scope.bind?.has(name)) return scope.bind.get(name)!;
        if (scope.method?.body) {
          const decl = descendants(scope.method.body, 'variable_declarator').find((d) => d.childForFieldName('name')?.text === name && d.startIndex < n.startIndex);
          if (decl) {
            const assigns = descendants(scope.method.body, 'assignment_expression').filter((a) => a.childForFieldName('left')?.text === name && a.startIndex < n.startIndex && a.startIndex > decl.startIndex);
            const v = assigns.length ? assigns.at(-1)!.childForFieldName('right') : decl.childForFieldName('value');
            return v ? evalStr(v, scope, depth + 1) : `{${name}}`;
          }
          if (scope.method.params.some((p) => p.name === name)) return `{${name}}`;
        }
        const f = fieldOf(scope.cls, name);
        if (f) return fieldValue(f, scope.cls, depth);
        return `{${name}}`;
      }
      case 'field_access': {
        const obj = n.childForFieldName('object')!;
        const fname = n.childForFieldName('field')!.text;
        if (obj.text === 'this') {
          const f = fieldOf(scope.cls, fname);
          return f ? fieldValue(f, scope.cls, depth) : `{${fname}}`;
        }
        const c = findClass(obj.text, scope.cls.module);
        const f = c ? fieldOf(c, fname) : null;
        return f && c ? fieldValue(f, c, depth) : `{${fname}}`;
      }
      case 'method_invocation': {
        const name = n.childForFieldName('name')!.text;
        const obj = n.childForFieldName('object');
        const args = n.childForFieldName('arguments')?.namedChildren ?? [];
        if (name === 'format' && obj?.text === 'String' && args.length) {
          let fmt = evalStr(args[0], scope, depth + 1);
          let i = 1;
          fmt = fmt.replace(/%[sd]/g, () => (args[i] ? evalStr(args[i++], scope, depth + 1) : '{?}'));
          return fmt;
        }
        if ((name === 'valueOf' && obj?.text === 'String') || name === 'toString' || name === 'trim') return args[0] ? evalStr(args[0], scope, depth + 1) : obj ? evalStr(obj, scope, depth + 1) : '{?}';
        if (name === 'concat' && obj) return evalStr(obj, scope, depth + 1) + (args[0] ? evalStr(args[0], scope, depth + 1) : '');
        const target = !obj || obj.text === 'this' ? scope.cls : findClass(obj.text, scope.cls.module);
        const m = target ? methodsOf(target, name).find((x) => x.params.length === args.length) : null;
        if (m?.body) {
          const ret = descendants(m.body, 'return_statement')[0]?.namedChildren[0];
          if (ret) {
            const bind = new Map<string, string>();
            m.params.forEach((p, i) => bind.set(p.name, evalStr(args[i], scope, depth + 1)));
            return evalStr(ret, { cls: m.cls, method: m, bind }, depth + 1);
          }
        }
        return `{${name}}`;
      }
      default:
        return `{${n.text.replace(/[^\w]/g, '').slice(0, 20) || '?'}}`;
    }
  }
  /** All values a URL expression may take: one per assignment to a local variable before its use. */
  function evalCandidates(n: Node, scope: { cls: JClass; method?: JMethod }): string[] {
    if (n.type !== 'identifier' || !scope.method?.body) return [evalStr(n, scope)];
    const name = n.text;
    const vals: Node[] = [];
    for (const d of descendants(scope.method.body, 'variable_declarator')) if (d.childForFieldName('name')?.text === name && d.startIndex < n.startIndex && d.childForFieldName('value')) vals.push(d.childForFieldName('value')!);
    for (const a of descendants(scope.method.body, 'assignment_expression')) if (a.childForFieldName('left')?.text === name && a.startIndex < n.startIndex) vals.push(a.childForFieldName('right')!);
    const out = [...new Set(vals.map((v) => evalStr(v, scope)).filter((v) => v && v !== 'null' && !/^\{[^}]*\}$/.test(v)))];
    return out.length ? out : [evalStr(n, scope)];
  }
  function fieldValue(f: JField, cls: JClass, depth: number): string {
    const v = hasAnn(f.annotations, 'Value');
    if (v?.args.get('value')) return springPlaceholders(strLit(v.args.get('value')!)).replace(/^\$\{env:([a-z][^}]*)\}$/, '${cfg:$1}');
    if (f.value) return evalStr(f.value, { cls }, depth + 1);
    return `{${f.name}}`;
  }

  function annStrings(a: Ann, keys: string[], cls: JClass): string[] {
    const out: string[] = [];
    for (const k of keys) {
      const v = a.args.get(k);
      if (!v) continue;
      const items = v.type === 'element_value_array_initializer' || v.type === 'array_initializer' ? v.namedChildren : [v];
      for (const it of items) out.push(evalStr(it, { cls }));
      if (out.length) break;
    }
    return out;
  }
  function annMethods(a: Ann): string[] {
    const v = a.args.get('method');
    if (!v) return [];
    return (v.text.match(/RequestMethod\.(\w+)/g) ?? []).map((s) => s.split('.')[1]);
  }

  function typeOf(n: Node | null, scope: { cls: JClass; method?: JMethod }): string | null {
    if (!n) return null;
    if (n.type === 'identifier') {
      const name = n.text;
      if (scope.method) {
        const p = scope.method.params.find((x) => x.name === name);
        if (p) return p.type;
        if (scope.method.body) {
          for (const d of descendants(scope.method.body, ['local_variable_declaration', 'enhanced_for_statement'])) {
            if (d.type === 'local_variable_declaration') {
              if (d.namedChildren.some((c) => c.type === 'variable_declarator' && c.childForFieldName('name')?.text === name)) {
                const t = d.childForFieldName('type')?.text ?? null;
                if (t === 'var') return typeOf(d.namedChildren.find((c) => c.type === 'variable_declarator')?.childForFieldName('value') ?? null, scope);
                return t;
              }
            } else if (d.childForFieldName('name')?.text === name) return d.childForFieldName('type')?.text ?? null;
          }
        }
      }
      return fieldOf(scope.cls, name)?.type ?? (findClass(name, scope.cls.module) ? name : null);
    }
    if (n.type === 'field_access' && n.childForFieldName('object')?.text === 'this') return fieldOf(scope.cls, n.childForFieldName('field')!.text)?.type ?? null;
    if (n.type === 'object_creation_expression') return n.childForFieldName('type')?.text ?? null;
    if (n.type === 'cast_expression') return n.childForFieldName('type')?.text ?? null;
    if (n.type === 'parenthesized_expression') return typeOf(n.namedChildren[0], scope);
    if (n.type === 'method_invocation') {
      const name = n.childForFieldName('name')!.text;
      const obj = n.childForFieldName('object');
      if (['getBody', 'getData', 'get', 'orElse', 'orElseThrow', 'block'].includes(name) && obj) {
        const inner = typeOf(obj, scope);
        if (!inner) return null;
        const g = genericArgs(inner);
        if (name === 'getData' || name === 'getBody' || name === 'get' || name === 'orElse' || name === 'orElseThrow' || name === 'block') return g[0] ?? inner;
      }
      const rt = obj ? typeOf(obj, scope) : scope.cls.name;
      const c = findClass(rt ? unwrapType(rt).name ?? baseName(rt) : null, scope.cls.module);
      if (!c) return null;
      const ent = repoEntity(c);
      const ms = methodsOf(c, name);
      if (ms.length) {
        const r = ms[0].returnType;
        if (ent && /\bT\b|\bS\b/.test(r)) return r.replace(/\b[TS]\b/, ent.name);
        return r;
      }
      if (ent) {
        if (/^(findAll|saveAll)/.test(name)) return `List<${ent.name}>`;
        if (/^(find|get|save|insert|update|query|read)/.test(name)) return name.startsWith('findAll') ? `List<${ent.name}>` : ent.name;
      }
    }
    return null;
  }

  function repoEntity(cls: JClass): JClass | null {
    const ext = cls.interfaces.find((i) => REPO_RE.test(i));
    if (!ext) return null;
    return findClass(genericArgs(ext)[0] ?? null, cls.module);
  }

  function classFields(typeName: string | null, module: string, depth = 0, seen = new Set<string>()): any[] {
    const c = findClass(typeName, module);
    if (!c || c.kind === 'interface' || seen.has(c.name) || depth > 2) return [];
    seen.add(c.name);
    const out: any[] = [];
    let cur: JClass | null = c;
    for (let i = 0; cur && i < 4; i++, cur = findClass(cur.superclass, cur.module)) {
      for (const f of cur.fields.values()) {
        if (f.isStatic) continue;
        if (hasAnn(f.annotations, 'JsonIgnore', 'Transient')) continue;
        const u = unwrapType(f.type);
        const col = hasAnn(f.annotations, 'Column', 'Field', 'JsonProperty');
        const colName = col?.args.get('name') ?? col?.args.get('value');
        const field: any = { name: colName?.type === 'string_literal' ? strLit(colName) : f.name, type: f.type.replace(/\s+/g, '') };
        if (u.array) field.is_array = true;
        const cons = f.annotations.filter((a) => CONSTRAINTS.has(a.name));
        if (cons.length) field.constraints = cons.map((a) => a.node.text).join(' ');
        if (hasAnn(f.annotations, 'NotNull', 'NotBlank', 'NotEmpty')) field.required = true;
        const nested = u.name && findClass(u.name, module);
        if (nested && nested.kind === 'class' && depth < 2) {
          const kids = classFields(u.name, module, depth + 1, new Set(seen));
          if (kids.length) field.children = kids;
        }
        out.push(field);
      }
    }
    return out;
  }

  /** Walks a method body in source order collecting outbound calls, publishes and DB operations. */
  function collectSteps(cx: any, m: JMethod, epKey: string | null, steps: any[], visiting: Set<string>, depth: number, shallow = false) {
    if (!m.body || depth > 6) return;
    const sig = `${m.cls.name}.${m.name}/${m.params.length}`;
    if (visiting.has(sig)) return;
    visiting.add(sig);
    if (epKey) {
      const file = ctx.rel(m.cls.file), start = m.node.startPosition.row + 1;
      const id = `${file}:${start}`;
      const r = reachedBy.get(id) ?? reachedBy.set(id, { file, start, end: m.node.endPosition.row + 1, eps: new Set() }).get(id)!;
      r.eps.add(epKey);
    }
    const scope = { cls: m.cls, method: m };
    for (const inv of descendants(m.body, 'method_invocation')) {
      const name = inv.childForFieldName('name')!.text;
      const obj = inv.childForFieldName('object');
      const args = inv.childForFieldName('arguments')?.namedChildren ?? [];
      const objText = obj?.text ?? '';
      const recvType = obj ? typeOf(obj, scope) : null;
      const recvBase = recvType ? baseName(recvType) : '';
      if (epKey && recvBase) {
        const t = `${cx.svc}|${recvBase}`;
        (typeUses.get(t) ?? typeUses.set(t, new Set()).get(t)!).add(epKey);
      }
      const cite = ctx.cite(m.cls.file, inv);

      // RestTemplate
      if (name in REST_METHODS && (/RestTemplate$/.test(recvBase) || /restTemplate/i.test(objText)) && args.length) {
        let method = REST_METHODS[name];
        if (!method) method = (args.map((a) => /HttpMethod\.(\w+)/.exec(a.text)?.[1]).find(Boolean) as string) ?? 'ANY';
        const urls = evalCandidates(args[0], scope);
        let identity = 'Unknown';
        let reqType: string | null = null;
        let respType: string | null = null;
        const entityArg = name === 'exchange' ? args[2] : ['postForObject', 'postForEntity', 'put', 'patchForObject', 'postForLocation'].includes(name) ? args[1] : null;
        if (entityArg) {
          const creation = entityArg.type === 'object_creation_expression' ? entityArg : findInit(entityArg, m);
          if (creation && /HttpEntity/.test(creation.childForFieldName('type')?.text ?? '')) {
            const cargs = creation.childForFieldName('arguments')?.namedChildren ?? [];
            const hdr = cargs.find((a) => /HttpHeaders/.test(typeOf(a, scope) ?? '') || /header/i.test(a.text));
            identity = hdr ? (m.params.some((p) => p.name === hdr.text && /HttpHeaders/.test(p.type)) || /getHeaders|headers/i.test(hdr.text) ? 'forwarded_user_token' : 'service_credential') : 'none';
            const body = cargs.find((a) => a !== hdr && a.text !== 'null');
            if (body) reqType = typeOf(body, scope);
          } else if (entityArg.text === 'null') identity = 'none';
          else reqType = typeOf(entityArg, scope);
        } else if (['getForObject', 'getForEntity', 'delete'].includes(name)) identity = 'none';
        const tref = args.find((a) => /ParameterizedTypeReference|\.class$/.test(a.text));
        if (tref) respType = /ParameterizedTypeReference<(.+)>\s*\(/s.exec(tref.text)?.[1] ?? tref.text.replace(/\.class$/, '');
        urls.forEach((url, i) => steps.push(outbound(cx, m, epKey, 'REST', method!, url, identity, reqType, respType, cite, urls.length > 1 ? `#${i}` : '')));
        continue;
      }
      // WebClient: webClient.get().uri(...)
      if (name === 'uri' && /webClient|WebClient/.test(objText) && args.length) {
        const method = /\.(get|post|put|delete|patch)\(\)/.exec(objText)?.[1]?.toUpperCase() ?? 'ANY';
        steps.push(outbound(cx, m, epKey, 'REST', method, evalStr(args[0], scope), 'Unknown', null, null, cite));
        continue;
      }
      // Messaging
      if ((/(Rabbit|Amqp)Template$/.test(recvBase) || /rabbitTemplate|amqpTemplate/i.test(objText)) && /^(convertAndSend|send)$/.test(name) && args.length) {
        const topic = evalStr(args.length >= 3 ? args[1] : args[0], scope);
        steps.push(publish(cx, m, epKey, 'RabbitMQ_Publish', topic, typeOf(args.at(-1)!, scope), cite));
        continue;
      }
      if ((/KafkaTemplate$|KafkaProducer$/.test(recvBase) || (recvBase === 'Producer' && /kafka/i.test(m.cls.imports)) || /kafkaTemplate|kafkaProducer/i.test(objText)) && /^(send|sendDefault)$/.test(name) && args.length) {
        const rec = recordOf(args[0], m);
        const topic = name === 'sendDefault' ? cfgOf(cx, 'spring.kafka.template.default-topic') ?? '{default-topic}' : rec ? evalStr(rec[0], scope) : args.length === 1 ? headerTopic(args[0], m, scope) ?? '{topic}' : evalStr(args[0], scope);
        steps.push(publish(cx, m, epKey, 'Kafka_Produce', topic, typeOf((rec ?? args).at(-1)!, scope), cite));
        continue;
      }
      if ((/StreamBridge$/.test(recvBase) || /streamBridge/i.test(objText)) && name === 'send' && args.length >= 2) {
        // StreamBridge.send names a binding (its destination is configured) or, without one, the destination itself.
        const st = cx.stream as StreamCfg;
        for (const t of st.dest(evalStr(args[0], scope))) steps.push(publish(cx, m, epKey, `${st.binder}_${st.binder === 'Kafka' ? 'Produce' : 'Publish'}`, t, typeOf(args[1], scope), cite));
        continue;
      }
      if ((/Jms(Messaging)?Template$|JmsOperations$/.test(recvBase) || /jmsTemplate|jmsMessagingTemplate/i.test(objText)) && /^(convertAndSend|send|convertSendAndReceive|sendAndReceive)$/.test(name) && args.length) {
        const dest = args.length >= 2 ? evalStr(args[0], scope) : cfgOf(cx, 'spring.jms.template.default-destination') ?? '{default-destination}';
        steps.push(publish(cx, m, epKey, 'JMS_Publish', dest, typeOf(args.at(-1)!, scope), cite));
        continue;
      }
      if ((/Sqs(Template|Client|AsyncClient|Operations)$|AmazonSQS(Async)?(Client)?$|QueueMessagingTemplate$/.test(recvBase) || /sqs/i.test(objText)) && /^(send|sendAsync|sendMany|convertAndSend|sendMessage|sendMessageBatch)$/.test(name) && args.length) {
        steps.push(publish(cx, m, epKey, 'SQS_Publish', awsTarget(args, m, scope, /^(queueUrl|withQueueUrl|queue)$/) ?? '{queue}', typeOf(args.at(-1)!, scope), cite));
        continue;
      }
      if ((/Sns(Template|Client|AsyncClient|Operations)$|AmazonSNS(Async)?(Client)?$|NotificationMessagingTemplate$/.test(recvBase) || /\bsns|snsClient|snsTemplate/i.test(objText)) && /^(publish|publishAsync|sendNotification|convertAndSend)$/.test(name) && args.length) {
        steps.push(publish(cx, m, epKey, 'SNS_Publish', awsTarget(args, m, scope, /^(topicArn|withTopicArn|targetArn)$/) ?? '{topic}', typeOf(args.at(-1)!, scope), cite));
        continue;
      }
      // Redis pub/sub: RedisTemplate.convertAndSend, Jedis / Lettuce publish, Redisson RTopic.publish.
      if (name === 'convertAndSend' && args.length >= 2 && (/Redis(Template|Operations)$/.test(recvBase) || /redisTemplate|redisOps/i.test(objText))) {
        steps.push(publish(cx, m, epKey, 'Redis_Publish', evalStr(args[0], scope), typeOf(args[1], scope), cite));
        continue;
      }
      if (name === 'publish' && args.length >= 2 && (/^(Jedis|JedisPool|JedisCluster|UnifiedJedis|JedisPooled|Redis(Async|Reactive)?Commands|RedisPubSub(Async|Reactive)?Commands)$/.test(recvBase) || /jedis|redisCommands|lettuce/i.test(objText))) {
        steps.push(publish(cx, m, epKey, 'Redis_Publish', evalStr(args[0], scope), null, cite));
        continue;
      }
      if (name === 'publish' && args.length === 1 && obj) {
        const src = obj.type === 'identifier' ? findInit(obj, m) ?? (fieldOf(m.cls, obj.text)?.value ?? obj) : obj;
        if ((src.type === 'method_invocation' && src.childForFieldName('name')?.text === 'getTopic') || /^RTopic|RReliableTopic$/.test(recvBase)) {
          const t = src.type === 'method_invocation' ? src.childForFieldName('arguments')?.namedChildren[0] : null;
          steps.push(publish(cx, m, epKey, 'Redis_Publish', t ? evalStr(t, scope) : '{topic}', typeOf(args[0], scope), cite));
          continue;
        }
      }
      // Spring Data repository / templates
      const recvClass = recvType ? findClass(unwrapType(recvType).name ?? recvBase, m.cls.module) : null;
      const entity = recvClass ? repoEntity(recvClass) : null;
      if (entity) {
        const op = /^(save|delete|insert|update|remove|persist|merge|add|set)/i.test(name) ? 'write' : 'read';
        steps.push(dbStep(cx, entity, op, `${recvClass!.name}.${name}`, cite, epKey));
        continue;
      }
      if (DB_TEMPLATES[recvBase] || /^(mongoTemplate|jdbcTemplate|redisTemplate|stringRedisTemplate|cassandraTemplate)$/.test(objText)) {
        const engine = DB_TEMPLATES[recvBase] ?? (/mongo/i.test(objText) ? 'MongoDB' : /redis/i.test(objText) ? 'Redis' : /cassandra/i.test(objText) ? 'Cassandra' : 'SQL');
        const clsArg = args.find((a) => /\.class$/.test(a.text));
        const sql = args.find((a) => a.type === 'string_literal' && /\b(select|insert|update|delete)\b/i.test(a.text));
        // The entity class: a Foo.class argument, or the type of an entity passed in (template.insert(entity)).
        const argType = !clsArg && args[0] ? unwrapType(typeOf(args[0], scope)).name : null;
        const argCls = argType ? findClass(argType, m.cls.module) : null;
        const container = clsArg ? findClass(clsArg.text.replace(/\.class$/, ''), m.cls.module) : argCls && hasAnn(argCls.annotations, 'Table', 'Document', 'Entity', 'RedisHash') ? argCls : null;
        const tbl = sql ? /\b(?:from|into|update)\s+([\w.]+)/i.exec(strLit(sql))?.[1] ?? '*' : '*';
        const op = /^(save|insert|update|delete|remove|upsert|set|opsFor|execute|batchUpdate)/i.test(name) && !/^query/.test(name) ? 'write' : 'read';
        if (container) steps.push(dbStep(cx, container, op, `${objText}.${name}`, cite, epKey));
        else steps.push(rawDbStep(cx, engine, tbl, op, `${objText}.${name}`, cite, epKey));
        continue;
      }
      // Feign client
      if (recvClass && hasAnn(recvClass.annotations, 'FeignClient')) {
        const fa = hasAnn(recvClass.annotations, 'FeignClient')!;
        const target = annStrings(fa, ['name', 'value', 'url'], recvClass)[0] ?? '{feign}';
        const fm = methodsOf(recvClass, name)[0];
        const mapping = fm?.annotations.find((a) => a.name in MAPPINGS);
        const p = mapping ? annStrings(mapping, ['value', 'path'], recvClass)[0] ?? '' : '';
        const method = mapping ? MAPPINGS[mapping.name] ?? annMethods(mapping)[0] ?? 'ANY' : 'ANY';
        const prefix = hasAnn(recvClass.annotations, 'RequestMapping') ? annStrings(hasAnn(recvClass.annotations, 'RequestMapping')!, ['value', 'path'], recvClass)[0] ?? '' : '';
        const base = /^https?:/.test(target) ? target : `http://${target}`;
        const hdr = fm?.params.some((x) => hasAnn(x.annotations, 'RequestHeader')) ? 'forwarded_user_token' : 'Unknown';
        steps.push(outbound(cx, m, epKey, 'REST', method, base + normPath(joinPath(prefix, p)), hdr, fm?.params.find((x) => hasAnn(x.annotations, 'RequestBody'))?.type ?? null, fm?.returnType ?? null, cite));
        continue;
      }
      if (shallow) continue;
      // Recurse into project code.
      let targets: JMethod[] = [];
      if (!obj || objText === 'this') targets = methodsOf(m.cls, name);
      else if (recvClass) {
        targets = recvClass.kind === 'interface' ? (implsOf.get(recvClass.name) ?? []).flatMap((c) => methodsOf(c, name)) : methodsOf(recvClass, name);
        if (!targets.length) targets = methodsOf(recvClass, name);
      }
      for (const t of targets.filter((t) => t.params.length === args.length || targets.length === 1).slice(0, 2)) underCall(inv, () => collectSteps(cx, t, epKey, steps, visiting, depth + 1));
    }
    // Method references (service::handle) handed to stream functions, executors or callbacks.
    if (!shallow)
      for (const ref of descendants(m.body, 'method_reference')) {
        const [o, name] = ref.text.split('::').map((x) => x.trim());
        if (!name || name === 'new') continue;
        let recv = o === 'this' ? m.cls : findClass(o, m.cls.module);
        if (!recv) {
          const t = typeOf(ref.namedChildren[0] ?? null, scope);
          recv = t ? findClass(unwrapType(t).name ?? baseName(t), m.cls.module) : null;
        }
        if (!recv) continue;
        const targets = recv.kind === 'interface' ? (implsOf.get(recv.name) ?? []).flatMap((c) => methodsOf(c, name)) : methodsOf(recv, name);
        for (const t of targets.slice(0, 2)) underCall(ref, () => collectSteps(cx, t, epKey, steps, visiting, depth + 1));
      }
    visiting.delete(sig);
  }

  function findInit(id: Node, m: JMethod): Node | null {
    if (id.type !== 'identifier' || !m.body) return null;
    const d = descendants(m.body, 'variable_declarator').find((x) => x.childForFieldName('name')?.text === id.text);
    return d?.childForFieldName('value') ?? null;
  }

  /** Channels of a Redis Topic expression: new ChannelTopic("x") / PatternTopic.of("x.*"), a variable or bean, or a list of them. */
  function redisTopics(n: Node | null, m: JMethod, scope: any, depth = 0): { topic: string; pattern: boolean }[] {
    if (!n || depth > 4) return [];
    if (n.type === 'object_creation_expression' || (n.type === 'method_invocation' && /^(of)$/.test(n.childForFieldName('name')?.text ?? '') && /Topic$/.test(n.childForFieldName('object')?.text ?? ''))) {
      const t = n.type === 'object_creation_expression' ? n.childForFieldName('type')?.text ?? '' : n.childForFieldName('object')!.text;
      const a0 = n.childForFieldName('arguments')?.namedChildren[0];
      return /Topic$/.test(t) && a0 ? [{ topic: evalStr(a0, scope), pattern: /Pattern/.test(t) }] : [];
    }
    if (n.type === 'method_invocation' && /^(of|asList|singletonList|List)$/.test(n.childForFieldName('name')?.text ?? ''))
      return (n.childForFieldName('arguments')?.namedChildren ?? []).flatMap((x) => redisTopics(x, m, scope, depth + 1));
    if (n.type === 'identifier') {
      const init = findInit(n, m) ?? fieldOf(m.cls, n.text)?.value ?? null;
      if (init) return redisTopics(init, m, scope, depth + 1);
      const getter = methodsOf(m.cls, n.text)[0];
      if (!getter) return [];
    }
    if (n.type === 'method_invocation' && !n.childForFieldName('object')) {
      // A @Bean method returning the topic: follow its return expression.
      const t = methodsOf(m.cls, n.childForFieldName('name')!.text)[0];
      const ret = t?.body ? descendants(t.body, 'return_statement')[0]?.namedChildren[0] : null;
      return ret && t ? redisTopics(ret, t, { cls: t.cls, method: t }, depth + 1) : [];
    }
    return [];
  }
  /** The method a Redis listener argument runs: an adapter's delegate method, a listener class's onMessage, or a lambda. */
  function listenerHandler(n: Node | null, m: JMethod, scope: any, method: string, depth = 0): JMethod | null {
    if (!n || depth > 4) return null;
    if (n.type === 'lambda_expression' || n.type === 'method_reference') {
      if (n.type === 'method_reference') {
        const [o, nm] = n.text.split('::').map((x) => x.trim());
        const c = o === 'this' ? m.cls : findClass(o, m.cls.module) ?? findClass(unwrapType(typeOf(n.namedChildren[0] ?? null, scope)).name, m.cls.module);
        return c ? methodsOf(c, nm)[0] ?? null : null;
      }
      return { ...m, name: `${m.name}$lambda${n.startPosition.row + 1}`, node: n, body: n.childForFieldName('body'), params: [], annotations: [], returnType: 'void' };
    }
    if (n.type === 'object_creation_expression') {
      const t = baseName(n.childForFieldName('type')?.text ?? '');
      const a = n.childForFieldName('arguments')?.namedChildren ?? [];
      if (t === 'MessageListenerAdapter' && a[0]) {
        const name = a[1] ? evalStr(a[1], scope) : 'handleMessage';
        const c = delegateClass(a[0], m, scope);
        return c ? methodsOf(c, name)[0] ?? null : null;
      }
      const c = findClass(t, m.cls.module);
      return c ? methodsOf(c, method)[0] ?? null : null;
    }
    if (n.type === 'identifier') {
      const init = findInit(n, m) ?? fieldOf(m.cls, n.text)?.value ?? null;
      if (init) return listenerHandler(init, m, scope, method, depth + 1);
    }
    if (n.type === 'method_invocation' && !n.childForFieldName('object')) {
      const t = methodsOf(m.cls, n.childForFieldName('name')!.text)[0];
      const ret = t?.body ? descendants(t.body, 'return_statement')[0]?.namedChildren[0] : null;
      if (ret && t) return listenerHandler(ret, t, { cls: t.cls, method: t }, method, depth + 1);
    }
    const c = delegateClass(n, m, scope);
    return c ? methodsOf(c, method)[0] ?? null : null;
  }
  function delegateClass(n: Node, m: JMethod, scope: any): JClass | null {
    const t = typeOf(n, scope);
    return t ? findClass(unwrapType(t).name ?? baseName(t), m.cls.module) : n.type === 'object_creation_expression' ? findClass(n.childForFieldName('type')?.text ?? null, m.cls.module) : null;
  }

  function cfgOf(cx: any, k: string): string | null {
    const v = cx.flat?.[k];
    return v == null ? null : resolveCfg(springPlaceholders(String(v)), cx.flat);
  }
  /** The arguments of a `new ProducerRecord<>(topic, ...)` passed directly or through a local variable. */
  function recordOf(n: Node, m: JMethod): Node[] | null {
    const c = n.type === 'object_creation_expression' ? n : findInit(n, m);
    if (c?.type !== 'object_creation_expression' || !/ProducerRecord/.test(c.childForFieldName('type')?.text ?? '')) return null;
    const a = c.childForFieldName('arguments')?.namedChildren ?? [];
    return a.length ? a : null;
  }
  /** Topic of a Spring Message built with setHeader(KafkaHeaders.TOPIC, ...). */
  function headerTopic(n: Node, m: JMethod, scope: any): string | null {
    const src = n.type === 'identifier' ? findInit(n, m) ?? n : n;
    const h = [src, ...descendants(src, 'method_invocation')].find((i) => i.type === 'method_invocation' && i.childForFieldName('name')?.text === 'setHeader' && /TOPIC/.test(i.childForFieldName('arguments')?.namedChildren[0]?.text ?? ''));
    const v = h?.childForFieldName('arguments')?.namedChildren[1];
    return v ? evalStr(v, scope) : null;
  }
  /** Queue or topic of an AWS SDK / Spring Cloud AWS send: a builder or request setter, a request constructor, or a leading string. */
  function awsTarget(args: Node[], m: JMethod, scope: any, setter: RegExp): string | null {
    for (const a of args) {
      const src = a.type === 'identifier' ? findInit(a, m) ?? a : a;
      const inv = [src, ...descendants(src, 'method_invocation')].find((i) => i.type === 'method_invocation' && setter.test(i.childForFieldName('name')?.text ?? ''));
      const v = inv?.childForFieldName('arguments')?.namedChildren[0];
      if (v) return evalStr(v, scope);
      if (src.type === 'object_creation_expression' && /Request$/.test(src.childForFieldName('type')?.text ?? '')) {
        const first = src.childForFieldName('arguments')?.namedChildren[0];
        if (first) return evalStr(first, scope);
      }
    }
    if (args.length >= 2 && /^(string_literal|identifier|field_access|binary_expression|method_invocation)$/.test(args[0].type)) return evalStr(args[0], scope);
    return null;
  }

  function outbound(cx: any, m: JMethod, epKey: string | null, protocol: string, method: string, url: string, identity: string, reqType: string | null, respType: string | null, cite: Citation, suffix = '') {
    const reqU = unwrapType(reqType);
    const resU = unwrapType(respType);
    const call: any = {
      key: `${cite.file_path}:${cite.line_start}${suffix}@${epKey ?? cx.svc}`,
      service: cx.svc, source_endpoint: epKey, protocol, method, url_template: url,
      auth: { identity_propagation: identity, mechanism: identity === 'forwarded_user_token' ? 'Forwarded_Authorization_Header' : identity === 'none' ? 'None' : 'Unknown', source: 'parser' },
      request_fields: reqU.name ? classFields(reqU.name, m.cls.module) : [],
      response_fields: resU.name ? classFields(resU.name, m.cls.module) : [],
      citations: [cite],
    };
    return { kind: 'call', call, summary: `${method} ${url}` };
  }
  function publish(cx: any, m: JMethod, epKey: string | null, protocol: string, topic: string, payloadType: string | null, cite: Citation) {
    const u = unwrapType(payloadType);
    const call: any = {
      key: `${cite.file_path}:${cite.line_start}@${epKey ?? cx.svc}`, service: cx.svc, source_endpoint: epKey, protocol, topic, is_async: true,
      request_fields: u.name ? classFields(u.name, m.cls.module) : [], citations: [cite],
    };
    return { kind: 'publish', call, summary: `${protocol} ${topic}` };
  }
  function dbStep(cx: any, entity: JClass, op: string, summary: string, cite: Citation, epKey: string | null) {
    const ds = storeForEntity(cx, entity);
    return { kind: 'db', datastore: ds.key, container: containerName(entity), op, summary, citation: cite, epKey };
  }
  function rawDbStep(cx: any, engine: string, container: string, op: string, summary: string, cite: Citation, epKey: string | null) {
    const ds = storeFor(cx, engine);
    if (!ds.containers.find((c: any) => c.name === container) && container !== '*') ds.containers.push({ name: container, kind: engine === 'Redis' ? 'key_pattern' : engine === 'MongoDB' ? 'collection' : 'table', schema_source: 'inferred_from_code', fields: [], citations: [cite] });
    return { kind: 'db', datastore: ds.key, container, op, summary, citation: cite, epKey };
  }
  function engineOfEntity(e: JClass): string {
    if (hasAnn(e.annotations, 'Document')) return 'MongoDB';
    if (hasAnn(e.annotations, 'RedisHash')) return 'Redis';
    if (hasAnn(e.annotations, 'Table') && /data\.cassandra/.test(e.imports)) return 'Cassandra';
    return 'SQL';
  }
  function containerName(e: JClass): string {
    const a = hasAnn(e.annotations, 'Table', 'Document', 'RedisHash', 'Entity');
    const v = a?.args.get('name') ?? a?.args.get('collection') ?? a?.args.get('value');
    return v?.type === 'string_literal' ? strLit(v) : e.name.charAt(0).toLowerCase() + e.name.slice(1);
  }
  function storeFor(cx: any, engine: string) {
    const stores: Map<string, any> = cx.stores;
    let ds = [...stores.values()].find((s) => s.engine === engine || (engine === 'SQL' && JDBC_ENGINES_SET.has(s.engine)));
    if (!ds) {
      ds = { key: `${cx.svc}|${engine}|default`, service: cx.svc, engine, instance_name: null, connection: { credential_source: 'Unknown' }, containers: [], access: [], citations: [] };
      stores.set(ds.key, ds);
    }
    return ds;
  }
  function storeForEntity(cx: any, e: JClass) {
    const ds = storeFor(cx, engineOfEntity(e));
    const name = containerName(e);
    if (!ds.containers.find((c: any) => c.name === name)) {
      const idField = [...e.fields.values()].find((f) => hasAnn(f.annotations, 'Id'));
      ds.containers.push({
        name, kind: ds.engine === 'MongoDB' ? 'collection' : ds.engine === 'Redis' ? 'key_pattern' : 'table', schema_source: 'orm_model',
        primary_key: idField?.name ?? null,
        fields: classFields(e.name, e.module).map((f) => ({ name: f.name, type: f.type, nullable: f.required ? false : null })),
        citations: [ctx.citeLine(e.file, 1, `class ${e.name}`)],
      });
    }
    return ds;
  }

  function buildEndpoint(cx: any, cls: JClass, m: JMethod, key: string, method: string, full: string, security: Security | null, mapping: Ann): any {
    const cite = ctx.cite(cls.file, m.node.childForFieldName('name') ? { startPosition: mapping.node.startPosition, endPosition: m.node.childForFieldName('name')!.endPosition, text: mapping.node.text + ' ' + m.name } as any : m.node);
    const ep: any = { key, service: cx.svc, protocol: 'REST', method, path: full, handler: { file: ctx.rel(cls.file), symbol: `${cls.name}.${m.name}`, line_start: m.node.startPosition.row + 1, line_end: m.node.endPosition.row + 1 }, citations: [cite] };
    // Request schema
    const req: any[] = [];
    let bodyParam: JParam | undefined;
    for (const p of m.params) {
      if (hasAnn(p.annotations, 'RequestBody')) {
        bodyParam = p;
        const u = unwrapType(p.type);
        const kids = classFields(u.name, cls.module);
        if (kids.length && !u.array) req.push(...kids.map((k) => ({ ...k, location: 'body' })));
        else req.push({ name: p.name, type: p.type, location: 'body', is_array: u.array || null, children: kids.length ? kids : undefined });
      } else if (hasAnn(p.annotations, 'PathVariable')) req.push({ name: p.name, type: p.type, location: 'path', required: true });
      else if (hasAnn(p.annotations, 'RequestParam')) req.push({ name: p.name, type: p.type, location: 'query' });
    }
    ep.request_schema = req;
    // Validation
    const validParams = m.params.filter((p) => hasAnn(p.annotations, 'Valid', 'Validated'));
    if (validParams.length) {
      const cons = req.filter((f) => f.constraints).map((f) => `${f.name}: ${f.constraints}`);
      ep.input_validation = { library: 'Bean_Validation', validated_surfaces: validParams.map((p) => (hasAnn(p.annotations, 'RequestBody') ? 'body' : 'param')), constraints_summary: cons.join('; ') || null, source: 'parser', citations: [cite] };
    } else ep.input_validation = { library: bodyParam ? 'None' : 'N/A', constraints_summary: bodyParam ? 'No @Valid/@Validated on parameters; manual checks in code not analyzed' : null, source: 'parser' };
    // Security
    if (security) Object.assign(ep, security.resolve(method, full, m, cls));
    // Response schema
    const rt = responseType(m, 0);
    if (rt.name) {
      const kids = classFields(rt.name, cls.module);
      ep.response_schema = kids.length ? (rt.array ? [{ name: '[]', type: rt.name, is_array: true, children: kids }] : kids) : [];
      ep.response_type = `${rt.name}${rt.array ? '[]' : ''}`;
    }
    // Execution steps
    const steps: any[] = [];
    collectSteps(cx, m, key, steps, new Set(), 0);
    const exec: any[] = [];
    let order = 1;
    if (ep.input_validation?.library === 'Bean_Validation') exec.push({ step_order: order++, step_type: 'Validate', summary: 'Bean Validation on request' });
    if (ep.authz && !['None', 'Unknown', 'N/A'].includes(ep.authz.model)) exec.push({ step_order: order++, step_type: 'AuthZ', summary: (ep.authz.rules ?? []).join('; ') });
    const seenCall = new Set<string>();
    for (const s of steps) {
      if (s.kind === 'db') {
        exec.push({ step_order: order++, step_type: 'DB_Query', target_type: 'datastore', target_ref: `${s.datastore}#${s.container}`, operation: s.op, summary: s.summary, citation: s.citation, ...conditionField(s.citation) });
        const ds = cx.stores.get(s.datastore);
        if (ds && !ds.access.some((a: any) => a.endpoint === key && a.container === s.container && a.operation === s.op)) ds.access.push({ endpoint: key, container: s.container, operation: s.op });
      } else {
        if (seenCall.has(s.call.key)) continue;
        seenCall.add(s.call.key);
        s.call.step_order = order;
        exec.push({ step_order: order++, step_type: s.kind === 'publish' ? 'Publish_Event' : 'Outbound_Call', target_type: 'outbound_call', target_ref: s.call.key, summary: s.summary, citation: s.call.citations[0], ...conditionField(s.call.citations[0]) });
        cx.result.outbound_calls.push(s.call);
      }
    }
    ep.execution_steps = exec;
    return ep;
  }

  function responseType(m: JMethod, depth: number): { name: string | null; array: boolean } {
    const direct = unwrapType(m.returnType);
    if (direct.name && !['Object', 'String', 'void', 'Void', 'Map', 'boolean', 'int', 'long'].includes(direct.name) && findClass(direct.name, m.cls.module)?.kind !== 'interface') return direct;
    if (!m.body || depth > 3) return { name: null, array: false };
    const scope = { cls: m.cls, method: m };
    for (const r of descendants(m.body, 'return_statement')) {
      const e = r.namedChildren[0];
      if (!e) continue;
      let cand: Node | null = e;
      if (e.type === 'object_creation_expression' && /Response|Entity/.test(e.childForFieldName('type')?.text ?? '')) cand = e.childForFieldName('arguments')?.namedChildren.at(-1) ?? null;
      if (cand?.type === 'method_invocation' && ['ok', 'of', 'success', 'body'].includes(cand.childForFieldName('name')!.text)) cand = cand.childForFieldName('arguments')?.namedChildren.at(-1) ?? null;
      if (!cand) continue;
      if (cand.type === 'method_invocation') {
        const t = typeOf(cand, scope);
        const u = unwrapType(t);
        if (u.name && findClass(u.name, m.cls.module) && !['Response'].includes(u.name)) return u;
        // follow into the called method's own returns
        const obj = cand.childForFieldName('object');
        const rc = obj ? findClass(unwrapType(typeOf(obj, scope)).name, m.cls.module) : m.cls;
        const name = cand.childForFieldName('name')!.text;
        const ms = rc ? (rc.kind === 'interface' ? (implsOf.get(rc.name) ?? []).flatMap((c) => methodsOf(c, name)) : methodsOf(rc, name)) : [];
        for (const t2 of ms.slice(0, 2)) {
          const rr = responseType(t2, depth + 1);
          if (rr.name) return rr;
        }
      } else {
        const u = unwrapType(typeOf(cand, scope));
        if (u.name && findClass(u.name, m.cls.module)) return u;
      }
    }
    return { name: null, array: false };
  }
}

const JDBC_ENGINES_SET = new Set(Object.values(JDBC_ENGINES).concat(['SQL']));

interface SpringConfig { flat: Record<string, any>; files: string[]; lineOf: (k: string) => number }
interface StreamCfg { enabled: boolean; binder: 'Kafka' | 'RabbitMQ' | 'Stream'; functions: string[] | null; dest: (binding: string) => string[] }
/** Spring Cloud Stream binder, function definition and binding destinations of one module. */
function streamConfig(cfg: SpringConfig, pom: string): StreamCfg {
  const f = cfg.flat;
  const keys = Object.keys(f);
  const binder = /binder-kafka|stream-kafka|kafka-streams/.test(pom) || keys.some((k) => k.startsWith('spring.cloud.stream.kafka')) ? 'Kafka' : /binder-rabbit|stream-rabbit/.test(pom) || keys.some((k) => k.startsWith('spring.cloud.stream.rabbit')) ? 'RabbitMQ' : 'Stream';
  const def = f['spring.cloud.function.definition'] ?? f['spring.cloud.stream.function.definition'];
  return {
    enabled: /spring-cloud-stream|spring-cloud-starter-stream/.test(pom) || keys.some((k) => k.startsWith('spring.cloud.stream.')),
    binder,
    functions: def ? String(def).split(/[;|,]/).map((s) => s.trim()).filter(Boolean) : null,
    dest: (b) => resolveCfg(springPlaceholders(String(f[`spring.cloud.stream.bindings.${b}.destination`] ?? b)), f).split(',').map((s) => s.trim()).filter(Boolean),
  };
}
/** Substitutes ${cfg:key} / ${env:NAME} placeholders the module's own config defines (or their defaults); others stay. */
function resolveCfg(s: string, flat: Record<string, any>): string {
  return s.replace(/\$\{(?:cfg|env):([^}:]+)(?::([^}]*))?\}/g, (all: string, k: string, def?: string) => (flat[k] != null && typeof flat[k] !== 'object' && !String(flat[k]).includes('${') ? String(flat[k]) : def != null && def !== '' ? def : all));
}
function annotationOfNode(n: Node): Ann | null {
  const name = baseName(n.childForFieldName('name')?.text ?? '');
  const args = new Map<string, Node>();
  for (const c of n.childForFieldName('arguments')?.namedChildren ?? []) {
    if (c.type === 'element_value_pair') {
      const k = c.childForFieldName('key')?.text;
      const v = c.childForFieldName('value');
      if (k && v) args.set(k, v);
    } else args.set('value', c);
  }
  return name ? { name, args, node: n } : null;
}

function loadSpringConfig(mod: string): SpringConfig {
  const dir = path.join(mod, 'src', 'main', 'resources');
  const flat: Record<string, any> = {};
  const files: string[] = [];
  const texts: string[] = [];
  for (const f of ['application.properties', 'bootstrap.yml', 'bootstrap.yaml', 'application.yml', 'application.yaml']) {
    const p = path.join(dir, f);
    if (!exists(p)) continue;
    const text = read(p);
    files.push(p);
    texts.push(text);
    if (f.endsWith('.properties')) Object.assign(flat, parseProperties(text));
    else {
      try {
        for (const doc of YAML.parseAllDocuments(text)) Object.assign(flat, flatten(doc.toJSON()));
      } catch {
        /* ignore malformed yaml */
      }
    }
  }
  return {
    flat,
    files,
    lineOf: (k: string) => {
      const last = k.split('.').pop()!;
      for (const t of texts) {
        const i = t.indexOf(last);
        if (i >= 0) return t.slice(0, i).split('\n').length;
      }
      return 1;
    },
  };
}

function buildDatastores(ctx: Ctx, svc: string, cfg: SpringConfig, modClasses: JClass[], _all: JClass[], _mod: string): Map<string, any> {
  const stores = new Map<string, any>();
  const f = cfg.flat;
  const cite = (k: string) => (cfg.files[0] ? [ctx.citeLine(cfg.files[0], cfg.lineOf(k), `${k}: ${/password/i.test(k) ? '<redacted>' : f[k]}`)] : []);
  const cred = (pwKey: string) => {
    const raw = f[pwKey];
    if (raw == null) return { credential_source: 'Unknown', has_literal_default_password: null };
    const s = String(raw);
    const lit = literalOrDefault(s);
    return { credential_source: s.includes('${') ? 'env' : 'static_config', has_literal_default_password: lit.literal && !!lit.value };
  };
  const url = f['spring.datasource.url'] ?? f['spring.datasource.jdbc-url'] ?? f['spring.r2dbc.url'];
  if (url) {
    const u = String(url);
    const engine = JDBC_ENGINES[/(?:jdbc|r2dbc):(\w+):/.exec(u)?.[1] ?? ''] ?? 'SQL';
    const host = /\/\/([^/?;]+)/.exec(u)?.[1] ?? null;
    const db = /\/\/[^/]+\/([^?;]+)/.exec(u)?.[1] ?? null;
    const tls = /useSSL=false|sslmode=disable|ssl=false|encrypt=false/i.test(u) ? false : /useSSL=true|sslmode=(require|verify)|ssl=true|encrypt=true/i.test(u) ? true : null;
    const key = `${svc}|${engine}|${db ? springPlaceholders(db).replace(/\$\{env:[^}:]+:([^}]*)\}/g, '$1') : 'default'}`;
    stores.set(key, {
      key, service: svc, engine, instance_name: db ? springPlaceholders(db) : null,
      connection: { host: host ? { kind: host.includes('${') ? 'env' : 'literal', value: springPlaceholders(host) } : undefined, tls, auth_method: 'Password', ...cred('spring.datasource.password'), citations: cite('spring.datasource.url').concat(cite('spring.datasource.password')) },
      containers: [], access: [], citations: cite('spring.datasource.url'),
    });
  }
  const mongoUri = f['spring.data.mongodb.uri'];
  const mongoHost = f['spring.data.mongodb.host'];
  if (mongoUri || mongoHost) {
    const u = String(mongoUri ?? '');
    const db = f['spring.data.mongodb.database'] ?? /\/\/[^/]+\/([^?]+)/.exec(u)?.[1] ?? 'default';
    const key = `${svc}|MongoDB|${literalOrDefault(String(db)).value ?? 'default'}`;
    const pw = /:\/\/[^:]+:([^@]+)@/.exec(u)?.[1];
    stores.set(key, {
      key, service: svc, engine: 'MongoDB', instance_name: String(db),
      connection: {
        host: { kind: 'config', value: springPlaceholders(String(mongoHost ?? u.replace(/\/\/[^@]*@/, '//'))) },
        tls: /ssl=true|tls=true/i.test(u) || f['spring.data.mongodb.ssl.enabled'] === true ? true : null,
        auth_method: pw || f['spring.data.mongodb.password'] ? 'Password' : 'None',
        ...(pw ? { credential_source: pw.includes('${') ? 'env' : 'static_config', has_literal_default_password: !pw.includes('${') || !!literalOrDefault(pw).literal } : f['spring.data.mongodb.password'] ? cred('spring.data.mongodb.password') : { credential_source: 'none', has_literal_default_password: false }),
        citations: cite(mongoUri ? 'spring.data.mongodb.uri' : 'spring.data.mongodb.host'),
      },
      containers: [], access: [], citations: cite(mongoUri ? 'spring.data.mongodb.uri' : 'spring.data.mongodb.host'),
    });
  }
  const redisHost = f['spring.redis.host'] ?? f['spring.data.redis.host'] ?? f['spring.redis.url'];
  if (redisHost) {
    const key = `${svc}|Redis|default`;
    const pwk = f['spring.redis.password'] != null ? 'spring.redis.password' : 'spring.data.redis.password';
    stores.set(key, {
      key, service: svc, engine: 'Redis', instance_name: null,
      connection: { host: { kind: 'config', value: springPlaceholders(String(redisHost)) }, tls: f['spring.redis.ssl'] === true || f['spring.data.redis.ssl.enabled'] === true ? true : null, auth_method: f[pwk] != null ? 'Password' : 'None', ...(f[pwk] != null ? cred(pwk) : { credential_source: 'none' }), citations: cite('spring.redis.host') },
      containers: [], access: [], citations: cite('spring.redis.host'),
    });
  }
  const cass = f['spring.data.cassandra.contact-points'] ?? f['spring.cassandra.contact-points'] ?? f['spring.data.cassandra.keyspace-name'];
  if (cass) {
    const ks = f['spring.data.cassandra.keyspace-name'] ?? f['spring.cassandra.keyspace-name'] ?? 'default';
    const key = `${svc}|Cassandra|${ks}`;
    stores.set(key, { key, service: svc, engine: 'Cassandra', instance_name: String(ks), connection: { credential_source: f['spring.data.cassandra.password'] != null ? 'static_config' : 'Unknown' }, containers: [], access: [], citations: [] });
  }
  // Declared entities of this module even if no endpoint touches them.
  void modClasses;
  return stores;
}

interface Security {
  filters: string[];
  filterClasses: JClass[];
  notes: string | null;
  resolve: (method: string, path: string, m: JMethod, cls: JClass) => { authn: any; authz: any };
}

function parseSecurity(modClasses: JClass[], ctx: Ctx, findClass: (n: string | null, mod: string) => JClass | null, mod: string, pom: string): Security {
  type Rule = { method: string | null; patterns: string[]; access: string; roles: string[]; cite: Citation };
  const rules: Rule[] = [];
  const filters: string[] = [];
  const filterClasses: JClass[] = [];
  let oauth2 = false;
  let basic = false;
  let formLogin = false;
  let configFound = false;
  let configCite: Citation | null = null;
  for (const c of modClasses) {
    for (const m of c.methods) {
      const isCfg = (m.name === 'configure' && m.params.some((p) => /HttpSecurity/.test(p.type))) || /SecurityFilterChain|SecurityWebFilterChain/.test(m.returnType);
      if (!isCfg || !m.body) continue;
      configFound = true;
      configCite = ctx.cite(c.file, m.node.childForFieldName('name') ?? m.node, false);
      const invs = descendants(m.body, 'method_invocation').sort((a, b) => a.childForFieldName('name')!.startIndex - b.childForFieldName('name')!.startIndex);
      let pending: { method: string | null; patterns: string[]; node: Node } | null = null;
      const ev = (n: Node): string => {
        if (n.type === 'string_literal') return strLit(n);
        if (n.type === 'identifier') {
          const f = c.fields.get(n.text);
          return f?.value?.type === 'string_literal' ? strLit(f.value) : n.text;
        }
        if (n.type === 'binary_expression') return ev(n.childForFieldName('left')!) + ev(n.childForFieldName('right')!);
        if (n.type === 'field_access') {
          const k = findClass(n.childForFieldName('object')!.text, mod);
          const f = k?.fields.get(n.childForFieldName('field')!.text);
          return f?.value?.type === 'string_literal' ? strLit(f.value) : n.text;
        }
        return n.text;
      };
      for (const inv of invs) {
        const name = inv.childForFieldName('name')!.text;
        const args = inv.childForFieldName('arguments')?.namedChildren ?? [];
        if (['antMatchers', 'mvcMatchers', 'requestMatchers', 'regexMatchers', 'pathMatchers'].includes(name)) {
          let method: string | null = null;
          const patterns: string[] = [];
          for (const a of args) {
            const hm = /HttpMethod\.(\w+)/.exec(a.text);
            if (hm) method = hm[1];
            else if (a.type === 'array_creation_expression') a.descendantsOfType('string_literal').forEach((s) => patterns.push(strLit(s)));
            else patterns.push(ev(a));
          }
          pending = { method, patterns: patterns.length ? patterns : ['/**'], node: inv };
        } else if (name === 'anyRequest' || name === 'anyExchange') pending = { method: null, patterns: ['/**'], node: inv };
        else if (['permitAll', 'authenticated', 'hasRole', 'hasAnyRole', 'hasAuthority', 'hasAnyAuthority', 'denyAll', 'access', 'fullyAuthenticated', 'hasIpAddress'].includes(name) && pending) {
          const roles = args.flatMap((a) => (a.type === 'string_literal' ? [strLit(a)] : a.type === 'identifier' ? [ev(a)] : [a.text])).map((r) => r.replace(/^'|'$/g, ''));
          rules.push({ method: pending.method, patterns: pending.patterns, access: name, roles, cite: ctx.cite(c.file, { startPosition: pending.node.childForFieldName('name')!.startPosition, endPosition: inv.endPosition, text: `${pending.node.childForFieldName('name')!.text}(${pending.node.childForFieldName('arguments')?.text.slice(1, -1) ?? ''}).${name}(${roles.join(', ')})` } as any) });
          pending = null;
        } else if (name === 'addFilterBefore' || name === 'addFilterAfter' || name === 'addFilterAt' || name === 'addFilter') {
          const t = args[0]?.type === 'object_creation_expression' ? args[0].childForFieldName('type')!.text : args[0]?.text ?? '';
          filters.push(baseName(t));
          const fc = findClass(baseName(t), mod);
          if (fc) filterClasses.push(fc);
        } else if (name === 'oauth2ResourceServer' || name === 'jwt') oauth2 = true;
        else if (name === 'httpBasic') {
          const next = inv.parent?.type === 'method_invocation' ? inv.parent.childForFieldName('name')?.text : null;
          if (next !== 'disable' && !/disable/.test(args.map((a) => a.text).join(''))) basic = true;
        }
        else if (name === 'formLogin') formLogin = true;
      }
    }
  }
  const securityOnClasspath = /spring-boot-starter-security|spring-security/.test(pom);
  const mech = oauth2 ? 'OAuth2_Bearer_JWT' : filters.some((f) => /jwt|token|bearer/i.test(f)) ? 'JWT_Custom' : basic ? 'HTTP_Basic' : formLogin ? 'Session_Cookie' : filters.length ? 'Custom_Filter' : 'Unknown';
  const antMatch = (pattern: string, p: string) => {
    const re = '^' + pattern.replace(/[.+?^$()|[\]\\]/g, '\\$&').replace(/\*\*/g, '\u0000').replace(/\*/g, '[^/]*').replace(/\{[^}]+\}/g, '[^/]+').replace(/\u0000/g, '.*') + '$';
    return new RegExp(re).test(p) || (pattern.endsWith('/**') && p === pattern.slice(0, -3));
  };
  return {
    filters,
    filterClasses,
    notes: configFound ? `${rules.length} HttpSecurity rule(s); filters: ${filters.join(', ') || 'none'}` : securityOnClasspath ? 'Spring Security on classpath without explicit configuration' : 'No Spring Security configuration found',
    resolve(method, p, m, cls) {
      const pre = [...m.annotations, ...cls.annotations].find((a) => ['PreAuthorize', 'Secured', 'RolesAllowed'].includes(a.name));
      const methodAuthz = pre ? { model: 'RBAC', rules: [pre.node.text], enforcement_point: `@${pre.name} on ${cls.name}.${m.name}`, ownership_check: /#|principal|authentication\.name/.test(pre.node.text) ? true : 'Unknown', source: 'parser', citations: [ctx.cite(cls.file, pre.node)] } : null;
      if (!configFound) {
        if (securityOnClasspath)
          return { authn: { mechanism: 'HTTP_Basic', notes: 'Spring Boot default security (no explicit configuration)', source: 'parser' }, authz: methodAuthz ?? { model: 'Authenticated_Only', ownership_check: 'Unknown', source: 'parser' } };
        return { authn: { mechanism: 'None', notes: 'No Spring Security configuration or dependency in module', source: 'parser' }, authz: methodAuthz ?? { model: 'None', ownership_check: 'Unknown', source: 'parser' } };
      }
      const rule = rules.find((r) => (!r.method || r.method === method || method === 'ANY') && r.patterns.some((pt) => antMatch(pt, p)));
      if (!rule) {
        return { authn: { mechanism: 'None', notes: 'No HttpSecurity rule matches this path (Spring permits unmatched requests)', source: 'parser', citations: configCite ? [configCite] : [] }, authz: methodAuthz ?? { model: 'None', ownership_check: 'Unknown', source: 'parser' } };
      }
      const ruleText = `${rule.method ? rule.method + ' ' : ''}${rule.patterns.join(', ')} -> ${rule.access}(${rule.roles.join(', ')})`;
      if (rule.access === 'permitAll')
        return { authn: { mechanism: 'None', notes: `permitAll(): ${ruleText}`, source: 'parser', citations: [rule.cite] }, authz: methodAuthz ?? { model: 'None', rules: [ruleText], ownership_check: 'Unknown', source: 'parser', citations: [rule.cite] } };
      if (rule.access === 'denyAll') return { authn: { mechanism: mech, source: 'parser', citations: [rule.cite] }, authz: { model: 'Deny_All', rules: [ruleText], source: 'parser', citations: [rule.cite] } };
      const authn = { mechanism: mech, issuer_or_verifier: filters.join(', ') || null, notes: ruleText, source: 'parser', citations: [rule.cite] };
      if (/hasRole|hasAnyRole|hasAuthority|hasAnyAuthority|access/.test(rule.access))
        return { authn, authz: methodAuthz ?? { model: 'RBAC', rules: [ruleText], enforcement_point: 'HttpSecurity', ownership_check: 'Unknown', source: 'parser', citations: [rule.cite] } };
      return { authn, authz: methodAuthz ?? { model: 'Authenticated_Only', rules: [ruleText], enforcement_point: 'HttpSecurity', ownership_check: 'Unknown', source: 'parser', citations: [rule.cite] } };
    },
  };
}
