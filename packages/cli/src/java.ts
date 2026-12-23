/**
 * Java language pack: Spring, JAX-RS / Jersey and servlets.
 *
 * Deterministic extraction with tree-sitter:
 *  - services: build modules with a @SpringBootApplication class, war modules, modules with a web.xml or web resource
 *    classes, and declared folders (other modules are libraries; see planServices)
 *  - endpoints: @RestController/@Controller mappings, @RabbitListener/@KafkaListener/@JmsListener/@SqsListener consumers,
 *    Spring Cloud Stream functions and @StreamListener, Redis pub/sub listeners (Spring Data Redis, Jedis, Redisson),
 *    and scheduled jobs (@Scheduled, Quartz jobs, stream Suppliers); JAX-RS resources and sub-resources, servlets
 *    (@WebServlet, web.xml), WebSocket endpoints (@ServerEndpoint, @MessageMapping)
 *  - call chains: handler -> service -> ... (field types, interface implementations), collecting
 *    RestTemplate/WebClient/Feign/JAX-RS client calls, Rabbit/Kafka/JMS/SQS/SNS/StreamBridge/Redis publishes, Spring Data
 *    repository, JPA / Hibernate and JDBC operations in order
 *  - security: HttpSecurity antMatchers/requestMatchers rules, auth filters, @PreAuthorize/@Secured/@RolesAllowed;
 *    ContainerRequestFilters (global, name-bound), servlet filter chains and web.xml security constraints
 *  - validation: @Valid/@Validated + constraint annotations
 *  - data: datasource/mongo/redis/cassandra config, entities, columns
 */
import path from 'node:path';
import YAML from 'yaml';
import { Ctx, underCall, conditionField, parserFor, read, walkFiles, exists, unwrapType, genericArgs, flatten, parseProperties, springPlaceholders, literalOrDefault, joinPath, normPath, type Node, type Citation } from './common.ts';
import type { Fact } from './infra.ts';
import { grpcClients, servedBy, isService, rpcName, rpcFields, DENIES, UNREAD, type GrpcClients } from './grpc.ts';
import { namedGuard, socketAuth, NO_VERDICT, type Proof } from './python.ts';
import type { Reach } from '@strataview/schema';

interface Ann { name: string; args: Map<string, Node>; node: Node }
interface JParam { name: string; type: string; annotations: Ann[] }
interface JField { name: string; type: string; annotations: Ann[]; value: Node | null; isStatic: boolean; node: Node }
interface JMethod { name: string; cls: JClass; node: Node; annotations: Ann[]; params: JParam[]; returnType: string; body: Node | null;
  /** The concrete class a method inherited from a base class runs as, so its unqualified calls reach overrides. */
  self?: JClass;
}
interface JClass {
  name: string; file: string; module: string; kind: 'class' | 'interface' | 'enum';
  annotations: Ann[]; superclass: string | null; interfaces: string[];
  fields: Map<string, JField>; methods: JMethod[]; imports: string;
  /** Fully qualified name, nested classes as Outer$Inner (the form web.xml uses). */
  fqcn: string; isAbstract: boolean; typeParams: string[]; node: Node;
}
/** What a request schema, validation and auth resolution of an entry point that is not a Spring mapping looks like. */
interface EntrySpec { request: any[]; hasBody: boolean; validated: string[]; auth: { authn: any; authz: any }; citations?: Citation[]; unvalidated?: string }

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

const JAX_VERBS = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'];
const JAX_RS = /\b(javax|jakarta)\.ws\.rs\b/;
const JAX_CLIENT = /\bws\.rs\.client\b|com\.sun\.jersey\.api\.client|glassfish\.jersey\.client/;
const JAX_PARAMS: Record<string, string> = { PathParam: 'path', QueryParam: 'query', HeaderParam: 'header', FormParam: 'body', FormDataParam: 'body', CookieParam: 'cookie', MatrixParam: 'path' };
/** The filter that hands requests to Struts 2 actions (RESTEasy has a FilterDispatcher too). */
const STRUTS_FILTER = /(^|\.)(StrutsPrepareAndExecuteFilter|StrutsPrepareFilter|StrutsExecuteFilter)$|struts2?\.dispatcher\.FilterDispatcher$/;
/** Servlets (or filters) of JAX-RS runtimes: their mapping is a path prefix, not an endpoint. */
const JAX_CONTAINER = /(^|\.)(ServletContainer|SpringServlet|HttpServletDispatcher|HttpServlet30Dispatcher|FilterDispatcher|CXFServlet|CXFNonSpringJaxrsServlet|RestServlet)$/;
/** Container and view servlets whose mapping says nothing about the application's own entry points. */
const INFRA_SERVLET = /(^|\.)(DispatcherServlet|DefaultServlet|JspServlet|FacesServlet|WebdavServlet)$/;
const SQL_RE = /^\s*\(?\s*(select|insert|update|delete|merge|with|\{?\s*\??\s*=?\s*call)\b/i;
const HTTP_VERB = /^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE)$/i;
const MEDIA: Record<string, string> = { APPLICATION_JSON: 'application/json', APPLICATION_XML: 'application/xml', TEXT_XML: 'text/xml', TEXT_PLAIN: 'text/plain', TEXT_HTML: 'text/html', APPLICATION_FORM_URLENCODED: 'application/x-www-form-urlencoded', MULTIPART_FORM_DATA: 'multipart/form-data', APPLICATION_OCTET_STREAM: 'application/octet-stream', SERVER_SENT_EVENTS: 'text/event-stream', APPLICATION_JSON_VALUE: 'application/json', APPLICATION_XML_VALUE: 'application/xml', TEXT_XML_VALUE: 'text/xml', TEXT_PLAIN_VALUE: 'text/plain', TEXT_HTML_VALUE: 'text/html', APPLICATION_FORM_URLENCODED_VALUE: 'application/x-www-form-urlencoded', MULTIPART_FORM_DATA_VALUE: 'multipart/form-data', APPLICATION_OCTET_STREAM_VALUE: 'application/octet-stream', TEXT_EVENT_STREAM_VALUE: 'text/event-stream', APPLICATION_PDF_VALUE: 'application/pdf' };
const tableOf = (sql: string) => /\b(?:from|into|update)\s+([\w.$]+)/i.exec(sql)?.[1] ?? '*';
const GENERIC_DIR = /^(web|webapp|war|app|application|api|rest|server|service|services|backend|ui|main|core|src|project|code|impl|module|trunk|java)$/i;

const JDBC_ENGINES: Record<string, string> = { mysql: 'MySQL', postgresql: 'PostgreSQL', mariadb: 'MariaDB', oracle: 'Oracle', sqlserver: 'SQLServer', h2: 'H2', db2: 'DB2' };

const strLit = (n: Node) => {
  const t = n.text;
  if (t.startsWith('"""')) return t.slice(3, -3);
  return t.slice(1, -1).replace(/\\"/g, '"');
};
/** Text used as a pattern: the regular expression \d is written "\\d" in Java. */
const patternLit = (n: Node) => strLit(n).replace(/\\\\/g, '\\');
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

/** Method bodies are searched for the same node types over and over (types of locals, calls); results are kept per body. */
const bodyNodes = new WeakMap<object, Map<string, readonly Node[]>>();
function descendants(n: Node, type: string | string[]): readonly Node[] {
  const types = Array.isArray(type) ? type : [type];
  const rec = (x: Node, out: Node[]) => {
    for (const c of x.namedChildren) {
      if (types.includes(c.type)) out.push(c);
      rec(c, out);
    }
    return out;
  };
  if (n.type !== 'block' && n.type !== 'constructor_body') return rec(n, []);
  const kept = bodyNodes.get(n) ?? bodyNodes.set(n, new Map()).get(n)!;
  const key = types.join();
  return kept.get(key) ?? kept.set(key, rec(n, [])).get(key)!;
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
  /** Library modules exactly one service packages: their code (crypto uses, for example) is that service's. */
  library_dirs: { name: string; dir: string }[];
}

export async function scanJava(ctx: Ctx): Promise<JavaScanResult | null> {
  const javaFiles = walkFiles(ctx.root, (f) => f.endsWith('.java') && !/[\\/]src[\\/]test[\\/]/.test(f));
  if (!javaFiles.length) return null;
  const parser = await parserFor('java');

  const root = path.resolve(ctx.root);

  // Build modules (directories with a build file and Java sources).
  const descriptors = walkFiles(ctx.root, (f) => /[\\/](pom\.xml|build\.gradle(\.kts)?|(jboss-|glassfish-)?web\.xml|web-fragment\.xml|weblogic\.xml)$/.test(f) && !/[\\/]src[\\/]test[\\/]/.test(f));
  const under = (f: string, d: string) => f === d || f.startsWith(d + path.sep);
  const buildDirs = new Set(descriptors.filter((f) => /(pom\.xml|build\.gradle(\.kts)?)$/.test(f)).map((f) => path.dirname(f)));
  // An Ant or IDE web project has no build file we read: its web.xml says where the project is.
  const sourceDirs = new Set(javaFiles.flatMap((f) => { const parts = path.relative(root, f).split(path.sep); return parts.flatMap((x, k) => (k < parts.length - 1 && /^(src|sources?|java ?sources?|java|classes)$/i.test(x) ? [path.join(root, ...parts.slice(0, k))] : [])); }));
  const webDirs = descriptors.filter((f) => /[\\/]WEB-INF[\\/]web\.xml$/.test(f)).map((f) => {
    const web = path.dirname(path.dirname(f)), cut = web.replace(/[\\/](src[\\/]main[\\/]webapp[\w.-]*|WebContent|WebRoot|webapp|web|war)$/i, '');
    if (cut !== web) return cut;
    // A web root under another name (JDeveloper's public_html): the project is the folder with the sources next to it.
    for (let d = web, i = 0; i < 4 && under(d, root); d = path.dirname(d), i++) if (sourceDirs.has(d)) return d;
    return web;
  })
    .filter((d) => under(d, root) && ![...buildDirs].some((b) => under(d, b)));
  const declared = ctx.declared.filter((d) => !d.language || /^(java|jvm)$/i.test(d.language)).map((d) => ({ ...d, dir: path.resolve(d.dir) }));
  const moduleDirs = [...new Set([...buildDirs, ...webDirs, ...declared.map((d) => d.dir)])].sort((a, b) => b.length - a.length);
  const moduleOf = (f: string) => moduleDirs.find((d) => f.startsWith(d + path.sep)) ?? root;

  // Parse and index classes.
  const classes: JClass[] = [];
  /** Annotation types of this repo that are @NameBinding, and those that stand for an HTTP method (@HttpMethod). */
  const nameBindings = new Set<string>(), annotationTypes = new Set<string>();
  const jaxVerbs = new Map<string, string>(JAX_VERBS.map((v) => [v, v]));
  const byName = new Map<string, JClass[]>();
  for (const file of javaFiles) {
    const text = read(file);
    const tree = parser.parse(text);
    const lastImport = tree.rootNode.namedChildren.filter((c) => c.type === 'import_declaration').at(-1);
    const imports = text.slice(0, Math.max(4000, lastImport?.endIndex ?? 0));
    const pkg = tree.rootNode.namedChildren.find((c) => c.type === 'package_declaration')?.text.replace(/^[\s\S]*?package\s+|\s*;[\s\S]*$/g, '') ?? '';
    const visit = (n: Node, outer: string) => {
      for (const c of n.namedChildren) {
        if (c.type === 'annotation_type_declaration') {
          const anns = annotationsOf(c), name = c.childForFieldName('name')?.text ?? '';
          if (hasAnn(anns, 'NameBinding')) nameBindings.add(name);
          annotationTypes.add(name);
          const verb = hasAnn(anns, 'HttpMethod')?.args.get('value');
          if (verb) jaxVerbs.set(name, verb.type === 'string_literal' ? strLit(verb) : verb.text.split('.').pop()!);
        } else if (c.type === 'class_declaration' || c.type === 'interface_declaration' || c.type === 'enum_declaration' || c.type === 'record_declaration') {
          const cls = toClass(c, file, moduleOf(file), imports, outer);
          classes.push(cls);
          byName.set(cls.name, [...(byName.get(cls.name) ?? []), cls]);
          const body = c.childForFieldName('body');
          if (body) visit(body, `${cls.fqcn}$`);
        }
      }
    };
    visit(tree.rootNode, pkg ? `${pkg}.` : '');
  }
  const implsOf = new Map<string, JClass[]>();
  for (const c of classes) for (const i of [...c.interfaces, c.superclass ?? ''].filter(Boolean)) implsOf.set(baseName(i), [...(implsOf.get(baseName(i)) ?? []), c]);

  const findClass = (name: string | null, module: string): JClass | null => {
    if (!name) return null;
    const cands = byName.get(baseName(name));
    if (!cands?.length) return null;
    // Same name in several modules: this module's, then one it depends on.
    return cands.find((c) => c.module === module) ?? (cands.length > 1 ? cands.find((c) => closureOf(module).has(c.module)) : undefined) ?? cands[0];
  };

  /** A class as named in the source of another: qualified, imported or in the same package before any of that name. */
  function classIn(name: string | null, from: JClass): JClass | null {
    const cands = name ? byName.get(baseName(name)) ?? [] : [];
    if (cands.length < 2) return cands[0] ?? null;
    const t = name!.replace(/<[\s\S]*$/, '').trim(), dotted = (x: JClass) => x.fqcn.replace(/\$/g, '.');
    const full = t.includes('.') ? t : new RegExp(`import\\s+([\\w.]+\\.${t})\\s*;`).exec(from.imports)?.[1];
    const hits = cands.filter((x) => (full ? dotted(x) === full || dotted(x).endsWith(`.${full}`) : pkgOf(x) === pkgOf(from)));
    return hits.find((x) => x.module === from.module) ?? hits.find((x) => closureOf(from.module).has(x.module)) ?? hits[0] ?? findClass(name, from.module);
  }

  const builds = new Map(moduleDirs.map((d) => [d, readBuild(d)]));
  const closures = new Map<string, Set<string>>();
  const filterFacts = new Map<JClass, FilterFacts>();
  const verdicts = new Map<string, Verdict>(), unnamedClasses = new Map<string, JClass>();
  const xmlDocs = new Map<string, Xml>();
  const xmlDoc = (f: string) => xmlDocs.get(f) ?? xmlDocs.set(f, parseXml(read(f))).get(f)!;
  interface Maker { base: string; names: string[]; primary: boolean }
  const proxyBases = new Map<string, Maker[]>(), mpConfigs = new Map<string, Record<string, any>>();
  /** Choices between several values a variable may have, while a call is read once for each. seen: key -> how many there are. */
  let forks: { at: Map<string, number>; seen: Map<string, number> } | null = null;
  let xmlFound: string[] | null = null, dockers: string[] | null = null;
  /** Every XML file but test resources: Spring contexts, Struts and server configuration are looked up in it by the name something else gives them. */
  const allXml = () => (xmlFound ??= walkFiles(ctx.root, (f) => /\.xml$/i.test(f) && !/[\\/]src[\\/]test[\\/]/.test(f)));
  const units = planServices();
  const result: JavaScanResult = { services: [], endpoints: [], outbound_calls: [], datastores: [], routing_facts: [], stats: { java_files: javaFiles.length, classes: classes.length }, reach: { methods: [], beans: [], type_uses: {} }, library_dirs: [] };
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

  for (const unit of units) {
    const { mod, boot } = unit;
    const config = loadSpringConfig(mod);
    const appName = literalOrDefault(config.flat['spring.application.name']).value;
    const svc = unit.name ?? (appName && !appName.includes('${') ? appName : path.basename(mod));
    const contextPath = literalOrDefault(config.flat['server.servlet.context-path'] ?? config.flat['server.context-path']).value ?? '';
    const modClasses = classes.filter((c) => c.module === mod);
    // Classes entry points are looked up in: a war serves what its library jars contain; component scanning in a
    // Spring Boot app only reaches libraries under its base packages.
    const libClasses = classes.filter((c) => unit.libs.has(c.module));
    const entryClasses = [...modClasses, ...(boot ? libClasses.filter((c) => unit.basePackages.some((b) => c.fqcn.startsWith(`${b}.`))) : libClasses)];
    const pom = exists(path.join(mod, 'pom.xml')) ? read(path.join(mod, 'pom.xml')) : exists(path.join(mod, 'build.gradle')) ? read(path.join(mod, 'build.gradle')) : '';
    const javaSecurity = parseSecurity(boot ? modClasses : entryClasses, ctx, findClass, mod, pom, boot);
    const web = webLayer(unit, boot ? modClasses : entryClasses, libClasses, javaSecurity, config.flat, pom), security = web.security;
    const service: any = {
      name: svc,
      repo: ctx.repo,
      repo_path: ctx.rel(mod) || '.',
      language: 'Java',
      framework: /spring-cloud-starter-gateway|spring-cloud-gateway/.test(pom) || config.flat['spring.cloud.gateway.routes.0.id'] || Object.keys(config.flat).some((k) => k.startsWith('spring.cloud.gateway.routes')) ? 'Spring Cloud Gateway' : boot ? 'Spring Boot' : web.framework,
      detected_by: unit.detectedBy,
      ...(unit.tier ? { tier: unit.tier } : {}),
      aliases: [svc, path.basename(mod)].filter((v, i, a) => a.indexOf(v) === i),
      runtime: { platform: exists(path.join(mod, 'Dockerfile')) ? 'Docker' : null, port: Number(literalOrDefault(config.flat['server.port']).value) || null },
      security_summary: { authn_filters: [...new Set([...security.filters, ...web.authFilters])], notes: [boot || security.configured || !web.notes ? security.notes : null, web.notes].filter(Boolean).join('; ') || null },
      secret_management: [] as any[],
      citations: config.files.length ? [ctx.citeLine(config.files[0], 1, null as any)] : unit.citation ? [unit.citation] : [],
    };
    for (const l of unit.libs) if (!units.some((u) => u !== unit && u.libs.has(l))) result.library_dirs.push({ name: svc, dir: l });
    if (service.framework === 'Spring Cloud Gateway') service.consumer_type = 'Gateway';
    result.services.push(service);

    // Config facts (for ${cfg:...} resolution) and gateway routes.
    for (const [k, v] of Object.entries(config.flat)) {
      if (v == null || typeof v === 'object') continue;
      const secret = SECRET_NAME.test(k);
      result.routing_facts.push({ key: `config|${svc}|${k}`, kind: 'config', scope: svc, name: k, value: secret ? '<redacted>' : springPlaceholders(String(v)), citations: config.cite(ctx, k, `${k}=${secret ? '<redacted>' : v}`) });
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
    const filterModules = new Set([...security.filterClasses, ...web.filterClasses].map((c) => c.module));
    for (const c of classes.filter((c) => c.module === mod || filterModules.has(c.module))) {
      for (const f of c.fields.values()) {
        if (!SECRET_NAME.test(f.name) || !f.value) continue;
        // a literal, or a literal wrapped in encoding calls (e.g. Base64...encodeToString("secret".getBytes())); not env/config lookups
        const lit = f.value.type === 'string_literal' ? f.value : /getenv|getProperty|System\.|@Value/.test(f.value.text) ? null : f.value.descendantsOfType('string_literal')[0];
        if (!lit || strLit(lit).length < 3) continue;
        service.secret_management.push({ secret_type: /sign|jwt/i.test(f.name + c.name) ? 'Signing_Key' : 'Hardcoded_Secret', provider: 'source_code', name: `${c.name}.${f.name}`, has_literal_default: true, citations: [ctx.cite(c.file, f.node, false)] });
      }
    }

    for (const s of web.secrets) service.secret_management.push({ secret_type: 'Hardcoded_Secret', provider: 'source_code', name: s.name, has_literal_default: true, citations: [s.cite] });

    // Datastores from config + entities.
    const stores = buildDatastores(ctx, svc, config, modClasses, classes, mod);
    const repoEntity = (cls: JClass): JClass | null => {
      const ext = cls.interfaces.find((i) => REPO_RE.test(i));
      if (!ext) return null;
      return findClass(genericArgs(ext)[0] ?? null, mod);
    };

    // Endpoint extraction.
    const controllers = entryClasses.filter((c) => hasAnn(c.annotations, 'RestController', 'Controller'));
    let expected = 0;
    const seenKeys = new Set<string>();
    const stream = streamConfig(config, pom);
    let rpcs: GrpcClients | null = null;
    const grpcOut = (): GrpcClients => {
      if (rpcs) return rpcs;
      const near = closureOf(mod), by = new Map<string, JClass[]>();
      for (const c of classes) if (c.module === mod || near.has(c.module)) (by.get(c.file) ?? by.set(c.file, []).get(c.file)!).push(c);
      const within = (n: Node, o: Node) => n.startIndex >= o.startIndex && n.endIndex <= o.endIndex;
      return (rpcs = grpcClients({
        ctx, lang: 'java', files: [...by].map(([file, l]) => ({ file, root: l[0].node.tree.rootNode as Node })),
        str: (n, f) => {
          const cls = by.get(f)!.filter((c) => within(n, c.node)).sort((a, b) => b.node.startIndex - a.node.startIndex)[0] ?? by.get(f)![0];
          return evalStr(n, { cls, method: cls.methods.find((m) => within(n, m.node)) });
        },
        cfg: (k) => (config.flat[k] == null ? null : springPlaceholders(String(config.flat[k]))),
      }));
    };
    const ctxt = { ctx, svc, mod, findClass, implsOf, repoEntity, stores, result, stream, flat: config.flat, grpcOut };
    const cfgText = (v: string) => resolveCfg(springPlaceholders(v), config.flat);
    // @Bean factory methods: a crypto object built here belongs to whoever uses the bean.
    for (const cls of modClasses)
      for (const m of cls.methods)
        if (hasAnn(m.annotations, 'Bean') && m.returnType)
          result.reach.beans.push({ file: ctx.rel(cls.file), start: m.node.startPosition.row + 1, end: m.node.endPosition.row + 1, type: `${svc}|${baseName(m.returnType)}` });
    const mappings: Variant[] = [];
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
              const full = normPath(plainTemplates(joinPath(joinPath(web.contextPath ?? contextPath, joinPath(web.mvcPrefix, pre)), p)));
              const of = (k: string) => [mapping, prefixAnn].map((a) => (a ? annStrings(a, [k], cls) : [])).find((v) => v.length) ?? [];
              const types = (k: string) => of(k).map((v) => MEDIA[v.replace(/[{}]/g, '')] ?? v.replace(/^\{(\w+)\}$/, '$1'));
              mappings.push({
                verb: httpMethod, full, consumes: types('consumes'), produces: types('produces'), other: ['params', 'headers'].flatMap((k) => (of(k).length ? [`${k} ${of(k).join(', ')}`] : [])).join('; '),
                build: (key) => {
                  const ep = buildEndpoint(ctxt, cls, m, key, httpMethod, full, security, mapping);
                  web.coverSpring(ep, httpMethod);
                  return ep;
                },
              });
            }
          }
        }
      }
    }
    for (const { v, key } of variantKeys(mappings, (v) => `${svc}|${v.verb}|${v.full}`).groups) {
      seenKeys.add(key);
      result.endpoints.push({ ...v.build(key), ...media(v) });
    }
    const webCount = web.emit(ctxt, seenKeys, web.contextPath ?? contextPath);
    expected += webCount.expected;
    // Message consumers.
    for (const cls of entryClasses) {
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
    for (const cls of entryClasses)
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
    grpcServices();
    /** gRPC: one endpoint per method of a service class, guarded by the interceptors of the server it is added to. */
    function grpcServices() {
      const served = entryClasses.filter((c) => !c.isAbstract && servesGrpc(c));
      if (!served.length) return;
      const around = [...new Set([...modClasses, ...entryClasses])].filter((c) => !/Grpc\.java$/.test(c.file)), sources = [...new Set(around.map((c) => c.imports))].join('\n');
      const quarkus = /import\s+io\.quarkus\./.test(sources) || /quarkus-grpc/.test(pom);
      type Guard = { cls: JClass | null; label: string; text: string; why?: string };
      const lost = (label: string, why: string): Guard => ({ cls: null, label, text: '', why });
      const guard = (n: Node, m: JMethod): Guard => {
        const cls = web.classOf(n, m), label = n.type === 'object_creation_expression' ? baseName(n.childForFieldName('type')!.text) : n.type === 'class_literal' ? n.text.replace(/\.class$/, '') : short(n.text);
        const type = baseName(typeOf(n, { cls: m.cls, method: m }) ?? '');
        if (cls && methodsOf(cls, 'interceptCall').some((x) => x.body)) return { cls, label: cls.name, text: '' };
        if (cls && methodsOf(cls, 'doFilter').some((x) => x.body) && !/^\w+$/.test(cls.fqcn)) return { cls, label: cls.name, text: '' };
        return n.type === 'object_creation_expression' || n.type === 'class_literal' ? { cls: null, label, text: n.text } : type && !/^(ServerInterceptor|List|Collection|Set|Object)$/.test(type) && !findClass(type, mod) ? { cls: null, label: type, text: type } : lost(label, 'this interceptor could not be followed');
      };
      const judged = (g: Guard, full: string): Proof => {
        const say = (v: Partial<Proof['v']>): Proof => ({ v: { ...NO_VERDICT, ...v }, name: g.label, note: 'gRPC interceptor' });
        if (g.why) return { ...say({ maybe: g.why }), unseen: true };
        if (!g.cls) return say(namedGuard(g.label, g.text));
        const own = methodsOf(g.cls, 'interceptCall').find((x) => x.body), lambda = own ? null : methodsOf(g.cls, 'doFilter').find((x) => x.body)!;
        // A lambda is read as (call, headers, next).
        const m: JMethod = own ?? { ...lambda!, name: 'interceptCall', params: lambda!.params.map((x, i) => ({ ...x, type: ['ServerCall', 'Metadata', 'ServerCallHandler'][i] })) };
        const probe: Probe = { mode: 'grpc', verb: 'POST', paths: [full.slice(1)], params: new Map(), conf: { of: svc, flat: config.flat } }, entry = { ...m, self: g.cls };
        const v = follow(entry, probe), text = reachText(entry).text, unread = DENIES.test(text) ? { maybe: UNREAD } : {};
        // A check in the listener runs after the call is let on, and still before the method does.
        if (v.v === 'open') return say(/\bon(HalfClose|Message|Ready)\b/.test(m.body!.text) && DENIES.test(text) ? unread : { why: `it ${v.why}` });
        if (v.v === 'maybe') return say(v.cred || DENIES.test(text) ? { maybe: v.notes.map((x) => `it ${x}`).join('; ') || UNREAD } : {});
        if (!v.cred) return say(unread);
        // Refusing everybody is no sign-in check.
        if (!follow(entry, { ...probe, signed: true }).passes) return say({ maybe: 'no call was found that it lets through' });
        const jwt = /\bJwts\s*\.\s*parser|parseClaimsJws|parseSignedClaims|\bJWT\s*\.\s*require|JWTVerifier|SignedJWT|JwtConsumer|JwtDecoder|verifyIdToken|\bjwt\w*\s*\.\s*(verify|validate|parse|decode)/i.test(text);
        const p = say({ by: jwt ? 'jwt' : /"Basic\b/i.test(text) ? 'basic' : 'header' });
        return { ...p, ...(v.notes.length ? { note: `gRPC interceptor; ${v.notes.map((x) => `${g.label} ${x}`).join('; ')}` } : {}) };
      };

      // ---- servers started in code: ServerBuilder.forPort(..).addService(new Quotes()).intercept(new Auth())
      interface Added { cls: JClass | null; guards: Guard[]; cert: boolean; m: JMethod; at: Node }
      const argsOf = (n: Node) => n.childForFieldName('arguments')?.namedChildren.filter((x) => !/comment/.test(x.type)) ?? [], nameOf = (n: Node) => n.childForFieldName('name')!.text;
      const added: Added[] = [];
      /** The calls of one fluent chain and what it starts from. */
      const chain = (n: Node): { calls: Node[]; root: Node } => {
        let top = n;
        while (top.parent?.type === 'method_invocation' && top.parent.childForFieldName('object')?.id === top.id) top = top.parent;
        const calls: Node[] = [];
        let k: Node = top;
        for (; k.type === 'method_invocation' && k.childForFieldName('object'); k = k.childForFieldName('object')!) calls.push(k);
        return { calls, root: k };
      };
      for (const c of around) for (const m of c.methods) for (const n of m.body ? descendants(m.body, 'method_invocation') : []) {
        if (!/^(addService|addServices)$/.test(nameOf(n)) || argsOf(n).length !== 1 || !n.childForFieldName('object')) continue;
        const { calls: own, root } = chain(n), guards: Guard[] = [];
        let what = argsOf(n)[0], calls = own;
        for (let i = 0; i < 4; i++) {
          const init = what.type === 'identifier' ? findInit(what, m) : null;
          if (init?.type === 'method_invocation' && /ServerInterceptors$/.test(init.childForFieldName('object')?.text ?? '')) what = init;
          if (what.type !== 'method_invocation' || !/ServerInterceptors$/.test(what.childForFieldName('object')?.text ?? '')) break;
          const [s, ...rest] = argsOf(what);
          guards.push(...rest.map((x) => guard(x, m)));
          what = s;
        }
        if (what.type === 'method_invocation' && nameOf(what) === 'bindService') what = what.childForFieldName('object')!;
        const holder = root.type === 'identifier' && !/^[A-Z]/.test(root.text) ? root.text : (() => { let p = own[0].parent; while (p && p.type === 'parenthesized_expression') p = p.parent; return p?.type === 'variable_declarator' ? p.childForFieldName('name')!.text : null; })();
        let made = /Builder|(^|\.)Grpc$/.test(root.text) && /^[A-Z]|\.[A-Z]/.test(root.text);
        if (holder) {
          const init = descendants(m.body!, 'variable_declarator').find((x) => x.childForFieldName('name')!.text === holder)?.childForFieldName('value') ?? fieldOf(c, holder)?.value ?? null;
          const inits = init?.type === 'method_invocation' ? chain(init) : null;
          made ||= !!inits && /Builder|(^|\.)Grpc$/.test(inits.root.text) && /^[A-Z]|\.[A-Z]/.test(inits.root.text);
          const field = !descendants(m.body!, 'variable_declarator').some((x) => x.childForFieldName('name')!.text === holder);
          const more = (field ? c.methods : [m]).flatMap((x) => (x.body ? descendants(x.body, 'method_invocation').map((k) => ({ k, x })) : [])).filter(({ k }) => k.childForFieldName('object')?.text === holder);
          calls = [...new Map([...own, ...(inits?.calls ?? []), ...more.flatMap(({ k }) => chain(k).calls)].map((k) => [k.id, k])).values()];
          if (new RegExp(`\\b${holder}\\s*::\\s*intercept\\b`).test(m.body!.text)) guards.push(lost('ServerBuilder', 'it is given a list of interceptors that could not be followed'));
        }
        if (!made) guards.push(lost(short(root.text), 'where this server is built could not be followed, and it may have an interceptor'));
        for (const k of calls) if (nameOf(k) === 'intercept') guards.push(...argsOf(k).map((x) => guard(x, m)));
        const cert = /\bClientAuth\.REQUIRE\b/.test(c.node.text) && (calls.some((k) => nameOf(k) === 'sslContext') || calls.some((k) => /^newServerBuilderForPort$/.test(nameOf(k)) && !/Insecure/.test(k.text)));
        const k = web.classOf(what, m);
        added.push({ cls: k && servesGrpc(k) ? k : null, guards, cert, m, at: n });
      }

      // ---- servers a framework starts: every interceptor marked as global runs
      const GLOBAL = ['GrpcGlobalServerInterceptor', 'GlobalServerInterceptor', 'GRpcGlobalInterceptor', 'GlobalInterceptor'], everywhere: Guard[] = [];
      for (const c of around) {
        if (hasAnn(c.annotations, ...GLOBAL) && methodsOf(c, 'interceptCall').length) everywhere.push({ cls: c, label: c.name, text: '' });
        // Micronaut runs every interceptor that is a bean.
        else if (/\bio\.micronaut\b/.test(sources + pom) && hasAnn(c.annotations, 'Singleton') && methodsOf(c, 'interceptCall').length) everywhere.push({ cls: c, label: c.name, text: '' });
        for (const m of c.methods) if (hasAnn(m.annotations, ...GLOBAL) && m.body) { const r = web.returned(m); everywhere.push(r ? guard(r, m) : lost(m.name, 'this interceptor could not be followed')); }
        if (/\b(GlobalServerInterceptorConfigurer|GrpcServerConfigurer|GRpcServerBuilderConfigurer|ServerBuilderCustomizer)\b/.test(`${c.interfaces.join()} ${c.superclass ?? ''} ${c.methods.map((m) => m.returnType).join()}`)) everywhere.push(lost(c.name, 'it changes how the gRPC server is set up, which could not be followed'));
        if (/\b(GrpcSecurityMetadataSource|GrpcAuthenticationReader|GrpcSecurityConfigurerAdapter|GrpcSecurity|AuthenticationProcessInterceptor)\b/.test(c.methods.map((m) => m.returnType + m.params.map((x) => x.type).join()).join() + (c.superclass ?? ''))) everywhere.push(lost(c.name, 'it sets Spring Security rules for gRPC, which are not read'));
      }
      const flat = (k: string) => literalOrDefault(config.flat[k]).value ?? '', cert = /^REQUIRE$/i.test(flat('grpc.server.security.clientAuth') || flat('grpc.server.security.client-auth')) && /^true$/i.test(flat('grpc.server.security.enabled'));

      /** @RolesAllowed, @Authenticated, @PreAuthorize: on the method, or else on the class. */
      const annotated = (m: JMethod, c: JClass): Proof[] => {
        const NAMES = ['RolesAllowed', 'Authenticated', 'PreAuthorize', 'Secured', 'PermitAll', 'DenyAll'], a = hasAnn(m.annotations, ...NAMES) ?? hasAnn(c.annotations, ...NAMES);
        if (!a || a.name === 'PermitAll') return [];
        const text = a.node.text.replace(/\s+/g, ' '), say = (v: Partial<Proof['v']>, roles: string[] = []): Proof => ({ v: { ...NO_VERDICT, ...v }, name: `@${a.name}`, note: `${text} on the ${m.annotations.includes(a) ? 'method' : 'class'}`, roles });
        if (/permitAll|isAnonymous/.test(text)) return [say({ why: 'it lets everybody in' })];
        const roles = a.name === 'Authenticated' ? [] : [...text.matchAll(/["']([\w:.-]+)["']/g)].map((x) => x[1]).filter((x) => x !== '**');
        if (quarkus) return [say({ by: 'user' }, roles)];
        const on = around.flatMap((x) => x.annotations).find((x) => x.name === 'EnableMethodSecurity' || (x.name === 'EnableGlobalMethodSecurity' && /prePostEnabled\s*=\s*true/.test(x.node.text)));
        return [a.name === 'PreAuthorize' && on && !/prePostEnabled\s*=\s*false/.test(on.node.text) ? say({ by: 'user' }, roles) : say({ maybe: 'nothing in this source turns the annotation on' })];
      };

      for (const c of served) {
        const name = servesGrpc(c)!, all = lineage(c).flatMap((k) => k.methods), def = servedBy(ctx, name, all.map((m) => m.name), c.file);
        const mark = hasAnn(c.annotations, 'GrpcService', 'GRpcService', 'SpringGrpcService'), byHand = added.filter((a) => a.cls === c), open = added.filter((a) => !a.cls);
        const contained = mark || (!byHand.length && !open.length && hasAnn(c.annotations, 'Service', 'Component', 'Singleton', 'ApplicationScoped'));
        const listed = [...[mark, hasAnn(c.annotations, 'RegisterInterceptor', 'RegisterInterceptors')].flatMap((a) => (a ? descendants(a.node, 'class_literal') : []))].map((x) => guard(x, { name: '', cls: c, node: c.node, annotations: [], params: [], returnType: '', body: null }));
        if (mark && /\binterceptor(Bean)?Names\s*=/.test(mark.node.text)) listed.push(lost(`@${mark.name}`, 'it names interceptors by bean name, which are not followed'));
        const ways: { guards: Guard[]; cert: boolean; at?: Added }[] = byHand.length ? byHand.map((a) => ({ guards: a.guards, cert: a.cert, at: a })) : contained ? [{ guards: [...everywhere, ...listed], cert }]
          : open.length ? open.map((a) => ({ guards: a.guards.length ? a.guards : [], cert: a.cert, at: a })) : [{ guards: [lost('server', 'the gRPC server this service is added to was not found')], cert: false }];
        for (const m of all) {
          const rpc = def.methods.size ? rpcName(def, m.name) : m.name[0].toUpperCase() + m.name.slice(1);
          const shaped = m.params.some((x) => /\bStreamObserver\b/.test(x.type)) || /^(?:[\w.]+\.)?(Uni|Multi|Mono|Flux|Single|Flowable)\b/.test(m.returnType);
          if (!rpc || !shaped || !m.body) continue;
          const full = `/${def.full}/${rpc}`, key = `${svc}|POST|${full}`;
          if (seenKeys.has(key)) continue;
          expected++;
          seenKeys.add(key);
          const at: JMethod = { ...m, self: c }, node = m.node.childForFieldName('name') ?? m.node, cite = ctx.cite(m.cls.file, node), code = reachText(at).text;
          const inside: Proof[] = DENIES.test(code) ? [{ v: { ...NO_VERDICT, maybe: UNREAD }, name: m.name }] : [];
          // Added to more than one server: the way in that asks least counts.
          const auths = ways.map((w) => {
            const r = socketAuth(cite, [...w.guards.map((g) => judged(g, full)), ...annotated(m, c), ...inside], 'No interceptor or token check found for this method', 'Custom_Filter');
            if (r.authn.mechanism === 'Custom_Middleware' && w.guards.some((g) => g.label === r.authn.issuer_or_verifier && /["'](x-)?api[-_]?key["']/i.test(g.cls?.node.text ?? ''))) r.authn.mechanism = 'API_Key';
            if (w.cert && r.authn.mechanism === 'None') r.authn = { ...r.authn, mechanism: 'mTLS_Client_Cert', notes: 'The server only takes connections with a client certificate' };
            return { ...r, w };
          });
          const { w, ...auth } = auths.find((x) => x.authn.mechanism === 'None') ?? auths.find((x) => x.authn.mechanism === 'Unknown') ?? auths[0];
          const ep = buildEndpoint(ctxt, m.cls, at, key, 'POST', full, null, { name: 'rpc', args: new Map(), node }, { request: rpcFields(def, rpc), hasBody: true, validated: [], auth, unvalidated: 'Manual checks in code not analyzed', citations: [cite, ...(w.at ? [ctx.cite(w.at.m.cls.file, w.at.at.childForFieldName('arguments')!)] : [])] });
          ep.protocol = 'gRPC';
          ep.handler.symbol = `${c.name}.${m.name}`;
          result.endpoints.push(ep);
        }
      }
      if (!boot && seenKeys.size && !result.endpoints.some((e: any) => e.service === svc && e.protocol !== 'gRPC')) service.framework = quarkus ? 'Quarkus' : 'gRPC';
    }
    // Scheduled jobs: @Scheduled methods and Quartz jobs.
    for (const cls of entryClasses) {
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
    const reached = new Set(result.outbound_calls.filter((c) => c.service === svc).map((c) => c.citations?.[0] && `${c.citations[0].file_path}:${c.citations[0].line_start}`)), fromEndpoints = new Set(reached);
    for (const cls of modClasses) {
      for (const m of cls.methods) {
        if (!m.body) continue;
        const steps: any[] = [];
        collectSteps(ctxt, m, null, steps, new Set(), 0, true);
        for (const s of steps) {
          if (!s.call) continue;
          // An endpoint that reaches a call made in branches has all of its ways already.
          const id = s.call.key.split('@')[0], at = s.call.citations?.[0];
          if (reached.has(id) || (s.way && at && fromEndpoints.has(`${at.file_path}:${at.line_start}`))) continue;
          reached.add(id);
          s.call.key = `${svc}|${id}`;
          s.call.source_endpoint = null;
          result.outbound_calls.push(s.call);
        }
      }
    }
    service.coverage = { expected_endpoints: expected, extracted_endpoints: seenKeys.size, estimated: false, ...(webCount.notes.length ? { notes: webCount.notes.join('; ') } : {}) };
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

  function toClass(n: Node, file: string, module: string, imports: string, outer: string): JClass {
    const kind = n.type === 'interface_declaration' ? 'interface' : n.type === 'enum_declaration' ? 'enum' : 'class';
    const cls: JClass = {
      name: n.childForFieldName('name')?.text ?? '?', file, module, kind, annotations: annotationsOf(n),
      superclass: n.childForFieldName('superclass')?.namedChildren[0]?.text ?? null,
      interfaces: [], fields: new Map(), methods: [], imports,
      fqcn: outer + (n.childForFieldName('name')?.text ?? '?'), isAbstract: /\babstract\b/.test(n.children.find((c) => c.type === 'modifiers')?.text.replace(/\([^)]*\)/g, '') ?? ''),
      typeParams: (n.childForFieldName('type_parameters')?.namedChildren ?? []).map((t) => t.text.split(/\s/)[0]), node: n,
    };
    const ifs = n.childForFieldName('interfaces') ?? n.children.find((c) => c.type === 'super_interfaces' || c.type === 'extends_interfaces');
    for (const t of ifs ? descendants(ifs, 'type_list').slice(0, 1) : []) for (const c of t.namedChildren) cls.interfaces.push(c.text);
    // An anonymous class has its body as a plain child.
    const body = n.childForFieldName('body') ?? n.namedChildren.find((c) => c.type === 'class_body');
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
    const own = cls.fields.get(name) ?? fieldOf(findClass(cls.superclass, cls.module), name, depth + 1);
    if (own) return own;
    for (const i of cls.interfaces) {
      const f = baseName(i) === cls.name ? null : fieldOf(findClass(i, cls.module), name, depth + 1);
      if (f) return f;
    }
    return null;
  }
  /** A constant a class can name without qualifying it: its enclosing classes', or a static import. */
  function constantOf(name: string, cls: JClass): { f: JField; c: JClass } | null {
    const outer = cls.fqcn.split('$').slice(0, -1).map((_x, i, a) => a.slice(0, i + 1).join('$')).reverse();
    const from = [...cls.imports.matchAll(/import\s+static\s+([\w.]+)\.(\w+|\*)\s*;/g)].filter((m) => m[2] === name || m[2] === '*').map((m) => m[1]);
    for (const n of [...outer, ...from]) {
      const c = (byName.get(n.split(/[.$]/).pop()!) ?? []).find((x) => x.fqcn === n || x.fqcn.replace(/\$/g, '.') === n);
      const f = c && fieldOf(c, name);
      if (f) return { f, c };
    }
    return null;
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
        const far = constantOf(name, scope.cls);
        return far ? fieldValue(far.f, far.c, depth) : `{${name}}`;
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
          for (const d of descendants(scope.method.body, ['local_variable_declaration', 'enhanced_for_statement', 'resource'])) {
            if (d.type === 'local_variable_declaration') {
              if (d.namedChildren.some((c) => c.type === 'variable_declarator' && c.childForFieldName('name')?.text === name)) {
                const t = d.childForFieldName('type')?.text ?? null;
                if (t === 'var') return typeOf(d.namedChildren.find((c) => c.type === 'variable_declarator')?.childForFieldName('value') ?? null, scope);
                return t;
              }
            } else if (d.childForFieldName('name')?.text === name) {
              const t = d.childForFieldName('type')?.text ?? null;
              return t === 'var' && d.type === 'resource' ? typeOf(d.childForFieldName('value'), scope) : t;
            }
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

  /**
   * Walks a method body in source order collecting outbound calls, publishes and DB operations. via: what the caller
   * passed for the method's text parameters, so a helper such as Http.get(url) is one call per URL it is given.
   */
  function collectSteps(cx: any, m: JMethod, epKey: string | null, steps: any[], visiting: Set<string>, depth: number, shallow = false, via?: { bind: Map<string, string> }) {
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

      const rpc = (cx.grpcOut as () => GrpcClients)?.().step(inv, m.cls.file);
      if (rpc) {
        rpc.forEach((s, i) => {
          const r = outbound(cx, m, epKey, 'gRPC', 'POST', s.url!, s.forwardsAuth ? 'forwarded_user_token' : 'Unknown', null, null, cite, i ? `#${i}` : '');
          Object.assign(r.call, { path: s.path, request_fields: s.fields, ...(s.tls != null ? { tls: s.tls } : {}) });
          steps.push({ ...r, summary: s.summary });
        });
        continue;
      }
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
      // JAX-RS client and Jersey 1 client: client.target(base).path("x").request().get()
      if (JAX_CLIENT.test(m.cls.imports) && /^(get|post|put|delete|head|options|patch|trace|method|invoke)$/.test(name) && obj) {
        const t = jaxTarget(obj, scope);
        if (t) {
          const a0 = args[0];
          const entity = args.find((a) => a !== a0 || name !== 'method') ?? null;
          const wrapped = entity?.type === 'method_invocation' && /^(entity|json|xml|text|form)$/.test(entity.childForFieldName('name')?.text ?? '') ? entity.childForFieldName('arguments')?.namedChildren[0] ?? null : entity;
          const verb = name === 'method' ? (a0 ? evalStr(a0, scope).toUpperCase() : 'ANY') : name === 'invoke' ? t.verb ?? 'ANY' : name.toUpperCase();
          const sends = /^(post|put|patch|method)$/.test(name) && wrapped && !/\.class$|GenericType/.test(wrapped.text);
          steps.push(outbound(cx, m, epKey, 'REST', verb, t.url, t.identity ?? (/HttpAuthenticationFeature|ClientRequestFilter|HTTPBasicAuthFilter|OAuth/.test(m.cls.node.text) ? 'service_credential' : 'none'), sends ? typeOf(wrapped, scope) : t.entity ?? null, jaxResponseType(inv, args, m), cite));
          continue;
        }
      }
      // HttpURLConnection, java.net.http, Apache HttpClient, OkHttp, Unirest; Retrofit, MicroProfile and JAX-RS proxies
      const ways = everyWay(() => {
        const http = httpCall(cx, inv, name, obj, args, m, recvBase, via?.bind) ?? proxyCall(cx, name, obj, args, m, recvType);
        return http && { ...http, plain: via?.bind.size && http.again ? http.again()?.url : http.url };
      }).filter((x) => !!x);
      // An address or request chosen in branches is one call per branch.
      const https = ways.filter((x, i) => ways.findIndex((y) => y.verb === x.verb && y.url === x.url) === i);
      if (https.length) {
        https.forEach((http, i) => steps.push({ ...outbound(cx, m, epKey, 'REST', http.verb, http.url, http.identity, http.req ?? null, http.resp ?? null, cite, `${http.plain !== http.url ? `~${http.url}` : ''}${i ? `#${i}` : ''}`), way: i > 0 }));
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
      const jpa = ormStep(cx, m, name, recvBase, objText, args, scope, cite, epKey) ?? jdbcStep(cx, m, name, recvBase, objText, args, scope, cite, epKey);
      if (jpa) {
        steps.push(jpa);
        continue;
      }
      if (DB_TEMPLATES[recvBase] || /^(mongoTemplate|jdbcTemplate|redisTemplate|stringRedisTemplate|cassandraTemplate)$|(^|\.)getJdbcTemplate\(\)$/.test(objText)) {
        const engine = DB_TEMPLATES[recvBase] ?? (/mongo/i.test(objText) ? 'MongoDB' : /redis/i.test(objText) ? 'Redis' : /cassandra/i.test(objText) ? 'Cassandra' : 'SQL');
        const clsArg = args.find((a) => /\.class$/.test(a.text));
        const sql = args.find((a) => a.type === 'string_literal' && /\b(select|insert|update|delete)\b/i.test(a.text));
        // The entity class: a Foo.class argument, or the type of an entity passed in (template.insert(entity)).
        const argType = !clsArg && args[0] ? unwrapType(typeOf(args[0], scope)).name : null;
        const argCls = argType ? findClass(argType, m.cls.module) : null;
        const container = clsArg ? findClass(clsArg.text.replace(/\.class$/, ''), m.cls.module) : argCls && hasAnn(argCls.annotations, 'Table', 'Document', 'Entity', 'RedisHash') ? argCls : null;
        const sqlText = sql ? strLit(sql) : engine === 'SQL' && args[0] ? evalCandidates(args[0], scope).find((v) => SQL_RE.test(v)) : undefined;
        const tbl = sqlText ? tableOf(sqlText) : '*';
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
      if (!obj || objText === 'this') targets = methodsOf(m.self ?? m.cls, name);
      else if (objText === 'super') targets = methodsOf(findClass(m.cls.superclass, m.cls.module), name);
      else if (recvClass) {
        targets = recvClass.kind === 'interface' ? implsIn(recvClass.name, cx.mod).flatMap((c) => methodsOf(c, name)) : methodsOf(recvClass, name);
        if (!targets.length) targets = methodsOf(recvClass, name);
      }
      for (const t of targets.filter((t) => t.params.length === args.length || targets.length === 1).slice(0, 2)) {
        const bind = new Map<string, string>();
        t.params.forEach((p, i) => {
          if (!args[i] || !/^(String|URI|URL)$/.test(baseName(p.type))) return;
          const v = urlOf(args[i], { ...scope, bind: via?.bind }) ?? '{?}';
          if (/[^{}]/.test(v.replace(/\{[^}]*\}/g, ''))) bind.set(p.name, v);
        });
        underCall(inv, () => collectSteps(cx, m.self && (!obj || /^(this|super)$/.test(objText)) ? { ...t, self: m.self } : t, epKey, steps, visiting, depth + 1, false, bind.size ? { bind } : undefined));
      }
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
    // @Table names the table; @Entity(name) only counts without one.
    const a = hasAnn(e.annotations, 'Table', 'Document', 'RedisHash') ?? hasAnn(e.annotations, 'Entity');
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

  function buildEndpoint(cx: any, cls: JClass, m: JMethod, key: string, method: string, full: string, security: Security | null, mapping: Ann, spec?: EntrySpec): any {
    const cite = ctx.cite(cls.file, m.node.childForFieldName('name') ? { startPosition: mapping.node.startPosition, endPosition: m.node.childForFieldName('name')!.endPosition, text: mapping.node.text + ' ' + m.name } as any : m.node);
    const ep: any = { key, service: cx.svc, protocol: 'REST', method, path: full, handler: { file: ctx.rel(cls.file), symbol: `${cls.name}.${m.name}`, line_start: m.node.startPosition.row + 1, line_end: m.node.endPosition.row + 1 }, citations: spec?.citations ?? [cite] };
    // Request schema
    const req: any[] = spec?.request ?? [];
    let bodyParam: JParam | undefined;
    for (const p of spec ? [] : m.params) {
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
    const validated = spec?.validated ?? m.params.filter((p) => hasAnn(p.annotations, 'Valid', 'Validated')).map((p) => (hasAnn(p.annotations, 'RequestBody') ? 'body' : 'param'));
    const hasBody = spec ? spec.hasBody : !!bodyParam;
    if (validated.length) {
      const cons = req.filter((f) => f.constraints).map((f) => `${f.name}: ${f.constraints}`);
      ep.input_validation = { library: 'Bean_Validation', validated_surfaces: validated, constraints_summary: cons.join('; ') || null, source: 'parser', citations: [cite] };
    } else ep.input_validation = { library: hasBody ? 'None' : 'N/A', constraints_summary: hasBody ? spec?.unvalidated ?? 'No @Valid/@Validated on parameters; manual checks in code not analyzed' : null, source: 'parser' };
    // Security
    if (spec) Object.assign(ep, spec.auth);
    else if (security) Object.assign(ep, security.resolve(method, full, m, cls));
    // Response schema
    const rt = responseType(m, 0);
    if (rt.name) {
      const kids = classFields(rt.name, cls.module);
      ep.response_schema = kids.length ? (rt.array ? [{ name: '[]', type: rt.name, is_array: true, children: kids }] : kids) : [];
      ep.response_type = `${rt.name}${rt.array ? '[]' : ''}`;
    }
    // Execution steps
    const exec: any[] = [];
    let order = 1;
    if (ep.input_validation?.library === 'Bean_Validation') exec.push({ step_order: order++, step_type: 'Validate', summary: 'Bean Validation on request' });
    if (ep.authz && !['None', 'Unknown', 'N/A'].includes(ep.authz.model)) exec.push({ step_order: order++, step_type: 'AuthZ', summary: (ep.authz.rules ?? []).join('; ') });
    ep.execution_steps = exec;
    addSteps(cx, ep, m);
    return ep;
  }
  /** Adds what a method does to an endpoint's steps, after the ones it has. */
  function addSteps(cx: any, ep: any, m: JMethod) {
    const steps: any[] = [], exec: any[] = ep.execution_steps, key: string = ep.key;
    collectSteps(cx, m, key, steps, new Set(), 0);
    let order = exec.length + 1;
    const seenCall = new Set<string>(exec.map((s) => s.target_ref));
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
      // Response.ok(x).type(..).build(): the entity is on an earlier call of the builder chain.
      if (e.type === 'method_invocation' && e.childForFieldName('name')!.text === 'build') {
        for (let b: Node | null = e; b?.type === 'method_invocation'; b = b.childForFieldName('object'))
          if (/^(ok|entity|accepted)$/.test(b.childForFieldName('name')!.text) && b.childForFieldName('arguments')?.namedChildren.length) {
            cand = b.childForFieldName('arguments')!.namedChildren[0];
            break;
          }
      }
      if (cand.type === 'object_creation_expression' && /^GenericEntity</.test(cand.childForFieldName('type')?.text ?? '')) return unwrapType(genericArgs(cand.childForFieldName('type')!.text)[0]);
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

  // ---------- services ----------

  /** Modules a module depends on inside this repo, transitively (itself included). */
  function closureOf(mod: string): Set<string> {
    const hit = closures.get(mod);
    if (hit) return hit;
    const out = new Set([mod]);
    closures.set(mod, out);
    for (const d of out) {
      const b = builds.get(d);
      if (!b) continue;
      const inherited = [...builds.values()].find((x) => x.packaging === 'pom' && x.artifactId && x.artifactId === b.parent);
      for (const a of [...b.deps, ...(inherited?.deps ?? [])]) for (const [dir, x] of builds) if (x.artifactId === a || (!x.artifactId && path.basename(dir) === a)) out.add(dir);
      for (const p of b.projects) {
        const dir = [...builds.keys()].find((k) => ctx.rel(k) === p) ?? [...builds.keys()].find((k) => ctx.rel(k).endsWith(`/${p}`));
        if (dir) out.add(dir);
      }
      for (const n of b.absorbed) out.add(n);
    }
    return out;
  }
  /** Implementations of an interface, preferring those the calling service can have on its class path. */
  function implsIn(name: string, mod: string): JClass[] {
    const all = implsOf.get(name) ?? [];
    if (all.length < 2) return all;
    const near = all.filter((c) => closureOf(mod).has(c.module));
    return near.length ? near : all;
  }

  /**
   * Which modules are services. Certain ones: Spring Boot apps, wars, modules with a WEB-INF/web.xml, declared folders.
   * A plain jar module with web resource classes is a service only when no other service in the repo depends on it:
   * otherwise its resources belong to that service, which is how multi-module wars package them.
   */
  /** The gRPC service a class implements: QuotesGrpc.QuotesImplBase (plain, Reactor or Mutiny), or a generated interface. */
  function servesGrpc(c: JClass): string | null {
    if (c.kind !== 'class' || /Grpc\.java$/.test(c.file)) return null;
    const marked = hasAnn(c.annotations, 'GrpcService', 'GRpcService');
    for (const k of lineage(c)) {
      const base = /^(\w+?)(?:Vertx)?ImplBase$/.exec(baseName(k.superclass ?? ''))?.[1];
      if (base && (isService(ctx, base) || /grpc/i.test(k.superclass! + k.imports))) return base;
      const face = k.interfaces.map((i) => /(\w+)Grpc\.AsyncService$/.exec(i)?.[1] ?? (marked && isService(ctx, baseName(i)) ? baseName(i) : null)).find(Boolean);
      if (face) return face;
    }
    return null;
  }
  function planServices(): Unit[] {
    const out = new Map<string, Unit>();
    const add = (mod: string, detectedBy: string, citation: Citation | null, boot = false, name: string | null = null) => {
      if (!out.has(mod)) out.set(mod, { mod, boot, name, detectedBy, citation, libs: new Set(), basePackages: [] });
      return out.get(mod)!;
    };
    for (const c of classes) {
      const a = hasAnn(c.annotations, 'SpringBootApplication', 'EnableAutoConfiguration');
      if (!a) continue;
      const u = add(c.module, `@${a.name} on ${c.name}`, ctx.cite(c.file, a.node), true);
      u.basePackages.push(c.fqcn.split('.').slice(0, -1).join('.') || c.fqcn, ...annStrings(a, ['scanBasePackages'], c), ...(hasAnn(c.annotations, 'ComponentScan') ? annStrings(hasAnn(c.annotations, 'ComponentScan')!, ['value', 'basePackages'], c) : []));
    }
    for (const [dir, b] of builds) if (b.war) add(dir, b.war.why, ctx.citeLine(b.file!, b.war.line, b.war.text));
    for (const f of descriptors) if (/[\\/]WEB-INF[\\/]web\.xml$/.test(f) && builds.get(moduleOf(f))?.packaging !== 'pom') add(moduleOf(f), ctx.rel(f).slice(ctx.rel(moduleOf(f)).length).replace(/^\//, ''), ctx.citeLine(f, 1));

    const weak = new Map<string, { why: string; cite: Citation }>();
    for (const c of classes) {
      if (out.has(c.module) || weak.has(c.module) || c.isAbstract || c.kind !== 'class') continue;
      const why = jaxPath(c) ? 'JAX-RS resource class' : isJaxApp(c) ? 'JAX-RS Application class' : hasAnn(c.annotations, 'RestController', 'Controller') ? 'Spring MVC controller' : isServlet(c) ? 'servlet class' : hasAnn(c.annotations, 'ServerEndpoint') ? 'WebSocket endpoint class' : hasAnn(c.annotations, 'WebService', 'WebServiceProvider') && !hasAnn(c.annotations, 'WebServiceClient') ? 'JAX-WS service class' : servesGrpc(c) ? 'gRPC service class' : null;
      if (why) weak.set(c.module, { why: `${why} ${c.name}`, cite: ctx.cite(c.file, c.node.childForFieldName('name') ?? c.node, false) });
    }

    for (const d of declared) {
      const nested = [...builds.keys()].filter((k) => k !== d.dir && under(k, d.dir) && !declared.some((o) => o !== d && under(o.dir, d.dir) && under(k, o.dir)));
      const plain = nested.filter((k) => !out.has(k));
      const hasCode = (dirs: string[]) => classes.some((c) => dirs.includes(c.module));
      // Nested wars and Boot apps stay services of their own, unless they are all the code the declared folder has.
      const take = hasCode([d.dir, ...plain]) ? plain : nested;
      if (!hasCode([d.dir, ...take])) continue;
      const b = builds.get(d.dir)!;
      const foreign = ['package.json', 'pyproject.toml', 'requirements.txt', 'go.mod'].some((f) => exists(path.join(d.dir, f)));
      if (!d.language && foreign && !b.file && !take.some((k) => builds.get(k)?.file || weak.has(k)) && !weak.has(d.dir)) continue;
      const inner = [d.dir, ...take].map((k) => out.get(k)).find((u) => u);
      for (const k of take) {
        out.delete(k);
        weak.delete(k);
        b.absorbed.push(k);
      }
      for (const c of classes) if (take.includes(c.module)) c.module = d.dir;
      weak.delete(d.dir);
      out.delete(d.dir);
      const u = add(d.dir, 'declared in .strataview.yml', inner?.citation ?? (b.file ? ctx.citeLine(b.file, 1) : null), inner?.boot ?? false, d.name);
      u.basePackages = inner?.basePackages ?? [];
      u.framework = d.framework;
      u.tier = d.tier;
      closures.clear();
    }
    const all = new Set([...out.keys(), ...weak.keys()]);
    for (const [mod, w] of weak) if (![...all].some((m) => m !== mod && closureOf(m).has(mod) && !(closureOf(mod).has(m) && weak.has(m) && m > mod))) add(mod, w.why, w.cite);

    // Names: Spring Boot apps keep theirs (application name or folder); the rest avoid generic and repeated folder names.
    const taken = new Set([...out.values()].filter((u) => u.boot || u.name).map((u) => u.name ?? path.basename(u.mod)));
    for (const u of out.values()) {
      u.libs = new Set([...closureOf(u.mod)].filter((m) => m !== u.mod && !out.has(m)));
      if (u.boot || u.name) continue;
      const dir = path.basename(u.mod), artifact = builds.get(u.mod)?.artifactId ?? null;
      const parent = path.basename(path.dirname(u.mod));
      const cands = [u.mod === root || GENERIC_DIR.test(dir) ? artifact : null, u.mod === root ? ctx.repo : null, GENERIC_DIR.test(dir) && u.mod !== root && path.dirname(u.mod) !== root ? `${parent}-${dir}` : null, dir, artifact, ctx.rel(u.mod).replace(/\//g, '-')];
      u.name = cands.find((n) => n && !taken.has(n)) ?? dir;
      taken.add(u.name);
    }
    return [...out.values()];
  }

  // ---------- class facts ----------

  /** Whether a class extends or implements (through classes of this repo) a type whose simple name matches. */
  function isA(c: JClass | null, re: RegExp, depth = 0): boolean {
    if (!c || depth > 6) return false;
    return [c.superclass, ...c.interfaces].some((t) => !!t && (re.test(baseName(t)) || (baseName(t) !== c.name && isA(findClass(t, c.module), re, depth + 1))));
  }
  function isKind(c: JClass, type: string): boolean { return c.name === baseName(type) || lineage(c).some((k) => [k.name, ...[k.superclass, ...k.interfaces].map((t) => (t ? baseName(t) : ''))].includes(baseName(type))); }
  function isServlet(c: JClass) { return isA(c, /^(HttpServlet|GenericServlet)$/) || (!!hasAnn(c.annotations, 'WebServlet') && !!c.superclass); }
  function isJaxApp(c: JClass) {
    return !c.isAbstract && /ws\.rs|jersey/.test(c.imports) && !/io\.dropwizard/.test(c.imports) && isA(c, /^(Application|ResourceConfig|PackagesResourceConfig|DefaultResourceConfig|ClassNamesResourceConfig)$/);
  }
  /** Superclass chain, then interfaces: the order JAX-RS looks annotations up in. */
  function lineage(c: JClass): JClass[] {
    const out: JClass[] = [], ifs: JClass[] = [];
    const up = (x: JClass | null) => {
      if (!x || out.includes(x) || ifs.includes(x)) return;
      (x.kind === 'interface' ? ifs : out).push(x);
      if (x.superclass) up(classIn(x.superclass, x));
      for (const i of x.interfaces) up(classIn(i, x));
    };
    up(c);
    return [...out, ...ifs];
  }
  /** The class-level @Path of a JAX-RS class, its own or inherited from a superclass or API interface. */
  function jaxPath(c: JClass): { ann: Ann; owner: JClass } | null {
    for (const o of lineage(c)) {
      const ann = JAX_RS.test(o.imports) ? hasAnn(o.annotations, 'Path') : undefined;
      if (ann) return { ann, owner: o };
    }
    return null;
  }
  /** What a class's supertypes' type parameters stand for: class UserResource extends Crud<User> gives Crud.T = User. */
  function typeEnv(c: JClass): Map<string, Map<string, string>> {
    const env = new Map<string, Map<string, string>>();
    const up = (x: JClass, depth: number) => {
      if (depth > 6) return;
      for (const t of [x.superclass, ...x.interfaces]) {
        const p = t ? findClass(t, x.module) : null;
        if (!t || !p || p === x || env.has(p.name)) continue;
        const args = genericArgs(t);
        env.set(p.name, new Map(p.typeParams.map((n, i) => [n, env.get(x.name)?.get(args[i]) ?? args[i] ?? 'Object'])));
        up(p, depth + 1);
      }
    };
    up(c, 0);
    return env;
  }
  /** Resource methods and sub-resource locators of a class: overrides and API interfaces resolved, generics filled in. */
  function jaxMethods(c: JClass): { m: JMethod; owner: JClass; verb: string | null; path: string; ann: Ann; lost: string[] }[] {
    const line = lineage(c), env = typeEnv(c), seen = new Set<string>();
    const isJaxAnn = (a: Ann) => jaxVerbs.has(a.name) || a.name === 'Path';
    const sub = (t: string, o: JClass) => t.replace(/\b\w+\b/g, (w) => env.get(o.name)?.get(w) ?? w);
    // Overloads differ in their parameter types; an override has the same ones once generics are filled in.
    const sigOf = (m: JMethod) => `${m.name}(${m.params.map((p) => baseName(sub(p.type, m.cls))).join()})`;
    const out: ReturnType<typeof jaxMethods> = [];
    for (const k of line.filter((x) => x.kind !== 'interface'))
      for (const own of k.methods) {
        const sig = sigOf(own);
        if (own.name === k.name || seen.has(sig)) continue;
        seen.add(sig);
        // Annotations come from the method itself or, when it has none, from the declaration it implements.
        const declared = line.slice(line.indexOf(k) + 1).flatMap((x) => {
          const same = x.methods.filter((y) => y.name === own.name && y.params.length === own.params.length);
          return same.length > 1 ? same.filter((y) => sigOf(y) === sig) : same;
        });
        const src = [own, ...declared].find((x) => JAX_RS.test(x.cls.imports) && x.annotations.some(isJaxAnn));
        if (!src) continue;
        const m: JMethod = {
          ...own, self: c, returnType: sub(own.returnType, own.cls),
          annotations: src === own ? own.annotations : [...own.annotations, ...src.annotations],
          params: src.params.map((p, i) => ({ name: own.params[i]?.name ?? p.name, type: sub(p.type, src.cls), annotations: src === own ? p.annotations : [...p.annotations, ...(own.params[i]?.annotations ?? [])] })),
        };
        const verbAnn = src.annotations.find((a) => jaxVerbs.has(a.name)), pathAnn = hasAnn(src.annotations, 'Path');
        out.push({ m, owner: src.cls, verb: verbAnn ? jaxVerbs.get(verbAnn.name)! : null, path: pathAnn ? annStrings(pathAnn, ['value'], src.cls)[0] ?? '' : '', ann: verbAnn ?? pathAnn!, lost: pathAnn ? lostConstants(pathAnn, src.cls) : [] });
      }
    return out;
  }
  /** Constants in a @Path that could not be resolved, which would otherwise pass for a path parameter. */
  function lostConstants(a: Ann, cls: JClass): string[] {
    const names = (n: Node | null | undefined): string[] => (!n ? [] : n.type === 'binary_expression' ? [...names(n.childForFieldName('left')), ...names(n.childForFieldName('right'))] : n.type === 'parenthesized_expression' ? names(n.namedChildren[0]) : /^(identifier|field_access)$/.test(n.type) && evalStr(n, { cls }) === `{${n.text.split('.').pop()}}` ? [n.text] : []);
    return names(a.args.get('value'));
  }
  /** Classes a sub-resource locator can return: its declared type, or what its return statements build. */
  function locatorTargets(m: JMethod): JClass[] {
    const usable = (c: JClass | null): JClass[] => (!c ? [] : c.kind === 'interface' || c.isAbstract ? (implsOf.get(c.name) ?? []).filter((x) => !x.isAbstract && x.kind === 'class') : [c]);
    const named = /^Class\s*</.test(m.returnType) ? genericArgs(m.returnType)[0]?.replace(/^\?(extends)?/, '') : m.returnType;
    const direct = usable(findClass(named ?? null, m.cls.module));
    if (direct.length === 1 || !m.body) return direct;
    const found = new Set<JClass>();
    for (const r of descendants(m.body, 'return_statement')) {
      const e = r.namedChildren[0];
      if (!e) continue;
      const lit = /(\w+)\.class\b/.exec(e.text)?.[1];
      for (const c of usable(findClass(lit ?? baseName(typeOf(e, { cls: m.cls, method: m }) ?? ''), m.cls.module))) found.add(c);
    }
    return found.size ? [...found] : direct;
  }

  /** Request fields a JAX-RS parameter (or bean field) stands for; null when it is the unannotated entity. */
  function jaxField(p: { name: string; type: string; annotations: Ann[] }, cls: JClass, depth = 0): any[] | null {
    const a = p.annotations.find((x) => x.name in JAX_PARAMS);
    if (a) {
      const location = JAX_PARAMS[a.name];
      const f: any = { name: annStrings(a, ['value'], cls)[0] ?? p.name, type: p.type, location };
      if (location === 'path' || hasAnn(p.annotations, 'NotNull', 'NotBlank', 'NotEmpty')) f.required = true;
      if (unwrapType(p.type).array) f.is_array = true;
      const cons = p.annotations.filter((x) => CONSTRAINTS.has(x.name));
      if (cons.length) f.constraints = cons.map((x) => x.node.text).join(' ');
      return [f];
    }
    if (hasAnn(p.annotations, 'BeanParam')) return depth > 2 ? [] : beanFields(findClass(p.type, cls.module), depth + 1);
    if (hasAnn(p.annotations, 'Context', 'Suspended', 'Auth', 'Inject') || /^(AsyncResponse|UriInfo|HttpHeaders|SecurityContext|HttpServletRe(quest|sponse)|SseEventSink|Sse|Continuation)$/.test(baseName(p.type))) return [];
    return null;
  }
  function beanFields(c: JClass | null, depth = 0): any[] {
    if (!c) return [];
    const out: any[] = [];
    for (const k of lineage(c)) {
      for (const f of k.fields.values()) if (!f.isStatic && f.annotations.some((a) => a.name in JAX_PARAMS || a.name === 'BeanParam')) out.push(...(jaxField(f, k, depth) ?? []));
      for (const m of k.methods) {
        if (m.params.length === 1 && m.annotations.some((a) => a.name in JAX_PARAMS)) out.push(...(jaxField({ ...m.params[0], annotations: m.annotations }, k, depth) ?? []));
        else if (m.name === k.name) for (const p of m.params) if (p.annotations.some((a) => a.name in JAX_PARAMS)) out.push(...(jaxField(p, k, depth) ?? []));
      }
    }
    return out;
  }
  function dedupe(fs: any[]) { return fs.filter((f, i) => fs.findIndex((g) => g.location === f.location && g.name === f.name) === i); }
  /** An entity parameter as body fields, the way Spring's @RequestBody is shown. */
  function bodyFields(p: { name: string; type: string }, module: string): any[] {
    const u = unwrapType(p.type);
    const kids = classFields(u.name, module);
    return kids.length && !u.array ? kids.map((k) => ({ ...k, location: 'body' })) : [{ name: p.name, type: p.type, location: 'body', is_array: u.array || null, children: kids.length ? kids : undefined }];
  }
  function jaxRequest(m: JMethod, resource: JClass, outer: any[]): Omit<EntrySpec, 'auth'> {
    const req = [...outer, ...beanFields(resource)];
    const validated: string[] = [];
    let hasBody = false;
    for (const p of m.params) {
      const fs = jaxField(p, m.cls);
      const checked = p.annotations.some((a) => CONSTRAINTS.has(a.name) || a.name === 'Validated');
      if (fs) req.push(...fs);
      else {
        hasBody = true;
        req.push(...bodyFields(p, m.cls.module));
      }
      if (checked) validated.push(fs ? fs[0]?.location ?? 'param' : 'body');
    }
    return { request: dedupe(req), hasBody: hasBody || req.some((f) => f.location === 'body'), validated: [...new Set(validated)] };
  }

  // ---------- auth filters ----------

  /** The project methods a call can reach, as collectSteps resolves them. */
  function calleesOf(inv: Node, m: JMethod): JMethod[] {
    const name = inv.childForFieldName('name')!.text, obj = inv.childForFieldName('object');
    const n = inv.childForFieldName('arguments')?.namedChildren.length ?? 0;
    let targets: JMethod[];
    if (!obj || obj.text === 'this') targets = methodsOf(m.self ?? m.cls, name).map((t) => ({ ...t, self: m.self }));
    else if (obj.text === 'super') targets = methodsOf(findClass(m.cls.superclass, m.cls.module), name).map((t) => ({ ...t, self: m.self }));
    else {
      const t = typeOf(obj, { cls: m.cls, method: m });
      const c = t ? findClass(unwrapType(t).name ?? baseName(t), m.cls.module) : null;
      targets = !c ? [] : c.kind === 'interface' ? implsIn(c.name, m.cls.module).flatMap((x) => methodsOf(x, name)) : methodsOf(c, name);
    }
    return targets.filter((t) => t.params.length === n).slice(0, 2);
  }
  /** Code of a method and the project code it calls (comments removed), with the request headers it reads. */
  function reachText(m: JMethod, depth = 3, seen = new Set<number>(), out = { text: '', headers: [] as string[] }) {
    if (!m.body || seen.has(m.node.id)) return out;
    seen.add(m.node.id);
    out.text += `\n${uncommented(m.body.text)}`;
    for (const inv of descendants(m.body, 'method_invocation')) {
      const a0 = inv.childForFieldName('arguments')?.namedChildren[0];
      if (a0 && /^(getHeaders?|getHeaderString|getRequestHeader|getHeaderValue|getFirst)$/.test(inv.childForFieldName('name')!.text)) out.headers.push(evalStr(a0, { cls: m.cls, method: m }));
      if (depth > 0) for (const t of calleesOf(inv, m)) reachText(t, depth - 1, seen, out);
    }
    return out;
  }

  /**
   * Follows a filter (or a handler that checks its caller) for one request and says what a caller without credentials
   * gets. Headers, cookies, session attributes and principals that identify somebody are absent, the path and method are
   * the endpoint's, and every other condition is followed both ways. That is what tells an exemption, a filter that only
   * reads a token when there is one, and a real check apart: they contain the same words.
   */
  function follow(entry: JMethod, p: Probe): Verdict {
    const self = entry.self ?? entry.cls;
    const authNamed = AUTH_NAME.test(self.name) && !OTHER_FILTER.test(self.name);
    let fuel = 6000;
    const fields = new Map<string, Val>();
    /** Switches read from configuration on the way, for the notes. */
    const given = new Set<string>();
    /** While shouldNotFilter runs: whatever it cannot decide is about which requests the filter is for, not about the caller. */
    let choosing = false;
    const some: Val = { k: 'obj' };
    interface Frame { m: JMethod; depth: number; stack: number[]; inTry?: boolean }
    const next = (st: Walk, v: Val = some): Step => ({ kind: 'next', v, st });
    const then = (rs: Step[], f: (v: Val, st: Walk) => Step[]) => rs.flatMap((r) => (r.kind === 'next' ? f(r.v, r.st) : [r]));
    const fork = (st: Walk, kind: Pick['kind'], text: string, branches: ((st: Walk) => Step[])[]) => branches.flatMap((f, n) => f({ ...st, picks: [...st.picks, { kind, n, text: short(text) }] }));
    const tags = (...vs: Val[]) => ({ ...(vs.some((v) => v.cred) ? { cred: true } : {}), ...(vs.some((v) => v.role) ? { role: true } : {}), ...(vs.some((v) => v.req || v.k === 'path' || v.k === 'verb') ? { req: true } : {}), ...(vs.some((v) => v.part) ? { part: true } : {}), ...(vs.some((v) => v.conf) ? { conf: true } : {}) });
    const bool = (b: boolean, v: Val = some): Val => ({ k: 'bool', b, ...tags(v) });
    const secret = (present: Val = { k: 'obj', nn: true }): Val => (p.signed ? { ...present, cred: true } : { k: 'null', cred: true });

    /** Goes on with a condition's value, or both ways when it is not known. */
    const branch = (v: Val, src: string, st: Walk, f: (b: boolean, st: Walk) => Step[]): Step[] => {
      const s = v.cred || v.role ? { ...st, cred: st.cred || !!v.cred, role: st.role || !!v.role } : st;
      if (v.k === 'bool') return f(v.b!, s);
      if (v.k === 'null') return f(false, s);
      const text = v.text ?? src;
      const kind = v.cred ? 'cred' : v.verb ? 'verb' : v.part ? 'part' : v.conf ? 'switch' : v.req || choosing || REQUEST_WORDS.test(text) ? 'req' : p.mode === 'handler' || SWITCH_WORDS.test(text) || !(authNamed || (AUTH_WORDS.test(text) && !OTHER_FILTER.test(self.name))) ? 'other' : 'cred';
      return fork(kind === 'cred' ? { ...s, cred: true } : s, kind, text, [(x) => f(true, x), (x) => f(false, x)]);
    };
    const test = (n: Node, fr: Frame, st: Walk, f: (b: boolean, st: Walk) => Step[]): Step[] => {
      if (n.type === 'parenthesized_expression' || n.type === 'condition') return test(n.namedChildren[0], fr, st, f);
      const op = n.childForFieldName('operator')?.text;
      if (n.type === 'unary_expression' && op === '!') return test(n.childForFieldName('operand')!, fr, st, (b, s) => f(!b, s));
      if (n.type === 'binary_expression' && (op === '&&' || op === '||')) return test(n.childForFieldName('left')!, fr, st, (b, s) => (b === (op === '&&') ? test(n.childForFieldName('right')!, fr, s, f) : f(b, s)));
      return then(ev(n, fr, st), (v, s) => branch(v, n.text, s, f));
    };

    const evs = (ns: Node[], fr: Frame, st: Walk, f: (vs: Val[], st: Walk) => Step[]): Step[] => (ns.length ? then(ev(ns[0], fr, st), (v, s) => evs(ns.slice(1), fr, s, (vs, x) => f([v, ...vs], x))) : f([], st));
    const listOf = (vs: Val[]): Val => ({ k: 'set', items: vs.flatMap((v) => (v.k === 'str' ? [v.s!] : v.items ?? [])), more: vs.some((v) => (v.k !== 'str' && v.k !== 'set') || v.more), ...listed(vs) });
    /** The matchers of a list, when it holds nothing else; an empty list to add to does not count. */
    const listed = (vs: Val[]) => { const full = vs.filter((v) => v.k !== 'set' || v.ms || v.more || v.items!.length); return full.length && full.every((v) => v.k === 'match' || v.ms) ? { ms: full.flatMap((v) => v.ms ?? [v]) } : {}; };

    /** The value of "${key:default}" for a field or parameter of a type. An empty default is a value still to be given. */
    const confOf = (raw: string, type: string, name: string): Val => {
      const at = /^\$\{([^}:]+)(?::([^}]*))?\}$/.exec(raw.trim()), open: Val = { ...some, conf: true, text: name };
      if (!at && !/[$#]\{/.test(raw)) return { k: 'str', s: raw };
      if (!at || !p.conf) return open;
      const set = p.conf.flat[at[1].trim()], v = set != null && typeof set !== 'object' ? literalOrDefault(String(set)).value : at[2] ?? null;
      if (!v || v.includes('${')) return open;
      if (/^[bB]oolean$/.test(type)) {
        given.add(`${at[1].trim()}=${v}`);
        return bool(/^(true|on|yes|1)$/i.test(v));
      }
      if (/(Set|List|Collection)\b|\[\]$/.test(type)) return { k: 'set', items: v.split(',').map((x) => x.trim()).filter(Boolean) };
      return type === 'String' ? { k: 'str', s: v } : { ...some, text: name };
    };

    // ---- Spring's RequestMatcher classes
    const matcher = (type: string, vs: Val[], args: Node[]): Val => {
      const verb = args.map((a) => /^(?:"([A-Z]+)"|(?:\w+\.)*HttpMethod\.([A-Z]+)(?:\.\w+\(\))?)$/.exec(a.text)).map((m) => m?.[1] ?? m?.[2]).find((x) => x && HTTP_VERB.test(x));
      // new Mvc..(introspector, "/x"), antMatcher(HttpMethod.GET, "/x"): the pattern is the first text that is not the method.
      const s = vs.find((v, i) => v.k === 'str' && !(verb && args[i]?.text === `"${verb}"`))?.s, none: Val = { k: 'match', op: '?', nn: true };
      const inner = vs.length === 1 && vs[0].ms ? vs[0].ms : vs.every((v) => v.k === 'match') ? vs : null;
      if (/^(Or|And)RequestMatcher$/.test(type)) return inner?.length ? { k: 'match', op: type.startsWith('Or') ? 'or' : 'and', of: inner, nn: true } : none;
      if (type === 'NegatedRequestMatcher') return inner?.length === 1 ? { k: 'match', op: 'not', of: inner, nn: true } : none;
      if (type === 'AnyRequestMatcher') return { k: 'match', op: 'any', nn: true };
      if (type === 'RequestHeaderRequestMatcher' && vs.length === 1 && s && CRED_HEADER.test(s) && !/csrf|xsrf/i.test(s)) return { k: 'match', op: 'header', s, nn: true };
      // A method given as something else than a constant leaves the matcher open.
      const plain = args.every((a, i) => vs[i].k === 'str' || vs[i].k === 'bool' || a.text === 'null' || /HttpMethod|ntrospector/.test(a.text));
      if (s == null || !plain || !/^(AntPath|Mvc|PathPattern|Regex)/.test(type) || vs.some((v, i) => i > 0 && v.k === 'bool' && /^Regex/.test(type))) return none;
      return { k: 'match', op: /^Regex/.test(type) ? 'matches' : 'ant', s, only: verb, nn: true };
    };
    /** pathTest, but a pattern that takes only some values of a path variable ("/orders/\\d+" for /orders/{id}) decides nothing. */
    const pathMeets = (op: string, s: string, ps: string[]) => {
      const r = pathTest(op, s, ps);
      return r === false && /^(ant|matches)$/.test(op) && ps.some((x) => touches(op === 'ant' ? 'ant' : 'regex', s, x)) ? null : r;
    };
    type Meets = { r: boolean | 'part' | 'verb' | null; s: string; cred?: boolean };
    const meets = (v: Val): Meets => {
      const of = (v.k === 'set' ? v.ms! : v.of ?? []).map(meets), cred = of.some((x) => x.cred), list = (rs: Meets[], by: string) => [...new Set(rs.map((x) => x.s))].slice(0, 4).join(by);
      const open = of.find((x) => typeof x.r !== 'boolean');
      if (v.k === 'set' || v.op === 'or') return of.find((x) => x.r === true) ?? { r: open ? open.r : false, s: list(of, ', '), cred };
      if (v.op === 'and') return of.find((x) => x.r === false) ?? { r: open ? open.r : true, s: list(of, ' and '), cred };
      if (v.op === 'not') return { r: typeof of[0].r === 'boolean' ? !of[0].r : of[0].r, s: `all but ${of[0].s}`, cred };
      if (v.op === 'any') return { r: true, s: '/**' };
      if (v.op === 'header') return { r: !!p.signed, s: `a ${v.s} header`, cred: true };
      if (v.op === '?') return { r: null, s: '' };
      const r = pathMeets(v.op!, v.s!, p.paths), s = `${v.only ? `${v.only} ` : ''}${v.s}`;
      if (!v.only || r === false) return { r, s };
      return p.verb === 'ANY' ? { r: /^(OPTIONS|HEAD|TRACE)$/.test(v.only) ? false : 'verb', s } : { r: v.only === p.verb ? r : false, s };
    };
    const matched = (v: Val, text: string, st: Walk): Step[] => {
      const { r, s, cred } = meets(v), c = cred ? { cred: true } : {};
      if (typeof r === 'boolean') return [next(cred ? st : { ...st, hits: [...st.hits, { s, b: r }] }, bool(r, { k: 'obj', ...c }))];
      return [next(st, { ...some, ...c, ...(r === 'part' ? { part: true } : r === 'verb' ? { verb: true } : { req: true }), text })];
    };

    /** A field's value: its initializer, what init() or a constructor assigns, and what is added to a collection. */
    const fieldVal = (name: string, c: JClass): Val | null => {
      const f = fieldOf(c, name);
      if (!f) return null;
      const owner = lineage(c).find((k) => k.fields.get(name) === f) ?? c, key = `${owner.fqcn}.${name}`;
      const hit = fields.get(key);
      if (hit) return hit;
      fields.set(key, { ...some, text: name });
      const value = (n: Node): Val => {
        const m = owner.methods.find((x) => x.node.startIndex <= n.startIndex && n.endIndex <= x.node.endIndex) ?? { name: '', cls: owner, node: owner.node, annotations: [], params: [], returnType: '', body: null };
        // A constructor parameter that Spring fills from the configuration.
        const q = n.type === 'identifier' ? m.params.find((x) => x.name === n.text) : undefined, set = q && hasAnn(q.annotations, 'Value')?.args.get('value');
        if (q && set?.type === 'string_literal') return confOf(strLit(set), q.type, name);
        const r = ev(n, { m, depth: 4, stack: [] }, start)[0];
        return r?.kind === 'next' ? r.v : some;
      };
      const is = (n: Node | null) => n?.text.replace(/^this\./, '') === name;
      const bound = hasAnn(f.annotations, 'Value'), raw = bound?.args.get('value'), props = hasAnn(owner.annotations, 'ConfigurationProperties');
      if (props && !/(Set|List|Collection|Map)\b|\[\]$/.test(f.type)) {
        const pre = annStrings(props, ['prefix', 'value'], owner)[0], keys = [name, name.replace(/[A-Z]/g, (x) => `-${x.toLowerCase()}`)].map((k) => (pre ? `${pre}.${k}` : k));
        const lit = f.value && /^(true|false|string_literal)$/.test(f.value.type) ? (f.value.type === 'string_literal' ? strLit(f.value) : f.value.text) : f.type === 'boolean' && !f.value ? 'false' : '';
        const set = confOf(`\${${keys.find((k) => p.conf?.flat[k] != null) ?? keys[1]}:${lit}}`, f.type, name);
        fields.set(key, set);
        return set;
      }
      let v: Val = bound ? (raw?.type === 'string_literal' ? confOf(strLit(raw), f.type, name) : { ...some, conf: true, text: name }) : !f.value ? some : value(f.value);
      const set = bound ? null : v.k === 'null' || !f.value ? descendants(owner.node, 'assignment_expression').filter((a) => is(a.childForFieldName('left'))).at(-1)?.childForFieldName('right') : null;
      if (set) v = value(set);
      // A flag that is also assigned elsewhere is configuration, not a constant.
      else if (v.k === 'bool' && descendants(owner.node, 'assignment_expression').some((a) => is(a.childForFieldName('left')))) v = { ...some, text: name };
      if (/(Set|List|Collection)\b|\[\]$/.test(f.type)) {
        if (v.k !== 'set') v = { k: 'set', items: [], more: true, ...(v.conf ? { conf: true } : {}) };
        for (const a of descendants(owner.node, 'method_invocation')) if (/^(add|addAll)$/.test(a.childForFieldName('name')!.text) && is(a.childForFieldName('object'))) v = listOf([v, ...(a.childForFieldName('arguments')?.namedChildren ?? []).map(value)]);
      }
      if (v.k === 'null' || v.k === 'obj') v = { ...v, k: 'obj', text: name };
      fields.set(key, v);
      return v;
    };

    const ev = (n: Node, fr: Frame, st: Walk): Step[] => {
      if (--fuel < 0) throw OUT_OF_FUEL;
      const kid = (f: string) => n.childForFieldName(f)!;
      switch (n.type) {
        case 'string_literal': return [next(st, { k: 'str', s: patternLit(n) })];
        case 'true': case 'false': return [next(st, bool(n.type === 'true'))];
        case 'null_literal': return [next(st, { k: 'null' })];
        case 'parenthesized_expression': case 'condition': return ev(n.namedChildren[0], fr, st);
        case 'cast_expression': return ev(kid('value'), fr, st);
        case 'unary_expression': return kid('operator').text === '!' ? test(n, fr, st, (b, s) => [next(s, bool(b))]) : [next(st)];
        case 'ternary_expression': return test(kid('condition'), fr, st, (b, s) => ev(kid(b ? 'consequence' : 'alternative'), fr, s));
        case 'assignment_expression': return then(ev(kid('right'), fr, st), (v, s) => (s.env.has(kid('left').text) ? [next({ ...s, env: new Map(s.env).set(kid('left').text, v) }, v)] : [next(s, v)]));
        case 'method_invocation': return call(n, fr, st);
        case 'identifier': {
          const known = st.env.get(n.text) ?? fieldVal(n.text, fr.m.self ?? fr.m.cls);
          if (known) return [next(st, known)];
          const init = fr.depth < 8 ? findInit(n, fr.m) : null;
          if (init) return ev(init, { ...fr, depth: fr.depth + 1 }, st);
          const far = constantOf(n.text, fr.m.cls);
          return [next(st, (far && fieldVal(far.f.name, far.c)) ?? { ...some, text: n.text })];
        }
        case 'field_access': {
          const known = p.mode === 'grpc' ? generated(n.text) : null;
          if (known) return [next(st, { k: 'str', s: known })];
          if (n.text.endsWith('AnyRequestMatcher.INSTANCE')) return [next(st, matcher('AnyRequestMatcher', [], []))];
          const o = kid('object').text, c = o === 'this' ? fr.m.self ?? fr.m.cls : classIn(o, fr.m.cls);
          return [next(st, (c && fieldVal(kid('field').text, c)) ?? { ...some, text: n.text })];
        }
        case 'array_access': return then(ev(kid('array'), fr, st), (v, s) => [next(s, v.k === 'set' ? { ...v, one: true } : { ...some, ...tags(v), text: n.text })]);
        case 'array_creation_expression': return n.childForFieldName('value') ? ev(kid('value'), fr, st) : [next(st, { k: 'set', items: [] })];
        case 'array_initializer': return evs(n.namedChildren, fr, st, (vs, s) => [next(s, listOf(vs))]);
        case 'object_creation_expression': return evs(n.childForFieldName('arguments')?.namedChildren ?? [], fr, st, (vs, s) => {
          const t = baseName(kid('type').text);
          if (/(Set|List)$/.test(t)) return [next(s, vs[0]?.k === 'set' ? vs[0] : { k: 'set', items: [], more: vs[0]?.k === 'obj' && !/^\d/.test(n.childForFieldName('arguments')!.namedChildren[0].text) })];
          if (/RequestMatcher$/.test(t) && !findClass(t, fr.m.cls.module)) return [next(s, matcher(t, vs, n.childForFieldName('arguments')?.namedChildren ?? []))];
          return [next(s, { ...some, ...tags(...vs), nn: true })];
        });
        case 'instanceof_expression': return then(ev(kid('left'), fr, st), (v, s) => [next(s, v.act ? (p.action?.cls ? bool(isKind(p.action.cls, n.childForFieldName('right')?.text ?? '')) : { ...some, req: true, text: n.text }) : v.k === 'null' ? bool(false, v) : /Http|Servlet|Request|Response/.test(n.childForFieldName('right')?.text ?? '') ? bool(true) : { ...some, ...tags(v), text: n.text })]);
        case 'binary_expression': {
          const op = kid('operator').text;
          if (op === '&&' || op === '||') return test(n, fr, st, (b, s) => [next(s, bool(b))]);
          return evs([kid('left'), kid('right')], fr, st, ([l, r], s) => {
            const both = { ...some, ...tags(l, r), text: n.text };
            if (op === '+') return [next(s, l.k === 'str' && r.k === 'str' ? { k: 'str', s: l.s! + r.s! } : l.k === 'path' ? l : r.k === 'path' && l.s === '' ? r : both)];
            // uri.indexOf("/login") >= 0 is contains()
            const at = `${op}${kid('right').text}`;
            if (l.idx) return [next(s, /^(>=0|>-1|!=-1)$/.test(at) ? { ...l, idx: false } : /^(<0|==-1)$/.test(at) ? (l.k === 'bool' ? { ...l, b: !l.b, idx: false } : { ...l, idx: false }) : { ...both, req: true })];
            if (op !== '==' && op !== '!=') return [next(s, both)];
            const [a, b] = l.k === 'null' ? [r, l] : [l, r];
            const same = b.k === 'null' ? (a.k === 'null' ? true : a.k !== 'obj' || a.nn || (a.cred && p.signed) ? false : null) : a.k === 'str' && b.k === 'str' ? a.s === b.s : a.k === 'bool' && b.k === 'bool' ? a.b === b.b : a.k === 'null' ? false : null;
            return [next(s, same == null ? both : bool(same === (op === '=='), { k: 'obj', ...tags(l, r) }))];
          });
        }
        default: return [next(st, { ...some, text: n.text })];
      }
    };

    /** A string test on the request path or method, or on a string: startsWith, equals, membership in a list. */
    const compare = (op: string, a: Val, b: Val, text: string, st: Walk): Step[] => {
      const lits = (v: Val) => (v.k === 'str' ? [v.s!] : v.k === 'set' ? v.items! : null);
      const unknown = [next(st, { ...some, ...tags(a, b), text })];
      if (b.k === 'null' || a.k === 'null') return [next(st, bool(false, { k: 'obj', ...tags(a, b) }))];
      const [subject, list] = a.k === 'path' || a.k === 'verb' ? [a, lits(b)] : (b.k === 'path' || b.k === 'verb') && (op.startsWith('equals') || a.k === 'set') ? [b, lits(a)] : [null, null];
      if (!subject) {
        const x = lits(a), y = lits(b);
        if (!x || !y || a.more || b.more || !/^(startsWith|endsWith|contains|equals|equalsIgnoreCase)$/.test(op)) return unknown;
        return [next(st, bool(x.some((s) => y.some((t) => (a.k === 'set' ? s === t : pathTest(op, t, [s]) === true)))))];
      }
      if (!list) return unknown;
      const how = a.k === 'set' ? 'equals' : op;
      const verb = subject.k === 'verb', on = (s: string, ps: string[] | undefined) => pathMeets(how, s, ps ?? p.paths);
      // The context path is in front of some of the request's paths and not of others; cut in an unknown place, both must agree.
      const onPath = (s: string) => (subject.at === 'uri' ? on(s, p.full) : subject.at === 'app' ? on(s, p.app) : subject.at === 'loose' && on(s, p.full) !== on(s, p.paths) ? null : on(s, p.paths));
      // A servlet that takes every method: a filter that lets GET through lets it through here. Preflight does not count.
      const one = (s: string) => (verb ? (p.verb === 'ANY' ? (/^(OPTIONS|HEAD|TRACE)$/i.test(s) ? false : 'part') : s.toUpperCase() === p.verb) : onPath(s));
      const rs = list.map((s) => ({ s, r: one(s) }));
      const yes = rs.find((x) => x.r === true);
      if (!yes && rs.some((x) => x.r === 'part')) return [next(st, { ...some, ...(verb ? { verb: true } : { part: true }), text })];
      if (!yes && (rs.some((x) => x.r === null) || a.more || b.more)) return [next(st, { ...some, req: true, text })];
      return [next({ ...st, hits: [...st.hits, { s: yes?.s ?? list.slice(0, 3).join(', '), b: !!yes }] }, bool(!!yes))];
    };

    const run = (m: JMethod, args: Val[], fr: Frame | null, st: Walk): Step[] => {
      const env = new Map(m.params.map((q, i) => [q.name, args[i] ?? { k: 'obj' as const, ...(/Request|Response|Context|Chain|Session/.test(q.type) ? { nn: true } : { req: true }) }]));
      const inside: Frame = { m, depth: (fr?.depth ?? 0) + 1, stack: [...(fr?.stack ?? []), m.node.id], inTry: fr?.inTry };
      // The body of a lambda may be a bare expression.
      const rs = /^(block|constructor_body)$/.test(m.body!.type) ? exec(m.body!, inside, { ...st, env }) : ev(m.body!, inside, { ...st, env });
      return rs.map((r) => ({ kind: r.kind === 'throw' ? 'throw' : 'next', v: r.kind === 'return' ? r.v : some, st: { ...r.st, env: st.env }, type: r.type }));
    };

    /** The text of a Metadata.Key, a constant or made in place; null when it cannot be read. */
    const metaKey = (n: Node | undefined, fr: Frame): string | null => {
      const c = fr.m.self ?? fr.m.cls, far = n?.type === 'field_access' ? classIn(n.childForFieldName('object')!.text, fr.m.cls) : null;
      const at = n?.type === 'identifier' ? findInit(n, fr.m) ?? fieldOf(c, n.text)?.value ?? constantOf(n.text, fr.m.cls)?.f.value : n?.type === 'field_access' ? fieldOf(n.childForFieldName('object')!.text === 'this' ? c : far, n.childForFieldName('field')!.text)?.value : n;
      const of = at && [...(at.type === 'method_invocation' ? [at] : []), ...descendants(at, 'method_invocation')].find((x) => /Key\s*\.\s*of\s*\(/.test(x.text) && x.childForFieldName('name')!.text === 'of');
      const text = of ? evalStr(of.childForFieldName('arguments')!.namedChildren[0], { cls: far ?? fr.m.cls, method: fr.m }) : '';
      return text && !/[{}]/.test(text) ? text : null;
    };
    /** The full name of a method or service, from the constants of generated code. */
    const generated = (text: string): string | null => {
      const m = /^(?:[\w.]+\.)?(\w+)Grpc\s*\.\s*(?:(SERVICE_NAME)|get(\w+)Method\(\)\s*\.\s*getFullMethodName\(\))$/.exec(text);
      if (!m) return null;
      const def = servedBy(ctx, m[1], [], self.file);
      return m[2] ? def.full : `${def.full}/${rpcName(def, m[3]) ?? m[3]}`;
    };
    const call = (n: Node, fr: Frame, st0: Walk): Step[] => {
      const known = p.mode === 'grpc' ? generated(n.text) : null;
      if (known) return [next(st0, { k: 'str', s: known })];
      const name = n.childForFieldName('name')!.text, obj = n.childForFieldName('object'), argNodes = n.childForFieldName('arguments')?.namedChildren ?? [];
      const own = !obj || /^(this|super)$/.test(obj.text);
      return then(own ? [next(st0)] : ev(obj!, fr, st0), (recv0, s0) => evs(argNodes, fr, s0, (args0, st) => {
        let recv = recv0, args = args0;
        if (name === 'doFilter' && obj && args.length === 2) return [next({ ...st, passed: true })];
        if (p.mode === 'intercept' && /^(invoke|invokeActionOnly)$/.test(name) && obj && !args.length) return [next({ ...st, passed: true })];
        if (p.mode === 'grpc') {
          if (name === 'startCall' || (name === 'interceptCall' && /(^|\.)Contexts$/.test(obj?.text ?? ''))) return [next({ ...st, passed: true })];
          if (name === 'close' && args.length === 2 && obj) {
            const what = `${argNodes[0].text} ${argNodes[0].type === 'identifier' ? findInit(argNodes[0], fr.m)?.text ?? '' : ''}`;
            const out = /UNAUTHENTICATED/.test(what) ? '401' : /PERMISSION_DENIED/.test(what) ? '403' : /UNAVAILABLE|RESOURCE_EXHAUSTED|INTERNAL|DEADLINE/.test(what) ? 'busy' : 'other';
            return [next(st.out ? st : { ...st, out })];
          }
        }
        const targets = fr.depth < 8 ? calleesOf(n, fr.m).filter((t) => t.body && !fr.stack.includes(t.node.id)) : [];
        if (targets.length === 1) return run(targets[0], args, fr, st);
        if (targets.length) return fork(st, 'other', n.text, targets.map((t) => (s) => run(t, args, fr, s)));
        // A getter Lombok writes, or a record's, on a @ConfigurationProperties class.
        const held = obj && !args.length ? findClass(typeOf(obj, { cls: fr.m.cls, method: fr.m }), fr.m.cls.module) : null, prop = /^(?:is|get)([A-Z]\w*)$/.exec(name)?.[1];
        if (held && hasAnn(held.annotations, 'ConfigurationProperties')) {
          const v = fieldVal(prop ? prop[0].toLowerCase() + prop.slice(1) : name, held);
          if (v) return [next(st, v)];
        }
        if (p.mode === 'grpc' && name === 'interceptCall' && obj) return [next({ ...st, passed: true })];
        if (obj?.text === 'super' && /^(service|doFilter|doFilterInternal|intercept|doIntercept)$/.test(name)) return [next({ ...st, passed: true })];

        const first = argNodes[0], key = args[0]?.k === 'str' ? args[0].s! : first?.text ?? '';
        if (/^(sendError|setStatus|abortWith|sendRedirect|forward)$/.test(name)) {
          const init = (x: Node | null | undefined) => (x?.type === 'identifier' ? `${x.text} ${findInit(x, fr.m)?.text ?? ''}` : x?.text ?? '');
          const what = name === 'forward' ? init(obj) : `${init(first)} ${args[0]?.s ?? ''}`;
          const out = /^(sendRedirect|forward)$/.test(name) ? (SIGN_IN_PAGE.test(what) ? 'login' : 'away') : /\b(429|5\d\d)\b|TOO_MANY|UNAVAILABLE|INTERNAL/.test(what) ? 'busy' : /\b401\b|UNAUTHORIZED/.test(what) ? '401' : /\b403\b|FORBIDDEN/.test(what) ? '403' : name === 'setStatus' ? null : 'other';
          return [next(out && !(name === 'forward' && p.mode === 'handler') && (!st.out || st.out === 'away') ? { ...st, out } : st)];
        }

        // ---- what the request carries
        const type = () => baseName(typeOf(obj, { cls: fr.m.cls, method: fr.m }) ?? '');
        const header = CRED_HEADER.test(key) && !/csrf|xsrf/i.test(key);
        const val = ((): Val | null => {
          if (p.mode === 'grpc') {
            const [svc, rpc] = p.paths[0].split('/'), open: Val = { ...some, req: true, text: n.text };
            if (/^(get|getAll|containsKey)$/.test(name) && args.length === 1) {
              if (/SSL_SESSION/.test(first.text)) return secret();
              if (type() === 'Metadata') {
                const k = metaKey(first, fr);
                return !CRED_HEADER.test(k ?? first.text) ? open : name === 'containsKey' ? { ...bool(!!p.signed), cred: true } : secret();
              }
            }
            if (name === 'getFullMethodName' && !args.length) return /Grpc\b/.test(obj?.text ?? '') ? open : { k: 'path' };
            if (name === 'getBareMethodName' || name === 'extractBareMethodName') return { k: 'str', s: rpc };
            if (name === 'getServiceName' || name === 'extractFullServiceName') return { k: 'str', s: svc };
            // Part of the name, or the name in another spelling: what is left of it is not followed.
            if ((recv.k === 'path' || args.some((a) => a.k === 'path')) && /^(substring\w*|split|to(Lower|Upper)Case|replace\w*|remove\w*|strip\w+)$/.test(name)) return open;
          }
          if (p.mode === 'intercept' && p.action) {
            if (name === 'getAction' && !args.length) return { k: 'obj', nn: true, act: true, req: true, text: n.text };
            const s = name === 'getActionName' ? p.action.name : name === 'getNamespace' ? p.action.ns : name === 'getMethod' && /proxy/i.test(obj?.text ?? '') ? p.action.method : null;
            if (s != null && !args.length) return s.includes('*') ? { ...some, req: true, text: n.text } : { k: 'str', s };
          }
          if (/^(getHeaders?|getHeaderString|getRequestHeader|getHeaderValue|getFirst)$/.test(name) && args.length) return header ? secret() : { ...some, req: true, text: n.text };
          if (/^(get|getOrDefault|containsKey)$/.test(name) && args.length && /[hH]eaders(\(\))?$/.test(obj?.text ?? '')) return !header ? { ...some, req: true, text: n.text } : name === 'containsKey' ? { ...bool(!!p.signed), cred: true } : secret();
          if (name === 'getParameter' || name === 'getQueryParam') return p.mode !== 'handler' && /token|api[-_]?key|signature|ticket|jwt/i.test(key) && !/csrf|xsrf/i.test(key) ? secret() : { ...some, req: true, text: n.text };
          if (name === 'getCookies') return secret();
          if (name === 'getSession') return first?.text === 'false' ? secret({ k: 'session' }) : { k: 'session' };
          if (name === 'containsKey' && recv.k === 'session') return USER_KEY.test(key) ? { ...bool(!!p.signed), cred: true } : { ...some, text: n.text };
          if ((/^(getAttribute|getValue)$/.test(name) && args.length && (recv.k === 'session' || type() === 'HttpSession')) || (name === 'get' && args.length === 1 && recv.k === 'session')) return USER_KEY.test(key) && !/csrf|xsrf/i.test(key) ? secret() : p.signed ? some : { k: 'null' };
          if (/^(getAttribute|getProperty)$/.test(name) && args.length && /Request/.test(type())) return USER_KEY.test(key) || /X509/i.test(key) ? secret() : { ...some, text: n.text };
          if (/^(getRemoteUser|getUserPrincipal|getAuthType|getCallerPrincipal|getAuthentication)$/.test(name)) return secret();
          if (/^(isUserInRole|isCallerInRole)$/.test(name)) return { k: 'bool', b: !!p.signed && p.role !== false, cred: true, role: true };
          if (name === 'isNew' && recv.k === 'session') return { ...bool(!p.signed), cred: true };
          if (name === 'isRequestedSessionIdValid') return { ...bool(!!p.signed), cred: true };
          if (/^(getRequestURI|getRequestURL|getRequestUri|getAbsolutePath)$/.test(name)) return { k: 'path', at: 'uri' };
          if (/^(getServletPath|getPathInfo|getPathWithinApplication|getLookupPathForRequest)$/.test(name)) return { k: 'path' };
          if (name === 'getPath' && recv.k === 'path') return recv;
          if (name === 'getPath' && /uri/i.test(`${obj?.text} ${type()}`)) return { k: 'path', at: /getRequestUR[IL]/i.test(obj?.text ?? '') ? 'uri' : p.mode === 'jax' ? 'app' : undefined };
          if (name === 'getProperty' && args.length && /^(Configurable)?Environment$|^PropertyResolver$/.test(type())) return args[0].k === 'str' ? confOf(`\${${args[0].s}${args[1]?.s ? `:${args[1].s}` : ''}}`, /Boolean\.class/.test(argNodes[1]?.text ?? '') ? 'boolean' : 'String', n.text) : { ...some, conf: true, text: n.text };
          if (name === 'getMethod' && !args.length && (/Request/.test(type()) || /req|ctx|context/i.test(obj?.text ?? ''))) return { k: 'verb' };
          if (/^(getRemoteAddr|getRemoteHost|getServerName|getLocalPort|getServerPort|isSecure|getQueryString)$/.test(name)) return { ...some, req: true, text: n.text };
          if (name === 'getContextPath') return { k: 'str', s: p.base ?? '' };
          if (name === 'getInitParameter') return p.params.has(key) ? { k: 'str', s: p.params.get(key)! } : { k: 'null' };
          return null;
        })();
        if (val) return [next(st, val)];
        if (/^(isAnnotationPresent|getAnnotation|findAnnotation)$/.test(name)) {
          const ann = /(\w+)\.class/.exec(argNodes.at(-1)?.text ?? '')?.[1];
          if (!ann || !p.anns) return [next(st, { ...some, req: true, text: n.text })];
          const of = `${obj?.text} ${type()}`, on = [...(/getResourceClass|getDeclaringClass|\bClass\b/.test(of) ? [] : p.anns.method), ...(/getResourceMethod|\bMethod\b/.test(of) && !/getDeclaringClass/.test(of) ? [] : p.anns.cls)].includes(ann);
          return [next({ ...st, hits: [...st.hits, { s: `@${ann}`, b: on }] }, name === 'isAnnotationPresent' ? bool(on) : on ? { k: 'obj', nn: true } : { k: 'null' })];
        }

        // ---- emptiness, optionals, collections, strings
        const statik = !!obj && /^((java|org|com)\.[\w.]*\.)?[A-Z]\w*$/.test(obj.text) && !st.env.has(obj.text) && !fieldOf(fr.m.self ?? fr.m.cls, obj.text);
        const empty = /^(isEmpty|isBlank|isNullOrEmpty|isNullOrBlank|isNull)$/.test(name);
        if (empty || /^(isNotEmpty|isNotBlank|hasText|hasLength|nonNull|isPresent)$/.test(name)) {
          const v = args[0] ?? recv;
          const is = v.k === 'null' ? true : v.k === 'set' && !v.more && !v.one ? !v.items!.length : v.k === 'str' ? !v.s : v.k !== 'obj' && v.k !== 'set' ? false : /[nN]ull$/.test(name) && v.nn ? false : null;
          return [next(st, is == null ? { ...some, ...tags(v), text: n.text } : bool(is === empty, { k: 'obj', ...tags(v), req: false }))];
        }
        if (name === 'ofNullable' || (name === 'of' && obj?.text === 'Optional')) return [next(st, args[0] ?? some)];
        if (name === 'orElse') return [next(st, recv.k === 'null' ? { ...(args[0] ?? some), ...tags(recv, args[0] ?? some) } : recv)];
        if (/^(orElseThrow|requireNonNull)$/.test(name)) {
          const v = statik ? args[0] ?? some : recv;
          return v.k === 'null' ? [{ kind: 'throw', v: some, st: v.cred ? { ...st, cred: true } : st, type: /new\s+([\w.]+)|([\w.]+)::new/.exec(argNodes[0]?.text ?? '')?.slice(1).find(Boolean) ?? null }] : [next(st, v)];
        }
        if (statik && args.length === 2 && STRING_TEST.test(name)) [recv, args] = name === 'matches' ? [args[1], [args[0]]] : [args[0], [args[1]]];
        if (name === 'indexOf' && recv.k === 'path') return compare('contains', recv, args[0] ?? some, n.text, st).map((r) => ({ ...r, v: { ...r.v, idx: true } }));
        if (statik && /^(anyOf|allOf|not)$/.test(name) && obj!.text === 'RequestMatchers') return [next(st, matcher(name === 'anyOf' ? 'OrRequestMatcher' : name === 'allOf' ? 'AndRequestMatcher' : 'NegatedRequestMatcher', args, argNodes))];
        if (statik && /^(antMatcher|regexMatcher|pathPattern)$/.test(name) && /RequestMatcher$/.test(obj!.text)) return [next(st, matcher(name === 'regexMatcher' ? 'Regex' : 'AntPath', args, argNodes))];
        if (/^(matches|matcher)$/.test(name) && args.length === 1 && (recv.k === 'match' || (recv.k === 'set' && recv.one && recv.ms))) return matched(recv, n.text, st);
        if (name === 'isMatch' && recv.k === 'bool') return [next(st, recv)];
        // Some other object that picks requests: not a question about the caller.
        if (/^(matches|matcher)$/.test(name) && args.length === 1 && args[0].k === 'obj' && !statik && /Request$/.test(baseName(typeOf(argNodes[0], { cls: fr.m.cls, method: fr.m }) ?? ''))) return [next(st, { ...some, req: true, text: n.text })];
        if (/^(match|matches|matchStart)$/.test(name) && !statik && args.length === 2 && args[1].k === 'path') return compare('ant', args[1], args[0], n.text, st);
        if (name === 'compile' && args[0]?.k === 'str') return [next(st, { k: 'regex', s: args[0].s })];
        if (recv.k === 'regex') return name === 'matcher' ? [next(st, args[0]?.k === 'path' ? { ...recv, one: true, at: args[0].at } : { ...some, ...tags(...args), text: n.text })] : recv.one && /^(matches|find|lookingAt)$/.test(name) ? compare(name === 'matches' ? 'matches' : 'find', { k: 'path', at: recv.at }, { k: 'str', s: recv.s }, n.text, st) : [next(st, { ...some, req: true, text: n.text })];
        if (STRING_TEST.test(name) && args.length >= 1) return compare(name, recv, args[0], n.text, st);
        if (/^(anyMatch|noneMatch)$/.test(name) && first) {
          const each: Val = recv.k === 'set' ? { ...recv, one: true } : { ...some, req: true };
          const rs = first.type === 'method_reference' ? then(ev(first.namedChildren[0], fr, st), (v, s) => compare(first.text.split('::')[1].trim(), v, each, n.text, s))
            : first.type === 'lambda_expression' && first.childForFieldName('body')!.type !== 'block' ? then(ev(first.childForFieldName('body')!, fr, { ...st, env: new Map(st.env).set(first.childForFieldName('parameters')!.text.replace(/[()\s]/g, ''), each) }), (v, s) => [next({ ...s, env: st.env }, v)]) : [next(st, { ...some, req: true, text: n.text })];
          return name === 'anyMatch' ? rs : then(rs, (v, s) => [next(s, v.k === 'bool' ? { ...v, b: !v.b } : v)]);
        }
        if (/^(next|nextElement|nextToken)$/.test(name) && recv.k === 'set') return [next(st, { ...recv, one: true })];
        if (recv.k === 'set' && /^(stream|iterator|parallelStream|collect|toList|map|sorted|distinct|trimResults)$/.test(name)) return [next(st, recv)];
        if (statik && /^(of|asList|stream|copyOf|unmodifiable\w+|singleton(List)?|newHashSet|newArrayList)$/.test(name)) return [next(st, listOf(args))];
        if (name === 'split' && recv.k === 'str') {
          let sep: string | RegExp = args[0]?.s ?? ',';
          try { sep = new RegExp(sep); } catch { /* not a JavaScript pattern: split on the text itself */ }
          return [next(st, { k: 'set', items: recv.s!.split(sep).map((x) => x.trim()).filter(Boolean) })];
        }
        if (/^(substring|trim|strip|toLowerCase|toUpperCase|toString|intern|replace\w*|concat|normalize|valueOf|decode|cleanPath|removeStart|removeEnd|strip(Start|End))$/.test(name)) {
          const v = statik ? args[0] ?? some : recv;
          // Taking the context path off a request URI leaves the path inside the application.
          const off = v.at === 'uri' && (argNodes.some((a) => /co?nte?xt|ctx/i.test(a.text)) || args.slice(statik ? 1 : 0, statik ? 2 : 1).some((a) => a.k === 'str' && !!a.s && a.s === p.base));
          if (v.k === 'path') return [next(st, off ? { ...v, at: undefined } : v.at === 'uri' && /^(substring|remove|strip(Start|End))/.test(name) ? { ...v, at: 'loose' } : v)];
          if (v.k === 'null') return [next(st, v)];
          if (v.k === 'str' && /^(trim|strip|toString|intern|valueOf|toLowerCase)$/.test(name)) return [next(st, name === 'toLowerCase' ? { ...v, s: v.s!.toLowerCase() } : v)];
        }
        if (recv.k === 'null') return [next(st, /^has(Next|MoreElements)$/.test(name) ? bool(false, recv) : recv)];
        // Library code handed an absent credential: verification fails, anything else in a try block may.
        const seen = { ...some, ...tags(recv, ...args), text: n.text };
        const fails = !p.signed && args.some((a) => a.cred && a.k !== 'bool') && (/verif|valid|parse|decod|require|authenti|check|introspect|decrypt/i.test(name) || (fr.inTry && !/^(put|set\w*|add\w*|withValue|info|debug|warn|error|trace|log|append|print\w*)$/.test(name)));
        return fails ? fork({ ...st, cred: true }, 'cred', n.text, [(s) => [{ kind: 'throw', v: some, st: s, type: null }], (s) => [next(s, seen)]]) : [next(st, seen)];
      }));
    };

    const seq = (ns: readonly Node[], fr: Frame, st: Walk) => ns.reduce((rs, n) => then(rs, (_v, s) => exec(n, fr, s)), [next(st)]);
    /** Variables declared inside a block end with it. */
    const leave = (before: Walk, rs: Step[]) => rs.map((r) => ({ ...r, st: { ...r.st, env: [...before.env].every(([k, v]) => r.st.env.get(k) === v) ? before.env : new Map([...before.env].map(([k]) => [k, r.st.env.get(k)!])) } }));
    const loop = (rs: Step[]) => rs.map((r) => (r.kind === 'break' || r.kind === 'continue' ? { ...r, kind: 'next' as const } : r));

    const exec = (n: Node, fr: Frame, st: Walk): Step[] => {
      if (--fuel < 0) throw OUT_OF_FUEL;
      const kid = (f: string) => n.childForFieldName(f);
      switch (n.type) {
        case 'block': case 'constructor_body': return leave(st, seq(n.namedChildren, fr, st));
        case 'synchronized_statement': return exec(kid('body')!, fr, st);
        case 'labeled_statement': return exec(n.namedChildren.at(-1)!, fr, st);
        case 'expression_statement': return then(ev(n.namedChildren[0], fr, st), (_v, s) => [next(s)]);
        case 'local_variable_declaration': return n.namedChildren.filter((c) => c.type === 'variable_declarator').reduce((rs, d) => then(rs, (_x, s) => {
          const value = d.childForFieldName('value');
          return then(value ? ev(value, fr, s) : [next(s, { k: 'null' })], (v, x) => [next({ ...x, env: new Map(x.env).set(d.childForFieldName('name')!.text, v) })]);
        }), [next(st)]);
        case 'if_statement': {
          const alt = kid('alternative');
          const rs = test(kid('condition')!, fr, st, (b, s) => (b ? exec(kid('consequence')!, fr, s) : alt ? exec(alt, fr, s) : [next(s)]));
          // An if that only logs decides nothing: its condition is no evidence either way.
          return !descendants(n, ['assignment_expression', 'return_statement', 'throw_statement']).length && rs.every((r) => r.kind === 'next' && r.st.passed === st.passed && r.st.out === st.out) ? [next(st)] : rs;
        }
        case 'return_statement': {
          const e = n.namedChildren[0];
          if (!e) return [{ kind: 'return', v: some, st }];
          const s = p.mode === 'handler' && /(status|build)\w*\s*\(/.test(e.text) && /\b40[13]\b|UNAUTHORIZED|FORBIDDEN/.test(e.text) ? { ...st, out: '403' } : st;
          return then(ev(e, fr, s), (v, x) => [{ kind: 'return', v, st: x }]);
        }
        case 'throw_statement': return then(ev(n.namedChildren[0], fr, st), (_v, s) => [{ kind: 'throw', v: some, st: s, type: n.namedChildren[0].type === 'object_creation_expression' ? baseName(n.namedChildren[0].childForFieldName('type')!.text) : typeOf(n.namedChildren[0], { cls: fr.m.cls, method: fr.m }) }]);
        case 'break_statement': return [{ kind: 'break', v: some, st }];
        case 'continue_statement': return [{ kind: 'continue', v: some, st }];
        case 'try_statement': case 'try_with_resources_statement': {
          const clauses = n.namedChildren.filter((c) => c.type === 'catch_clause');
          const types = clauses.map((c) => descendants(c, 'catch_type')[0]?.namedChildren.map((t) => baseName(t.text)) ?? []);
          const inner = { ...fr, inTry: fr.inTry || clauses.length > 0 };
          const body = then(n.type === 'try_statement' ? [next(st)] : seq(kid('resources')?.namedChildren.filter((r) => r.childForFieldName('value')).map((r) => r.childForFieldName('value')!) ?? [], inner, st), (_v, s) => exec(kid('body')!, inner, s));
          const caught = body.flatMap((r): Step[] => {
            if (r.kind !== 'throw' || !clauses.length) return [r];
            const s = leave(st, [r])[0].st;
            const go = (i: number) => (x: Walk) => leave(st, exec(clauses[i].childForFieldName('body')!, fr, x));
            if (!r.type) return clauses.length === 1 ? go(0)(s) : fork(s, 'other', `which exception ${n.type === 'try_statement' ? 'the check' : 'it'} throws`, clauses.map((_c, i) => go(i)));
            const supers = [r.type, ...lineage(findClass(r.type, fr.m.cls.module) ?? self).map((k) => k.superclass && baseName(k.superclass)), 'Exception', 'Throwable', ...(/^(IOException|ServletException)$/.test(r.type) ? [] : ['RuntimeException'])];
            const i = types.findIndex((ts) => ts.some((t) => supers.includes(t)));
            return i < 0 ? [r] : go(i)(s);
          });
          const fin = n.namedChildren.find((c) => c.type === 'finally_clause')?.namedChildren[0];
          return fin ? caught.flatMap((r) => exec(fin, fr, { ...r.st }).map((x) => (x.kind === 'next' ? { ...r, st: x.st } : x))) : caught;
        }
        case 'enhanced_for_statement': return then(ev(kid('value')!, fr, st), (v, s0) => {
          const s = v.cred ? { ...s0, cred: true } : s0;
          if (v.k === 'null') return [next(s)];
          const once = (x: Walk, item: Val) => leave(s, loop(exec(kid('body')!, fr, { ...x, env: new Map(x.env).set(kid('name')!.text, item) })));
          if (v.k !== 'set') return fork(s, v.cred ? 'cred' : v.req || REQUEST_WORDS.test(kid('value')!.text) ? 'req' : 'other', `${kid('value')!.text} holds an entry`, [(x) => once(x, { ...some, ...tags(v), text: kid('name')!.text }), (x) => [next(x)]]);
          // Every known entry at once: a loop that looks for a match finds it wherever it is.
          return v.items!.length || v.more ? once(s, { ...v, one: true }) : [next(s)];
        });
        case 'for_statement': case 'while_statement': case 'do_statement': {
          const init = kid('init');
          const s1 = init?.type === 'local_variable_declaration' ? exec(init, fr, st) : [next(st)];
          return leave(st, then(s1, (_v, s) => {
            const c = n.type === 'do_statement' ? null : kid('condition');
            const once = (x: Walk) => loop(exec(kid('body')!, fr, x));
            return c ? then(ev(c, fr, s), (v, x) => (v.k === 'bool' && !v.b ? [next(v.cred ? { ...x, cred: true } : x)] : v.k === 'null' ? [next(x)] : once(x))) : once(s);
          }));
        }
        case 'switch_expression': case 'switch_statement': return then(ev(kid('condition')!, fr, st), (v, s) => {
          const groups = kid('body')!.namedChildren.filter((g) => /^switch_(block_statement_group|rule)$/.test(g.type));
          const labels = groups.map((g) => g.namedChildren.filter((c) => c.type === 'switch_label').map((c) => c.text).join(' '));
          const from = (i: number) => (x: Walk) => loop(seq(groups.slice(i, groups[i].type === 'switch_rule' ? i + 1 : undefined).flatMap((g) => g.namedChildren.filter((c) => c.type !== 'switch_label')), fr, x));
          const fallback = labels.findIndex((l) => /\bdefault\b/.test(l));
          if (v.k === 'verb' && p.verb !== 'ANY') {
            const i = labels.findIndex((l) => new RegExp(`\\b${p.verb}\\b`).test(l));
            const at = i >= 0 ? i : fallback;
            return at < 0 ? [next(s)] : from(at)({ ...s, hits: [...s.hits, { s: p.verb, b: i >= 0 }] });
          }
          return fork(s, v.cred ? 'cred' : v.req || v.k !== 'obj' ? 'req' : 'other', kid('condition')!.text, [...groups.map((_g, i) => from(i)), ...(fallback < 0 ? [(x: Walk) => [next(x)]] : [])]);
        });
        default: return [next(st)];
      }
    };

    // ---- the outcome: which leaves let the request through, and what the choices on the way there mean
    const start: Walk = { env: new Map(), passed: false, out: null, cred: false, role: false, picks: [], hits: [] };
    const passes = (r: Step) => {
      const { passed, out } = r.st;
      if (p.mode === 'filter' || p.mode === 'gate' || p.mode === 'intercept' || p.mode === 'grpc') return passed || out === 'busy' || (out === 'away' && !r.st.cred);
      if (r.kind === 'throw') return p.mode === 'handler' && !/Forbidden|NotAuthorized|Unauthori[sz]ed|AccessDenied|AuthenticationException|SecurityException/.test(r.type ?? '');
      return !out || out === 'busy' || (p.mode === 'handler' && !/^(401|403|login)$/.test(out));
    };
    const why = (r: Step) => {
      if (r.st.out && r.st.out !== 'busy' && r.st.passed) return 'goes on to the endpoint after rejecting (no return)';
      const yes = r.st.hits.filter((h) => h.b).at(-1), no = r.st.hits.filter((h) => !h.b).map((h) => h.s);
      return yes ? (yes.s.startsWith('@') ? `skips ${yes.s}` : `lets ${yes.s} through`) : !r.st.cred && no.length ? `only checks ${[...new Set(no)].slice(0, 4).join(', ')}` : 'lets requests without credentials through';
    };
    const fold = (rs: Step[], d: number): Verdict => {
      const pick = rs[0].st.picks[d];
      if (!pick) return passes(rs[0]) ? { v: 'open', notes: [], cred: false, role: false, why: why(rs[0]) } : { v: 'blocked', notes: [], cred: rs[0].st.cred, role: rs[0].st.role, why: '' };
      const parts = [...new Set(rs.map((r) => r.st.picks[d]?.n))].map((n) => fold(rs.filter((r) => r.st.picks[d]?.n === n), d + 1));
      const of = (v: Verdict['v']) => parts.find((x) => x.v === v && x.cred) ?? parts.find((x) => x.v === v);
      const shut = of('blocked'), open = of('open'), maybe = of('maybe');
      const mark = { cred: parts.some((x) => x.cred), role: parts.some((x) => x.role), why: (open ?? maybe)?.why ?? '' };
      const notes = (...more: string[]) => [...new Set([...parts.flatMap((x) => x.notes), ...more])];
      if (new Set(parts.map((x) => x.v)).size === 1) return { ...parts[0], ...mark, notes: notes() };
      if (pick.kind === 'cred') return shut ?? { ...maybe!, ...mark };
      if (pick.kind === 'verb' && open) return { ...open, why: `lets some HTTP methods through: ${pick.text}` };
      if (pick.kind === 'switch') return { v: 'maybe', ...mark, notes: notes(`is on or off by a setting this source gives no value for: ${pick.text}`) };
      if (pick.kind === 'req') return { v: 'maybe', ...mark, notes: notes(`may let this request through, on a condition that could not be resolved: ${pick.text}`) };
      if (!shut || maybe) return { v: 'maybe', ...mark, notes: notes() };
      return { v: 'blocked', ...mark, notes: notes(pick.kind === 'part' ? `lets some of these URLs through: ${pick.text}` : `also depends on ${pick.text}`) };
    };
    try {
      const top = (m: JMethod, st: Walk) => run({ ...m, self }, [], null, st);
      const main = (st: Walk) => (entry.name === 'isAccessAllowed' ? then(top(entry, st), (v, s) => branch(v, entry.name, s, (b, x) => [next({ ...x, passed: b })])) : top(entry, st));
      const skip = p.mode === 'filter' ? methodsOf(self, 'shouldNotFilter').find((x) => x.body) : undefined;
      choosing = !!skip;
      const skipped = skip ? top(skip, start) : [];
      choosing = false;
      const leaves = skip ? then(skipped, (v, s) => branch(v.cred || v.conf || v.part || v.verb ? v : { ...v, req: true }, 'shouldNotFilter', s, (b, x) => (b ? [next({ ...x, passed: true })] : main(x)))) : main(start);
      const end = fold(leaves, 0), why2 = given.size && end.why ? `${end.why} (${[...given].join(', ')})` : end.why;
      return { ...end, why: why2, notes: end.v === 'open' || !given.size ? end.notes : [...end.notes, `runs with ${[...given].join(', ')}`], stops: leaves.some((r) => !passes(r) && r.st.cred), passes: leaves.some(passes) };
    } catch (e) {
      if (e !== OUT_OF_FUEL) throw e;
      const cred = /getHeader|getSession|getCookies|getUserPrincipal|getRemoteUser/.test(reachText(entry).text);
      return { v: 'maybe', notes: ['has too many branches to follow'], cred, role: false, why: '', stops: cred, passes: true };
    }
  }

  /** What a request filter does for authentication, from its code: the credential it reads, the check, the rejection. */
  function inspectFilter(c: JClass): FilterFacts {
    const hit = filterFacts.get(c);
    if (hit) return hit;
    const m = ['doFilterInternal', 'doFilter', 'filter', 'isAccessAllowed'].flatMap((n) => methodsOf(c, n)).find((x) => x.body);
    const { text, headers } = m ? reachText({ ...m, self: c }) : { text: '', headers: [] };
    const has = (re: RegExp) => re.test(text);
    const jwt = has(/\bJwts\s*\.\s*parser|parseClaimsJws|parseSignedClaims|\bJWT\s*\.\s*require|JWTVerifier|SignedJWT|JWSVerifier|JwtConsumer|JwtDecoder|\bjwt\w*\s*\.\s*(verify|validate|parse|decode)/i);
    const authHeader = headers.some((h) => /authorization/i.test(h)) || has(/HttpHeaders\s*\.\s*AUTHORIZATION/);
    const apiKey = headers.some((h) => /api[-_]?key/i.test(h));
    const token = headers.some((h) => /token|x-auth|session|client-?id|signature/i.test(h) && !/csrf|xsrf/i.test(h));
    const basic = has(/"Basic\b|BASIC_AUTH|BasicAuth/i);
    const cert = has(/X509Certificate/);
    const session = has(/getSession\s*\(/) && has(/getAttribute\s*\(/) || has(/getRemoteUser\s*\(|getUserPrincipal\s*\(/);
    const cookie = has(/getCookies\s*\(/);
    const aborts = has(/\b40[13]\b|UNAUTHORIZED|FORBIDDEN|NotAuthorizedException|ForbiddenException/) && has(/abortWith\s*\(|sendError\s*\(|setStatus\s*\(|\bthrow\b/);
    const entry = m ? { ...m, self: c } : null;
    // Authentication: somewhere it turns a caller without credentials away, and a caller with them gets through.
    const any: Probe = { mode: m?.name === 'filter' ? 'jax' : 'filter', verb: 'ANY', paths: ['**'], params: new Map() };
    const isAuth = !!entry && !OTHER_FILTER.test(c.name) && !!follow(entry, any).stops && !!follow(entry, { ...any, signed: true }).passes;
    const mechanism = !isAuth ? null : jwt ? 'JWT_Custom' : cert ? 'mTLS_Client_Cert' : basic && authHeader ? 'HTTP_Basic' : authHeader ? (/jwt|token|bearer/i.test(c.name) ? 'JWT_Custom' : 'Custom_Filter') : apiKey ? 'API_Key' : token ? 'Custom_Filter' : session || cookie ? 'Session_Cookie' : 'Custom_Filter';
    const reads = [
      authHeader && 'reads the Authorization header', apiKey && `reads ${headers.find((h) => /api[-_]?key/i.test(h))}`, token && !apiKey && !authHeader && `reads ${headers.find((h) => /token|x-auth|session|client-?id|signature/i.test(h))}`,
      jwt && 'verifies a JWT', cert && 'reads the client certificate', session && 'checks the session', cookie && !session && 'reads a cookie',
    ].filter(Boolean);
    const rejects = aborts ? `rejects with ${has(/\b401\b|UNAUTHORIZED|NotAuthorizedException/) ? 401 : 403}` : has(/sendRedirect\s*\(/) ? 'redirects when not signed in' : 'stops requests that fail the check';
    const facts: FilterFacts = {
      name: c.name, cls: c, entry, mechanism, note: `${c.name}: ${[...reads, rejects].join(', ')}`, roles: has(/isUserInRole\s*\(|RolesAllowed\.class/),
      idle: isAuth || OTHER_FILTER.test(c.name) ? null : jwt || authHeader || apiKey || token || basic ? `${c.name} ${reads.join(', ')}, but lets requests without credentials through`
        : aborts && /auth|secur|access|guard|permi/i.test(c.name) ? `${c.name} rejects some requests, on a check that reads no credential in this source` : null,
      cite: ctx.cite(c.file, m?.node.childForFieldName('name') ?? c.node.childForFieldName('name') ?? c.node, false),
    };
    facts.cite.snippet = c.fqcn.includes('@') ? `filter made in ${c.name}()` : `class ${c.name}`;
    filterFacts.set(c, facts);
    return facts;
  }
  /** A filter's part in one request: the protection it adds, or a note on why it adds none. */
  function filterOn(f: FilterFacts, probe: Omit<Probe, 'mode'>, bound = ''): { layer?: Layer; note?: string } {
    const cites = [f.cite, ...(f.at ? [f.at] : [])];
    if (!f.mechanism) return f.idle ? { note: f.idle } : {};
    if (!f.entry) return { layer: { mechanism: f.mechanism, by: f.name, note: f.note, cites } };
    const key = [f.cls!.fqcn, probe.conf?.of, probe.base, probe.verb, probe.paths, '|', probe.full, probe.app, [...(probe.anns?.method ?? [])], '|', [...(probe.anns?.cls ?? [])], [...probe.params]].join();
    const v = verdicts.get(key) ?? verdicts.set(key, follow(f.entry, { ...probe, mode: f.entry.name === 'filter' ? 'jax' : 'filter' })).get(key)!;
    if (v.v === 'open') return { note: `${f.name} ${v.why}` };
    if (!v.cred) return { note: `${f.name} stops this request, but not over a credential` };
    return { layer: { mechanism: v.v === 'maybe' ? 'Unknown' : f.mechanism, by: f.name, note: [f.note + bound, ...v.notes.map((n) => `${f.name} ${n}`)].join('; '), cites } };
  }

  // ---------- HTTP clients that build a request first ----------

  interface Scope { cls: JClass; method?: JMethod; bind?: Map<string, string> }
  /** again: the same call read without what the caller passed in. */
  interface HttpCall { verb: string; url: string; identity: string; req?: string | null; resp?: string | null; again?: () => HttpCall | null }

  /** Which of several values a reading takes; the first when nobody asks for the others. */
  function choose(key: string, n: number): number {
    if (n < 2) return 0;
    forks?.seen.set(key, n);
    return forks?.at.get(key) ?? 0;
  }
  /** What a reading of the code gives for every way through the branches it depends on, up to eight. */
  function everyWay<T>(f: () => T): T[] {
    const out: T[] = [], todo: Map<string, number>[] = [new Map()], before = forks;
    try {
      for (let i = 0; todo.length && out.length < 8 && i < 64; i++) {
        const at = todo.shift()!, seen = new Map<string, number>();
        forks = { at, seen };
        const v = f(), open = [...seen].find(([k]) => !at.has(k));
        if (!open) out.push(v);
        else for (let k = 0; k < open[1]; k++) todo.push(new Map(at).set(open[0], k));
      }
    } finally {
      forks = before;
    }
    return out;
  }
  /** The parts of a method around a node that may not run, innermost first: branches, loop bodies, catch blocks, cases. */
  function partsOf(n: Node): Node[] {
    const out: Node[] = [];
    for (let c: Node = n, p = n.parent; p && !/^(method_declaration|constructor_declaration|class_body)$/.test(c.type); c = p, p = p.parent)
      if ((p.type === 'if_statement' && p.childForFieldName('condition')?.id !== c.id) || (/^(while|for|enhanced_for)_statement$/.test(p.type) && p.childForFieldName('body')?.id === c.id) || /^(catch_clause|switch_block_statement_group|switch_rule|lambda_expression)$/.test(c.type)) out.push(c);
    return out;
  }
  /** Whether two places are in different branches of one if. */
  function apart(a: Node, b: Node): boolean {
    const on = partsOf(b);
    return partsOf(a).some((x) => x.parent!.type === 'if_statement' && on.some((y) => y.id !== x.id && y.parent!.id === x.parent!.id));
  }
  /** The declarations and assignments of a local variable that can be the one a use of it sees, latest first. */
  function reaching(name: string, use: Node, body: Node): { at: Node; v: Node | null; parts: Node[] }[] {
    const around = new Set(partsOf(use).map((x) => x.id)), out: { at: Node; v: Node | null; parts: Node[] }[] = [];
    const leaves = (b: Node) => /^(return|throw|break|continue)_statement$/.test((b.type === 'block' ? b.namedChildren.filter((c) => !/comment/.test(c.type)).at(-1) : b)?.type ?? '');
    /** An if whose every branch gives the variable a value or goes away. */
    const settled = (s: Node): boolean => [s.childForFieldName('consequence'), s.childForFieldName('alternative')].every((b) => !!b && (leaves(b) || out.some((o) => o.parts[0]?.id === b.id) || (b.type === 'if_statement' && settled(b))));
    const sets = [...descendants(body, ['variable_declarator', 'resource'])].filter((d) => d.childForFieldName('name')?.text === name).map((d) => ({ at: d, v: d.childForFieldName('value') }))
      .concat(descendants(body, 'assignment_expression').filter((a) => a.childForFieldName('left')?.text === name && a.childForFieldName('operator')?.text !== '+=').map((a) => ({ at: a, v: a.childForFieldName('right') })))
      .filter((d) => d.at.endIndex <= use.startIndex).sort((a, b) => b.at.startIndex - a.at.startIndex);
    for (const d of sets) {
      const all = partsOf(d.at), parts = all.filter((x) => !around.has(x.id)), ids = new Set(all.map((x) => x.id));
      if (apart(d.at, use) || parts.some(leaves) || out.some((o) => o.parts.every((x) => ids.has(x.id)))) continue;
      if (out.some((o) => o.parts.some((x) => x.parent!.type === 'if_statement' && x.parent!.startIndex > d.at.startIndex && settled(x.parent!) && partsOf(x.parent!).every((y) => ids.has(y.id) || around.has(y.id))))) continue;
      out.push({ ...d, parts });
      if (!parts.length) break;
    }
    return out;
  }

  /** The value a local variable has at a point in the code (one of them, when branches give it several), or that of a field. plus: what += added to it. */
  function valueOf(n: Node, scope: Scope): { v: Node; scope: Scope; plus?: Node[]; local?: Node } | null {
    const name = n.type === 'field_access' ? (n.childForFieldName('object')?.text === 'this' ? n.childForFieldName('field')!.text : null) : n.type === 'identifier' ? n.text : null;
    if (!name) return null;
    const body = scope.method?.body;
    if (body && n.type === 'identifier') {
      const defs = reaching(name, n, body), given = defs.filter((d) => d.v && d.v.type !== 'null_literal');
      const def = given[choose(given.map((d) => d.parts.map((x) => x.id).join()).join('|'), given.length)];
      if (def) {
        const plus = descendants(body, 'assignment_expression').filter((a) => a.childForFieldName('operator')?.text === '+=' && a.childForFieldName('left')?.text === name && a.startIndex > def.at.startIndex && a.endIndex <= n.startIndex && !apart(a, def.at) && !apart(a, n)).map((a) => a.childForFieldName('right')!);
        return { v: def.v!, scope, local: def.at, ...(plus.length ? { plus } : {}) };
      }
      if (defs.length || scope.method!.params.some((p) => p.name === name)) return null;
    }
    const f = fieldOf(scope.cls, name);
    if (f?.value) return { v: f.value, scope: { cls: scope.cls } };
    // Set once in a constructor or an init method.
    const sets = f ? scope.cls.methods.flatMap((m) => (m.body ? descendants(m.body, 'assignment_expression').filter((a) => a.childForFieldName('left')?.text.replace(/^this\./, '') === name && !(m.params.some((p) => p.name === name) && a.childForFieldName('left')?.text === name)).map((a) => ({ v: a.childForFieldName('right')!, scope: { cls: scope.cls, method: m } })) : [])) : [];
    return sets.length === 1 ? sets[0] : null;
  }
  function withPath(url: string, p: string) { return (/^([a-z]+:\/\/)?[^/]*/i.exec(url)?.[0] ?? '') + joinPath('', p); }
  /** A URL however it is put together: new URL(..), URI.create(..), a URI or URL builder, a StringBuilder, or text. null: not an HTTP address. */
  function urlOf(n: Node | null, scope: Scope, depth = 0): string | null {
    if (!n || depth > 14) return '{?}';
    const args = n.childForFieldName('arguments')?.namedChildren ?? [];
    const of = (x: Node | null | undefined) => urlOf(x ?? null, scope, depth + 1);
    if (n.type === 'parenthesized_expression' || n.type === 'cast_expression') return of(n.namedChildren.at(-1));
    if (n.type === 'binary_expression' && n.childForFieldName('operator')?.text === '+') return (of(n.childForFieldName('left')) ?? '{?}') + (of(n.childForFieldName('right')) ?? '{?}');
    if (n.type === 'ternary_expression') return of(n.childForFieldName(['consequence', 'alternative'][choose(`?${n.id}`, 2)]));
    if (n.type === 'identifier' || n.type === 'field_access') {
      if (scope.bind?.has(n.text)) return scope.bind.get(n.text)!;
      const at = valueOf(n, scope);
      if (at && (at.local || /^(method_invocation|object_creation_expression|binary_expression|identifier|cast_expression|ternary_expression)$/.test(at.v.type)) && at.v.text !== n.text) {
        const own = urlOf(at.v, at.scope, depth + 1), v = own != null && at.plus ? own + at.plus.map((x) => urlOf(x, scope, depth + 1) ?? '{?}').join('') : own;
        // sb.append(..) statements between the declaration and the use.
        return v != null && at.v.type === 'object_creation_expression' && /StringBu(ilder|ffer)$/.test(at.v.childForFieldName('type')!.text) ? v + appended(n, scope, depth) : v == null ? null : onBuilder(n, at.v, scope, v);
      }
      return evalStr(n, scope);
    }
    if (n.type === 'object_creation_expression') {
      const t = baseName(n.childForFieldName('type')?.text ?? '');
      if (/^StringBu(ilder|ffer)$/.test(t)) return args.length && !/^\d+$/.test(args[0].text) ? of(args[0]) : '';
      if (t === 'HttpHost') {
        const p = args.map((a) => evalStr(a, scope)), num = args.map((a) => (/^\d+$/.test(a.text) ? a.text : null));
        const first = /^https?$/i.test(p[0] ?? '') && p.length > 1, port = num.find((x) => x);
        return `${first ? p[0] : /^https?$/i.test(p[2] ?? '') ? p[2] : 'http'}://${first ? p[1] : p[0] ?? '{?}'}${port ? `:${port}` : args.length > 1 && !first ? `:{${args[1].text.replace(/\W/g, '')}}` : ''}`;
      }
      if (/^(URL|URI)$/.test(t) && args.length === 2 && t === 'URL') {
        const base = of(args[0]) ?? '{?}', rest = evalStr(args[1], scope);
        return /^[a-z]+:/i.test(rest) ? rest : rest.startsWith('/') ? withPath(base, rest) : `${base.replace(/[^/]*$/, '') || `${base}/`}${rest}`;
      }
      if (/^(URL|URI)$/.test(t) && args.length > 2) {
        // new URL(protocol, host, [port,] file); new URI(scheme, [userInfo,] host, [port,] path, ...)
        const i = t === 'URI' && args.length === 7 ? 2 : 1, hasPort = /^-?\d+$|port/i.test(args[i + 1]?.text ?? '');
        const port = hasPort ? args[i + 1].text : null, file = args[i + (hasPort ? 2 : 1)];
        return `${evalStr(args[0], scope)}://${evalStr(args[i], scope)}${port && port !== '-1' ? `:${/^\d+$/.test(port) ? port : `{${port.replace(/\W/g, '')}}`}` : ''}${file && file.text !== 'null' ? joinPath('', evalStr(file, scope)) : ''}`;
      }
      return args[0] ? of(args[0]) : t === 'URIBuilder' ? '' : '{?}';
    }
    if (n.type !== 'method_invocation') return evalStr(n, scope);
    const name = n.childForFieldName('name')!.text, obj = n.childForFieldName('object');
    if (/^getResource(AsStream)?$|^getProtectionDomain$/.test(name)) return null;
    const stat = obj && /^(URI|URL|HttpUrl|UriComponentsBuilder|UriBuilder|ServletUriComponentsBuilder|String)$/.test(obj.text) ? obj.text : null;
    if (stat && stat !== 'String') return args[0] ? of(args[0]) : '';
    if (name === 'append' && obj) return (of(obj) ?? '') + (of(args[0]) ?? '{?}');
    if (obj && /^(setPath|path|appendPath|appendPathSegments|pathSegment|segment|addPathSegments?|addEncodedPathSegments?|resolve|setPathSegments|encodedPath|setHost|host|setScheme|scheme|setPort|port)$/.test(name)) {
      const u = of(obj);
      return u == null ? null : applied(name, args, u, scope);
    }
    if (obj && /^(toURL|toUri|toURI|build|newBuilder|toString|toUriString|toExternalForm|toASCIIString|encode|normalize|expand|buildAndExpand|trim|addParameter|setParameter|addParameters|setParameters|queryParam|queryParams|addQueryParameter|addEncodedQueryParameter|replaceQuery|query|setCustomQuery|fragment|setCharset|url|uri|intern)$/.test(name)) return of(obj);
    if (name === 'replace' && obj && args.length === 2) {
      const from = evalStr(args[0], scope), u = of(obj);
      return u == null ? null : u.split(from).join(evalStr(args[1], scope));
    }
    // A project method that returns the address, called on another object.
    const own = scope.method && obj && obj.text !== 'this' && !stat ? calleesOf(n, scope.method)[0] : null;
    const ret = own?.body ? descendants(own.body, 'return_statement')[0]?.namedChildren[0] : null;
    if (own && ret) return urlOf(ret, { cls: own.cls, method: own, bind: new Map(own.params.map((p, i) => [p.name, of(args[i]) ?? '{?}'])) }, depth + 1);
    return evalStr(n, scope);
  }
  function applied(name: string, args: Node[], u: string, scope: Scope): string {
    const v = args.map((a) => evalStr(a, scope));
    if (/^(setHost|host)$/.test(name)) return u.replace(/^([a-z]+:\/\/)?[^/]*/i, (_a, s?: string) => `${s ?? 'http://'}${v[0]}`);
    if (/^(setScheme|scheme)$/.test(name)) return u.replace(/^([a-z]+:\/\/)?/i, `${v[0]}://`);
    if (/^(setPort|port)$/.test(name)) return u.replace(/^([a-z]+:\/\/[^/:]*)(:\d+)?/i, `$1:${/^\d+$/.test(args[0]?.text ?? '') ? args[0].text : '{port}'}`);
    return /^(setPath|encodedPath|setPathSegments|resolve)$/.test(name) && (name !== 'resolve' || v[0]?.startsWith('/')) ? withPath(u, v.join('/')) : v.reduce((x, p) => joinUrl(x, p), u);
  }
  /** What statements add to a StringBuilder between its declaration and its use. */
  function appended(n: Node, scope: Scope, depth: number): string {
    let out = '';
    for (const st of scope.method?.body ? descendants(scope.method.body, 'expression_statement') : []) {
      if (st.endIndex > n.startIndex) break;
      const parts: Node[] = [];
      let x: Node | null = st.namedChildren[0];
      for (; x?.type === 'method_invocation' && x.childForFieldName('name')!.text === 'append'; x = x.childForFieldName('object')) parts.unshift(x.childForFieldName('arguments')!.namedChildren[0]);
      if (x?.text === n.text) for (const p of parts) out += urlOf(p, scope, depth + 1) ?? '{?}';
    }
    return out;
  }
  /** Path, host and port set on a URI builder variable in statements of their own. */
  function onBuilder(n: Node, made: Node, scope: Scope, url: string): string {
    if (made.type !== 'object_creation_expression' || !/URIBuilder$/.test(made.childForFieldName('type')!.text)) return url;
    for (const st of scope.method?.body ? descendants(scope.method.body, 'expression_statement') : []) {
      const i = st.namedChildren[0];
      if (st.endIndex <= n.startIndex && i?.type === 'method_invocation' && i.childForFieldName('object')?.text === n.text && /^(setPath|setHost|setScheme|setPort|appendPath)$/.test(i.childForFieldName('name')!.text)) url = applied(i.childForFieldName('name')!.text, i.childForFieldName('arguments')!.namedChildren, url, scope);
    }
    return url;
  }

  interface Built { name: string; args: Node[]; scope: Scope; made?: boolean; on?: string }
  /** How a request object was built, first step first: its constructor or static factory, then every call on it, also in later statements and helpers. */
  function builtBy(n: Node | null, scope: Scope, depth = 0): Built[] | null {
    if (!n || depth > 8) return null;
    if (n.type === 'parenthesized_expression' || n.type === 'cast_expression') return builtBy(n.namedChildren.at(-1)!, scope, depth + 1);
    if (n.type === 'ternary_expression') return builtBy(n.childForFieldName(['consequence', 'alternative'][choose(`?${n.id}`, 2)]), scope, depth + 1);
    if (n.type === 'object_creation_expression') return [{ name: n.childForFieldName('type')!.text.replace(/<.*$/s, ''), args: n.childForFieldName('arguments')?.namedChildren ?? [], scope, made: true }];
    if (n.type === 'method_invocation') {
      const name = n.childForFieldName('name')!.text, obj = n.childForFieldName('object'), step: Built = { name, args: n.childForFieldName('arguments')?.namedChildren ?? [], scope };
      if (obj && /^([\w.]+\.)?[A-Z]\w*$/.test(obj.text) && !valueOf(obj, scope)) return [{ ...step, made: true, on: baseName(obj.text) }];
      const before = obj ? builtBy(obj, scope, depth + 1) : null;
      if (before) return [...before, step];
      const t = scope.method ? calleesOf(n, scope.method)[0] : null, ret = t?.body ? descendants(t.body, 'return_statement').at(-1)?.namedChildren[0] : null;
      return t && ret ? builtBy(ret, { cls: t.cls, method: t, bind: new Map(t.params.map((p, i) => [p.name, urlOf(step.args[i], scope) ?? '{?}'])) }, depth + 1) : null;
    }
    const at = valueOf(n, scope), made = at ? builtBy(at.v, at.scope, depth + 1) : null;
    if (!made) return null;
    const later = scope.method?.body && n.type === 'identifier' ? descendants(scope.method.body, 'method_invocation').filter((i) => i.endIndex <= n.startIndex && i.startIndex > at!.v.startIndex && i.childForFieldName('object')?.text === n.text && !(at!.local && apart(i, at!.local)) && !apart(i, n)) : [];
    return [...made, ...later.map((i) => ({ name: i.childForFieldName('name')!.text, args: i.childForFieldName('arguments')?.namedChildren ?? [], scope }))];
  }
  function verbArg(n: Node | undefined, scope: Scope) { const v = n ? (/^(?:[\w.]*\.)?(?:Http)?Method\.(\w+)$/.exec(n.text)?.[1] ?? evalStr(n, scope)) : ''; return HTTP_VERB.test(v) ? v.toUpperCase() : 'ANY'; }
  /** Whether a call sets the Authorization header (or another credential), and whose credentials it sends. */
  function sends(b: Built): string | null {
    if (/^(basicAuth|setBasicAuth|authenticator)$/.test(b.name)) return 'service_credential';
    if (!/^(header|headers|setHeader|addHeader|setRequestProperty|addRequestProperty)$/.test(b.name) || !b.args[0]) return null;
    for (let i = 0; i + 1 < b.args.length; i += 2) if (/authorization|api[-_]?key|x-auth/i.test(`${evalStr(b.args[i], b.scope)} ${b.args[i].text}`)) return forwards(b.args[i + 1], b.scope) ? 'forwarded_user_token' : 'service_credential';
    return null;
  }
  /** The type written to a request body: mapper.writeValueAsString(order), gson.toJson(order), RequestBody.create(json, JSON). */
  function sentType(ns: Node[], scope: Scope, depth = 0): string | null {
    // Which body is sent does not make it another call.
    const before = forks;
    forks = null;
    try {
      return sentTypeOf(ns, scope, depth);
    } finally {
      forks = before;
    }
  }
  function sentTypeOf(ns: Node[], scope: Scope, depth: number): string | null {
    for (const n of ns) {
      const inner = [n, ...descendants(n, 'method_invocation')].find((i) => i.type === 'method_invocation' && /^(writeValueAsString|writeValueAsBytes|toJson|toJSONString)$/.test(i.childForFieldName('name')!.text));
      if (inner) return typeOf(inner.childForFieldName('arguments')?.namedChildren[0] ?? null, scope);
      for (const id of depth < 3 ? [n, ...descendants(n, 'identifier')].filter((i) => i.type === 'identifier') : []) {
        const at = valueOf(id, scope), t = at && at.v.type !== 'identifier' ? sentType([at.v], at.scope, depth + 1) : null;
        if (t) return t;
      }
    }
    return null;
  }
  /** The one type a method parses JSON into. */
  function readType(m: JMethod): string | null {
    const ts = new Set((m.body ? descendants(m.body, 'method_invocation') : []).filter((i) => /^(readValue|fromJson|parseObject)$/.test(i.childForFieldName('name')!.text)).map((i) => /([\w.]+)\.class$/.exec(i.childForFieldName('arguments')?.namedChildren[1]?.text ?? '')?.[1] ?? '?'));
    return ts.size === 1 && !ts.has('?') ? [...ts][0] : null;
  }
  /** Method, address and credentials of a built request; the client libraries name these steps alike. */
  function requestOf(built: Built[], m: JMethod): HttpCall {
    let verb: string | null = null, url: string | null = null, identity: string | null = null, body: { ns: Node[]; scope: Scope } | null = null, host = '';
    for (const b of built) {
      const { name, args: a, scope } = b;
      const cls = b.made ? /^(?:\w+\.)*Http(Get|Post|Put|Delete|Patch|Head|Options|Trace)$/.exec(name) : null;
      if (cls && !b.on) [verb, url] = [cls[1].toUpperCase(), a[0] ? urlOf(a[0], scope) : url];
      else if (b.made && /(HttpRequest|HttpUriRequestBase|HttpEntityEnclosingRequest)$/.test(name) && !b.on) {
        verb = verbArg(a[0], scope);
        url = a.length > 2 ? joinUrl(urlOf(a[1], scope) ?? '{?}', evalStr(a[2], scope)) : urlOf(a[1], scope);
      } else if (HTTP_VERB.test(name)) {
        verb = name.toUpperCase();
        // RequestBuilder.get(url) names the address; HttpRequest's POST(body) and OkHttp's post(body) carry the body.
        if (b.on && a[0]) url = urlOf(a[0], scope);
        else if (a[0]) body = { ns: a, scope };
      } else if (/^(create|method|request|setMethod)$/.test(name) && a[0]) {
        verb = verbArg(a[0], scope);
        if (name === 'request' && a[1]) url = urlOf(a[1], scope);
        else if (a[1]) body = { ns: a.slice(1), scope };
      } else if (/^(uri|url|setUri|setURI|newBuilder)$/.test(name) && a[0]) url = urlOf(a[0], scope);
      else if (/^(setHttpHost|setAuthority)$/.test(name) && a[0]) host = urlOf(a[0], scope) ?? '';
      else if (name === 'setPath' && a[0]) url = joinPath('', evalStr(a[0], scope));
      else if (/^(setEntity|setBody|body|bodyString|bodyJson|bodyByteArray|bodyForm)$/.test(name)) body = { ns: a, scope };
      identity = sends(b) ?? identity;
    }
    const at = url ?? '{?}';
    return { verb: verb ?? 'GET', url: host && !/^[a-z]+:/i.test(at) ? joinUrl(host, at) : at, identity: identity ?? 'none', req: body ? sentType(body.ns, body.scope) : null, resp: readType(m) };
  }

  /** A request sent with a client that has no template or proxy: the statement that sends it, and what it sends. */
  function httpCall(cx: any, inv: Node, name: string, obj: Node | null, args: Node[], m: JMethod, recvBase: string, bind?: Map<string, string>): HttpCall | null {
    if (!obj) return null;
    const scope: Scope = { cls: m.cls, method: m, bind }, imports = m.cls.imports;
    const again = bind ? () => httpCall(cx, inv, name, obj, args, m, recvBase) : undefined;
    if (/^(openConnection|openStream)$/.test(name) && (/java\.net\b/.test(imports) || /java\.net\./.test(obj.text))) {
      const url = urlOf(obj, scope);
      if (url == null || /^(file|jar|classpath|ftp|data):/i.test(url)) return null;
      // What is done with the connection afterwards.
      let p: Node | null = inv.parent;
      while (p && /^(cast_expression|parenthesized_expression)$/.test(p.type)) p = p.parent;
      const held = p?.type === 'variable_declarator' ? p.childForFieldName('name')!.text : p?.type === 'assignment_expression' ? p.childForFieldName('left')!.text : null;
      // A variable can hold one connection after another: only what is done while it holds this one counts.
      const ours = (use: Node) => { const defs = use.type === 'identifier' && m.body ? reaching(held!, use, m.body) : []; return !defs.length || defs.some((d) => d.at.startIndex <= inv.startIndex && inv.endIndex <= d.at.endIndex); };
      const on = held && m.body ? descendants(m.body, 'method_invocation').filter((i) => i.startIndex > inv.startIndex) : [];
      const calls = on.filter((i) => i.childForFieldName('object')?.text === held && ours(i.childForFieldName('object')!)).map((i): Built => ({ name: i.childForFieldName('name')!.text, args: i.childForFieldName('arguments')?.namedChildren ?? [], scope }));
      const set = calls.filter((c) => c.name === 'setRequestMethod').at(-1);
      const handed = !set && (p?.type === 'return_statement' || on.some((i) => i.childForFieldName('arguments')?.namedChildren.some((a) => a.text === held && ours(a)) && calleesOf(i, m).length));
      const verb = set ? verbArg(set.args[0], scope) : calls.some((c) => c.name === 'setDoOutput' && c.args[0]?.text === 'true') ? 'POST' : handed ? 'ANY' : 'GET';
      return { verb, url, identity: calls.map(sends).find((x) => x) ?? (handed ? 'Unknown' : 'none'), req: verb === 'GET' || !m.body ? null : sentType([m.body], scope), resp: readType(m), again };
    }
    const made = (n: Node | undefined): HttpCall => {
      const b = builtBy(n ?? null, scope);
      return b ? { ...requestOf(b, m), again } : { verb: 'ANY', url: `{${n && /^\w+$/.test(n.text) ? n.text : 'request'}}`, identity: 'Unknown', again };
    };
    if (/^(send|sendAsync)$/.test(name) && /java\.net\.http/.test(imports) && args.length >= 2 && (recvBase === 'HttpClient' || /client/i.test(obj.text))) return made(args[0]);
    if (/^(newCall|newWebSocket)$/.test(name) && /okhttp/.test(imports) && args.length) return name === 'newCall' ? made(args[0]) : null;
    const apache = /org\.apache\.(http|hc)\b/.test(imports);
    if (apache && /^(execute|executeOpen)$/.test(name) && args.length && (/Http(Async)?Client$/.test(recvBase) || /http|client/i.test(obj.text) || /\bHttp(Async)?Client(s|Builder)?\b/.test(valueOf(obj, scope)?.v.text ?? '')) && !/Template$/.test(recvBase)) {
      // execute(host, request) and execute(request, handler)
      const target = args.length > 1 && (/HttpHost$/.test(typeOf(args[0], scope) ?? '') || /new\s+HttpHost/.test(args[0].text)) ? urlOf(args[0], scope) : null;
      const r = made(args[target != null || args[0].text === 'null' ? 1 : 0]);
      return target && !/^[a-z]+:/i.test(r.url) ? { ...r, url: joinUrl(target, r.url) } : r;
    }
    // The fluent API: Request.Get(url).execute()
    if (apache && name === 'execute' && !args.length) {
      const b = builtBy(obj, scope);
      return b?.[0]?.on === 'Request' ? { ...requestOf(b, m), again } : null;
    }
    if (/\b(unirest|mashape)\b/i.test(imports) && /^as(String|Json|Object|Bytes|Empty|Binary|File|Paged)(Async)?$/.test(name)) {
      const b = builtBy(obj, scope) ?? instanceCalls(obj, scope);
      if (!b || !(b[0].on === 'Unirest' || b[0].on === 'UnirestInstance')) return null;
      const r = requestOf(b, m), type = /([\w.]+)\.class$/.exec(args[0]?.text ?? '')?.[1] ?? null, sent = b.find((x) => x.name === 'body')?.args[0];
      const base = /^[a-z]+:|^[{$]/i.test(r.url) ? '' : unirestBase(cx);
      return { ...r, url: base ? joinUrl(base, r.url) : r.url, req: r.req ?? (sent ? typeOf(sent, scope) : null), resp: type ?? r.resp, again };
    }
    return null;
  }
  /** Calls on a client held in a variable: unirest.get(url).header(..), where the first call names the verb. */
  function instanceCalls(n: Node | null, scope: Scope): Built[] | null {
    const out: Built[] = [];
    for (; n?.type === 'method_invocation'; n = n.childForFieldName('object')) out.unshift({ name: n.childForFieldName('name')!.text, args: n.childForFieldName('arguments')?.namedChildren ?? [], scope });
    const t = n && out.length ? baseName(typeOf(n, scope) ?? '') : '';
    return t === 'UnirestInstance' ? [{ ...out[0], made: true, on: t }, ...out.slice(1)] : null;
  }
  function unirestBase(cx: any): string {
    for (const c of near(cx.mod)) for (const m of /defaultBaseUrl/.test(c.node.text) ? c.methods : []) for (const i of m.body ? descendants(m.body, 'method_invocation') : []) if (i.childForFieldName('name')!.text === 'defaultBaseUrl') return urlOf(i.childForFieldName('arguments')?.namedChildren[0] ?? null, { cls: c, method: m }) ?? '';
    return '';
  }
  /** Classes a service can have on its class path. */
  function near(mod: string): JClass[] { return classes.filter((c) => closureOf(mod).has(c.module)); }

  // ---------- interfaces a library implements as HTTP clients ----------

  /** A call on a Retrofit, MicroProfile Rest Client or JAX-RS proxy interface. */
  function proxyCall(cx: any, name: string, obj: Node | null, args: Node[], m: JMethod, recvType: string | null): HttpCall | null {
    if (!obj || !recvType) return null;
    const c = classIn(baseName(recvType), m.cls);
    if (c?.kind !== 'interface') return null;
    const scope: Scope = { cls: m.cls, method: m };
    const im = lineage(c).flatMap((k) => k.methods).find((x) => x.name === name && x.params.length === args.length);
    if (!im) return null;
    const plain = (t: string) => genericArgs(t).length && /^(Call|Observable|Single|Maybe|Flowable|Uni|Multi|CompletionStage|CompletableFuture|Response)$/.test(baseName(t)) ? genericArgs(t)[0] : t;
    if (/retrofit2?\.http/.test(im.cls.imports)) {
      const a = im.annotations.find((x) => HTTP_VERB.test(x.name) || x.name === 'HTTP');
      if (!a) return null;
      const base = proxyBase(cx, c, obj, scope) ?? '{baseUrl}', free = im.params.find((p) => hasAnn(p.annotations, 'Url'));
      const p = free ? null : annStrings(a, a.name === 'HTTP' ? ['path'] : ['value'], im.cls)[0] ?? '';
      const fixed = annStrings(hasAnn(im.annotations, 'Headers') ?? a, hasAnn(im.annotations, 'Headers') ? ['value'] : ['-'], im.cls).some((h) => /^authorization/i.test(h));
      const header = im.params.findIndex((x) => /authorization/i.test(hasAnn(x.annotations, 'Header')?.node.text ?? ''));
      return {
        verb: a.name === 'HTTP' ? (annStrings(a, ['method'], im.cls)[0] ?? 'ANY').toUpperCase() : a.name,
        // Retrofit resolves the path as a link would: a leading slash starts again at the host.
        url: p == null ? `{${free!.name}}` : /^[a-z]+:/i.test(p) ? p : p.startsWith('/') ? withPath(base, p) : joinUrl(base, p),
        identity: header >= 0 ? (forwards(args[header], scope) ? 'forwarded_user_token' : 'service_credential') : fixed ? 'service_credential' : 'Unknown',
        req: im.params.find((x) => hasAnn(x.annotations, 'Body'))?.type ?? null, resp: plain(im.returnType),
      };
    }
    if (!JAX_RS.test(im.cls.imports)) return null;
    const verb = im.annotations.find((x) => jaxVerbs.has(x.name));
    if (!verb) return null;
    const mp = lineage(c).map((k) => ({ k, a: hasAnn(k.annotations, 'RegisterRestClient') })).find((x) => x.a);
    const conf = mp ? mpConfig(cx) : {};
    let base: string | null = null;
    if (mp) {
      const key = annStrings(mp.a!, ['configKey'], mp.k)[0] ?? null;
      for (const k of [mp.k.fqcn.replace(/\$/g, '.'), key, mp.k.name].filter((x): x is string => !!x)) for (const n of [`${k}/mp-rest/url`, `${k}/mp-rest/uri`, `quarkus.rest-client."${k}".url`, `quarkus.rest-client.${k}.url`, `quarkus.rest-client."${k}".uri`, `quarkus.rest-client.${k}.uri`]) base ??= conf[n] != null ? springPlaceholders(String(conf[n])) : null;
      base = resolveCfg(base ?? annStrings(mp.a!, ['baseUri'], mp.k)[0] ?? proxyBase(cx, c, obj, scope) ?? `{${key ?? mp.k.name}}`, conf);
    } else {
      const at = valueOf(obj, scope);
      // An interface the source implements is a call inside the program, unless this very object is a proxy.
      base = (at ? proxyOf(at.v, at.scope, c) : null) ?? (implsIn(c.name, cx.mod).some((x) => x.kind === 'class') ? null : proxyBase(cx, c, obj, scope));
    }
    if (base == null) return null;
    const part = (anns: Ann[], k: JClass) => (hasAnn(anns, 'Path') ? annStrings(hasAnn(anns, 'Path')!, ['value'], k)[0] ?? '' : '');
    const on = lineage(c).map((k) => part(k.annotations, k)).find((p) => p) ?? '';
    const header = im.params.findIndex((x) => /authorization/i.test(hasAnn(x.annotations, 'HeaderParam')?.node.text ?? ''));
    const all = lineage(c).flatMap((k) => k.annotations).concat(im.annotations);
    const identity = header >= 0 ? (forwards(args[header], scope) ? 'forwarded_user_token' : 'service_credential') : hasAnn(all, 'AccessToken') || (hasAnn(all, 'RegisterClientHeaders') && /authorization/i.test(String(conf['org.eclipse.microprofile.rest.client.propagateHeaders'] ?? ''))) ? 'forwarded_user_token'
      : hasAnn(all, 'OidcClientFilter', 'ClientBasicAuth') || all.some((x) => x.name === 'ClientHeaderParam' && /authorization/i.test(x.node.text)) ? 'service_credential' : 'Unknown';
    const sent = im.params.find((p) => jaxField(p, im.cls) === null);
    const resp = plain(im.returnType);
    return { verb: jaxVerbs.get(verb.name)!, url: plainTemplates(joinUrl(joinUrl(base, on), part(im.annotations, im.cls)).replace(/([^:/])\/{2,}/g, '$1/')), identity, req: sent?.type ?? null, resp: resp === 'Response' ? null : resp };
  }
  /** The address a proxy of an interface is made with, when an expression makes one. */
  function proxyOf(n: Node, scope: Scope, c: JClass): string | null {
    if (n.type === 'cast_expression' || n.type === 'parenthesized_expression') return proxyOf(n.namedChildren.at(-1)!, scope, c);
    if (n.type !== 'method_invocation') return null;
    const name = n.childForFieldName('name')!.text, obj = n.childForFieldName('object'), a = n.childForFieldName('arguments')?.namedChildren ?? [];
    const at = a.findIndex((x) => x.type === 'class_literal' && baseName(x.text.replace(/\.class$/, '')) === c.name);
    if (at < 0) {
      // target.proxyBuilder(X.class).build()
      return obj && /^(build|defaultConsumes|defaultProduces|classloader)$/.test(name) ? proxyOf(obj, scope, c) : null;
    }
    if (/^(proxy|proxyBuilder)$/.test(name) && obj) return jaxTarget(obj, scope)?.url ?? '{target}';
    if (name === 'newResource' && a[1]) return jaxTarget(a[1], scope)?.url ?? '{target}';
    if (name === 'create' && /^(ProxyFactory|JAXRSClientFactory)$/.test(obj?.text ?? '')) return urlOf(a.find((_x, i) => i !== at) ?? null, scope);
    if (!/^(create|build)$/.test(name) || !obj) return null;
    // retrofit.create(X.class), RestClientBuilder.newBuilder().baseUri(..).build(X.class)
    const b = builtBy(obj, scope)?.filter((x) => /^(baseUrl|baseUri)$/.test(x.name)).at(-1);
    return b ? urlOf(b.args[0], b.scope) : null;
  }
  /**
   * The address of the proxy a call is made on: the one its variable was made with, else that of the bean it is injected
   * from, by qualifier or name. With several addresses and nothing that picks one it stays open.
   */
  function proxyBase(cx: any, c: JClass, obj: Node, scope: Scope): string | null {
    const id = `${cx.mod}|${c.fqcn}`;
    let use: Node = obj, where = scope;
    for (let i = 0; i < 4; i++) {
      const at = valueOf(use, where);
      if (!at) break;
      const own = proxyOf(at.v, at.scope, c);
      if (own) return own;
      [use, where] = [at.v, at.scope];
    }
    const made = proxyBases.get(id) ?? proxyBases.set(id, proxyMakers(cx, c)).get(id)!;
    if (new Set(made.map((x) => x.base)).size < 2) return made[0]?.base ?? null;
    const name = use.text.replace(/^this\./, ''), from = where.method?.params.find((x) => x.name === name)?.annotations ?? fieldOf(where.cls, name)?.annotations ?? [];
    const q = hasAnn(from, 'Qualifier', 'Named', 'Resource'), want = q && annStrings(q, ['value', 'name'], where.cls)[0];
    const fits = want ? made.filter((x) => x.names.includes(want)) : made.some((x) => x.primary) ? made.filter((x) => x.primary) : made.filter((x) => x.names.includes(name));
    return new Set(fits.map((x) => x.base)).size === 1 ? fits[0].base : '{baseUrl}';
  }
  /** Everywhere the source makes a proxy of an interface, with the bean names it goes by. */
  function proxyMakers(cx: any, c: JClass): Maker[] {
    const out: Maker[] = [];
    let base: string | null = null;
    const pool = near(cx.mod), makes = new RegExp(`\\b${c.name}\\.class\\b`);
    const beanNames = (anns: Ann[], k: JClass, name: string) => { const a = hasAnn(anns, 'Bean', 'Named'), q = hasAnn(anns, 'Qualifier'); return [...(a && annStrings(a, ['value', 'name'], k).length ? annStrings(a, ['value', 'name'], k) : [name]), ...(q ? annStrings(q, ['value'], k) : [])]; };
    for (const k of pool.filter((k) => makes.test(k.node.text))) {
      for (const m of k.methods) for (const i of m.body ? descendants(m.body, 'method_invocation') : []) { const b = proxyOf(i, { cls: k, method: m }, c); if (b) out.push({ base: b, names: beanNames(m.annotations, k, m.name), primary: !!hasAnn(m.annotations, 'Primary') }); }
      for (const f of k.fields.values()) { const b = f.value && proxyOf(f.value, { cls: k }, c); if (b) out.push({ base: b, names: beanNames(f.annotations, k, f.name), primary: false }); }
    }
    // A Retrofit that is injected where the interface is created: the only base URL there is.
    if (!out.length && /retrofit/.test(c.imports)) {
      const urls = new Set(pool.filter((k) => /\bbaseUrl\s*\(/.test(k.node.text)).flatMap((k) => k.methods.flatMap((m) => (m.body ? descendants(m.body, 'method_invocation').filter((i) => i.childForFieldName('name')!.text === 'baseUrl') : []).map((i) => urlOf(i.childForFieldName('arguments')?.namedChildren[0] ?? null, { cls: k, method: m })))));
      if (urls.size === 1) base = [...urls][0];
    }
    return base ? [{ base, names: [], primary: false }] : out;
  }
  /** Configuration a MicroProfile Rest Client reads its address from. */
  function mpConfig(cx: any): Record<string, any> {
    const hit = mpConfigs.get(cx.mod);
    if (hit) return hit;
    const out: Record<string, any> = {};
    for (const d of [...closureOf(cx.mod)].reverse()) {
      const f = path.join(d, 'src', 'main', 'resources', 'META-INF', 'microprofile-config.properties');
      if (exists(f)) Object.assign(out, parseProperties(read(f)));
    }
    Object.assign(out, cx.flat);
    mpConfigs.set(cx.mod, out);
    return out;
  }

  // ---------- JAX-RS client, JPA, JDBC ----------

  /** URL, HTTP method and credentials a JAX-RS / Jersey 1 client chain has collected so far; null for any other expression. */
  function jaxTarget(n: Node | null, scope: { cls: JClass; method?: JMethod }, depth = 0): { url: string; identity?: string; verb?: string; entity?: string | null } | null {
    if (!n || depth > 25) return null;
    const isTarget = (t: string | null | undefined) => !!t && /^(WebTarget|JerseyWebTarget|ResteasyWebTarget|WebResource|Builder|JerseyInvocation|Invocation)$/.test(baseName(t));
    if (n.type === 'parenthesized_expression' || n.type === 'cast_expression') return jaxTarget(n.namedChildren.at(-1)!, scope, depth + 1);
    if (n.type === 'field_access' && n.childForFieldName('object')?.text === 'this') return targetField(n.childForFieldName('field')!.text);
    if (n.type === 'identifier') {
      const body = scope.method?.body;
      if (body) {
        const set = descendants(body, 'assignment_expression').filter((a) => a.childForFieldName('left')?.text === n.text && a.endIndex <= n.startIndex).at(-1);
        const decl = descendants(body, 'variable_declarator').filter((d) => d.childForFieldName('name')?.text === n.text && d.endIndex <= n.startIndex).at(-1);
        const v = set?.childForFieldName('right') ?? decl?.childForFieldName('value');
        if (v) return jaxTarget(v, scope, depth + 1);
        const p = scope.method!.params.find((x) => x.name === n.text);
        if (p) return isTarget(p.type) ? { url: `{${n.text}}` } : null;
      }
      return targetField(n.text);
    }
    if (n.type !== 'method_invocation') return null;
    const name = n.childForFieldName('name')!.text, obj = n.childForFieldName('object'), a = n.childForFieldName('arguments')?.namedChildren ?? [];
    if (/^(target|resource)$/.test(name) && a.length === 1 && obj && (/client/i.test(obj.text) || /Client$/.test(baseName(typeOf(obj, scope) ?? '')))) return { url: uriOf(a[0], scope) };
    const t = obj ? jaxTarget(obj, scope, depth + 1) : null;
    if (t) {
      if (name === 'path' && a[0]) return { ...t, url: joinUrl(t.url, evalStr(a[0], scope)) };
      if (name === 'header' && a.length === 2 && /authorization/i.test(evalStr(a[0], scope))) return { ...t, identity: forwards(a[1], scope) ? 'forwarded_user_token' : 'service_credential' };
      const build = /^build(Get|Post|Put|Delete)?$/.exec(name);
      if (build) return { ...t, verb: build[1]?.toUpperCase() ?? (a[0] ? evalStr(a[0], scope).toUpperCase() : 'ANY'), entity: a.length ? typeOf(a.at(-1)!.childForFieldName('arguments')?.namedChildren[0] ?? a.at(-1)!, scope) : null };
      return t;
    }
    // A project helper returning the target: follow its return expression.
    for (const c of scope.method && isTarget(typeOf(n, scope)) ? calleesOf(n, scope.method) : []) {
      const ret = c.body ? descendants(c.body, 'return_statement')[0]?.namedChildren[0] : null;
      const r = jaxTarget(ret ?? null, { cls: c.cls, method: c }, depth + 1);
      if (r) return r;
    }
    return null;

    function targetField(name: string) {
      const f = fieldOf(scope.cls, name);
      if (!f || !isTarget(f.type)) return null;
      if (f.value) return jaxTarget(f.value, { cls: scope.cls }, depth + 1);
      for (const m of scope.cls.methods) {
        const set = m.body ? descendants(m.body, 'assignment_expression').find((x) => x.childForFieldName('left')?.text.replace(/^this\./, '') === name) : null;
        const r = set ? jaxTarget(set.childForFieldName('right'), { cls: m.cls, method: m }, depth + 1) : null;
        if (r) return r;
      }
      return { url: `{${name}}` };
    }
  }
  /** Whether a header value comes from the incoming request (so the caller's token is passed on). */
  function forwards(v: Node, scope: { cls: JClass; method?: JMethod }): boolean {
    const src = /getHeader(String)?\s*\(|getRequestHeaders?\s*\(/;
    if (src.test(v.text)) return true;
    return [v, ...descendants(v, 'identifier')].filter((i) => i.type === 'identifier').some((i) => {
      const p = scope.method?.params.find((x) => x.name === i.text);
      if (p) return !!hasAnn(p.annotations, 'HeaderParam', 'RequestHeader') || /auth|token|bearer/i.test(p.name);
      return scope.method ? src.test(findInit(i, scope.method)?.text ?? '') : false;
    });
  }
  /** A URI-valued expression: URI.create(x), UriBuilder.fromUri(x).path(y).build(), new URI(x), or a string. */
  function uriOf(n: Node, scope: { cls: JClass; method?: JMethod }, depth = 0): string {
    if (depth > 12) return '{?}';
    if (n.type === 'object_creation_expression') return n.childForFieldName('arguments')?.namedChildren[0] ? uriOf(n.childForFieldName('arguments')!.namedChildren[0], scope, depth + 1) : '{?}';
    if (n.type === 'identifier' && scope.method) {
      const init = findInit(n, scope.method);
      if (init?.type === 'method_invocation' || init?.type === 'object_creation_expression') return uriOf(init, scope, depth + 1);
    }
    if (n.type === 'method_invocation') {
      const name = n.childForFieldName('name')!.text, obj = n.childForFieldName('object'), a = n.childForFieldName('arguments')?.namedChildren ?? [];
      if (/^(create|fromUri|fromPath|fromHttpUrl|fromUriString)$/.test(name) && a[0]) return uriOf(a[0], scope, depth + 1);
      if (obj && /UriBuilder|fromUri|URI\.create/.test(obj.text)) return /^(path|segment)$/.test(name) ? a.reduce((u, x) => joinUrl(u, evalStr(x, scope)), uriOf(obj, scope, depth + 1)) : uriOf(obj, scope, depth + 1);
    }
    return evalStr(n, scope);
  }
  /** The entity type a client call reads: get(User.class), new GenericType<List<User>>(){}, or readEntity(...) on the response. */
  function jaxResponseType(inv: Node, args: Node[], m: JMethod): string | null {
    const of = (n: Node | undefined) => (n ? /GenericType<([\s\S]+)>\s*\(/.exec(n.text)?.[1] ?? /^([\w.]+)\.class$/.exec(n.text)?.[1] ?? null : null);
    for (const a of args) if (of(a)) return of(a) === 'Response' ? null : of(a);
    let p = inv.parent;
    if (p?.type === 'method_invocation' && /^(readEntity|getEntity)$/.test(p.childForFieldName('name')?.text ?? '')) return of(p.childForFieldName('arguments')?.namedChildren[0]);
    if (p?.type !== 'variable_declarator' || !m.body) return null;
    const v = p.childForFieldName('name')!.text;
    const read = descendants(m.body, 'method_invocation').find((i) => /^(readEntity|getEntity)$/.test(i.childForFieldName('name')!.text) && i.childForFieldName('object')?.text === v);
    return of(read?.childForFieldName('arguments')?.namedChildren[0]);
  }
  /** JPA EntityManager and Hibernate Session operations: the entity class, or the table named in the query. */
  function ormStep(cx: any, m: JMethod, name: string, recvBase: string, objText: string, args: Node[], scope: any, cite: Citation, epKey: string | null) {
    const orm = /persistence|org\.hibernate|orm\.hibernate/.test(m.cls.imports) || (m.cls.superclass && /Dao/i.test(m.cls.superclass));
    if (!orm || !args.length || !(/^(EntityManager|StatelessSession|HibernateTemplate|Session)$/.test(recvBase) || /(getCurrentSession|openSession|currentSession|getEntityManager|getHibernateTemplate|[^.]*[eE]ntityManager|\bem)(\(\))?$/.test(objText))) return null;
    const summary = `${objText.replace(/\s+/g, '')}.${name}`.slice(-80);
    if (/^create(Named|Native|SQL|Selection|Mutation)?Query$/.test(name)) {
      const q = evalCandidates(args[0], scope).find((v) => /\b(from|update|into)\s+[\w.]+/i.test(v));
      const table = q ? tableOf(q) : null;
      const entity = findClass(table?.split('.').pop() ?? /(\w+)\.class/.exec(args[1]?.text ?? '')?.[1] ?? null, m.cls.module);
      const op = q && /^\s*(update|delete|insert)\b/i.test(q) ? 'write' : 'read';
      return entity ? dbStep(cx, entity, op, summary, cite, epKey) : table && table !== '*' ? rawDbStep(cx, 'SQL', table, op, summary, cite, epKey) : null;
    }
    const op = /^(persist|merge|remove|save|saveOrUpdate|update|delete|insert|saveAll|deleteAll)$/.test(name) ? 'write' : /^(find|get|load|getReference|byId|loadAll|createCriteria)$/.test(name) ? 'read' : null;
    if (!op) return null;
    const entity = findClass(/(\w+)\.class\b/.exec(args.map((a) => a.text).join(' '))?.[1] ?? unwrapType(typeOf(args[0], scope)).name, m.cls.module);
    return entity ? dbStep(cx, entity, op, summary, cite, epKey) : null;
  }
  function jdbcStep(cx: any, m: JMethod, name: string, recvBase: string, objText: string, args: Node[], scope: any, cite: Citation, epKey: string | null) {
    if (!/^(prepareStatement|prepareCall|executeQuery|executeUpdate|executeLargeUpdate|execute|addBatch)$/.test(name) || !args.length || /template/i.test(objText)) return null;
    if (recvBase && !/^(Connection|Statement|PreparedStatement|CallableStatement)$/.test(recvBase)) return null;
    const sql = evalCandidates(args[0], scope).find((v) => SQL_RE.test(v));
    if (!sql) return null;
    return rawDbStep(cx, 'SQL', tableOf(sql), /^\s*\(?\s*(select|with)\b/i.test(sql) ? 'read' : 'write', `${objText.replace(/\s+/g, '')}.${name}`.slice(-80), cite, epKey);
  }

  /** What a Struts 2 interceptor does for one action, judged as filters are: by what a caller without credentials gets. */
  function interceptOn(c: JClass, action: NonNullable<Probe['action']>, cite: Citation, more: { base?: string; conf?: Probe['conf'] }): { layer?: Layer; note?: string } {
    const entry = ['intercept', 'doIntercept'].flatMap((n) => methodsOf(c, n)).find((m) => m.body);
    if (!entry) return AUTH_NAME.test(c.name) ? { layer: { mechanism: 'Unknown', by: c.name, note: `${c.name} may check the caller; its code could not be followed`, cites: [cite] } } : {};
    const am = action.cls ? methodsOf(action.cls, action.method)[0] : null;
    const probe: Probe = { mode: 'intercept', action, verb: 'ANY', paths: [joinPath(action.ns, action.name)], params: new Map(), anns: action.cls ? { method: new Set(am?.annotations.map((a) => a.name)), cls: new Set(action.cls.annotations.map((a) => a.name)) } : undefined, ...more, full: [joinPath(more.base ?? '', joinPath(action.ns, action.name))] };
    const m = { ...entry, self: c }, v = follow(m, probe), code = reachText(m).text;
    if (v.v === 'open') return AUTH_NAME.test(c.name) ? { note: `${c.name} ${v.why}` } : {};
    if (!v.cred || !follow(m, { ...probe, signed: true }).passes) return { note: `${c.name} stops this request, but not over a credential` };
    const session = /getSession\s*\(|SessionMap|getRemoteUser|getUserPrincipal/.test(code), jwt = /jwt/i.test(code);
    return { layer: { mechanism: v.v === 'maybe' ? 'Unknown' : jwt ? 'JWT_Custom' : session ? 'Session_Cookie' : 'Custom_Filter', by: c.name, note: [`${c.name} (interceptor) ${session ? 'checks the session' : 'checks the caller'} and stops the action without it`, ...v.notes.map((n) => `${c.name} ${n}`)].join('; '), cites: [ctx.cite(c.file, entry.node.childForFieldName('name') ?? entry.node, false), cite] } };
  }

  // ---------- context root of a war ----------

  /**
   * The path a war is deployed under, from whatever in the repo states it. Best first: an EAR's application.xml, the
   * server descriptors inside the war, a server's own configuration, the image the war is copied into, the plugin that
   * deploys it, META-INF/context.xml. null when nothing does: paths then stay relative to the war.
   */
  function contextRoot(unit: Unit, own: string[]): { path: string | null; note?: string } | null {
    const build = builds.get(unit.mod);
    const isWar = (u: Unit) => !!builds.get(u.mod)?.war || descriptors.some((f) => /[\\/]WEB-INF[\\/]web\.xml$/.test(f) && moduleOf(f) === u.mod);
    if (unit.boot && !build?.war) return null;
    const wars = units.filter(isWar), alone = wars.length === 1 && wars[0] === unit;
    const pomFile = path.join(unit.mod, 'pom.xml'), project = exists(pomFile) ? findAll(xmlDoc(pomFile), 'project')[0] : undefined;
    // The parent's plugins and properties count as the module's own.
    const parents: { dir: string; project: Xml }[] = [];
    for (let id = build?.parent ?? null; id && parents.length < 5; ) {
      const hit = [...builds].find(([d, b]) => b.artifactId === id && b.packaging === 'pom' && !parents.some((p) => p.dir === d));
      if (!hit) break;
      parents.push({ dir: hit[0], project: findAll(xmlDoc(hit[1].file!), 'project')[0] });
      id = hit[1].parent;
    }
    const props = new Map<string, string>();
    for (const p of [...parents.map((x) => x.project).reverse(), project]) for (const c of kid(p, 'properties')?.children ?? []) props.set(c.name, c.text.trim());
    const version = kidText(project, 'version') ?? kidText(kid(project, 'parent'), 'version');
    const fill = (s: string | null, depth = 0): string | null => {
      if (!s) return null;
      const t = s.replace(/\$\{([^}]+)\}/g, (a, k: string) => {
        const v = /^(project\.|pom\.)?artifactId$/.test(k) ? build?.artifactId : /^(project\.|pom\.)?version$/.test(k) ? version : /^(project\.|pom\.)?build\.finalName$/.test(k) ? kidText(kid(project, 'build'), 'finalName') : props.get(k);
        return v && depth < 4 && v !== a ? fill(v, depth + 1) ?? a : a;
      });
      return t.includes('$') || t.includes('@') ? null : t.trim();
    };
    const finalName = fill(kidText(kid(project, 'build'), 'finalName'));
    const plugins = [{ dir: unit.mod, project }, ...parents].flatMap((p) => (p.project ? findAll(p.project, 'plugin').map((x) => ({ x, file: path.join(p.dir, 'pom.xml') })) : []));
    const plugin = (re: RegExp) => plugins.filter((p) => re.test(kidText(p.x, 'artifactId') ?? ''));
    const warName = plugin(/^maven-war-plugin$/).map((p) => fill(findAll(p.x, 'warName')[0]?.text.trim() ?? null)).find((n) => n) ?? null;
    const names = [...new Set([warName, finalName, build?.artifactId, path.basename(unit.mod)].filter((n): n is string => !!n))];
    /** Whether a file name such as "../web/target/shop-1.0.war" is this war. */
    const mine = (file: string) => {
      const p = file.trim().replace(/\\/g, '/'), base = p.split('/').pop()!.replace(/\.war$/i, '');
      const rel = ctx.rel(unit.mod);
      return names.some((n) => base === n || (base.startsWith(`${n}-`) && /^[\d$*]|^SNAPSHOT/.test(base.slice(n.length + 1))) || base === `${n}*`) || (!!rel && `/${p}`.includes(`/${rel}/`)) || (base.includes('*') && alone);
    };
    const norm = (v: string | null | undefined): string | null => {
      const t = fill(v?.trim() ?? null) ?? (v?.trim() === '' ? '' : null);
      return t == null ? null : joinPath('', /^(\/|ROOT)$/i.test(t) ? '' : t).replace(/^\/$/, '');
    };
    /** The root a server gives a war it finds under this name: ROOT.war is "/", a#b.war is /a/b, x##2.war is /x. */
    const byName = (n: string) => norm(n.replace(/\/$/, '').replace(/\.war$/i, '').replace(/##.*$/, '').replace(/#/g, '/'));

    interface Found { path: string; file: string; line: number; how: string; quiet?: boolean }
    const found: Found[] = [];
    const add = (p: string | null | undefined, file: string, line: number, how: string, quiet = false) => { if (p != null) found.push({ path: p, file, line, how, quiet }); };
    const mineOrAlone = (n: string | null, file: string) => (n ? mine(n) || (alone && /\$|\*/.test(n)) : alone || under(file, unit.mod));
    const near = (f: string) => under(f, unit.mod) || !units.some((u) => u !== unit && under(f, u.mod) && u.mod.length > ctx.root.length);

    for (const f of allXml().filter((f) => /[\\/]application\.xml$/i.test(f) && near(f)))
      for (const w of findAll(xmlDoc(f), 'web')) if (mine(kidText(w, 'web-uri') ?? '')) add(norm(kid(w, 'context-root')?.text), f, kid(w, 'context-root')?.line ?? w.line, 'the EAR');
    for (const [dir, b] of builds)
      for (const p of b.packaging === 'ear' ? findAll(xmlDoc(b.file!), 'webModule') : []) if (kidText(p, 'artifactId') === build?.artifactId) add(norm(kid(p, 'contextRoot')?.text), path.join(dir, 'pom.xml'), p.line, 'maven-ear-plugin');
    // The last of several descriptors counts, as it always did.
    for (const f of own.filter((f) => /(jboss-web|glassfish-web|weblogic)\.xml$/.test(f)).reverse()) {
      const r = findAll(xmlDoc(f), 'context-root')[0];
      if (r?.text.trim()) add(norm(r.text), f, r.line, 'the server descriptor', true);
    }
    for (const f of allXml().filter((f) => /[\\/]ibm-web-ext\.xml$/.test(f) && dirsOf(unit).has(moduleOf(f)))) add(norm(attr(findAll(xmlDoc(f), 'context-root')[0], 'uri')), f, 1, 'ibm-web-ext.xml');
    for (const f of allXml().filter((f) => /[\\/]server\.xml$/.test(f) && near(f)))
      for (const w of [...findAll(xmlDoc(f), 'webApplication'), ...findAll(xmlDoc(f), 'application')]) if (mineOrAlone(attr(w, 'location'), f)) add(norm(attr(w, 'contextRoot') ?? attr(w, 'context-root')), f, w.line, 'the Liberty server configuration');
    // The Dockerfile of the module, then the one at the root, is what builds the image; others are for some other purpose, and
    // when they disagree none of them says where the war ends up.
    const rankOf = (f: string) => (!/^(Docker|Container)file$/.test(path.basename(f)) ? 2 : path.dirname(f) === unit.mod ? 0 : path.dirname(f) === root ? 1 : 2);
    const images: (Found & { rank: number })[] = [];
    for (const f of dockerFiles().filter(near)) {
      // An instruction can go on over several lines; it keeps the number of its first.
      const lines = read(f).split(/\r?\n/);
      for (let i = lines.length - 2; i >= 0; i--) if (/\\\s*$/.test(lines[i])) [lines[i], lines[i + 1]] = [lines[i].replace(/\\\s*$/, ' ') + lines[i + 1], ''];
      let dir = '';
      lines.forEach((l, i) => {
        dir = /^\s*WORKDIR\s+(\S+)/i.exec(l)?.[1] ?? dir;
        const m = /^\s*(?:COPY|ADD)\s+(.*)$/i.exec(l);
        if (!m) return;
        const parts = (m[1].trim().startsWith('[') ? [...m[1].matchAll(/"([^"]*)"/g)].map((x) => x[1]) : m[1].trim().split(/\s+/)).filter((x) => !x.startsWith('--'));
        const to = parts.at(-1) ?? '', dest = to.startsWith('/') || to.startsWith('$') ? to : `${dir.replace(/\/$/, '')}/${to.replace(/^\.\//, '')}`;
        const at = /\/(?:webapps|deployments|autodeploy|dropins)(?:\/([^/]*))?\/?$/.exec(dest);
        if (!at) return;
        for (const from of parts.slice(0, -1)) {
          const isWarFile = /\.war$/i.test(from), named = at[1] && at[1] !== '.' ? at[1] : null;
          // An exploded application: COPY target/shop /usr/local/tomcat/webapps/ROOT
          if (!isWarFile && !(named && (/^ROOT(\.war)?$/i.test(named) || mine(from) || mine(named)))) continue;
          if (isWarFile ? !mineOrAlone(from, f) && !(under(f, unit.mod) && unit.mod !== root) : !(alone || under(f, unit.mod) || mine(from))) continue;
          const name = named ?? from.split('/').pop()!;
          const placed = /[*$]/.test(name) ? null : byName(name);
          if (placed != null) images.push({ path: placed, file: f, line: i + 1, how: `the image (${named ? to : from})`, rank: rankOf(f) });
        }
      });
    }
    images.sort((a, b) => a.rank - b.rank);
    const firsts = images.filter((x, i) => x.rank === images[0].rank && images.findIndex((y) => y.file === x.file) === i);
    if (!found.length && new Set(firsts.map((x) => x.path)).size > 1) return { path: null, note: `The images disagree on the context root, so paths are relative to it: ${firsts.map((x) => `${x.path || '/'} in ${ctx.rel(x.file)}:${x.line}`).join(', ')}` };
    found.push(...images);
    const optional = new Set(plugins.length ? [project, ...parents.map((p) => p.project)].flatMap((x) => (x ? findAll(x, 'profile').flatMap((f) => findAll(f, 'plugin')) : [])) : []);
    let hint: string | null = null;
    for (const p of plugin(/^(tomcat\d?|jetty|cargo|wildfly|jboss-as|payara|glassfish)[\w-]*plugin$|^maven-(jetty|glassfish)-plugin$|^embedded-glassfish/)) {
      const id = kidText(p.x, 'artifactId')!, first = (n: string) => findAll(p.x, n)[0];
      const stated = /tomcat/.test(id) && !/cargo/.test(id) ? first('path') : /jetty/.test(id) ? first('contextPath') : /cargo/.test(id) ? findAll(p.x, 'deployable').flatMap((d) => findAll(d, 'context'))[0] : first('contextRoot');
      // A plugin only a profile sets up, or one just given a version, deploys when somebody asks for it: worth a note, not a
      // prefix on every path.
      if (stated && optional.has(p.x)) hint ??= `${id} (${ctx.rel(p.file)}:${stated.line}) deploys it as ${norm(stated.text) || '/'} in a Maven profile only`;
      else if (stated) add(norm(stated.text), p.file, stated.line, id);
      // These deploy the file as it is named, and the server takes the root from the name.
      else if (/^(wildfly|jboss-as|cargo)/.test(id)) {
        const n = /^(wildfly|jboss-as)/.test(id) ? fill(first('filename')?.text ?? null) ?? (/\.war$/.test(first('name')?.text.trim() ?? '') ? fill(first('name')!.text) : null) : null;
        const file = n ?? warName ?? finalName;
        if (file && (optional.has(p.x) || !(kid(p.x, 'configuration') || kid(p.x, 'executions')))) hint ??= `${id} (${ctx.rel(p.file)}:${p.x.line}) deploys it as ${byName(file) || '/'} when it is run`;
        else if (file) add(byName(file), p.file, p.x.line, `${id} (deploys ${file.replace(/\.war$/, '')}.war)`);
      }
    }
    const gradle = build?.file && !/pom\.xml$/.test(build.file) ? read(build.file) : '';
    const gretty = /^[ \t]*contextPath\s*=?\s*['"]([^'"$]*)['"]/m.exec(gradle);
    if (gretty) add(norm(gretty[1]), build!.file!, gradle.slice(0, gretty.index).split('\n').length, 'the Gradle web server plugin');
    for (const f of allXml().filter((f) => /[\\/]META-INF[\\/]context\.xml$/.test(f) && dirsOf(unit).has(moduleOf(f)))) {
      const c = findAll(xmlDoc(f), 'Context')[0];
      if (c?.attrs.has('path')) add(norm(c.attrs.get('path')), f, c.line, 'META-INF/context.xml, which IDEs deploy by (Tomcat itself goes by the file name)');
    }
    if (!found.length) return hint ? { path: null, note: hint } : null;
    const best = found[0], others = found.filter((f) => f.path !== best.path);
    const at = (f: Found) => `${f.path || '/'} is stated in ${ctx.rel(f.file)}:${f.line} (${f.how})`;
    return { path: best.path, ...(best.quiet && !others.length ? {} : { note: `Context root ${at(best)}${others.length ? `; not used: ${[...new Set(others.map(at))].join(', ')}` : ''}` }) };
  }
  function dirsOf(unit: Unit) { return new Set([unit.mod, ...unit.libs, ...(builds.get(unit.mod)?.absorbed ?? [])]); }
  function dockerFiles(): string[] { return (dockers ??= walkFiles(ctx.root, (f) => /(^|[\\/])((Docker|Container)file[\w.-]*|[\w.-]+\.(Docker|docker)file)$/.test(f))); }

  // ---------- the web layer of one service ----------

  /**
   * Everything a servlet container or JAX-RS runtime adds to one service: deployment descriptors, filter chains,
   * container security, and the resource, servlet and WebSocket endpoints behind them.
   */
  function webLayer(unit: Unit, webClasses: JClass[], libClasses: JClass[], javaSecurity: Security, flat: Record<string, any>, pom: string) {
    const everything = [...new Set([...webClasses, ...libClasses])];
    /** Classes Spring Boot scans for components: the app's own and those of libraries, under its base packages. */
    const fromRoot = unit.basePackages.some((b) => classes.some((c) => c.fqcn === b)); // the application class has no package
    const scanned = (c: JClass) => fromRoot || unit.basePackages.some((b) => c.fqcn.startsWith(`${b}.`));
    const dirs = new Set([unit.mod, ...unit.libs, ...(builds.get(unit.mod)?.absorbed ?? [])]);
    const own = descriptors.filter((f) => dirs.has(moduleOf(f)));
    // A module may keep one web root per environment; the build packages one, by default src/main/webapp.
    const sourceDir = exists(path.join(unit.mod, 'pom.xml')) ? /<warSourceDirectory>\s*(?:\$\{[\w.]*basedir\}\/)?([^<$]+?)\/?\s*</.exec(uncommentedXml(read(path.join(unit.mod, 'pom.xml'))))?.[1] ?? null : null;
    const rootRank = (f: string) => (sourceDir && f.startsWith(path.join(moduleOf(f), sourceDir) + path.sep) ? 0 : /[\\/]src[\\/]main[\\/]webapp[\\/]WEB-INF[\\/]/.test(f) ? 1 : 2);
    const webInf = own.filter((f) => /[\\/]WEB-INF[\\/]web\.xml$/.test(f)).sort((a, b) => rootRank(a) - rootRank(b) || a.length - b.length);
    const inWebInf = webInf.filter((f, i) => webInf.findIndex((g) => moduleOf(g) === moduleOf(f)) === i);
    const unread = webInf.filter((f) => !inWebInf.includes(f));
    // Some builds keep web.xml elsewhere (maven-war-plugin <webXml>): use it when WEB-INF has none.
    const xmlFiles = [...(inWebInf.length ? inWebInf : builds.get(unit.mod)?.war ? own.filter((f) => /[\\/]web\.xml$/.test(f)) : []), ...own.filter((f) => /web-fragment\.xml$/.test(f))];
    const allDescriptors = xmlFiles.map((f) => readWebXml(f));
    // <absolute-ordering> names the fragments that count, in order; without <others/> every other jar's fragment and annotations are ignored.
    const mainXml = allDescriptors.find((x) => x.fragment == null), ordering = mainXml?.ordering ?? null;
    const place = (x: WebXml) => (x.fragment == null || !ordering ? 0 : ordering.includes(x.fragment) && x.fragment ? ordering.indexOf(x.fragment) + 1 : ordering.includes('*') ? ordering.indexOf('*') + 1 : -1);
    const xml = allDescriptors.filter((x) => place(x) >= 0).sort((a, b) => place(a) - place(b));
    const leftOut = allDescriptors.filter((x) => place(x) < 0);
    /** Why the container does not look at a class's servlet annotations, or null when it does. */
    const ignored = (c: JClass): string | null => {
      if (mainXml?.complete) return 'web.xml is metadata-complete';
      if (c.module === unit.mod || (builds.get(unit.mod)?.absorbed ?? []).includes(c.module)) return null;
      const own = allDescriptors.find((x) => x.fragment != null && moduleOf(x.file) === c.module);
      if (own?.complete) return 'its web-fragment.xml is metadata-complete';
      return ordering && !ordering.includes('*') && !(own && xml.includes(own)) ? 'its jar is not in <absolute-ordering>' : null;
    };
    const xmlCite = (file: string, line: number) => ctx.citeLine(file, line, read(file).split(/\r?\n/)[line - 1]?.trim().slice(0, 200));
    const byFqcn = (n: string | null | undefined): JClass | null => (n ? everything.find((c) => c.fqcn === n) ?? classes.find((c) => c.fqcn === n) ?? null : null);
    const root = contextRoot(unit, own);
    const contextPath = root?.path ?? null;
    // What stands in front of every path of this service; container patterns are matched without it.
    const base = contextPath ?? literalOrDefault(flat['server.servlet.context-path'] ?? flat['server.context-path']).value ?? '';
    const conf = { of: unit.mod, flat };
    /** What every filter and handler followed for a path of this service is told about the request. */
    const at = (method: string, rel: string) => ({ verb: method, paths: [rel], full: [joinPath(base, rel)], base: base && base !== '/' ? joinPath('', base) : '', conf });
    // The embedded container of a Spring Boot app ignores @WebServlet and @WebFilter unless told to scan for them.
    const annotated = !unit.boot || !!builds.get(unit.mod)?.war || [...everything, ...classes.filter((c) => c.module === unit.mod)].some((c) => hasAnn(c.annotations, 'ServletComponentScan'));
    const unscanned: string[] = [];

    // ---- Spring XML contexts: what web.xml, a DispatcherServlet or @ImportResource loads, imports followed in place
    interface Item { el: Xml; file: string; scope: 'root' | 'servlet'; profile: string | null }
    const items: Item[] = [], missing: string[] = [], loaded = new Set<string>();
    const projectXml = () => allXml().filter((f) => dirs.has(moduleOf(f)));
    const webRoot = inWebInf.length ? path.dirname(path.dirname(inWebInf[0])) : path.join(unit.mod, 'src', 'main', 'webapp');
    const slashed = (from: string, f: string) => path.relative(from, f).split(path.sep).join('/');
    const onClassPath = (f: string) => slashed(moduleOf(f), f).replace(/^(src\/main\/(resources|java)|src\/main\/webapp\/WEB-INF\/classes|Web(Content|Root)\/WEB-INF\/classes|src|resources|conf|config|java)\//, '');
    /** Files a Spring resource location stands for; from: the file an <import> is in. */
    const locate = (raw: string, from: string | null): string[] => {
      const loc = raw.trim(), at = /^(classpath\*?|file):/.exec(loc)?.[1] ?? '';
      const p = loc.slice(at ? at.length + 1 : 0).replace(/^(\.?\/)+/, '');
      if (/\$\{/.test(p)) return [];
      const re = pathRegex('ant', `/${p}`)!;
      if (at.startsWith('classpath')) return projectXml().filter((f) => re.test(`/${onClassPath(f)}`));
      for (const base of at ? [unit.mod, webRoot] : from ? [path.resolve(path.dirname(from), /^(?:\.\.\/)*/.exec(p)![0]), webRoot] : [webRoot]) {
        const rest = from ? pathRegex('ant', `/${p.replace(/^(?:\.\.\/)*/, '')}`)! : re;
        const hits = projectXml().filter((f) => under(f, base) && rest.test(`/${slashed(base, f)}`));
        if (hits.length) return hits;
      }
      return [];
    };
    const loadContext = (locations: string, scope: Item['scope'], from: string | null = null, optional = false, profile: string | null = null) => {
      for (const loc of locations.split(/[,;\s]+/).filter(Boolean)) {
        const files = locate(loc, from);
        if (!files.length && !optional && /\.xml$/i.test(loc)) missing.push(loc);
        for (const f of files) {
          if (loaded.has(f)) continue;
          loaded.add(f);
          const walk = (x: Xml, prof: string | null) => {
            for (const c of x.children)
              if (c.name === 'beans') walk(c, attr(c, 'profile') ?? prof);
              else if (c.name === 'import' && attr(c, 'resource')) loadContext(attr(c, 'resource')!, scope, f, false, prof);
              else items.push({ el: c, file: f, scope, profile: prof });
          };
          walk(xmlDoc(f), profile);
        }
      }
    };
    for (const x of xml) if (x.contextParams.has('contextConfigLocation')) loadContext(x.contextParams.get('contextConfigLocation')!, 'root');
    if (xml.some((x) => x.listeners.some((l) => /ContextLoaderListener$/.test(l))) && !xml.some((x) => x.contextParams.has('contextConfigLocation'))) loadContext('/WEB-INF/applicationContext.xml', 'root');
    for (const c of unit.boot ? everything.filter((c) => c.module === unit.mod || scanned(c)) : webClasses) {
      const a = hasAnn(c.annotations, 'ImportResource');
      // Without a prefix @ImportResource reads the class path.
      for (const l of a ? annStrings(a, ['value', 'locations'], c) : []) loadContext(/^[a-z]+\*?:/.test(l) ? l : `classpath:${l}`, 'root');
      if (!/setConfigLocations?\s*\(/.test(c.node.text)) continue;
      for (const m of c.methods) for (const inv of m.body ? descendants(m.body, 'method_invocation') : []) if (/^setConfigLocations?$/.test(inv.childForFieldName('name')!.text)) for (const x of inv.childForFieldName('arguments')?.namedChildren ?? []) loadContext(evalStr(x, { cls: c, method: m }), 'root');
    }
    for (const x of xml)
      for (const s of x.servlets.values()) {
        if (/(^|\.)DispatcherServlet$/.test(s.type)) loadContext(s.params.get('contextConfigLocation') ?? `/WEB-INF/${s.name}-servlet.xml`, 'servlet', null, !s.params.has('contextConfigLocation'));
        else if (/CXFServlet$/.test(s.type)) loadContext(s.params.get('config-location') ?? '/WEB-INF/cxf-servlet.xml', 'root', null, !s.params.has('config-location'));
      }

    /** A Spring bean by name: from XML, a component annotation or an @Bean method. type: its class as written, which may be a library's. */
    interface Bean { name: string; cls: JClass | null; type: string; el: Xml | null; cite: Citation }
    const beanEl = (el: Xml, file: string): Bean => ({ name: attr(el, 'id') ?? attr(el, 'name') ?? '', cls: byFqcn(attr(el, 'class')), type: attr(el, 'class') ?? '', el, cite: xmlCite(file, el.line) });
    const beanOf = (name: string | null): Bean | null => {
      if (!name) return null;
      const it = items.find((i) => i.el.name === 'bean' && (attr(i.el, 'id') === name || (attr(i.el, 'name') ?? '').split(/[,;\s]+/).includes(name)));
      if (it) return beanEl(it.el, it.file);
      const inner = items.flatMap((i) => findAll(i.el, 'bean').map((el) => ({ el, file: i.file }))).find((x) => attr(x.el, 'id') === name);
      if (inner) return beanEl(inner.el, inner.file);
      for (const c of everything) {
        const a = hasAnn(c.annotations, 'Component', 'Service', 'Named', 'Repository', 'Controller', 'RestController');
        if (a && !c.isAbstract && (annStrings(a, ['value'], c)[0] ?? c.name[0].toLowerCase() + c.name.slice(1)) === name) return { name, cls: c, type: c.fqcn, el: null, cite: ctx.cite(c.file, a.node) };
      }
      for (const c of everything)
        for (const m of c.methods) {
          const a = hasAnn(m.annotations, 'Bean');
          if (a && (annStrings(a, ['value', 'name'], c)[0] ?? m.name) === name) return { name, cls: classOfExpr(returned(m), m) ?? findClass(m.returnType, c.module), type: m.returnType, el: null, cite: ctx.cite(c.file, a.node) };
        }
      return null;
    };
    /** Beans an XML element lists: <ref bean="x"/>, inline <bean class="..."/>, or an attribute "#x". */
    const beansIn = (el: Xml | undefined, file: string): (Bean | null)[] => (el ? el.children.flatMap((c) => (c.name === 'ref' ? [beanOf(attr(c, 'bean') ?? attr(c, 'local'))] : c.name === 'bean' ? [beanEl(c, file)] : beansIn(c, file))) : []);

    /** Where web.xml or an initializer maps springSecurityFilterChain. */
    const secMaps: { patterns: string[]; servlets: string[]; cite: Citation }[] = [];
    const xmlSec = xmlSecurity();
    const security = combinedSecurity();

    // ---- servlets: web.xml, @WebServlet, and registrations in code
    /** code: registered by a statement, so the container does not read the class's security annotations. */
    interface Mapped { name: string; cls: JClass | null; type: string; params: Map<string, string>; patterns: string[]; cite: Citation; code?: boolean }
    const servlets: Mapped[] = [];
    /** doubt: why it may not run for the requests its mapping covers. */
    interface MappedFilter { facts: FilterFacts; patterns: string[]; servlets: string[]; params: Map<string, string>; doubt?: string }
    const filters: MappedFilter[] = [];
    // Names given in annotations: web.xml may map a servlet or filter it does not declare itself.
    const annName = (c: JClass, ann: string, key: string) => { const a = hasAnn(c.annotations, ann); return a && (annStrings(a, [key], c)[0] ?? c.fqcn); };
    const webFilters = new Map(webClasses.filter((c) => hasAnn(c.annotations, 'WebFilter')).map((c) => [annName(c, 'WebFilter', 'filterName')!, c]));
    const webServlets = new Map(webClasses.filter((c) => hasAnn(c.annotations, 'WebServlet')).map((c) => [annName(c, 'WebServlet', 'name')!, c]));
    const annParams = (a: Ann) => new Map(descendants(a.node, 'annotation').map((n) => annotationOfNode(n)).filter((x) => x?.name === 'WebInitParam').map((x) => ['name', 'value'].map((k) => (x!.args.get(k)?.type === 'string_literal' ? strLit(x!.args.get(k)!) : '')) as [string, string]));
    const jaxAsFilter: Mapped[] = [];
    const strutsMaps: { patterns: string[]; params: Map<string, string>; cite: Citation }[] = [];
    for (const x of xml) {
      for (const s of x.servlets.values()) servlets.push({ name: s.name, cls: byFqcn(s.type), type: s.type || s.name, params: s.params, patterns: x.servletMappings.filter((m) => m.name === s.name).flatMap((m) => m.patterns), cite: xmlCite(x.file, x.servletMappings.find((m) => m.name === s.name)?.line ?? s.line) });
      // A mapping for a servlet nobody declares: JAX-RS lets the Application class name stand in for one.
      for (const m of x.servletMappings) if (!xml.some((y) => y.servlets.has(m.name))) {
        const cls = webServlets.get(m.name) ?? byFqcn(m.name);
        servlets.push({ name: m.name, cls, type: cls?.fqcn ?? m.name, params: new Map(), patterns: m.patterns, cite: xmlCite(x.file, m.line) });
      }
      // The container applies url-pattern mappings first, then servlet-name ones, each in document order.
      for (const byName of [false, true])
        for (const m of x.filterMappings) {
          const byAnn = webFilters.get(m.name);
          const f = xml.map((y) => y.filters.get(m.name)).find((y) => y?.type) ?? (byAnn && { name: m.name, type: byAnn.fqcn, params: annParams(hasAnn(byAnn.annotations, 'WebFilter')!) });
          if (!f || (byName ? !m.servlets.length : !m.patterns.length) || (m.dispatchers.length && !m.dispatchers.includes('REQUEST'))) continue;
          if (JAX_CONTAINER.test(f.type) && !STRUTS_FILTER.test(f.type)) {
            if (!byName) jaxAsFilter.push({ name: f.name, cls: null, type: f.type, params: f.params, patterns: m.patterns, cite: xmlCite(x.file, m.line) });
            continue;
          }
          const cite = xmlCite(x.file, m.line);
          if (STRUTS_FILTER.test(f.type)) {
            if (!byName) strutsMaps.push({ patterns: m.patterns, params: f.params, cite });
            continue;
          }
          const proxied = /DelegatingFilterProxy$/.test(f.type) ? f.params.get('targetBeanName') ?? f.name : null;
          if (proxied === 'springSecurityFilterChain') secMaps.push({ patterns: byName ? [] : m.patterns, servlets: byName ? m.servlets : [], cite });
          const bean = proxied && proxied !== 'springSecurityFilterChain' ? beanOf(proxied) : null;
          const cls = byFqcn(f.type) ?? bean?.cls ?? null;
          const facts = cls ? { ...inspectFilter(cls), at: cite } : libraryFilter(proxied ?? f.name, bean?.type || f.type, cite, security.configured, xmlSec.unused);
          if (facts) filters.push({ facts, patterns: byName ? [] : m.patterns, servlets: byName ? m.servlets : [], params: f.params });
        }
    }
    const registered = unit.boot ? bootFilters() : null;
    const skipped = new Map<string, string[]>();
    for (const c of webClasses) {
      const s = hasAnn(c.annotations, 'WebServlet');
      const off = s || hasAnn(c.annotations, 'WebFilter') ? ignored(c) : null;
      if (off) skipped.set(off, [...(skipped.get(off) ?? []), c.name]);
      // Patterns for the same name in web.xml replace the annotation's.
      const inXml = (kind: 'servletMappings' | 'filterMappings', n: string) => xml.some((x) => x[kind].some((m: { name: string }) => m.name === n));
      if (s && !annotated) unscanned.push(c.name);
      else if (s && !off && !c.isAbstract && !(inXml('servletMappings', annName(c, 'WebServlet', 'name')!) && !xml.some((x) => x.servlets.has(annName(c, 'WebServlet', 'name')!)))) servlets.push({ name: annStrings(s, ['name'], c)[0] ?? c.fqcn, cls: c, type: c.fqcn, params: new Map(), patterns: annStrings(s, ['urlPatterns', 'value'], c), cite: ctx.cite(c.file, s.node) });
      const f = hasAnn(c.annotations, 'WebFilter');
      const bean = unit.boot && !!hasAnn(c.annotations, 'Component');
      if (f && !annotated && !bean) unscanned.push(c.name);
      else if (f && !off && !(bean && registered?.wrapped.has(c)) && !inXml('filterMappings', annName(c, 'WebFilter', 'filterName')!) && (!f.args.has('dispatcherTypes') || /REQUEST/.test(f.args.get('dispatcherTypes')!.text))) {
        const cite = ctx.cite(c.file, f.node);
        // As a Spring bean it runs for every URL, whatever the annotation says.
        filters.push({ facts: { ...inspectFilter(c), at: cite }, patterns: bean && !annotated ? ['/*'] : annStrings(f, ['urlPatterns', 'value'], c), servlets: annStrings(f, ['servletNames'], c), params: annParams(f) });
      }
      if (!unit.boot && /addFilter|getServletFilters/.test(c.node.text)) codeFilters(c);
      if (!/addServlet|ServletRegistration/.test(c.node.text)) continue;
      for (const m of c.methods)
        for (const n of m.body ? descendants(m.body, ['method_invocation', 'object_creation_expression']) : []) {
          const what = n.type === 'method_invocation' ? n.childForFieldName('name')!.text : baseName(n.childForFieldName('type')?.text ?? '');
          if (!/^(addServlet|ServletRegistrationBean)$/.test(what)) continue;
          const a = n.childForFieldName('arguments')?.namedChildren ?? [], scope = { cls: c, method: m };
          const chained = n.parent?.type === 'method_invocation' && /^addMapping$/.test(n.parent.childForFieldName('name')?.text ?? '') ? [...(n.parent.childForFieldName('arguments')?.namedChildren ?? [])] : [];
          // Mappings may follow on the variable that holds the registration.
          const held = n.parent?.type === 'variable_declarator' ? n.parent.childForFieldName('name')!.text : null;
          for (const inv of held ? descendants(m.body!, 'method_invocation') : []) if (inv.childForFieldName('object')?.text === held && /^(addMapping|addUrlMappings|setUrlMappings)$/.test(inv.childForFieldName('name')!.text)) chained.push(...(inv.childForFieldName('arguments')?.namedChildren ?? []).flatMap((x) => (/^(string_literal|identifier|field_access|binary_expression)$/.test(x.type) ? [x] : [...descendants(x, 'string_literal')])));
          const patterns = [...a, ...chained].filter((x) => /^(string_literal|identifier|field_access|binary_expression)$/.test(x.type)).map((x) => evalStr(x, scope)).filter((p) => /^(\/|\*\.)/.test(p));
          // The servlet may sit in a holder variable: ServletHolder h = new ServletHolder(new X()); addServlet(h, "/x/*")
          const text = a.map((x) => (x.type === 'identifier' ? findInit(x, m)?.text ?? '' : x.text)).join(' ');
          const cls = [...text.matchAll(/\b([A-Z]\w*)\b/g)].map((x) => findClass(x[1], c.module)).find((x) => x && (isServlet(x) || isJaxApp(x))) ?? null;
          const container = /\bServletContainer\b/.test(text);
          // A servlet from a library: new MetricsServlet(), or MetricsServlet.class.
          const lib = cls || container ? null : /\bnew\s+([\w.]*Servlet\w*)\s*[(<]/.exec(text)?.[1] ?? /\b([\w.]*Servlet)\.class\b/.exec(text)?.[1] ?? null;
          if (patterns.length && lib && !/^(ServletHolder|ServletRegistrationBean)$/.test(lib)) servlets.push({ name: baseName(lib), cls: null, type: new RegExp(`import\\s+([\\w.]+\\.${baseName(lib)})\\s*;`).exec(c.imports)?.[1] ?? lib, params: new Map(), patterns, cite: ctx.cite(c.file, n), code: true });
          if (patterns.length && (cls || container)) servlets.push({ name: cls?.name ?? 'ServletContainer', cls: container ? null : cls, type: container ? 'ServletContainer' : cls!.fqcn, params: container && cls ? new Map([['javax.ws.rs.Application', cls.fqcn]]) : new Map(), patterns, cite: ctx.cite(c.file, n), code: true });
        }
    }
    if (registered) filters.push(...registered.filters);

    // ---- Spring MVC in a plain war: the DispatcherServlet mapping is the prefix of every controller
    let mvcPrefix = '', mvcServlet: string | null = null;
    if (!unit.boot) {
      const d = servlets.filter((s) => /(^|\.)DispatcherServlet$/.test(s.type) && s.patterns.length);
      const pats = d.flatMap((s) => s.patterns);
      for (const c of webClasses)
        if (isA(c, /^Abstract(AnnotationConfig)?DispatcherServletInitializer$/))
          for (const m of c.methods) if (m.name === 'getServletMappings' && m.body) for (const s of descendants(m.body, 'string_literal')) pats.push(strLit(s));
      mvcServlet = d[0]?.name ?? (filters.some((f) => f.servlets.includes('dispatcher')) ? 'dispatcher' : null);
      mvcPrefix = pats.some((p) => p === '/' || p === '/*') ? '' : prefixOf(pats.find((p) => p.endsWith('/*')) ?? '');
    }

    /** The servlet a request goes to, and the path its mapping stands for: "/api" for "/api/*", nothing for "/" or "*.do". */
    function servletAt(rel: string): { name: string | null; prefix: string } {
      const all = servlets.flatMap((s) => s.patterns.map((p) => ({ p, name: s.name as string | null })));
      if (!unit.boot && (mvcPrefix || !all.length)) all.push({ p: mvcPrefix ? `${mvcPrefix}/*` : '/', name: mvcServlet });
      const best = all.map((x) => ({ ...x, rank: servletRank(x.p, rel) })).filter((x) => x.rank >= 0).sort((a, b) => b.rank - a.rank)[0];
      return { name: best?.name ?? null, prefix: best?.p.endsWith('/*') ? prefixOf(best.p) : '' };
    }

    // ---- JAX-RS applications: where they are mounted and what they register
    /** Protection a framework adds behind the container: CXF interceptors, Struts interceptors and roles. */
    interface Extra { layers: Layer[]; notes: string[]; rules?: { deny?: boolean; roles: string[]; text: string; by: string; cites: Citation[] } | null }
    interface Deploy { prefix: string; servlet: string | null; app: JClass | null; explicit: boolean; classes: Set<JClass>; pkgs: string[]; extra?: Extra }
    const rootsAll = everything.filter((c) => c.kind === 'class' && !c.isAbstract && jaxPath(c));
    const isFilterClass = (c: JClass) => c.kind === 'class' && !c.isAbstract && isA(c, /^ContainerRequestFilter$/);
    /** foreign: it registers security code that is not in this source. */
    interface Registered { classes: Set<JClass>; pkgs: string[]; unresolved: boolean; foreign: boolean }
    const features = new Map<JClass, Registered>();
    const registrations = (app: JClass): Registered => {
      const done = features.get(app);
      if (done) return done;
      const reg: Registered = { classes: new Set(), pkgs: [], unresolved: false, foreign: false };
      features.set(app, reg);
      /** What one method registers, and the project methods it takes classes from. Returns false when it names none. */
      const collect = (m: JMethod, app: JClass, depth: number): boolean => {
        const k = m.cls, scope = { cls: k, method: m };
        let named = false;
        for (const n of descendants(m.body!, ['class_literal', 'object_creation_expression'])) {
          const t = n.type === 'class_literal' ? n.text.replace(/\.class$/, '') : n.childForFieldName('type')?.text ?? null;
          const c = classIn(t, k);
          if (c && c !== app) reg.classes.add(c);
          if (c && jaxPath(c)) named = true;
          if (!c && n.type === 'class_literal' && /Secur|Auth|Role|Feature$/.test(t ?? '') && !/Jackson|Multi[Pp]art|Logging|Moxy|RolesAllowed|Sse/.test(t ?? '')) reg.foreign = true;
        }
        for (const inv of descendants(m.body!, 'method_invocation')) {
          const name = inv.childForFieldName('name')!.text, a = inv.childForFieldName('arguments')?.namedChildren ?? [];
          if (name === 'packages' || (name === 'property' && /PROVIDER_PACKAGES|provider\.packages/.test(a[0]?.text ?? ''))) {
            for (const x of name === 'packages' ? a : a.slice(1)) {
              if (/^(true|false)$/.test(x.text)) continue;
              const of = /([\w.]+)\.class\s*\.\s*getPackage/.exec(x.text)?.[1];
              const v = /getClass\(\)\s*\.\s*getPackage/.test(x.text) ? pkgOf(app) : of ? pkgOf(classIn(of, k) ?? app) : evalStr(x, scope);
              if (v.includes('{')) reg.unresolved = true;
              else reg.pkgs.push(...v.split(/[,;\s]+/).filter(Boolean));
            }
          } else if (/^(register|registerClasses|registerInstances|registerResources|add|addAll)$/.test(name))
            for (const x of a) {
              if (x.type === 'class_literal' || x.type === 'object_creation_expression') continue;
              const c = classIn(baseName(typeOf(x, scope) ?? ''), k);
              if (c) {
                reg.classes.add(c);
                continue;
              }
              // Classes another method returns: follow it. Naming none, it finds them some other way.
              const from = x.type === 'method_invocation' && !/^super\b/.test(x.text) && depth < 3 ? calleesOf(x, m).filter((t) => t.body) : [];
              if (from.length) {
                if (!from.map((t) => collect(t, app, depth + 1)).every(Boolean)) reg.unresolved = true;
                continue;
              }
              const literal = /\.class\b|\bnew\s/.test(x.text) && !(x.type === 'method_invocation' && /^\s*new\b/.test(x.childForFieldName('object')?.text ?? ''));
              if (!literal && !/^super\b/.test(x.text) && (/^(registerClasses|registerInstances|registerResources|addAll)$/.test(name) || (name === 'register' && !typeOf(x, scope)) || (name === 'add' && /^(getClasses|getSingletons)$/.test(m.name)))) reg.unresolved = true;
            }
        }
        return named;
      };
      for (const k of lineage(app)) for (const m of k.methods) if (m.body) collect(m, app, 0);
      // A registered Feature registers more.
      for (const c of [...reg.classes]) if (isA(c, /^Feature$/)) for (const x of registrations(c).classes) reg.classes.add(x);
      return reg;
    };
    const apps = everything.filter(isJaxApp);
    const deploys: Deploy[] = [];
    const usedApps = new Set<JClass>();
    const deploy = (prefix: string, servlet: string | null, app: JClass | null, extra: { classes?: JClass[]; pkgs?: string[]; extra?: Extra } = {}) => {
      if (app) usedApps.add(app);
      const reg = app ? registrations(app) : { classes: new Set<JClass>(), pkgs: [], unresolved: false };
      const d: Deploy = { prefix, servlet, app, explicit: false, classes: new Set([...reg.classes, ...(extra.classes ?? [])]), pkgs: [...reg.pkgs, ...(extra.pkgs ?? [])], extra: extra.extra };
      // Registration that names no resource we know was not understood: fall back to every @Path class.
      d.explicit = !reg.unresolved && rootsAll.some((c) => d.classes.has(c) || inPkgs(c, d.pkgs));
      deploys.push(d);
    };
    const appPrefix = (a: JClass) => {
      const p = lineage(a).map((k) => ({ k, ann: hasAnn(k.annotations, 'ApplicationPath') })).find((x) => x.ann);
      return p ? prefixOf(annStrings(p.ann!, ['value'], p.k)[0] ?? '') : null;
    };
    const cxf = cxfServices();
    const cxfMounts = servlets.filter((s) => /CXF\w*Servlet$/.test(s.type)).flatMap((s) => (s.patterns.length ? s.patterns : ['/*']).map((p) => ({ prefix: prefixOf(p), servlet: s.name as string | null })));
    // CXF's Spring Boot starter mounts its servlet under cxf.path.
    if (!cxfMounts.length && unit.boot && /cxf-spring-boot-starter/.test(pom)) cxfMounts.push({ prefix: prefixOf(literalOrDefault(String(flat['cxf.path'] ?? '/services')).value ?? '/services'), servlet: null });
    const cxfAt = cxfMounts.length ? cxfMounts : [{ prefix: '', servlet: null }];
    for (const r of cxf.rest) for (const at of cxfAt) deploy(joinPath(at.prefix, r.address).replace(/^\/$/, ''), at.servlet, null, { classes: r.classes, pkgs: r.pkgs, extra: r.extra });
    if (!cxf.rest.length && String(flat['cxf.jaxrs.component-scan'] ?? '') === 'true') for (const at of cxfAt) deploy(joinPath(at.prefix, String(flat['cxf.jaxrs.server.path'] ?? '')).replace(/^\/$/, ''), at.servlet, null);
    for (const s of [...servlets, ...jaxAsFilter]) {
      if (/CXFServlet$/.test(s.type) && (cxf.rest.length || cxf.soap.length)) continue;
      const stands = /^(javax|jakarta)\.ws\.rs\.core\.Application$/.test(s.type) || (s.cls && isJaxApp(s.cls));
      if (!JAX_CONTAINER.test(s.type) && !stands) continue;
      const param = (re: RegExp) => [...s.params].filter(([k]) => re.test(k)).map(([, v]) => v.trim());
      const app = (stands ? s.cls : null) ?? byFqcn(param(/^(javax|jakarta)\.ws\.rs\.Application$/)[0]) ?? null;
      const list = (vs: string[]) => vs.flatMap((v) => v.split(/[,;\s]+/)).filter(Boolean);
      const pkgs = list(param(/provider\.packages$|config\.property\.packages$/));
      const cls = list(param(/provider\.classnames$|config\.property\.classnames$|ContainerRequestFilters$/)).map(byFqcn).filter((c): c is JClass => !!c);
      const only = app ?? (!pkgs.length && !cls.length && apps.length === 1 ? apps[0] : null);
      const prefixes = s.patterns.length ? s.patterns.map(prefixOf) : [only ? appPrefix(only) ?? '' : ''];
      for (const p of new Set(prefixes)) deploy(p, s.name, only, { pkgs, classes: cls });
    }
    for (const a of apps) if (!usedApps.has(a) && appPrefix(a) != null) deploy(appPrefix(a)!, null, a);
    if (!deploys.length) for (const a of apps) deploy(prefixOf(String(flat['spring.jersey.application-path'] ?? '')), null, a);
    if (!deploys.length && rootsAll.length) deploy(prefixOf(String(flat['quarkus.resteasy.path'] ?? flat['quarkus.rest.path'] ?? '')), null, null);
    const inDeploy = (d: Deploy, c: JClass) => (d.explicit ? d.classes.has(c) || inPkgs(c, d.pkgs) : webClasses.includes(c) || d.classes.has(c));

    /** Request filters of a JAX-RS application, in @Priority order, with the annotations that select the ones not global. */
    const jaxFilters = (d: Deploy): { facts: FilterFacts; binding: string[]; any?: boolean; doubt?: string }[] => {
      const out: { facts: FilterFacts; binding: string[]; any?: boolean; doubt?: string; prio: number }[] = [];
      for (const c of everything.filter(isFilterClass)) {
        if (!d.classes.has(c) && !(hasAnn(c.annotations, 'Provider') && inDeploy(d, c))) continue;
        const pr = hasAnn(c.annotations, 'Priority')?.args.get('value')?.text ?? '';
        const prio = (/AUTHENTICATION/.test(pr) ? 1000 : /AUTHORIZATION/.test(pr) ? 2000 : /HEADER_DECORATOR/.test(pr) ? 3000 : Number(/^\d+$/.exec(pr)?.[0] ?? 5000)) + (/\+\s*(\d+)/.exec(pr) ? Number(/\+\s*(\d+)/.exec(pr)![1]) : 0);
        // A pre-matching filter runs before the resource is known, so name binding cannot narrow it.
        const pre = !!hasAnn(c.annotations, 'PreMatching');
        // An annotation from a security library may be @NameBinding: it is when resources carry it, and may be otherwise.
        const alien = c.annotations.map((a) => a.name).filter((n) => !annotationTypes.has(n) && !KNOWN_ANNOTATION.test(new RegExp(`import\\s+([\\w.]+\\.${n})\\s*;`).exec(c.imports)?.[1] ?? n));
        const onResources = alien.filter((n) => rootsAll.some((r) => hasAnn(r.annotations, n) || lineage(r).some((k) => hasAnn(k.annotations, n) || k.methods.some((m) => hasAnn(m.annotations, n)))));
        const doubt = pre || !alien.length ? undefined : onResources.length ? undefined : `@${alien[0]} is not in this source; if it is a name binding, ${c.name} runs only where a resource carries it`;
        out.push({ facts: inspectFilter(c), binding: pre ? [] : [...c.annotations.map((a) => a.name).filter((n) => nameBindings.has(n)), ...onResources], doubt, prio: pre ? prio - 1e6 : prio });
      }
      // DynamicFeature: registers a filter for the methods carrying an annotation it looks for.
      for (const c of everything.filter((c) => isA(c, /^DynamicFeature$/) && (d.classes.has(c) || (hasAnn(c.annotations, 'Provider') && inDeploy(d, c))))) {
        const m = methodsOf(c, 'configure')[0];
        if (!m?.body) continue;
        const text = reachText({ ...m, self: c }).text;
        const looks = [...text.matchAll(/(?:isAnnotationPresent|getAnnotation)\s*\(\s*(\w+)\.class/g)].map((x) => x[1]);
        const regs = [...text.matchAll(/\b([A-Z]\w*)\b/g)].map((x) => findClass(x[1], c.module)).filter((x): x is JClass => !!x && isFilterClass(x));
        if (looks.length) for (const f of new Set(regs)) if (!out.some((o) => o.facts.cls === f)) out.push({ facts: inspectFilter(f), binding: looks, any: true, prio: 5000 });
      }
      return out.sort((a, b) => a.prio - b.prio);
    };
    const jaxFilterCache = new Map<Deploy, ReturnType<typeof jaxFilters>>();
    const filtersOf = (d: Deploy) => jaxFilterCache.get(d) ?? jaxFilterCache.set(d, jaxFilters(d)).get(d)!;
    const usesJersey = everything.some((c) => /glassfish\.jersey|sun\.jersey/.test(c.imports)) || servlets.some((s) => /jersey/.test(s.type));
    const rolesFeature = everything.some((c) => /RolesAllowed(DynamicFeature|ResourceFilterFactory)/.test(uncommented(c.node.text))) || servlets.some((s) => [...s.params.values()].some((v) => /RolesAllowed/.test(v)));

    // ---- auth of one request: container constraints, servlet filters, Spring Security, JAX-RS filters, annotations, handler
    const login = xml.map((x) => x.login && { ...x.login, file: x.file }).find((l) => l) ?? null;
    const loginMech = !login ? 'Unknown' : /^BASIC$/i.test(login.method) ? 'HTTP_Basic' : /^FORM$/i.test(login.method) ? 'Session_Cookie' : /^CLIENT.?CERT$/i.test(login.method) ? 'mTLS_Client_Cert' : /^DIGEST$/i.test(login.method) ? 'HTTP_Digest' : /keycloak|oidc|jwt/i.test(login.method) ? 'OAuth2_Bearer_JWT' : 'Unknown';
    const constraints = xml.flatMap((x) => x.constraints.map((c) => ({ ...c, file: x.file })));
    /** Why a pattern that looks as if it covered a path does not, or covers only part of it. */
    const missed = (p: string, rel: string, what: string): string[] =>
      p.endsWith('/**') && servletRank(p.slice(0, -1), rel) >= 0 ? [`"${p}" is not a wildcard in a servlet url-pattern ("${p.slice(0, -1)}" is), so ${what} does not cover this path`]
        : rel.endsWith('/**') && p.startsWith(rel.slice(0, -2)) && servletRank(p, rel) < 0 ? [`${what} covers only ${p}`] : [];
    const outer = (method: string, rel: string, servlet: string | null) => {
      const layers: Layer[] = [];
      let rules: { deny?: boolean; roles: string[]; text: string; by: string; cites: Citation[] } | null = null;
      const notes: string[] = [];
      const hits = constraints.flatMap((c) => c.patterns.map((p) => ({ c, p, rank: servletRank(p, rel) }))).filter((h) => h.rank >= 0).sort((a, b) => b.rank - a.rank);
      const best = hits.filter((h) => h.rank === hits[0].rank);
      // A servlet that takes every method is only as protected as the methods a constraint forgets.
      const applies = best.filter(({ c }) => (method === 'ANY' ? !c.methods.length && !c.omissions.length : !c.methods.length || c.methods.includes(method)) && !c.omissions.includes(method));
      if (best.some(({ c }) => c.roles) && !applies.length) {
        const { c, p } = best.find((h) => h.c.roles)!;
        notes.push(method === 'ANY' ? `security-constraint ${p} covers ${c.methods.length ? `only ${c.methods.join(', ')}` : `every method but ${c.omissions.join(', ')}`}; the servlet answers the others without sign-in` : `security-constraint ${p} does not list ${method}, so the container lets it through`);
      }
      for (const c of constraints) if (c.roles && !applies.some((h) => h.c === c)) for (const p of c.patterns) notes.push(...missed(p, rel, `security-constraint ${p}`));
      const withAuth = applies.filter(({ c }) => c.roles);
      // Constraints on the same pattern add up; one with no auth-constraint opens it.
      if (withAuth.length && withAuth.length === applies.length) {
        const roles = [...new Set(withAuth.flatMap(({ c }) => c.roles!))];
        const deny = withAuth.some(({ c }) => !c.roles!.length);
        const cites = withAuth.map(({ c }) => xmlCite(c.file, c.line));
        const text = `security-constraint ${withAuth[0].p} -> ${deny ? 'nobody' : roles.join(', ')}`;
        layers.push({ mechanism: loginMech, by: login ? `login-config ${login.method}` : 'web.xml', note: `${text}${login ? ` (login-config ${login.method})` : ' (no login-config found)'}`, cites: [...cites, ...(login ? [xmlCite(login.file, login.line)] : [])] });
        rules = { deny, roles: roles.some((r) => /^\*+$/.test(r)) ? [] : roles, text, by: 'web.xml security-constraint', cites };
      }
      let filterRoles: FilterFacts | null = null;
      for (const f of filters) {
        // Unlike a servlet's, a filter's "/" is not a default mapping: it is the URL "/" alone.
        if (!f.patterns.some((p) => (p === '/' ? rel === '/' : servletRank(p, rel) >= 0)) && !(servlet && f.servlets.some((s) => s === servlet || s === '*'))) {
          if (f.facts.mechanism) notes.push(...f.patterns.flatMap((p) => (p === '/' ? [`filter mapping "/" of ${f.facts.name} covers the root URL only`] : missed(p, rel, f.facts.name))));
          continue;
        }
        const { layer, note } = filterOn(f.facts, { ...at(method, rel), params: f.params });
        if (note) notes.push(note);
        if (layer) layers.push(f.doubt ? { ...layer, mechanism: 'Unknown', note: `${layer.note}; ${f.doubt}` } : layer);
        if (f.facts.roles && !f.doubt && (layer || !f.facts.mechanism)) filterRoles ??= f.facts;
      }
      return { layers, rules, notes, filterRoles };
    };
    const authnOf = (layers: Layer[], notes: string[], none: string, openCites: Citation[] = []) => {
      if (!layers.length) return { mechanism: 'None', notes: [...notes, none].join('; '), source: 'parser', ...(openCites.length ? { citations: openCites } : {}) };
      const first = layers.find((l) => !/^(Custom_Filter|Unknown)$/.test(l.mechanism)) ?? layers[0];
      return { mechanism: first.mechanism, issuer_or_verifier: [...new Set(layers.map((l) => l.by))].join(', '), notes: [...layers.map((l) => l.note), ...notes].join('; '), source: 'parser', citations: layers.flatMap((l) => l.cites) };
    };
    /** Permissions when no role is named: a filter chain we could not read may let anybody through. */
    const signedIn = (layers: Layer[], rules: unknown) => (!layers.length ? 'None' : rules || layers.some((l) => l.mechanism !== 'Unknown') ? 'Authenticated_Only' : 'Unknown');
    /** Auth of a JAX-RS, servlet or WebSocket entry point. `anns`: annotation sets, most specific first. */
    const authOf = (method: string, rel: string, servlet: string | null, m: JMethod | null, anns: { list: Ann[]; cls: JClass; where: string }[], jax: { d: Deploy; inApp: string } | null, gate?: JMethod, added?: Extra) => {
      const o = outer(method, rel, servlet);
      const more = [added, jax?.d.extra].filter((x): x is Extra => !!x);
      o.layers.push(...more.flatMap((x) => x.layers));
      o.notes.push(...more.flatMap((x) => x.notes));
      o.rules ??= more.find((x) => x.rules)?.rules ?? null;
      const layers = [...o.layers], notes = [...o.notes], openCites: Citation[] = [];
      let filterRoles = o.filterRoles;
      if (security.configured || security.onClasspath) {
        const r = security.resolve(method, joinPath(base, rel), { annotations: [] } as unknown as JMethod, { annotations: [] } as unknown as JClass);
        if (r.authn.mechanism === 'None' && r.authn.notes && (xmlSec.on || secMaps.length)) {
          notes.push(r.authn.notes);
          openCites.push(...(r.authn.citations ?? []));
        }
        if (r.authn.mechanism !== 'None') layers.push({ mechanism: r.authn.mechanism, by: r.authn.issuer_or_verifier ?? 'Spring Security', note: r.authn.notes ?? 'Spring Security', cites: r.authn.citations ?? [] });
        if (r.authz.model === 'RBAC' && !o.rules) o.rules = { roles: r.authz.rules, text: r.authz.rules.join('; '), by: r.authz.enforcement_point ?? 'HttpSecurity', cites: r.authz.citations ?? [] };
        else if (/^(Deny_All|Authenticated_Only)$/.test(r.authz.model) && r.authz.rules && !o.rules) o.rules = { deny: r.authz.model === 'Deny_All', roles: [], text: r.authz.rules.join('; '), by: r.authz.enforcement_point ?? 'HttpSecurity', cites: r.authz.citations ?? [] };
      }
      const names = new Set(anns.flatMap((a) => a.list.map((x) => x.name)));
      const appAnns = jax?.d.app?.annotations.map((a) => a.name) ?? [];
      for (const f of jax ? filtersOf(jax.d) : []) {
        const bound = (b: string) => names.has(b) || appAnns.includes(b);
        if (f.binding.length && !(f.any ? f.binding.some(bound) : f.binding.every(bound))) continue;
        const { layer, note } = filterOn(f.facts, {
          // uriInfo.getPath() is relative to the application; whether it starts with a slash differs between runtimes.
          ...at(method, rel), app: [...new Set([jax!.inApp, jax!.inApp.replace(/^\//, '')])], params: new Map(),
          anns: { method: new Set(anns[0]?.list.map((a) => a.name)), cls: new Set(anns.slice(1).flatMap((a) => a.list.map((x) => x.name))) },
        }, f.binding.length ? ` (bound by @${f.binding.join(', @')})` : '');
        if (note) notes.push(note);
        if (layer) layers.push(f.doubt ? { ...layer, note: `${layer.note}; ${f.doubt}` } : layer);
        if (f.facts.roles && (layer || !f.facts.mechanism)) filterRoles ??= f.facts;
      }
      const dw = m?.params.find((p) => p.annotations.some((a) => a.name === 'Auth'));
      if (dw && !layers.length) layers.push({ mechanism: 'Custom_Filter', by: 'Dropwizard @Auth', note: `@Auth ${dw.type} parameter: Dropwizard rejects requests without credentials`, cites: [ctx.cite(m!.cls.file, m!.node.childForFieldName('name') ?? m!.node)] });

      // Annotations: the method's win over the class's.
      const rule = anns.map((s) => ({ s, a: hasAnn(s.list.filter((x) => !nameBindings.has(x.name)), 'RolesAllowed', 'PermitAll', 'DenyAll', 'PreAuthorize', 'Secured') })).find((x) => x.a);
      const code = m ? reachText(m, 1).text : '';
      const inRole = [...code.matchAll(/isUserInRole\s*\(\s*"?([^")]+)"?\s*\)/g)].map((x) => x[1]);
      // A servlet that checks the caller itself counts as its own layer when nothing stands in front of it.
      const probe = { ...at(method, rel), params: new Map<string, string>() };
      const own = layers.length || !servlet || !m ? null : (gate && inspectHandler(gate, reachText(gate, 1).text, { ...probe, mode: 'gate' })) ?? inspectHandler(m, code, { ...probe, mode: 'handler' });
      if (own) layers.push(own);
      // A role check authorizes only if the handler refuses callers without the role; it may just hide a button.
      const enforces = inRole.length && m ? follow(m, { ...probe, mode: 'handler', signed: true, role: false }).stops : false;
      const idleRole = inRole.length && !enforces ? { notes: `isUserInRole(${inRole.join(', ')}) in ${m!.cls.name}.${m!.name} does not refuse callers without the role` } : {};
      const cites: Citation[] = rule?.a ? [ctx.cite(rule.s.cls.file, rule.a.node)] : [];
      let authz: any;
      const extra = o.rules ? [o.rules.text] : [];
      if (rule?.a?.name === 'DenyAll' || o.rules?.deny) authz = { model: 'Deny_All', rules: [...(rule?.a?.name === 'DenyAll' ? ['@DenyAll'] : []), ...(o.rules?.deny ? extra : [])], enforcement_point: rule?.a?.name === 'DenyAll' ? `@DenyAll on ${rule.s.where}` : o.rules!.by, source: 'parser', citations: rule?.a?.name === 'DenyAll' ? cites : o.rules!.cites };
      else if (rule?.a && rule.a.name !== 'PermitAll') {
        const unenforced = rule.a.name === 'RolesAllowed' && usesJersey && jax && !rolesFeature && !filterRoles;
        const reg = jax?.d.app ? registrations(jax.d.app) : null;
        const notes = unenforced ? { notes: 'Jersey enforces @RolesAllowed only when RolesAllowedDynamicFeature is registered; no registration was found' } : {};
        // With the application's registrations known, the annotation is decoration: say what is left without it.
        if (unenforced && reg && !reg.unresolved && !reg.foreign && !o.rules) authz = { model: signedIn(layers, null), rules: [`${rule.a.node.text} (not enforced)`], ...(layers.length ? { enforcement_point: layers[0].by } : {}), ownership_check: 'Unknown', source: 'parser', citations: cites, ...notes };
        else authz = { model: 'RBAC', rules: [rule.a.node.text, ...extra], enforcement_point: `@${rule.a.name} on ${rule.s.where}`, ownership_check: 'Unknown', source: 'parser', citations: [...cites, ...(o.rules?.cites ?? [])], ...notes };
      } else if (enforces && m) authz = { model: 'RBAC', rules: [...inRole.map((r) => `isUserInRole(${r})`), ...extra], enforcement_point: `${m.cls.name}.${m.name}`, ownership_check: 'Unknown', source: 'parser', citations: [ctx.cite(m.cls.file, m.node.childForFieldName('name') ?? m.node), ...(o.rules?.cites ?? [])] };
      else if (o.rules?.roles.length) authz = { model: 'RBAC', rules: extra, enforcement_point: o.rules.by, ownership_check: 'Unknown', source: 'parser', citations: o.rules.cites };
      else if (rule?.a) authz = { model: signedIn(layers, o.rules), rules: ['@PermitAll'], enforcement_point: `@PermitAll on ${rule.s.where}`, ownership_check: 'Unknown', source: 'parser', citations: cites };
      else authz = { model: signedIn(layers, o.rules), ...(layers.length ? { enforcement_point: layers[0].by, citations: layers[0].cites } : {}), ownership_check: 'Unknown', source: 'parser', ...idleRole };

      const readsUser = /getUserPrincipal\s*\(|getRemoteUser\s*\(/.test(code);
      if (!layers.length && (authz.model === 'RBAC' || readsUser)) layers.push({ mechanism: 'Unknown', by: 'container', note: `${authz.model === 'RBAC' ? 'Roles are checked' : 'The handler reads the signed-in user'}, but no login-config or auth filter was found: sign-in is configured outside this code`, cites: m ? [ctx.cite(m.cls.file, m.node.childForFieldName('name') ?? m.node)] : [] });
      return { authn: authnOf(layers, notes, 'No auth filter, security constraint or container login covers this path', openCites), authz };
    };
    /** A servlet that turns anonymous callers away itself, in its handler or in a service() that runs before it. */
    const inspectHandler = (m: JMethod, code: string, probe: Probe): Layer | null => {
      const session = /getSession\s*\(/.test(code), header = /getHeader\s*\(\s*("Authorization"|[\w.]*AUTHORIZATION)/i.test(code);
      if (!(session || header) || !/sendRedirect\s*\(|\b40[13]\b|UNAUTHORIZED|FORBIDDEN/.test(code)) return null;
      const v = follow(m, probe);
      if (v.v === 'open' || !v.cred || !follow(m, { ...probe, signed: true }).passes) return null;
      const what = session ? 'checks the session itself' : 'reads the Authorization header itself';
      return { mechanism: v.v === 'maybe' ? 'Unknown' : session ? 'Session_Cookie' : 'Custom_Filter', by: `${m.cls.name}.${m.name}`, note: [`${probe.mode === 'gate' ? 'service()' : 'Handler'} ${what} (no filter)`, ...v.notes].join('; '), cites: [ctx.cite(m.cls.file, m.node.childForFieldName('name') ?? m.node)] };
    };

    // ---- request fields a servlet reads off HttpServletRequest, in its handler and the helpers it passes the request to
    const servletFields = (m: JMethod, verb: string, depth = 2, seen = new Set<number>()): any[] => {
      if (!m.body || seen.has(m.node.id)) return [];
      seen.add(m.node.id);
      const scope = { cls: m.cls, method: m }, out: any[] = [];
      const isReq = (n: Node | null) => !!n && /ServletRequest(Wrapper)?$/.test(baseName(typeOf(n, scope) ?? ''));
      const form = /^(POST|PUT|PATCH)$/.test(verb) ? 'body' : 'query';
      for (const inv of descendants(m.body, 'method_invocation')) {
        const name = inv.childForFieldName('name')!.text, obj = inv.childForFieldName('object'), a = inv.childForFieldName('arguments')?.namedChildren ?? [];
        if (isReq(obj)) {
          const v = a[0] ? evalStr(a[0], scope) : '';
          if (/^getParameter(Values)?$/.test(name) && v) out.push({ name: v, type: name.endsWith('s') ? 'String[]' : 'String', location: form, ...(name.endsWith('s') ? { is_array: true } : {}) });
          else if (/^getHeaders?$/.test(name) && v) out.push({ name: v, type: 'String', location: 'header' });
          else if (name === 'getPathInfo') out.push({ name: 'pathInfo', type: 'String', location: 'path' });
          else if (name === 'getPart' && v) out.push({ name: v, type: 'Part', location: 'body' });
          else if (name === 'getCookies') out.push({ name: 'cookies', type: 'Cookie[]', location: 'cookie', is_array: true });
          else if (/^(getReader|getInputStream)$/.test(name) && !out.some((f) => f.location === 'body')) out.push({ name: 'body', type: 'raw', location: 'body' });
        }
        // JSON bodies: mapper.readValue(req.getReader(), Order.class), gson.fromJson(json, Order.class)
        const type = /^(readValue|fromJson)$/.test(name) ? /([\w.]+)\.class$/.exec(a[1]?.text ?? '')?.[1] : null;
        if (type) out.push(...bodyFields({ name: 'body', type }, m.cls.module));
        if (depth > 0 && a.some(isReq)) for (const t of calleesOf(inv, m)) out.push(...servletFields(t, verb, depth - 1, seen));
      }
      return out.some((f) => f.location === 'body' && f.type !== 'raw') ? out.filter((f) => f.type !== 'raw') : out;
    };

    const authFilters = [...new Set([...filters.map((f) => f.facts), ...deploys.flatMap((d) => filtersOf(d).map((f) => f.facts))].filter((f) => f.mechanism).map((f) => f.name))];
    const jaxImports = everything.filter((c) => JAX_RS.test(c.imports));
    const summary = [
      filters.length ? `${filters.length} servlet filter mapping(s)` : null,
      constraints.length ? `${constraints.length} web.xml security constraint(s)` : null,
      login ? `login-config ${login.method}` : null,
      authFilters.length ? `auth filters: ${authFilters.join(', ')}` : null,
      unread.length ? `not applied, another web root of the module is: ${unread.map((f) => ctx.rel(f)).join(', ')}` : null,
      unscanned.length ? `not registered, as there is no @ServletComponentScan: ${unscanned.join(', ')}` : null,
      ...[...skipped].map(([why, names]) => `annotations ignored, as ${why}: ${names.join(', ')}`),
      leftOut.length ? `web fragments <absolute-ordering> leaves out: ${leftOut.map((x) => x.fragment || ctx.rel(x.file)).join(', ')}` : null,
      ...(registered?.notes ?? []),
    ].filter(Boolean);

    return {
      framework: unit.framework ?? (strutsMaps.length ? 'Struts 2' : servlets.some(isStruts1) ? 'Struts 1' : rootsAll.length ? (usesJersey ? 'Jersey' : jaxImports.some((c) => /resteasy/.test(c.imports)) || servlets.some((s) => /resteasy/.test(s.type)) ? 'RESTEasy' : 'JAX-RS') : webClasses.some((c) => hasAnn(c.annotations, 'RestController', 'Controller')) ? 'Spring MVC' : webClasses.some(isServlet) || xml.length ? 'Java Servlet' : 'Java'),
      classOf: classOfExpr, returned, authFilters, filterClasses: [...filters.map((f) => f.facts.cls), ...deploys.flatMap((d) => filtersOf(d).map((f) => f.facts.cls))].filter((c): c is JClass => !!c),
      notes: summary.length ? summary.join(', ') : unit.boot ? null : 'No auth filter, security constraint or container login found',
      contextPath, mvcPrefix, security, secrets: xmlSec.secrets,

      /** Adds the servlet container's protection to a Spring endpoint that Spring Security leaves open. */
      coverSpring(ep: any, method: string) {
        const rel = base && ep.path.startsWith(base) ? ep.path.slice(base.length) || '/' : ep.path;
        const o = outer(method, rel, mvcServlet);
        if (!o.layers.length && o.notes.length && ep.authn?.mechanism === 'None') ep.authn = { ...ep.authn, notes: [ep.authn.notes, ...o.notes].filter(Boolean).join('; ') };
        if (!o.layers.length || !/^(None|Unknown)$/.test(ep.authn?.mechanism ?? 'None')) return;
        ep.authn = authnOf(o.layers, o.notes, '');
        if (/^(None|Unknown)$/.test(ep.authz?.model ?? 'None')) ep.authz = o.rules?.deny ? { model: 'Deny_All', rules: [o.rules.text], enforcement_point: o.rules.by, source: 'parser', citations: o.rules.cites } : { model: o.rules?.roles.length ? 'RBAC' : signedIn(o.layers, o.rules), ...(o.rules ? { rules: [o.rules.text] } : {}), enforcement_point: o.rules?.by ?? o.layers[0].by, ownership_check: 'Unknown', source: 'parser', citations: o.rules?.cites ?? o.layers[0].cites };
      },

      emit(cx: any, seen: Set<string>, base: string): { expected: number; notes: string[] } {
        let expected = 0, shared = 0;
        const notes: string[] = [];
        const put = (verb: string, full: string, build: (key: string) => any, key = `${cx.svc}|${verb}|${full}`) => {
          if (seen.has(key)) {
            shared++;
            return;
          }
          expected++;
          seen.add(key);
          result.endpoints.push(build(key));
        };

        /** An endpoint whose handler is not a method we have: no steps, no schema. */
        const bare = (svc: string, key: string, verb: string, full: string, handler: { file: string; symbol: string }, auth: { authn: any; authz: any }, citations: Citation[], request: any[] = []) =>
          ({ key, service: svc, protocol: 'REST', method: verb, path: full, handler, citations, request_schema: request, input_validation: { library: 'Unknown', source: 'parser' }, ...auth, execution_steps: [] as any[] });

        // ---- JAX-RS resources
        const lost = new Set<string>(), variants: Variant[] = [];
        const extract = (d: Deploy, c: JClass, at: string, outerFields: any[], trail: JClass[]) => {
          for (const r of jaxMethods(c)) {
            const inApp = plainTemplates(joinPath(at, r.path));
            for (const x of r.lost) lost.add(x);
            const rel = joinPath(d.prefix, inApp);
            if (r.verb) {
              const m = r.m, spec = jaxRequest(m, c, outerFields);
              // Class annotations count for the class declaring the method and for the resource itself.
              const anns = [{ list: m.annotations, cls: r.owner, where: `${c.name}.${m.name}` }, ...lineage(c).filter((k) => k === c || k === m.cls || k === r.owner).map((k) => ({ list: k.annotations, cls: k, where: k.name }))];
              for (const s of anns.slice(0, 1)) if (m.cls !== r.owner && hasAnn(m.cls.methods.find((x) => x.node.id === m.node.id)?.annotations ?? [], 'RolesAllowed', 'PermitAll', 'DenyAll')) s.cls = m.cls;
              const here = m.cls === r.owner;
              // The method's media types win over the class's.
              const types = (n: string) => { for (const a of anns) { const x = hasAnn(a.list, n); if (x) return annStrings(x, ['value'], a.cls).flatMap((v) => v.split(',')).map((v) => MEDIA[v.replace(/[{}]/g, '')] ?? v.trim().replace(/^\{(\w+)\}$/, '$1')); } return []; };
              variants.push({ verb: r.verb, full: joinPath(base, rel), consumes: types('Consumes'), produces: types('Produces'), other: '', build: (key) => buildEndpoint(cx, m.cls, m, key, r.verb!, joinPath(base, rel), null, here ? r.ann : { ...r.ann, node: m.node }, {
                ...spec, auth: authOf(r.verb!, rel, d.servlet, m, anns, { d, inApp }),
                ...(here ? {} : { citations: [ctx.cite(m.cls.file, m.node), ctx.cite(r.owner.file, r.ann.node)] }),
              }) });
              continue;
            }
            const targets = locatorTargets(r.m).filter((t) => !trail.includes(t) && jaxMethods(t).length);
            if (!targets.length) {
              if (trail.length < 6 && !locatorTargets(r.m).length) {
                expected++;
                notes.push(`sub-resource locator ${c.name}.${r.m.name} (${rel}) returns a type that could not be resolved`);
              }
              continue;
            }
            const passed = [...outerFields, ...beanFields(c), ...r.m.params.flatMap((p) => jaxField(p, r.m.cls) ?? [])];
            for (const t of targets) extract(d, t, inApp, passed, [...trail, t]);
          }
        };
        for (const d of deploys)
          for (const c of rootsAll.filter((c) => inDeploy(d, c))) {
            const p = jaxPath(c)!;
            for (const x of lostConstants(p.ann, p.owner)) lost.add(x);
            extract(d, c, joinPath('', annStrings(p.ann, ['value'], p.owner)[0] ?? ''), [], [c]);
          }
        const { groups, dropped } = variantKeys(variants, (v) => `${cx.svc}|${v.verb}|${v.full}`);
        shared += dropped;
        for (const { v, key } of groups) put(v.verb, v.full, (k) => ({ ...v.build(k), ...media(v) }), key);
        if (lost.size) notes.push(`@Path constant ${[...lost].join(', ')} could not be resolved; it is shown as a path parameter`);
        const left = rootsAll.filter((c) => webClasses.includes(c) && !deploys.some((d) => inDeploy(d, c)));
        if (left.length) notes.push(`@Path classes no JAX-RS application registers (not served): ${left.map((c) => c.name).slice(0, 10).join(', ')}${left.length > 10 ? ', ...' : ''}`);
        if (shared) notes.push(`${shared} mapping(s) share a method, path and media types with another; the first is kept`);

        // ---- Struts actions
        const actions1 = struts1(notes);
        for (const a of [...actions1, ...struts2(notes)])
          put('ANY', joinPath(base, a.rel), (key) => {
            const m = a.methods[0] ?? null, auth = authOf('ANY', a.rel, a.mapped, m, [], null, undefined, a.extra);
            const request = dedupe([...a.request, ...a.methods.flatMap((x) => servletFields(x, 'ANY'))]);
            if (!m) {
              auth.authn.notes = [auth.authn.notes, a.cls ? `${a.symbol} is not in this source` : `handled by ${a.type}, which is not in this source`].filter(Boolean).join('; ');
              return bare(cx.svc, key, 'ANY', joinPath(base, a.rel), { file: a.cls ? ctx.rel(a.cls.file) : a.cites[0].file_path, symbol: a.symbol }, auth, a.cites, request);
            }
            const at = ctx.cite(m.cls.file, m.node.childForFieldName('name') ?? m.node, false);
            const ep = buildEndpoint(cx, m.cls, m, key, 'ANY', joinPath(base, a.rel), null, { name: 'Action', args: new Map(), node: m.node }, { request, hasBody: request.length > 0, validated: [], auth, citations: [...a.cites, at], unvalidated: 'Struts validation (validate() or *-validation.xml) is not analyzed' });
            for (const more of a.methods.slice(1)) addSteps(cx, ep, more);
            if (a.methods.length > 1) ep.handler.symbol = `${a.cls!.name}.{${a.methods.map((x) => x.name).join(', ')}}`;
            // The result name a Struts action returns is a view, not what the caller gets.
            delete ep.response_schema;
            delete ep.response_type;
            return ep;
          });

        // ---- SOAP services: one endpoint per operation, as "address operation"
        const soaped = new Set<JClass>();
        const isSoap = (c: JClass | null): c is JClass => !!c && c.kind === 'class' && !c.isAbstract && !!hasAnn(c.annotations, 'WebService', 'WebServiceProvider');
        const soap = (at: { rel: string; free?: boolean; servlet: string | null; cls: JClass | null; type: string; cite: Citation; extra?: Extra }) => {
          const root = at.free ? at.rel : joinPath(base, at.rel), c = at.cls;
          if (c) soaped.add(c);
          const ejb = !!c && !!hasAnn(c.annotations, 'Stateless', 'Stateful', 'Singleton');
          const checked = ejb || items.some((i) => /SecureAnnotationsInterceptor$/.test(attr(i.el, 'class') ?? '') || findAll(i.el, 'bean').some((b) => /SecureAnnotationsInterceptor$/.test(attr(b, 'class') ?? '')));
          const auth = (m: JMethod | null, list: Ann[]) => {
            const roles = [...list, ...(c?.annotations ?? [])].find((a) => /^(RolesAllowed|DenyAll|PermitAll)$/.test(a.name));
            const extra: Extra = { layers: at.extra?.layers ?? [], notes: [...(at.extra?.notes ?? []), ...(roles && !checked ? [`${roles.node.text} is not enforced: the class is no EJB and CXF has no SecureAnnotationsInterceptor`] : []), ...(c && hasAnn(c.annotations, 'HandlerChain') ? ['its SOAP @HandlerChain is not followed'] : [])] };
            // A server of its own (Endpoint.publish with a full URL) has no filters or constraints in front of it.
            if (at.free) return { authn: authnOf(extra.layers, extra.notes, 'Published on its own server, with no container in front'), authz: { model: signedIn(extra.layers, null), ownership_check: 'Unknown', source: 'parser' } };
            return authOf('POST', at.rel, at.servlet, m, checked && c ? [{ list, cls: m?.cls ?? c, where: `${c.name}.${m?.name ?? ''}` }, { list: c.annotations, cls: c, where: c.name }] : [], null, undefined, extra);
          };
          const provider = c && hasAnn(c.annotations, 'WebServiceProvider');
          const ws = c && hasAnn(c.annotations, 'WebService'), sei = ws ? byFqcn(annStrings(ws, ['endpointInterface'], c)[0]) ?? lineage(c).find((k) => k.kind === 'interface' && hasAnn(k.annotations, 'WebService')) ?? null : null;
          const isPublic = (m: JMethod) => sei != null || /\bpublic\b/.test(m.node.children.find((x) => x.type === 'modifiers')?.text ?? '');
          const ops = !c ? [] : provider ? [] : (sei ? lineage(sei) : lineage(c).filter((k) => k === c || hasAnn(k.annotations, 'WebService'))).flatMap((k) => k.methods).filter((m, i, l) => m.name !== m.cls.name && isPublic(m) && !/\bstatic\b/.test(m.node.children.find((x) => x.type === 'modifiers')?.text ?? '') && l.findIndex((o) => o.name === m.name) === i && !/\bexclude\s*=\s*true/.test(hasAnn(m.annotations, 'WebMethod')?.node.text ?? ''));
          if (!c) at = { ...at, extra: { layers: at.extra?.layers ?? [], notes: [...(at.extra?.notes ?? []), `handled by ${at.type}, which is not in this source`] } };
          if (!ops.length) {
            const m = provider ? methodsOf(c, 'invoke').find((x) => x.body) ?? null : null;
            put('POST', root, (key) => {
              const a = auth(m, []);
              return { ...(m ? buildEndpoint(cx, m.cls, m, key, 'POST', root, null, { name: 'WebServiceProvider', args: new Map(), node: m.node }, { request: [], hasBody: false, validated: [], auth: a, citations: [at.cite] }) : bare(cx.svc, key, 'POST', root, { file: c ? ctx.rel(c.file) : at.cite.file_path, symbol: c?.name ?? baseName(at.type) }, a, [at.cite])), protocol: 'SOAP' };
            });
            return;
          }
          for (const op of ops) {
            const impl = methodsOf(c, op.name).find((x) => x.body && x.params.length === op.params.length) ?? op;
            const wm = hasAnn(op.annotations, 'WebMethod') ?? hasAnn(impl.annotations, 'WebMethod'), name = (wm ? annStrings(wm, ['operationName'], op.cls)[0] : null) ?? op.name;
            put('POST', `${root} ${name}`, (key) => {
              const m: JMethod = { ...impl, self: c! };
              const request = op.params.flatMap((p, i) => { const wp = hasAnn(p.annotations, 'WebParam') ?? hasAnn(impl.params[i]?.annotations ?? [], 'WebParam'); return bodyFields({ name: (wp ? annStrings(wp, ['name'], op.cls)[0] : null) ?? p.name, type: p.type }, op.cls.module); });
              const cites = [at.cite, ctx.cite(m.cls.file, m.node.childForFieldName('name') ?? m.node, false)].filter((x, i, l) => l.findIndex((y) => y.file_path === x.file_path && y.line_start === x.line_start) === i);
              return { ...buildEndpoint(cx, m.cls, m, key, 'POST', `${root} ${name}`, null, { name: 'WebMethod', args: new Map(), node: m.node }, { request, hasBody: request.length > 0, validated: [], auth: auth(m, impl.annotations), citations: cites, unvalidated: 'The XML schema of the message is not checked for limits' }), protocol: 'SOAP' };
            });
          }
        };
        for (const s of cxf.soap) {
          if (s.absolute) soap({ rel: s.address, free: true, servlet: null, cls: s.cls, type: s.type, cite: s.cite, extra: s.extra });
          else for (const at of cxfAt) soap({ rel: joinPath(at.prefix, s.address), servlet: at.servlet, cls: s.cls, type: s.type, cite: s.cite, extra: s.extra });
        }
        // The JAX-WS reference implementation lists its endpoints in sun-jaxws.xml.
        const metro = projectXml().filter((f) => /[\\/]sun-jaxws\.xml$/.test(f)).flatMap((f) => findAll(xmlDoc(f), 'endpoint').map((e) => ({ e, f })));
        for (const { e, f } of metro) {
          const rel = joinPath('', attr(e, 'url-pattern') ?? ''), s = servlets.find((x) => /WSServlet$/.test(x.type) && x.patterns.some((p) => servletRank(p, rel) >= 0));
          soap({ rel, servlet: s?.name ?? null, cls: byFqcn(attr(e, 'implementation')), type: attr(e, 'implementation') ?? '?', cite: xmlCite(f, e.line) });
        }
        // A Java EE server publishes a @WebService class itself: where web.xml maps it, else under its service name.
        for (const s of servlets) if (isSoap(s.cls)) for (const p of s.patterns) soap({ rel: servletPath(p), servlet: s.name, cls: s.cls, type: s.type, cite: s.cite });
        const unplaced = webClasses.filter((c) => isSoap(c) && !soaped.has(c));
        if (unplaced.length && (cxf.soap.length || metro.length)) notes.push(`@WebService classes nothing publishes: ${unplaced.map((c) => c.name).slice(0, 10).join(', ')}`);
        else if (unplaced.length) {
          for (const c of unplaced) {
            const a = hasAnn(c.annotations, 'WebService', 'WebServiceProvider')!;
            soap({ rel: joinPath('', annStrings(a, ['serviceName'], c)[0] ?? `${c.name}Service`), servlet: null, cls: c, type: c.fqcn, cite: ctx.cite(c.file, a.node) });
          }
          notes.push(`the address of ${unplaced.map((c) => c.name).slice(0, 10).join(', ')} is not in the source; the service name is used, which is where a Java EE server puts it`);
        }

        // ---- servlets
        const outside: string[] = [];
        for (const s of servlets) {
          if (isSoap(s.cls) || (metro.length && /WSServlet$/.test(s.type)) || (actions1.length && isStruts1(s))) continue;
          if (JAX_CONTAINER.test(s.type) || /ws\.rs\.core\.Application$/.test(s.type) || INFRA_SERVLET.test(s.type) || (s.cls && isJaxApp(s.cls)) || !s.patterns.length) continue;
          const handlers = s.cls ? servletHandlers(s.cls) : [];
          for (const p of s.patterns) {
            const rel = servletPath(p);
            if (!handlers.length) {
              // The code is in a library (or a JSP): the mapping, and what stands in front of it, is still an entry point.
              const verb = /MetricsServlet$|HealthCheckServlet$|PingServlet$|ThreadDumpServlet$/.test(s.type) ? 'GET' : 'ANY';
              outside.push(`${p} (${s.type})`);
              put(verb, joinPath(base, rel), (key) => {
                const auth = authOf(verb, rel, s.name, null, s.cls ? [{ list: s.cls.annotations, cls: s.cls, where: s.cls.name }] : [], null);
                const what = /\.jspx?$/.test(s.type) ? `JSP ${s.type}` : `${baseName(s.type)} ${s.cls ? 'handles requests in a library superclass' : 'is library code'}; what it checks itself is not in this source`;
                auth.authn.notes = [auth.authn.notes, what].filter(Boolean).join('; ');
                return bare(cx.svc, key, verb, joinPath(base, rel), s.cls ? { file: ctx.rel(s.cls.file), symbol: s.cls.name } : { file: s.cite.file_path, symbol: baseName(s.type) }, auth, [s.cite]);
              });
              continue;
            }
            for (const h of handlers) {
              const full = joinPath(base, rel), ann = hasAnn(s.cls!.annotations, 'WebServlet');
              put(h.verb, full, (key) => {
                const request = dedupe(servletFields(h.m, h.verb));
                const auth = authOf(h.verb, rel, s.name, h.m, [{ list: s.cls!.annotations, cls: s.cls!, where: s.cls!.name }], null, h.gate);
                const sec = servletSecurity(s, s.cls!, h.verb, p);
                if (sec && 'note' in sec) auth.authn.notes = [auth.authn.notes, sec.note].filter(Boolean).join('; ');
                else if (sec) {
                  const roles = (sec.roles ?? []).filter((r) => !/^\*+$/.test(r));
                  auth.authz = { model: sec.deny ? 'Deny_All' : roles.length ? 'RBAC' : 'Authenticated_Only', rules: [sec.text], enforcement_point: `@ServletSecurity on ${s.cls!.name}`, ownership_check: 'Unknown', source: 'parser', citations: [sec.cite] };
                  if (auth.authn.mechanism === 'None') auth.authn = { mechanism: loginMech, issuer_or_verifier: login ? `login-config ${login.method}` : null, notes: '@ServletSecurity requires a signed-in caller', source: 'parser', citations: [sec.cite] } as any;
                }
                const at = ctx.cite(h.m.cls.file, { startPosition: h.m.node.childForFieldName('name')!.startPosition, endPosition: h.m.node.childForFieldName('name')!.endPosition, text: `${s.cls!.name}.${h.m.name}` } as any);
                return buildEndpoint(cx, h.m.cls, h.m, key, h.verb, full, null, { name: 'Servlet', args: new Map(), node: ann?.node ?? h.m.node }, { request, hasBody: request.length > 0, validated: [], auth, citations: [s.cite, at], unvalidated: 'The servlet reads raw request values; manual checks in code not analyzed' });
              });
            }
          }
        }
        if (outside.length) notes.push(`servlet mappings whose handler is not in this source: ${outside.slice(0, 10).join(', ')}`);

        // ---- WebSocket endpoints
        for (const c of webClasses) {
          const se = hasAnn(c.annotations, 'ServerEndpoint');
          if (se) {
            const rel = plainTemplates(joinPath('', annStrings(se, ['value'], c)[0] ?? ''));
            const m = c.methods.find((x) => hasAnn(x.annotations, 'OnMessage')) ?? c.methods.find((x) => hasAnn(x.annotations, 'OnOpen'));
            if (m)
              put('N/A', joinPath(base, rel), (key) => {
                const request = m.params.filter((p) => !/^(Session|EndpointConfig|Boolean|boolean)$/.test(baseName(p.type))).flatMap((p) => (hasAnn(p.annotations, 'PathParam') ? jaxField(p, c)! : bodyFields(p, c.module)));
                // The handshake is a GET, so that is what filters and constraints see.
                const auth = authOf('GET', rel, null, m, [{ list: m.annotations, cls: c, where: `${c.name}.${m.name}` }, { list: c.annotations, cls: c, where: c.name }], null);
                return { ...buildEndpoint(cx, c, m, key, 'N/A', joinPath(base, rel), null, { ...se, node: m.node }, { request, hasBody: true, validated: [], auth, citations: [ctx.cite(c.file, se.node), ctx.cite(c.file, m.node.childForFieldName('name') ?? m.node)] }), protocol: 'WebSocket' };
              });
          }
          if (!hasAnn(c.annotations, 'Controller', 'RestController')) continue;
          for (const m of c.methods) {
            const mm = hasAnn(m.annotations, 'MessageMapping', 'SubscribeMapping');
            if (!mm) continue;
            const pre = hasAnn(c.annotations, 'MessageMapping');
            for (const a of annStrings(mm, ['value'], c).length ? annStrings(mm, ['value'], c) : ['']) {
              const full = plainTemplates(joinPath(stompPrefix(), joinPath(pre ? annStrings(pre, ['value'], c)[0] ?? '' : '', a)));
              put('N/A', full, (key) => {
                const request = m.params.flatMap((p) => {
                  if (hasAnn(p.annotations, 'DestinationVariable')) return [{ name: p.name, type: p.type, location: 'path', required: true }];
                  if (hasAnn(p.annotations, 'Header')) return [{ name: annStrings(hasAnn(p.annotations, 'Header')!, ['value', 'name'], c)[0] ?? p.name, type: p.type, location: 'header' }];
                  return /^(Principal|Message|MessageHeaders|\w*HeaderAccessor|Locale)$/.test(baseName(p.type)) || hasAnn(p.annotations, 'Headers') ? [] : bodyFields(p, c.module);
                });
                const pa = [...m.annotations, ...c.annotations].find((x) => /^(PreAuthorize|Secured|RolesAllowed)$/.test(x.name));
                const authz = pa ? { model: 'RBAC', rules: [pa.node.text], enforcement_point: `@${pa.name} on ${c.name}.${m.name}`, ownership_check: 'Unknown', source: 'parser', citations: [ctx.cite(c.file, pa.node)] } : { model: 'Unknown', ownership_check: 'Unknown', source: 'parser' };
                const authn = { mechanism: 'Unknown', notes: 'Message on a WebSocket session: the caller is identified at the handshake or by a channel interceptor, which is not analyzed', source: 'parser' };
                const validated = m.params.some((p) => hasAnn(p.annotations, 'Valid', 'Validated')) ? ['body'] : [];
                return { ...buildEndpoint(cx, c, m, key, 'N/A', full, null, mm, { request, hasBody: request.some((f) => f.location === 'body'), validated, auth: { authn, authz } }), protocol: 'WebSocket' };
              });
            }
          }
        }
        if (root?.note) notes.push(root.note);
        if (contextPath == null && !unit.boot && builds.get(unit.mod)?.war) notes.push('The context root the war is deployed under is not in the source; paths are relative to it');
        return { expected, notes };
      },
    };

    /** Text values of a string, a varargs list, a collection or an array; null for one that could not be read. */
    function textsOf(n: Node, scope: { cls: JClass; method?: JMethod }, depth = 0): (string | null)[] {
      if (depth > 5) return [null];
      const args = n.childForFieldName('arguments')?.namedChildren ?? [];
      if (n.type === 'method_invocation' && /^(of|asList|singletonList|singleton|ofEntries|unmodifiable\w+|copyOf)$/.test(n.childForFieldName('name')!.text)) return args.flatMap((a) => textsOf(a, scope, depth + 1));
      if (n.type === 'object_creation_expression') return args.length ? args.flatMap((a) => textsOf(a, scope, depth + 1)) : [null];
      if (n.type === 'array_creation_expression') return n.childForFieldName('value') ? textsOf(n.childForFieldName('value')!, scope, depth + 1) : [null];
      if (n.type === 'array_initializer') return n.namedChildren.flatMap((a) => textsOf(a, scope, depth + 1));
      if (n.type === 'identifier' || n.type === 'field_access') {
        const v = (n.type === 'identifier' && scope.method ? findInit(n, scope.method) : null) ?? fieldOf(n.type === 'field_access' && n.childForFieldName('object')!.text !== 'this' ? findClass(n.childForFieldName('object')!.text, scope.cls.module) ?? scope.cls : scope.cls, n.text.split('.').pop()!)?.value;
        if (v && v.type !== 'string_literal' && v.type !== 'binary_expression') return textsOf(v, scope, depth + 1);
      }
      const s = evalStr(n, scope);
      const known = s.replace(/\$\{(?:cfg|env):([^}:]+)(?::([^}]*))?\}/g, (a, k: string, d?: string) => (flat[k] != null ? String(flat[k]) : d ?? a));
      return known.includes('{') ? [null] : [known];
    }
    /** An order: a number, or Ordered.HIGHEST_PRECEDENCE with an offset. */
    function orderOf(n: Node | null | undefined, cls: JClass): number | null {
      const s = n?.text.replace(/[\s_()]/g, '') ?? '';
      const at = /^(?:[\w.]*\.)?(HIGHESTPRECEDENCE|LOWESTPRECEDENCE)(?:([+-]\d+))?$/.exec(s);
      if (at) return (at[1] === 'HIGHESTPRECEDENCE' ? -(2 ** 31) : 2 ** 31 - 1) + Number(at[2] ?? 0);
      if (/^-?\d+$/.test(s)) return Number(s);
      const f = n && /^[\w.]+$/.test(n.text) ? fieldOf(classIn(n.text.split('.').slice(0, -1).pop() ?? cls.name, cls) ?? cls, n.text.split('.').pop()!) : null;
      return f?.value && /^-?\d+$/.test(f.value.text) ? Number(f.value.text) : null;
    }
    /** Whether conditions on a bean hold in this configuration: it is off, or that depends on what the source does not say. */
    function condition(anns: Ann[]): { off?: string; doubt?: string } {
      for (const a of anns) {
        const text = a.node.text.replace(/\s+/g, ' ');
        if (a.name === 'ConditionalOnProperty') {
          const str = (k: string) => (a.args.get(k)?.type === 'string_literal' ? strLit(a.args.get(k)!) : null);
          const name = str('name') ?? str('value'), key = name && [str('prefix')?.replace(/\.$/, ''), name].filter(Boolean).join('.');
          const want = str('havingValue'), have = key && flat[key] != null ? literalOrDefault(String(flat[key])).value : null;
          if (have != null && !have.includes('$')) {
            if (want ? have === want : have !== 'false') continue;
            return { off: `${text} does not hold (${key}=${have})` };
          }
          if (key && flat[key] == null && a.args.get('matchIfMissing')?.text === 'true') continue;
          return { doubt: `it runs only when ${text} holds` };
        }
        if (/^(Profile|ConditionalOnExpression|ConditionalOnBean|ConditionalOnClass|ConditionalOnMissingClass|Conditional|ConditionalOnCloudPlatform)$/.test(a.name)) return { doubt: `it runs only when ${text} holds` };
      }
      return {};
    }
    function isServletFilter(c: JClass | null): c is JClass {
      return !!c && !c.isAbstract && c.kind === 'class' && isA(c, /^(Filter|HttpFilter|GenericFilter|GenericFilterBean|OncePerRequestFilter|AbstractRequestLoggingFilter)$/) && lineage(c).some((k) => /\b(javax|jakarta)\.servlet\b|springframework\.web\.filter|security\.web/.test(k.imports));
    }

    /**
     * Filters Spring Boot registers: every Filter bean runs for all URLs, unless a FilterRegistrationBean gives it other
     * patterns or turns it off. In order; without one a filter comes last.
     */
    function bootFilters(): { filters: MappedFilter[]; wrapped: Set<JClass>; notes: string[] } {
      const out: (MappedFilter & { order: number })[] = [], wrapped = new Set<JClass>(), notes: string[] = [], LAST = 2 ** 31 - 1;
      const pool = [...new Set([...webClasses, ...libClasses.filter(scanned)])];
      const plain: { c: JClass; anns: Ann[]; cite: Citation; order: number }[] = [];
      for (const c of pool)
        for (const m of c.methods) {
          const bean = hasAnn(m.annotations, 'Bean'), type = baseName(m.returnType);
          if (!bean || !m.body) continue;
          const scope = { cls: c, method: m }, cite = ctx.cite(c.file, m.node.childForFieldName('name') ?? m.node, false);
          cite.snippet = `@Bean ${m.returnType} ${m.name}(...)`;
          const own = orderOf(hasAnn(m.annotations, 'Order')?.args.get('value'), c);
          if (!/^(Delegating)?Filter(Proxy)?RegistrationBean$/.test(type)) {
            const cls = /Filter$/.test(type) ? classOfExpr(returned(m), m) ?? findClass(type, c.module) : null;
            // A filter some other code makes: what it does is not known, only that every request passes it.
            const lib = baseName(/^new\s+([\w.]+)/.exec(returned(m)?.text ?? '')?.[1] ?? type);
            if (/Filter$/.test(type) && !isServletFilter(cls) && /\b(javax|jakarta)\.servlet\b/.test(c.imports) && AUTH_NAME.test(`${m.name} ${lib}`) && !OTHER_FILTER.test(`${m.name} ${lib}`) && !condition([...m.annotations, ...c.annotations]).off)
              out.push({ facts: { name: m.name, cls: null, entry: null, mechanism: 'Unknown', idle: null, note: `filter bean ${m.name} (${lib}) may check the caller; its code is not in this source`, roles: false, cite }, patterns: ['/*'], servlets: [], params: new Map(), order: own ?? LAST });
            if (isServletFilter(cls)) plain.push({ c: cls, anns: [...m.annotations, ...c.annotations], cite, order: own ?? orderOf(hasAnn(cls.annotations, 'Order')?.args.get('value'), cls) ?? LAST });
            continue;
          }
          const made = descendants(m.body, 'object_creation_expression').find((n) => /RegistrationBean$/.test(baseName(n.childForFieldName('type')?.text ?? '')));
          const given = made?.childForFieldName('arguments')?.namedChildren ?? [];
          const held = made?.parent?.type === 'variable_declarator' ? made.parent.childForFieldName('name')!.text : null;
          const calls = held ? descendants(m.body, 'method_invocation').filter((i) => i.childForFieldName('object')?.text === held) : [];
          const last = (n: string) => calls.filter((i) => i.childForFieldName('name')!.text === n).at(-1)?.childForFieldName('arguments')?.namedChildren;
          const target = last('setFilter')?.[0] ?? given[0] ?? null;
          const named = /^Delegating/.test(type) && target ? beanOf(evalStr(target, scope)) : null;
          const generic = genericArgs(m.returnType)[0];
          const cls = named?.cls ?? (target ? classOfExpr(target, m) : null) ?? (generic ? classIn(generic, c) : null);
          if (cls) wrapped.add(cls);
          const enabled = last('setEnabled')?.[0]?.text ?? 'true', cond = condition([...m.annotations, ...c.annotations]);
          const label = cls?.name ?? named?.type ?? target?.text ?? m.name;
          if (enabled === 'false' || cond.off) {
            notes.push(`filter ${short(label)} is not registered: ${cond.off ?? 'setEnabled(false)'}`);
            continue;
          }
          const types = last('setDispatcherTypes');
          if (types && !types.some((x) => /REQUEST|allOf/.test(x.text))) continue;
          const doubts = [cond.doubt, scanned(c) ? null : `${c.name} is outside the packages Spring Boot scans`, enabled !== 'true' ? `it runs only when ${enabled} is true` : null];
          let patterns: (string | null)[] = [];
          for (const i of calls) {
            const n = i.childForFieldName('name')!.text, a = i.childForFieldName('arguments')?.namedChildren ?? [];
            if (n === 'setUrlPatterns') patterns = a.flatMap((x) => textsOf(x, scope));
            else if (n === 'addUrlPatterns') patterns.push(...a.flatMap((x) => textsOf(x, scope)));
            // A statement that only runs sometimes.
            if (/^(setUrlPatterns|addUrlPatterns|setFilter|setEnabled)$/.test(n) && i.parent?.parent?.parent?.id !== m.node.id && i.parent?.parent?.id !== m.body.id) doubts.push(`${n} is called under a condition`);
          }
          const names = (last('addServletNames') ?? last('setServletNames') ?? []).flatMap((x) => textsOf(x, scope)).filter((x): x is string => !!x);
          if (patterns.includes(null)) {
            doubts.push('its URL patterns could not be read');
            patterns = ['/*'];
          }
          if (!patterns.length && (given.length > 1 || last('addServletRegistrationBeans') || last('setServletRegistrationBeans'))) doubts.push('it is limited to servlets that could not be read');
          const facts = cls ? { ...inspectFilter(cls), at: cite } : libraryFilter(named?.name ?? m.name, named?.type ?? /\bnew\s+([\w.]+)/.exec(target?.text ?? '')?.[1] ?? generic ?? '', cite, security.configured);
          if (!facts) continue;
          const params = new Map(calls.filter((i) => i.childForFieldName('name')!.text === 'addInitParameter').map((i) => (i.childForFieldName('arguments')?.namedChildren ?? []).map((x) => evalStr(x, scope)) as [string, string]));
          out.push({ facts, patterns: patterns.length ? (patterns as string[]) : names.length ? [] : ['/*'], servlets: names, params, doubt: doubts.filter(Boolean).join('; ') || undefined, order: orderOf(last('setOrder')?.[0], c) ?? own ?? LAST });
        }
      for (const c of pool) {
        const a = hasAnn(c.annotations, 'Component', 'Service', 'Named', 'Configuration');
        if (!a || !isServletFilter(c) || hasAnn(c.annotations, 'WebFilter')) continue;
        if (!scanned(c)) {
          notes.push(`filter ${c.name} is outside the packages Spring Boot scans`);
          continue;
        }
        const getOrder = c.methods.find((m) => m.name === 'getOrder' && !m.params.length);
        plain.push({ c, anns: c.annotations, cite: ctx.cite(c.file, a.node), order: orderOf(hasAnn(c.annotations, 'Order')?.args.get('value'), c) ?? orderOf(getOrder ? returned(getOrder) : null, c) ?? LAST });
      }
      for (const p of plain) {
        if (wrapped.has(p.c) || out.some((o) => o.facts.cls === p.c)) continue;
        const cond = condition(p.anns);
        if (cond.off) notes.push(`filter ${p.c.name} is not registered: ${cond.off}`);
        else out.push({ facts: { ...inspectFilter(p.c), at: p.cite }, patterns: ['/*'], servlets: [], params: new Map(), doubt: cond.doubt, order: p.order });
      }
      return { filters: out.sort((a, b) => a.order - b.order), wrapped, notes };
    }
    /** Filters a war or an embedded server adds in code: ServletContext.addFilter, Jetty's addFilter, getServletFilters(). */
    function codeFilters(c: JClass) {
      for (const m of c.methods) {
        if (!m.body) continue;
        const scope = { cls: c, method: m };
        if (m.name === 'getServletFilters')
          for (const n of descendants(m.body, 'object_creation_expression')) {
            const cls = classIn(n.childForFieldName('type')?.text ?? null, c);
            if (isServletFilter(cls)) filters.push({ facts: { ...inspectFilter(cls), at: ctx.cite(c.file, n) }, patterns: [], servlets: ['dispatcher'], params: new Map() });
          }
        for (const inv of descendants(m.body, 'method_invocation')) {
          const a = inv.childForFieldName('arguments')?.namedChildren ?? [];
          if (inv.childForFieldName('name')!.text !== 'addFilter' || a.length < 2) continue;
          const cite = ctx.cite(c.file, inv), what = a.map((x) => (x.type === 'identifier' ? findInit(x, m)?.text ?? x.text : x.text));
          const cls = a.map((x) => classOfExpr(x, m)).find(isServletFilter) ?? what.flatMap((t) => [...t.matchAll(/\b([A-Z]\w*)\b/g)].map((x) => classIn(x[1], c))).find(isServletFilter) ?? byFqcn(evalStr(a[1], scope));
          // Jetty takes the path in the call; a ServletContext maps the registration it returns.
          const maps: { patterns: (string | null)[]; servlets: string[] }[] = [];
          if (a.length >= 3 && /EnumSet|DispatcherType|^\d+$|null/.test(a[2].text)) {
            if (!/EnumSet|DispatcherType/.test(a[2].text) || /REQUEST|allOf/.test(a[2].text)) maps.push({ patterns: textsOf(a[1], scope), servlets: [] });
          } else {
            const p = inv.parent, held = p?.type === 'variable_declarator' ? p.childForFieldName('name')!.text : null;
            const on = p?.type === 'method_invocation' ? [p] : held ? descendants(m.body, 'method_invocation').filter((i) => i.childForFieldName('object')?.text === held) : [];
            for (const i of on) {
              const x = i.childForFieldName('arguments')?.namedChildren ?? [], n = i.childForFieldName('name')!.text;
              if (!/^addMappingFor(UrlPatterns|ServletNames)$/.test(n) || (x[0] && x[0].text !== 'null' && x[0].type !== 'identifier' && !/REQUEST|allOf/.test(x[0].text))) continue;
              const vals = x.slice(2).flatMap((y) => textsOf(y, scope));
              maps.push(n.endsWith('UrlPatterns') ? { patterns: vals, servlets: [] } : { patterns: [], servlets: vals.filter((v): v is string => !!v) });
            }
          }
          const proxied = /DelegatingFilterProxy/.test(what.join(' ')) ? /DelegatingFilterProxy\s*\(\s*"([^"]+)"/.exec(what.join(' '))?.[1] ?? evalStr(a[0], scope) : null;
          for (const map of maps) {
            const patterns = map.patterns.filter((p): p is string => p != null);
            if (proxied === 'springSecurityFilterChain') {
              secMaps.push({ patterns, servlets: map.servlets, cite });
              continue;
            }
            const facts = cls ? { ...inspectFilter(cls), at: cite } : libraryFilter(proxied ?? '', proxied ? 'DelegatingFilterProxy' : /\b([A-Z]\w*Filter)\b/.exec(what.join(' '))?.[1] ?? '', cite, security.configured);
            if (facts) filters.push({ facts, patterns: map.patterns.includes(null) ? ['/*'] : patterns, servlets: map.servlets, params: new Map(), doubt: map.patterns.includes(null) ? 'its URL patterns could not be read' : undefined });
          }
        }
      }
    }
    /**
     * What @ServletSecurity asks of one HTTP method. A method with an @HttpMethodConstraint of its own gets that and nothing
     * from the class-wide @HttpConstraint, so a constraint that names no role opens it.
     */
    function servletSecurity(s: Mapped, c: JClass, verb: string, pattern: string): { roles: string[] | null; deny: boolean; text: string; cite: Citation } | { note: string } | null {
      const owner = lineage(c).find((k) => k.kind !== 'interface' && hasAnn(k.annotations, 'ServletSecurity'));
      const a = owner && hasAnn(owner.annotations, 'ServletSecurity')!;
      if (!owner || !a) return null;
      if (s.code) return { note: '@ServletSecurity is not applied to a servlet registered in code' };
      const off = ignored(owner);
      if (off) return { note: `@ServletSecurity is ignored: ${off}` };
      if (constraints.some((k) => k.patterns.includes(pattern))) return { note: `@ServletSecurity is replaced by the security-constraint web.xml has for ${pattern}` };
      interface Rule { method: string | null; roles: string[]; deny: boolean }
      const read = (x: Ann, method: string | null): Rule => ({
        method, roles: x.args.has('rolesAllowed') ? annStrings(x, ['rolesAllowed'], owner) : [],
        deny: /\bDENY\b/.test((x.args.get(method ? 'emptyRoleSemantic' : 'value') ?? x.args.get('emptyRoleSemantic'))?.text ?? ''),
      });
      const inner = descendants(a.node, 'annotation').map((n) => annotationOfNode(n)).filter((x): x is Ann => !!x);
      const base = inner.filter((x) => x.name === 'HttpConstraint').map((x) => read(x, null))[0] ?? { method: null, roles: [], deny: false };
      const each = inner.filter((x) => x.name === 'HttpMethodConstraint').map((x) => read(x, (annStrings(x, ['value'], owner)[0] ?? '').toUpperCase()));
      const cite = ctx.cite(owner.file, a.node), closed = (r: Rule) => r.deny || r.roles.length > 0;
      const say = (r: Rule) => ({ roles: r.deny && !r.roles.length ? [] : r.roles, deny: r.deny && !r.roles.length, text: `@ServletSecurity${r.method ? ` ${r.method}` : ''} ${r.roles.length ? `rolesAllowed: ${r.roles.join(', ')}` : 'DENY'}`, cite });
      if (verb === 'ANY') {
        if (closed(base) && each.every(closed)) return say(base);
        const open = each.filter((r) => !closed(r)).map((r) => r.method);
        return closed(base) || each.some(closed) ? { note: closed(base) ? `@ServletSecurity leaves ${open.join(', ')} open` : `@ServletSecurity covers only ${each.filter(closed).map((r) => r.method).join(', ')}` } : null;
      }
      const own = each.find((r) => r.method === verb);
      const r = own ?? base;
      return closed(r) ? say(r) : closed(base) || each.some(closed) ? { note: `@ServletSecurity asks nothing for ${verb}` } : null;
    }

    /** The expression a method returns, when it returns one. */
    function returned(m: JMethod): Node | null {
      // Not what a lambda or an anonymous class inside it returns.
      const own = (n: Node) => { for (let p = n.parent; p && p.id !== m.body!.id; p = p.parent) if (/^(lambda_expression|class_body)$/.test(p.type)) return false; return true; };
      return m.body ? descendants(m.body, 'return_statement').filter(own).at(-1)?.namedChildren[0] ?? null : null;
    }
    /**
     * The class behind an anonymous class, or behind a lambda or method reference that stands for a servlet Filter, named
     * after the method that makes it. It sees the members of the class around it and that method's variables.
     */
    function unnamed(n: Node, m: JMethod): JClass | null {
      const c = m.cls, id = `${c.fqcn}$${m.name}@${n.startIndex}`, hit = unnamedClasses.get(id);
      if (hit) return hit;
      const cls: JClass = { ...c, name: m.name, fqcn: id, kind: 'class', isAbstract: false, superclass: null, interfaces: ['Filter'], annotations: [], fields: new Map(c.fields) };
      for (const p of m.params) cls.fields.set(p.name, { name: p.name, type: p.type, annotations: p.annotations, value: null, isStatic: false, node: m.node });
      for (const d of m.body ? descendants(m.body, 'variable_declarator') : []) if (d.endIndex <= n.startIndex) cls.fields.set(d.childForFieldName('name')!.text, { name: d.childForFieldName('name')!.text, type: d.parent?.childForFieldName('type')?.text ?? '', annotations: [], value: d.childForFieldName('value'), isStatic: false, node: d });
      if (n.type === 'object_creation_expression') {
        const own = toClass(n, c.file, c.module, c.imports, ''), type = n.childForFieldName('type')!.text, of = classIn(type, c);
        for (const [k, f] of own.fields) cls.fields.set(k, f);
        const taken = new Set(own.methods.map((x) => x.name));
        if (of && of.kind !== 'interface') cls.superclass = type; else cls.interfaces = [type];
        cls.methods = [...own.methods.map((x) => ({ ...x, cls })), ...c.methods.filter((x) => x.name !== c.name && !taken.has(x.name))];
      } else {
        const ref = n.type === 'method_reference' ? /^(?:this|([\w.]+))\s*::\s*(\w+)$/.exec(n.text) : null, on = ref?.[1] ? classIn(baseName(typeOf(n.namedChildren[0], { cls: c, method: m }) ?? ref[1]), c) : c;
        const target = ref ? methodsOf(on, ref[2]).find((x) => x.params.length === 3 && x.body) : null;
        const ps = n.childForFieldName('parameters'), names = ps ? (ps.type === 'identifier' ? [ps.text] : ps.type === 'inferred_parameters' ? ps.namedChildren.map((x) => x.text) : ps.namedChildren.map((x) => x.childForFieldName('name')?.text ?? '')) : [];
        if (!target && (n.type === 'method_reference' || names.length !== 3)) return null;
        const types = ['ServletRequest', 'ServletResponse', 'FilterChain'];
        if (target && on !== c) Object.assign(cls, { fields: on!.fields, node: on!.node, imports: on!.imports });
        cls.methods = [target ? { ...target, name: 'doFilter' } : { name: 'doFilter', cls, node: n, annotations: [], params: names.map((x, i) => ({ name: x, type: types[i], annotations: [] })), returnType: 'void', body: n.childForFieldName('body') }, ...(target ? on! : c).methods.filter((x) => x.name !== 'doFilter')];
      }
      unnamedClasses.set(id, cls);
      return cls;
    }
    /** The project class an expression makes or holds: new X(), a variable, a parameter, a field, another bean method's result. */
    function classOfExpr(n: Node | null, m: JMethod, depth = 0): JClass | null {
      if (!n || depth > 5) return null;
      if (n.type === 'object_creation_expression') return n.namedChildren.some((c) => c.type === 'class_body') ? unnamed(n, m) : classIn(n.childForFieldName('type')?.text ?? null, m.cls);
      if (/^(lambda_expression|method_reference)$/.test(n.type)) return unnamed(n, m);
      if (n.type === 'class_literal') return classIn(n.text.replace(/\.class$/, ''), m.cls);
      if (n.type === 'parenthesized_expression' || n.type === 'cast_expression') return classOfExpr(n.namedChildren.at(-1)!, m, depth + 1);
      const init = n.type === 'identifier' ? findInit(n, m) : null;
      const made = init ? classOfExpr(init, m, depth + 1) : null;
      if (made) return made;
      if (n.type === 'method_invocation' && (!n.childForFieldName('object') || n.childForFieldName('object')!.text === 'this')) {
        const t = methodsOf(m.cls, n.childForFieldName('name')!.text)[0];
        const r = t ? classOfExpr(returned(t), t, depth + 1) : null;
        if (r) return r;
      }
      const t = typeOf(n, { cls: m.cls, method: m }), c = t ? classIn(baseName(t), m.cls) : null;
      if (c?.kind !== 'interface') return c;
      const impls = implsOf.get(c.name) ?? [];
      return impls.length === 1 ? impls[0] : c;
    }

    /** Spring Security configured with <http> elements: filter chains in order, each with its rules in order. */
    function xmlSecurity() {
      const SEC = /springframework\.org\/schema\/security/;
      const sec = items.filter((i) => SEC.test(i.el.ns));
      const https = sec.filter((i) => i.el.name === 'http');
      const custom = items.find((i) => i.el.name === 'bean' && /FilterChainProxy$/.test(attr(i.el, 'class') ?? ''));
      const stray = https.length ? [] : projectXml().filter((f) => !loaded.has(f) && SEC.test(read(f)) && /<([\w-]+:)?http[\s>]/.test(uncommentedXml(read(f))));
      const unused = stray.length ? `${stray.map((f) => ctx.rel(f)).join(', ')} has <http> rules, but nothing in this source loads it` : missing.length ? `not found: ${missing.join(', ')}` : null;

      // Who checks the credentials. User names are listed, their passwords never are.
      const secrets: { name: string; cite: Citation }[] = [];
      const users = (el: Xml, file: string): string => {
        const us = el.children.filter((u) => u.name === 'user');
        for (const u of us) {
          const pw = attr(u, 'password') ?? '';
          if (pw && !/[$#]\{/.test(pw) && !/^\$2[aby]?\$|^\{(?!noop)\w[\w@-]*\}|^[0-9a-f]{32,}$/i.test(pw)) secrets.push({ name: `user-service user ${attr(u, 'name') ?? '?'}`, cite: ctx.citeLine(file, u.line, `<user name="${attr(u, 'name') ?? '?'}" password="<redacted>">`) });
        }
        return `in-memory users (${us.length || attr(el, 'properties') || 'none listed'})`;
      };
      const store = (el: Xml, file: string): string[] => {
        const out: string[] = [];
        for (const c of el.children) {
          if (c.name === 'user-service') out.push(users(c, file));
          else if (c.name === 'jdbc-user-service') out.push('users in a database (JDBC)');
          else if (c.name === 'ldap-user-service') out.push('LDAP');
        }
        for (const ref of [attr(el, 'user-service-ref'), attr(el, 'ref')].filter((r): r is string => !!r)) {
          const named = sec.find((i) => attr(i.el, 'id') === ref && /user-service$/.test(i.el.name));
          out.push(named ? (named.el.name === 'user-service' ? users(named.el, named.file) : named.el.name === 'ldap-user-service' ? 'LDAP' : 'users in a database (JDBC)') : /Ldap|ActiveDirectory/.test(beanOf(ref)?.type ?? '') ? 'LDAP' : baseName(beanOf(ref)?.type || ref));
        }
        return out;
      };
      const providers = [...new Set(sec.filter((i) => i.el.name === 'authentication-manager').flatMap((i) => i.el.children.flatMap((p) => (p.name === 'ldap-authentication-provider' ? ['LDAP'] : p.name === 'authentication-provider' ? store(p, i.file) : []))))];
      for (const i of sec) if (i.el.name === 'ldap-server' && attr(i.el, 'manager-password') && !/[$#]\{/.test(attr(i.el, 'manager-password')!)) secrets.push({ name: 'ldap-server manager-password', cite: ctx.citeLine(i.file, i.el.line, '<ldap-server manager-password="<redacted>">') });

      const chains = https.map(({ el, file, profile }) => {
        const kind = attr(el, 'request-matcher') ?? attr(el, 'path-type') ?? 'ant';
        const cite = xmlCite(file, el.line), on = (n: string) => { const k = kid(el, n); return k && attr(k, 'disabled') !== 'true' ? k : undefined; };
        const auto = attr(el, 'auto-config') === 'true';
        const filters = el.children.filter((c) => c.name === 'custom-filter').map((c) => ({ bean: beanOf(attr(c, 'ref')), ref: attr(c, 'ref') ?? '?', cite: xmlCite(file, c.line) }));
        const ways: { mechanism: string; note: string }[] = [];
        const rs = kid(el, 'oauth2-resource-server');
        if (rs) ways.push(kid(rs, 'opaque-token') ? { mechanism: 'Custom_Filter', note: 'OAuth2 opaque tokens, introspected' } : { mechanism: 'OAuth2_Bearer_JWT', note: `oauth2-resource-server jwt${attr(kid(rs, 'jwt'), 'jwk-set-uri') ? ` (keys from ${attr(kid(rs, 'jwt'), 'jwk-set-uri')})` : ''}` });
        for (const f of filters) {
          const type = f.bean?.type || f.ref, name = baseName(type);
          const facts = f.bean?.cls ? inspectFilter(f.bean.cls) : null;
          const mechanism = facts?.mechanism ?? (/BasicAuthenticationFilter$/.test(type) ? 'HTTP_Basic' : /DigestAuthenticationFilter$/.test(type) ? 'HTTP_Digest' : /UsernamePasswordAuthenticationFilter$|Cas\w*Filter$|SAML/i.test(type) ? 'Session_Cookie' : /X509/.test(type) ? 'mTLS_Client_Cert' : /jwt|token|bearer|oauth2?/i.test(name) ? 'JWT_Custom' : /auth(?!oriz)|login|sso|preauth/i.test(name) && !OTHER_FILTER.test(name) ? 'Custom_Filter' : null);
          if (mechanism) ways.push({ mechanism, note: `custom-filter ${name}` });
        }
        if (kid(el, 'x509')) ways.push({ mechanism: 'mTLS_Client_Cert', note: 'x509' });
        for (const n of ['form-login', 'openid-login', 'oauth2-login', 'saml2-login']) if (on(n) || (auto && n === 'form-login')) ways.push({ mechanism: 'Session_Cookie', note: on(n) ? n : 'form-login (auto-config)' });
        if (on('http-basic') || auto) ways.push({ mechanism: 'HTTP_Basic', note: on('http-basic') ? 'http-basic' : 'http-basic (auto-config)' });
        if (!ways.length && /cas/i.test(beanOf(attr(el, 'entry-point-ref'))?.type ?? '')) ways.push({ mechanism: 'Session_Cookie', note: 'CAS single sign-on' });
        // Another decision maker reads the rules its own way, unless it is one of Spring's.
        const adm = attr(el, 'access-decision-manager-ref'), judge = attr(el, 'authorization-manager-ref') ?? (adm && !/^org\.springframework\.security\./.test(beanOf(adm)?.type ?? '') ? adm : null);
        const doubt = attr(el, 'request-matcher-ref') ? `<http request-matcher-ref="${attr(el, 'request-matcher-ref')}"> selects requests in code` : profile ? `<http> is in the Spring profile ${profile}` : judge ? `access is decided by ${judge}, not by the rules alone` : null;
        const rules = el.children.filter((c) => c.name === 'intercept-url').map((c) => ({
          pattern: attr(c, 'pattern') ?? '', servlet: attr(c, 'servlet-path'), refd: attr(c, 'request-matcher-ref'), method: attr(c, 'method')?.toUpperCase() ?? null, access: attr(c, 'access'), bare: attr(c, 'filters') === 'none', channel: attr(c, 'requires-channel'),
          text: `intercept-url ${attr(c, 'method') ? `${attr(c, 'method')} ` : ''}${attr(c, 'pattern') ?? attr(c, 'request-matcher-ref') ?? ''} -> ${attr(c, 'access') ?? '(no access attribute)'}`, cite: xmlCite(file, c.line),
        }));
        return { kind, pattern: attr(el, 'pattern'), none: attr(el, 'security') === 'none', cite, ways, filters, rules, doubt, csrfOff: attr(kid(el, 'csrf'), 'disabled') === 'true', decides: filters.some((f) => /FilterSecurityInterceptor$|AuthorizationFilter$/.test(f.bean?.type ?? '')), file };
      });

      // Annotations on methods count only where something switches them on, in the context that makes the controller.
      const ms = sec.filter((i) => /^(global-)?method-security$/.test(i.el.name));
      const flag = (i: Item, k: string, dflt: boolean) => { const v = attr(i.el, k); return v == null ? dflt : /^(true|enabled)$/.test(v); };
      const enables = (ann: string) => ms.filter((i) => (ann === 'PreAuthorize' ? (i.el.name === 'method-security' ? flag(i, 'pre-post-enabled', true) : flag(i, 'pre-post-annotations', false)) : ann === 'Secured' ? flag(i, 'secured-annotations', false) || flag(i, 'secured-enabled', false) : flag(i, 'jsr250-annotations', false) || flag(i, 'jsr250-enabled', false)));
      const inJava = everything.some((c) => hasAnn(c.annotations, 'EnableGlobalMethodSecurity', 'EnableMethodSecurity'));
      const childContext = items.some((i) => i.scope === 'servlet' && i.el.name === 'component-scan');
      const methodRule = (m: JMethod, cls: JClass): { authz?: any; note?: string; mustSignIn?: boolean; unsure?: string } => {
        const asks = (a: Ann) => ['PreAuthorize', 'Secured', 'RolesAllowed'].includes(a.name);
        // @PermitAll on the method takes back a @RolesAllowed on the class.
        const pre = m.annotations.find(asks) ?? cls.annotations.find((a) => asks(a) && !(a.name === 'RolesAllowed' && hasAnn(m.annotations, 'PermitAll')));
        if (!pre) return {};
        const by = enables(pre.name);
        if (!by.length && !inJava) return { note: `${pre.node.text} has no effect: no <global-method-security> or <method-security> switches it on` };
        if (by.length && !inJava && childContext && by.every((i) => i.scope === 'root')) return { note: `${pre.node.text} is not enforced: method security is on in the root context, and the DispatcherServlet's own context creates the controllers` };
        const on = { enforcement_point: `@${pre.name} on ${cls.name}.${m.name}`, source: 'parser', citations: [ctx.cite(cls.file, pre.node)] };
        // @Secured and @RolesAllowed list attributes, some of which let everybody in; a value may be a constant.
        const texts = annStrings(pre, ['value'], cls), v = pre.args.get('value');
        if (!texts.length || texts.some((t) => t.includes('{?}')) || (v?.namedChildren.length && /initializer$/.test(v.type) ? v.namedChildren : [v]).some((x) => x && lostConstants({ ...pre, args: new Map([['value', x]]) }, cls).length))
          return { unsure: `${pre.node.text}: its value could not be read`, authz: { model: 'Unknown', rules: [pre.node.text], ownership_check: 'Unknown', ...on } };
        const acc = readAccess(texts.join(','));
        if (acc.anon === true) return { note: `${pre.node.text} lets everybody through` };
        const model = acc.anon === false && acc.full === false ? 'Deny_All' : acc.anon === false && !acc.roles.length ? 'Authenticated_Only' : 'RBAC';
        return { mustSignIn: acc.anon === false, authz: { model, rules: [pre.node.text], ownership_check: /#|principal|authentication\.name/.test(texts.join()) ? true : 'Unknown', ...on } };
      };

      const resolve = (method: string, rel: string, m: JMethod, cls: JClass): { authn: any; authz: any } => {
        const notes: string[] = [], onMethod = methodRule(m, cls);
        if (onMethod.note) notes.push(onMethod.note);
        const unknown = (why: string, cites: Citation[]) => ({ authn: { mechanism: 'Unknown', notes: [why, ...notes].join('; '), source: 'parser', citations: cites }, authz: onMethod.authz ?? { model: 'Unknown', ownership_check: 'Unknown', source: 'parser', citations: cites } });
        if (!chains.length) return unknown('Spring Security is a FilterChainProxy bean put together by hand; its chains are not read', custom ? [xmlCite(custom.file, custom.el.line)] : []);
        const open = (why: string, cites: Citation[], rule: string | null, chain?: (typeof chains)[number]): { authn: any; authz: any } => {
          // A filter of the chain that turns callers away does so whatever the rules say.
          for (const f of chain?.filters ?? []) {
            if (!f.bean?.cls) continue;
            const { layer, note } = filterOn({ ...inspectFilter(f.bean.cls), at: f.cite }, { ...at(method, rel), params: new Map() });
            if (note) notes.push(note);
            if (layer) return { authn: { mechanism: layer.mechanism, issuer_or_verifier: layer.by, notes: [layer.note, why, ...notes].join('; '), source: 'parser', citations: [...layer.cites, ...cites] }, authz: onMethod.authz ?? { model: layer.mechanism === 'Unknown' ? 'Unknown' : 'Authenticated_Only', enforcement_point: layer.by, ownership_check: 'Unknown', source: 'parser', citations: layer.cites } };
          }
          if (onMethod.unsure) return unknown(`${onMethod.unsure}; ${why}`, [...onMethod.authz.citations, ...cites]);
          // The annotation refuses anonymous callers even where the URL rules do not.
          const signIn = onMethod.mustSignIn && chain?.ways.length ? chain.ways[0] : null;
          return { authn: signIn ? { mechanism: signIn.mechanism, issuer_or_verifier: (signIn.mechanism === 'OAuth2_Bearer_JWT' ? null : providers.join(', ')) || null, notes: [`${signIn.note}; required by ${onMethod.authz.enforcement_point}`, why, ...notes].join('; '), source: 'parser', citations: [...onMethod.authz.citations, ...cites] } : { mechanism: 'None', notes: [why, ...notes].join('; '), source: 'parser', citations: cites }, authz: onMethod.authz ?? { model: 'None', ...(rule ? { rules: [rule] } : {}), ownership_check: 'Unknown', source: 'parser', citations: cites } };
        };
        /** An open rule met on the way that takes some of the endpoint's URLs. */
        let partly = null as [string, Citation] | null;
        // An MVC matcher compares the path below the mapping of the servlet the request goes to: /admin for /api/admin under "/api/*".
        const below = servletAt(rel), inner = below.prefix ? rel.slice(below.prefix.length) || '/' : rel;
        for (const c of chains) {
          const seen = /^mvc$/i.test(c.kind) ? inner : rel;
          const covers = c.pattern == null ? true : patternCovers(c.kind, c.pattern, seen);
          if (covers === false) {
            if (c.none && touches(c.kind, c.pattern!, seen)) partly ??= [`<http pattern="${c.pattern}" security="none"> lets some of these URLs through`, c.cite];
            continue;
          }
          if (c.doubt) return unknown(c.doubt, [c.cite]);
          if (covers === null) return unknown(`<http pattern="${c.pattern}"> could not be read`, [c.cite]);
          if (covers === 'part') {
            notes.push(`<http pattern="${c.pattern}"${c.none ? ' security="none"' : ''}> takes some of these URLs`);
            if (c.none) partly ??= [`<http pattern="${c.pattern}" security="none"> lets some of these URLs through`, c.cite];
            continue;
          }
          if (c.none) return open(`<http pattern="${c.pattern ?? '/**'}" security="none">: no security filter runs`, [c.cite], null);
          // filters="none" (before 3.1) made a chain of its own, ahead of the rest.
          const rules = [...c.rules.filter((r) => r.bare), ...c.rules.filter((r) => !r.bare)];
          for (const r of rules) {
            // Without an access attribute the element only asks for a channel.
            if (!r.access && !r.bare) {
              if (r.channel && patternCovers(c.kind, r.pattern, seen) === true) notes.push(`requires-channel ${r.channel}`);
              continue;
            }
            if (r.refd) return unknown(`intercept-url request-matcher-ref="${r.refd}" selects requests in code`, [r.cite]);
            // servlet-path: a rule for the requests of one servlet.
            if (r.servlet && joinPath('', r.servlet) !== (below.prefix || '/')) continue;
            const hit = patternCovers(c.kind, r.pattern, seen);
            if (r.method && method !== 'ANY' && r.method !== method) continue;
            if (hit === false) {
              if (touches(c.kind, r.pattern, seen) && (r.bare || readAccess(r.access!).anon !== false)) partly ??= [`${r.text} lets some of these URLs through`, r.cite];
              continue;
            }
            if (hit === null) return unknown(`${r.text}: the pattern could not be read`, [r.cite]);
            const acc: Access = r.bare ? { anon: true, full: true, roles: [] } : readAccess(r.access!);
            // An endpoint that takes every method is only as protected as the methods the rules leave open.
            if (hit === 'part' || (r.method && method === 'ANY')) {
              if (hit === true && acc.anon === true) return open(`${r.text}: open for ${r.method}`, [r.cite], r.text, c);
              notes.push(`${r.text} applies to ${hit === 'part' ? 'some of these URLs' : `${r.method} only`}`);
              if (hit === 'part' && acc.anon !== false) partly ??= [`${r.text} lets some of these URLs through`, r.cite];
              continue;
            }
            const channel = r.channel ? [`requires-channel ${r.channel}`] : [];
            notes.push(...channel);
            if (acc.anon === true) return open(`${r.text}`, [r.cite], r.text, c.none || r.bare ? undefined : c);
            if (acc.anon === null) return unknown(`${r.text}: the expression depends on something that could not be decided`, [r.cite]);
            // Signed in for most URLs and open for some is not signed in.
            if (partly && !onMethod.mustSignIn) return unknown(`${partly[0]}; for the others: ${r.text}`, [partly[1], r.cite]);
            const way = c.ways[0];
            const authn = { mechanism: way?.mechanism ?? 'Unknown', issuer_or_verifier: (way?.mechanism === 'OAuth2_Bearer_JWT' ? null : providers.join(', ')) || null, /* a token is checked by its keys, not against the users */ notes: [r.text, ...(c.ways.length ? [c.ways.map((w) => w.note).join(', ')] : ['no sign-in method is declared in <http>']), ...notes].join('; '), source: 'parser', citations: [r.cite, c.cite] };
            const model = acc.full === false ? 'Deny_All' : acc.roles.length ? 'RBAC' : 'Authenticated_Only';
            const own = { model, rules: [r.text], enforcement_point: 'Spring Security XML', ownership_check: 'Unknown', source: 'parser', citations: [r.cite] };
            return { authn, authz: model === 'Deny_All' ? own : onMethod.authz ?? own };
          }
          if (c.decides) return unknown('no intercept-url matches, and a FilterSecurityInterceptor bean adds rules of its own', [c.cite]);
          return open('No intercept-url matches this path, so Spring Security lets it through (version 6 refuses it)', [c.cite], null, c);
        }
        return open('No <http> element matches this path', chains.map((c) => c.cite).slice(0, 1), null);
      };
      const files = [...new Set(https.map((i) => ctx.rel(i.file)))];
      const csrf = chains.filter((c) => c.csrfOff).length;
      return {
        on: https.length > 0 || !!custom, unused, resolve, secrets,
        filters: [...new Set(chains.flatMap((c) => c.filters.map((f) => baseName(f.bean?.type || f.ref))))], filterClasses: chains.flatMap((c) => c.filters.flatMap((f) => (f.bean?.cls ? [f.bean.cls] : []))),
        notes: https.length ? [`${chains.reduce((n, c) => n + c.rules.length, 0)} intercept-url rule(s) in ${files.join(', ')}`, providers.length ? `credentials checked against ${providers.join(', ')}` : null, csrf ? `CSRF protection is off in ${csrf} of ${chains.length} <http> element(s)` : null].filter(Boolean).join('; ') : null,
      };
    }

    /** Spring Security of this service, from Java or XML, seen through the filter mapping that decides which requests reach it. */
    function combinedSecurity(): Security {
      const code = xmlSec.on ? everything.filter((c) => /springSecurityFilterChain|DelegatingFilterProxy|SecurityWebApplicationInitializer/.test(c.node.text)) : [];
      const initializer = everything.some((c) => isA(c, /^AbstractSecurityWebApplicationInitializer$/));
      const strip = (full: string) => (base && base !== '/' && (full === base || full.startsWith(`${base}/`)) ? full.slice(base.length) || '/' : full);
      return {
        ...javaSecurity, configured: javaSecurity.configured || xmlSec.on,
        filters: [...new Set([...javaSecurity.filters, ...xmlSec.filters])], filterClasses: [...javaSecurity.filterClasses, ...xmlSec.filterClasses],
        notes: xmlSec.notes ? [javaSecurity.java ? javaSecurity.notes : null, xmlSec.notes].filter(Boolean).join('; ') : javaSecurity.notes,
        resolve(method, full, m, cls) {
          // Request matchers see the path inside the application, without the context path.
          const rel = strip(full), inJava = () => javaSecurity.resolve(method, rel, m, cls);
          if (!xmlSec.on && !javaSecurity.java) {
            const r = inJava();
            if (r.authn.mechanism === 'Unknown' && xmlSec.unused) r.authn.notes += `; ${xmlSec.unused}`;
            return r;
          }
          const unmapped = secMaps.length > 0 && !secMaps.some((s) => s.patterns.some((p) => (p === '/' ? rel === '/' : servletRank(p, rel) >= 0)) || s.servlets.some((n) => n === '*' || n === servletAt(rel).name));
          const open = (why: string, citations: Citation[]) => {
            const r = javaSecurity.java ? inJava() : xmlSec.resolve(method, rel, m, cls);
            return { authn: { mechanism: 'None', notes: why, source: 'parser', citations }, authz: r.authz?.enforcement_point?.startsWith('@') ? r.authz : { model: 'None', ownership_check: 'Unknown', source: 'parser', citations } };
          };
          if (unmapped) return open(`springSecurityFilterChain is mapped to ${secMaps.flatMap((s) => [...s.patterns, ...s.servlets.map((n) => `the servlet ${n}`)]).join(', ') || 'nothing'} only, so Spring Security does not see this path`, secMaps.map((s) => s.cite));
          if (javaSecurity.java && !xmlSec.on) return inJava();
          if (!javaSecurity.java) {
            if (!secMaps.length && !unit.boot && !initializer) {
              if (mainXml && !code.length) return open('Spring Security rules exist in XML, but web.xml maps no springSecurityFilterChain filter, so they do not run', [ctx.citeLine(mainXml.file, 1)]);
              return { authn: { mechanism: 'Unknown', notes: 'Spring Security rules exist in XML, but how their filter is mapped could not be read', source: 'parser' }, authz: { model: 'Unknown', ownership_check: 'Unknown', source: 'parser' } };
            }
            return xmlSec.resolve(method, rel, m, cls);
          }
          // Both: which chain comes first is not in either of them.
          const [a, b] = [inJava(), xmlSec.resolve(method, rel, m, cls)];
          if (a.authn.mechanism !== 'Unknown' && (a.authn.mechanism === 'None') === (b.authn.mechanism === 'None') && b.authn.mechanism !== 'Unknown') return a;
          return { authn: { mechanism: 'Unknown', notes: `Java and XML configure Spring Security differently for this path: ${a.authn.notes ?? a.authn.mechanism} / ${b.authn.notes}`, source: 'parser', citations: [...(a.authn.citations ?? []), ...(b.authn.citations ?? [])] }, authz: { model: 'Unknown', ownership_check: 'Unknown', source: 'parser' } };
        },
      };
    }

    // ---- Apache CXF

    interface CxfRest { address: string; classes: JClass[]; pkgs: string[]; extra: Extra }
    interface CxfSoap { address: string; cls: JClass | null; type: string; cite: Citation; extra: Extra; absolute: boolean }
    function addressOf(raw: string | null): { address: string; absolute: boolean } {
      const v = (raw ?? '').replace(/[$#]\{([^}:]+)(?::([^}]*))?\}/g, (_a, k: string, d?: string) => (flat[k] != null ? String(flat[k]) : d ?? `{${k}}`)).replace(/\$\{(?:cfg|env):([^}:]+)(?::([^}]*))?\}/g, (_a, k: string, d?: string) => (flat[k] != null ? String(flat[k]) : d ?? `{${k}}`));
      const url = /^[a-z]+:\/\/[^/]*(\/.*)?$/i.exec(v);
      return { address: joinPath('', (url ? url[1] ?? '' : v).replace(/\/\*$/, '')), absolute: !!url };
    }
    /** WS-Security and other interceptors on the way in. Only what names a credential counts as one. */
    function cxfInterceptors(el: Xml, file: string): Extra {
      const out: Extra = { layers: [], notes: [] };
      for (const b of findAll(el, 'inInterceptors').flatMap((i) => beansIn(i, file))) {
        if (!b) {
          out.layers.push({ mechanism: 'Unknown', by: 'CXF interceptor', note: 'an interceptor on the way in could not be found in this source', cites: [xmlCite(file, el.line)] });
          continue;
        }
        const name = baseName(b.type);
        if (/^WSS4J\w*InInterceptor$/.test(name)) {
          const entry = b.el ? findAll(b.el, 'entry').find((e) => attr(e, 'key') === 'action') : undefined, action = attr(entry, 'value') ?? entry?.text.trim() ?? '';
          if (/UsernameToken|Signature|SAML|Kerberos/i.test(action) && !/NoPassword/i.test(action)) out.layers.push({ mechanism: 'Custom_Filter', by: name, note: `WS-Security: ${action}`, cites: [b.cite] });
          else if (!action || /[$#]\{/.test(action)) out.layers.push({ mechanism: 'Unknown', by: name, note: 'WS-Security with an action that could not be read', cites: [b.cite] });
          else out.notes.push(`WS-Security ${action} identifies nobody`);
        } else if (!/Logging|GZIP|Policy|Validat|Attachment|SAAJ/i.test(name) && (AUTH_NAME.test(name) || /secur/i.test(name))) out.layers.push({ mechanism: 'Unknown', by: name, note: `${name} (CXF interceptor) may check the caller; its code is not followed`, cites: [b.cite] });
      }
      return out;
    }
    /** REST servers and SOAP endpoints CXF publishes: <jaxrs:server>, <jaxws:endpoint>, factory beans and EndpointImpl.publish. */
    function cxfServices(): { rest: CxfRest[]; soap: CxfSoap[] } {
      const rest: CxfRest[] = [], soap: CxfSoap[] = [];
      // Interceptors on the bus run in front of every endpoint.
      const bus = items.filter((i) => /cxf\.apache\.org\/core$/.test(i.el.ns) && i.el.name === 'bus').map((i) => cxfInterceptors(i.el, i.file));
      const withBus = (x: Extra): Extra => ({ ...x, layers: [...x.layers, ...bus.flatMap((b) => b.layers)], notes: [...x.notes, ...bus.flatMap((b) => b.notes)] });
      for (const { el, file } of items) {
        if (/cxf\.apache\.org\/jaxrs$/.test(el.ns) && el.name === 'server') {
          const beans = [...['serviceBeans', 'serviceFactories'].flatMap((n) => beansIn(kid(el, n), file)), byFqcn(attr(el, 'serviceClass')) ? { cls: byFqcn(attr(el, 'serviceClass')) } : null];
          const providers = beansIn(kid(el, 'providers'), file);
          rest.push({ address: addressOf(attr(el, 'address')).address, classes: [...beans, ...providers].flatMap((b) => (b?.cls ? [b.cls] : [])), pkgs: (attr(el, 'basePackages') ?? '').split(/[,\s]+/).filter(Boolean), extra: cxfInterceptors(el, file) });
        } else if (/cxf\.apache\.org\/jaxws$/.test(el.ns) && /^(endpoint|server)$/.test(el.name)) {
          const ref = attr(el, 'implementor') ?? attr(el, 'serviceBean'), inner = beansIn(kid(el, 'implementor') ?? kid(el, 'serviceBean'), file)[0];
          const type = attr(el, 'implementorClass') ?? (ref && !ref.startsWith('#') ? ref : null) ?? inner?.type ?? beanOf(ref?.slice(1) ?? null)?.type ?? attr(el, 'serviceClass') ?? ref ?? '?';
          const cls = byFqcn(attr(el, 'implementorClass')) ?? (ref?.startsWith('#') ? beanOf(ref.slice(1))?.cls : byFqcn(ref)) ?? inner?.cls ?? byFqcn(attr(el, 'serviceClass'));
          soap.push({ ...addressOf(attr(el, 'address') ?? attr(el, 'publishedEndpointUrl')), cls: cls ?? null, type, cite: xmlCite(file, el.line), extra: cxfInterceptors(el, file) });
        }
      }
      for (const c of everything) {
        if (!/JAXRSServerFactoryBean|\.publish\s*\(/.test(c.node.text)) continue;
        for (const m of c.methods) {
          if (!m.body) continue;
          const scope = { cls: c, method: m }, invs = descendants(m.body, 'method_invocation');
          const argsOf = (n: string) => invs.filter((i) => i.childForFieldName('name')!.text === n).flatMap((i) => i.childForFieldName('arguments')?.namedChildren ?? []);
          if (/JAXRSServerFactoryBean/.test(m.body.text)) {
            const named = [...argsOf('setServiceBean'), ...argsOf('setServiceBeans'), ...argsOf('setServiceBeanObjects'), ...argsOf('setResourceClasses'), ...argsOf('setProvider'), ...argsOf('setProviders'), ...argsOf('setResourceProvider')];
            const parts = named.flatMap((a) => (a.type === 'method_invocation' && /^(asList|of|singletonList)$/.test(a.childForFieldName('name')!.text) ? a.childForFieldName('arguments')!.namedChildren : [a]));
            rest.push({ address: addressOf(argsOf('setAddress')[0] ? evalStr(argsOf('setAddress')[0], scope) : '').address, classes: parts.flatMap((a) => classOfExpr(a, m) ?? []), pkgs: [], extra: { layers: [], notes: /InInterceptors/.test(m.body.text) ? ['CXF interceptors set in code are not followed'] : [] } });
          }
          for (const i of invs) {
            if (i.childForFieldName('name')!.text !== 'publish') continue;
            const a = i.childForFieldName('arguments')?.namedChildren ?? [], obj = i.childForFieldName('object');
            if (a.length === 2 && obj?.text === 'Endpoint') soap.push({ ...addressOf(evalStr(a[0], scope)), cls: classOfExpr(a[1], m), type: a[1].text, cite: ctx.cite(c.file, i), extra: { layers: [], notes: [] } });
            const made = obj && a.length === 1 ? (obj.type === 'identifier' ? findInit(obj, m) : obj) : null;
            if (made?.type === 'object_creation_expression' && /^EndpointImpl$/.test(baseName(made.childForFieldName('type')!.text))) {
              const impl = made.childForFieldName('arguments')!.namedChildren.at(-1) ?? null;
              const own = new RegExp(`\\b${obj!.text}\\s*\\.\\s*getInInterceptors`).test(m.body.text);
              soap.push({ ...addressOf(evalStr(a[0], scope)), cls: classOfExpr(impl, m), type: impl?.text ?? '?', cite: ctx.cite(c.file, i), extra: { layers: own ? [{ mechanism: 'Unknown', by: 'CXF interceptor', note: 'an interceptor added in code may check the caller', cites: [ctx.cite(c.file, i)] }] : [], notes: [] } });
            }
          }
        }
      }
      for (const x of [...rest, ...soap]) x.extra = withBus(x.extra);
      return { rest, soap };
    }

    // ---- Struts

    /** Form or action properties as request fields: what has a setter, minus collaborators Spring injects. */
    function properties(c: JClass | null): any[] {
      const out: any[] = [];
      for (const k of c ? lineage(c) : [])
        for (const m of k.methods) {
          if (!/^set[A-Z]/.test(m.name) || m.params.length !== 1) continue;
          const type = m.params[0].type, t = findClass(unwrapType(type).name, k.module), name = m.name[3].toLowerCase() + m.name.slice(4);
          if (t?.kind === 'interface' || /(Service|Dao|DAO|Repository|Manager|Facade|Session|Request|Response|Context|Mapper|Client|Template|Factory)(Impl)?$/.test(baseName(type)) || out.some((f) => f.name === name)) continue;
          const kids = t ? classFields(t.name, t.module) : [];
          out.push({ name, type, location: 'query', ...(unwrapType(type).array ? { is_array: true } : {}), ...(kids.length ? { children: kids } : {}) });
        }
      return out;
    }
    interface StrutsAction { rel: string; cls: JClass | null; methods: JMethod[]; type: string; symbol: string; cites: Citation[]; request: any[]; extra: Extra; mapped: string | null }
    /** Struts 1: the actions of struts-config.xml behind the ActionServlet's mapping. */
    function struts1(notes: string[]): StrutsAction[] {
      const out: StrutsAction[] = [];
      for (const s of servlets.filter(isStruts1)) {
        const configs = [...s.params].filter(([k]) => /^config(\/|$)/.test(k)).map(([k, v]) => ({ module: k.slice(6), files: v }));
        if (!configs.some((c) => !c.module)) configs.push({ module: '', files: '/WEB-INF/struts-config.xml' });
        for (const conf of configs)
          for (const f of conf.files.split(/[,\s]+/).filter(Boolean).flatMap((l) => {
            const hit = locate(l, null);
            if (!hit.length) notes.push(`Struts configuration ${l} was not found`);
            return hit;
          })) {
            const x = findAll(xmlDoc(f), 'struts-config')[0], forms = new Map(findAll(x ?? xmlDoc(f), 'form-bean').map((b) => [attr(b, 'name'), b]));
            const processor = byFqcn(attr(findAll(x ?? xmlDoc(f), 'controller')[0], 'processorClass'));
            const doubt: Layer[] = processor && /getSession|getRemoteUser|getUserPrincipal|Authorization|isUserInRole/.test(processor.node.text) ? [{ mechanism: 'Unknown', by: processor.name, note: `request processor ${processor.name} may check the caller; its code is not followed`, cites: [ctx.cite(processor.file, processor.node.childForFieldName('name') ?? processor.node, false)] }] : [];
            for (const a of findAll(x ?? xmlDoc(f), 'action').filter((a) => attr(a, 'path'))) {
              const p = attr(a, 'path')!, type = attr(a, 'type') ?? '', bean = /Delegating(Action|RequestProcessor)|ActionProxy$/.test(type) || (!type && !attr(a, 'forward')) ? beanOf(`${conf.module}${p}`) : null;
              const cls = byFqcn(type) ?? bean?.cls ?? null, param = attr(a, 'parameter');
              const all = cls ? lineage(cls).flatMap((k) => k.methods).filter((m, i, l) => m.body && m.params.length === 4 && /ActionMapping$/.test(m.params[0].type) && l.findIndex((o) => o.name === m.name) === i) : [];
              const own = all.filter((m) => /^(execute|perform)$/.test(m.name));
              const methods = cls && isA(cls, /^MappingDispatchAction$/) ? all.filter((m) => m.name === param) : cls && isA(cls, /DispatchAction$/) && !own.length ? all.filter((m) => m.name !== 'unspecified' && m.name !== 'cancelled') : own.slice(0, 1);
              const form = forms.get(attr(a, 'name')), fc = byFqcn(attr(form, 'type'));
              const roles = (attr(a, 'roles') ?? '').split(',').map((r) => r.trim()).filter(Boolean), cite = xmlCite(f, a.line);
              const request = [...properties(fc), ...(form ? findAll(form, 'form-property').map((q) => ({ name: attr(q, 'name') ?? '?', type: baseName(attr(q, 'type') ?? 'String'), location: 'query' })) : []), ...(methods.length > 1 && param ? [{ name: param, type: 'String', location: 'query' }] : [])];
              for (const pat of s.patterns)
                out.push({
                  rel: pat.startsWith('*.') ? `${joinPath(conf.module, p)}${pat.slice(1)}` : joinPath(prefixOf(pat), joinPath(conf.module, p)), cls, methods: cls ? methods.map((m) => ({ ...m, self: cls })) : [], type: type || attr(a, 'forward') || attr(a, 'include') || '?', symbol: cls ? cls.name : baseName(type) || `forward ${attr(a, 'forward') ?? ''}`, cites: [cite], request, mapped: s.name,
                  extra: { layers: doubt, notes: [], rules: roles.length ? { roles, text: `action ${p} roles="${roles.join(', ')}"`, by: 'struts-config.xml roles', cites: [cite] } : null },
                });
            }
          }
      }
      return out;
    }
    function isStruts1(s: Mapped): boolean { return /(^|\.)struts\.action\.ActionServlet$/.test(s.type) || (!!s.cls && isA(s.cls, /^ActionServlet$/)); }

    /** Struts 2: actions of struts.xml and of the convention plugin's annotations, with the interceptors in front of each. */
    function struts2(notes: string[]): StrutsAction[] {
      interface Pkg { name: string; parents: string[]; ns: string; abstract: boolean; el: Xml; file: string }
      interface Ref { name: string; params: Map<string, string>; cite: Citation }
      const pkgs: Pkg[] = [], constants = new Map<string, string>(), read1 = new Set<string>();
      const source = (f: string) => {
        if (read1.has(f)) return;
        read1.add(f);
        const top = findAll(xmlDoc(f), 'struts')[0];
        for (const c of top?.children ?? []) {
          if (c.name === 'constant') constants.set(attr(c, 'name') ?? '', c.attrs.get('value') ?? '');
          else if (c.name === 'include') { const hit = locate(`classpath:${attr(c, 'file') ?? ''}`, null); if (!hit.length) notes.push(`struts.xml includes ${attr(c, 'file')}, which was not found`); hit.forEach(source); }
          else if (c.name === 'package') pkgs.push({ name: attr(c, 'name') ?? '', parents: (attr(c, 'extends') ?? '').split(',').map((x) => x.trim()).filter(Boolean), ns: attr(c, 'namespace') ?? '', abstract: attr(c, 'abstract') === 'true', el: c, file: f });
        }
      };
      for (const d of dirs) {
        const p = path.join(d, 'src', 'main', 'resources', 'struts.properties');
        if (exists(p)) for (const [k, v] of Object.entries(parseProperties(read(p)))) constants.set(k, v);
      }
      const configs = strutsMaps.flatMap((s) => (s.params.get('config') ?? 'struts.xml').split(',')).map((x) => x.trim()).filter((x) => x && !/^struts-(default|plugin)\.xml$/.test(x));
      for (const l of new Set(configs.length ? configs : ['struts.xml'])) locate(`classpath:${l}`, null).forEach(source);
      for (const s of strutsMaps) for (const [k, v] of s.params) if (k.startsWith('struts.')) constants.set(k, v);
      const annotated = everything.filter((c) => c.kind === 'class' && !c.isAbstract && (/struts2\.convention\.annotation/.test(c.imports) || (/struts2-convention-plugin/.test(pom) && /(^|\.)(action|actions|struts|struts2)(\.|$)/.test(pkgOf(c)) && (/Action$/.test(c.name) || isA(c, /^(Action|ActionSupport)$/)))));
      if (!pkgs.length && !annotated.length) return [];
      if (!strutsMaps.length) {
        notes.push('Struts 2 actions are configured, but no filter mapping that serves them was found');
        return [];
      }
      const exts = (constants.get('struts.action.extension') ?? 'action,,').split(',').map((x) => x.trim()), ext = exts.find((x) => x) ?? '';
      if (constants.get('struts.enable.DynamicMethodInvocation') === 'true') notes.push('struts.enable.DynamicMethodInvocation is on: every public method of an action can be called as name!method, which is not listed');

      const up = (p: Pkg | undefined, seen = new Set<Pkg>()): Pkg[] => (!p || seen.has(p) ? [] : (seen.add(p), [p, ...[...p.parents].reverse().flatMap((n) => up(pkgs.find((q) => q.name === n), seen))]));
      const refsIn = (el: Xml, file: string): Ref[] => el.children.filter((c) => c.name === 'interceptor-ref').map((c) => ({ name: attr(c, 'name') ?? '', params: new Map(c.children.filter((q) => q.name === 'param').map((q) => [attr(q, 'name') ?? '', q.text.trim()])), cite: xmlCite(file, c.line) }));
      /** Interceptors a reference stands for: itself, or the members of a stack ("auth.excludeMethods" on a stack is for its member auth). */
      const members = (r: Ref, p: Pkg | undefined, depth = 0): (Ref & { type: string | null })[] => {
        for (const q of depth > 8 ? [] : up(p)) {
          const all = q.el.children.filter((c) => c.name === 'interceptors').flatMap((c) => c.children), hit = all.find((c) => attr(c, 'name') === r.name);
          if (!hit) continue;
          if (hit.name === 'interceptor') return [{ ...r, type: attr(hit, 'class'), params: new Map([...hit.children.filter((c) => c.name === 'param').map((c) => [attr(c, 'name') ?? '', c.text.trim()] as const), ...r.params]) }];
          return refsIn(hit, q.file).flatMap((x) => members({ ...x, params: new Map([...x.params, ...[...r.params].filter(([k]) => k.startsWith(`${x.name}.`)).map(([k, v]) => [k.slice(x.name.length + 1), v] as const)]) }, p, depth + 1));
        }
        return [{ ...r, type: null }];
      };
      const guard = (own: Ref[], p: Pkg | undefined, action: NonNullable<Probe['action']>): Extra => {
        const out: Extra = { layers: [], notes: [], rules: null };
        const dflt = up(p).map((q) => ({ q, el: q.el.children.find((c) => c.name === 'default-interceptor-ref') })).find((x) => x.el);
        // An action's own references replace the package's default ones.
        const refs = own.length ? own : dflt ? [{ name: attr(dflt.el, 'name') ?? '', params: new Map<string, string>(), cite: xmlCite(dflt.q.file, dflt.el!.line) }] : [];
        for (const i of refs.flatMap((r) => members(r, p))) {
          const cls = byFqcn(i.type) ?? (i.type && !i.type.includes('.') ? beanOf(i.type)?.cls ?? null : null), list = (k: string) => (i.params.get(k) ?? '').split(',').map((x) => x.trim()).filter(Boolean);
          const allowed = list('allowedRoles');
          if (allowed.length && (i.type ? /RolesInterceptor$/.test(i.type) : i.name === 'roles')) out.rules = { roles: allowed, text: `interceptor ${i.name} allowedRoles: ${allowed.join(', ')}`, by: 'Struts roles interceptor', cites: [i.cite] };
          else if (cls) {
            // MethodFilterInterceptor: methods it leaves alone.
            const [ex, inc] = [list('excludeMethods'), list('includeMethods')], filtered = isA(cls, /^MethodFilterInterceptor$/);
            if (filtered && (ex.length || inc.length) && !inc.includes(action.method) && (ex.includes(action.method) || ex.includes('*') || inc.length)) {
              out.notes.push(`${cls.name} skips the method ${action.method}`);
              continue;
            }
            const { layer, note } = interceptOn(cls, action, i.cite, { base, conf });
            if (layer) out.layers.push(layer);
            if (note) out.notes.push(note);
          } else if (AUTH_NAME.test(i.type ?? i.name) && !/^(token|tokenSession|sessionAutowiring)$/.test(i.name) && !/^(org\.apache\.struts2|com\.opensymphony)\./.test(i.type ?? '')) out.layers.push({ mechanism: 'Unknown', by: i.type ? baseName(i.type) : i.name, note: `interceptor ${i.type ?? i.name} may check the caller; it is not in this source`, cites: [i.cite] });
        }
        return out;
      };
      const out: StrutsAction[] = [];
      const unmapped: string[] = [];
      const push = (ns: string, name: string, cls: JClass | null, type: string, method: string, own: Ref[], p: Pkg | undefined, cites: Citation[]) => {
        const rel = `${joinPath(ns, name)}${ext ? `.${ext}` : ''}`;
        if (!strutsMaps.some((s) => s.patterns.some((q) => servletRank(q, rel) >= 0))) {
          unmapped.push(rel);
          return;
        }
        const m = cls && !method.includes('{') ? methodsOf(cls, method).find((x) => !x.params.length && x.body) ?? null : null;
        const model = cls?.interfaces.concat(cls.superclass ?? []).find((t) => baseName(t) === 'ModelDriven');
        const request = [...(model ? classFields(genericArgs(model)[0] ?? null, cls!.module).map((f) => ({ ...f, location: 'query' })) : []), ...properties(cls)];
        out.push({ rel, cls, methods: m ? [{ ...m, self: cls! }] : [], type, symbol: cls ? `${cls.name}.${method}` : baseName(type) || name, cites, request, mapped: null, extra: guard(own, p, { cls, name, ns, method }) });
      };
      for (const p of pkgs.filter((q) => !q.abstract))
        for (const a of p.el.children.filter((c) => c.name === 'action')) {
          const name = attr(a, 'name') ?? '', type = attr(a, 'class') ?? '', method = attr(a, 'method') ?? 'execute', stars = name.split('*').length - 1;
          let cases: (string | null)[][] = [Array(stars).fill(null)];
          const fill = (s: string, vals: (string | null)[]) => s.replace(/\{(\d)\}/g, (x, d: string) => vals[Number(d) - 1] ?? x);
          /** Wildcards whose values the source gives away: the classes or methods a template can name. */
          const grow = (template: string, names: (vals: (string | null)[]) => string[]) => {
            if (!/\{[1-9]\}/.test(template)) return;
            cases = cases.flatMap((vals) => {
              const t = fill(template, vals), ids = [...t.matchAll(/\{(\d)\}/g)].map((x) => Number(x[1]) - 1);
              if (!ids.length) return [vals];
              const re = new RegExp(`^${t.split(/\{\d\}/).map((x) => x.replace(/[.*+?^$()|[\]\\]/g, '\\$&')).join('(\\w+)')}$`);
              const hits = names(vals).flatMap((n) => { const m = re.exec(n); return m ? [vals.map((v, i) => (ids.includes(i) ? m[ids.indexOf(i) + 1] : v))] : []; });
              return hits.length ? hits : [vals];
            });
          };
          /** Methods Struts can run as an action. */
          const runs = (c: JClass) => lineage(c).filter((k) => k.kind !== 'interface').flatMap((k) => k.methods).filter((m) => m.returnType === 'String' && !m.params.length && /\bpublic\b/.test(m.node.text.slice(0, (m.body?.startIndex ?? m.node.endIndex) - m.node.startIndex)) && !/^(get|is)[A-Z]|^toString$/.test(m.name)).map((m) => m.name);
          // A template names any class of the package; one that is no action and has nothing to run as one is a helper, not an endpoint.
          const isAction = (c: JClass) => !isA(c, /Interceptor$/) && (isA(c, /Action(Support)?$/) || (/\{/.test(method) ? runs(c).length > 0 : runs(c).includes(method)));
          grow(type, () => everything.filter((c) => c.kind === 'class' && !c.isAbstract && isAction(c)).map((c) => c.fqcn));
          grow(method, (vals) => { const c = byFqcn(fill(type, vals)) ?? beanOf(fill(type, vals))?.cls; return c ? runs(c) : []; });
          for (const vals of cases) {
            let i = 0;
            const t = fill(type, vals), cls = t ? byFqcn(t) ?? beanOf(t)?.cls ?? null : null;
            push(p.ns, name.replace(/\*/g, () => vals[i++] ?? '*'), cls, t || 'ActionSupport', fill(method, vals), refsIn(a, p.file), p, [xmlCite(p.file, a.line)]);
          }
        }
      const dash = (s: string) => s.replace(/([a-z0-9])([A-Z])/g, '$1-$2').toLowerCase();
      for (const c of annotated) {
        const pkgAnn = lineage(c).map((k) => ({ k, a: hasAnn(k.annotations, 'ParentPackage') })).find((x) => x.a), parent = pkgAnn ? annStrings(pkgAnn.a!, ['value'], pkgAnn.k)[0] : constants.get('struts.convention.default.parent.package');
        const nsAnn = hasAnn(c.annotations, 'Namespace'), rest = /(?:^|\.)(?:actions?|struts2?)((?:\.[\w]+)*)$/.exec(pkgOf(c))?.[1].replace(/\./g, '/') ?? '';
        const ns = nsAnn ? annStrings(nsAnn, ['value'], c)[0] ?? '' : rest.split('/').map(dash).join('/');
        const p = pkgs.find((q) => q.name === parent);
        const refsOf = (anns: Ann[], owner: JClass): Ref[] => anns.filter((a) => a.name === 'InterceptorRef' || a.name === 'InterceptorRefs').flatMap((a) => (a.name === 'InterceptorRef' ? [a] : descendants(a.node, 'annotation').map((n) => annotationOfNode(n)).filter((x): x is Ann => x?.name === 'InterceptorRef'))).map((a) => refOf(a, owner));
        const refOf = (a: Ann, owner: JClass): Ref => { const ps = annStrings(a, ['params'], owner); return { name: annStrings(a, ['value'], owner)[0] ?? '', params: new Map(ps.flatMap((k, i) => (i % 2 ? [] : [[k, ps[i + 1] ?? ''] as const]))), cite: ctx.cite(owner.file, a.node) }; };
        const actionsIn = (anns: Ann[]): Ann[] => anns.flatMap((a) => (a.name === 'Action' ? [a] : a.name === 'Actions' ? descendants(a.node, 'annotation').map((n) => annotationOfNode(n)).filter((x): x is Ann => x?.name === 'Action') : []));
        const add = (a: Ann | null, m: string, at: Citation) => {
          const v = a ? annStrings(a, ['value'], c)[0] ?? '' : '', name = v && v !== '{DEFAULT_VALUE}' ? v : dash(c.name.replace(/Action$/, ''));
          const inline = a?.args.get('interceptorRefs'), own = inline ? (inline.type === 'annotation' ? [inline] : [...descendants(inline, 'annotation')]).map((n) => annotationOfNode(n)).filter((x): x is Ann => x?.name === 'InterceptorRef').map((x) => refOf(x, c)) : [];
          const cut = name.lastIndexOf('/');
          push(name.startsWith('/') ? name.slice(0, cut) : ns, name.startsWith('/') ? name.slice(cut + 1) : name, c, c.fqcn, m, own.length ? own : refsOf(c.annotations, c), p, [at]);
        };
        let onExecute = false;
        for (const m of c.methods) for (const a of actionsIn(m.annotations)) {
          add(a, m.name, ctx.cite(c.file, a.node));
          if (m.name === 'execute') onExecute = true;
        }
        for (const a of actionsIn(c.annotations)) { add(a, 'execute', ctx.cite(c.file, a.node)); onExecute = true; }
        if (!onExecute && methodsOf(c, 'execute').some((m) => m.body) && /(^|\.)(actions?|struts2?)(\.|$)/.test(pkgOf(c)) && (/Action$/.test(c.name) || isA(c, /^(Action|ActionSupport)$/))) add(null, 'execute', ctx.cite(c.file, c.node.childForFieldName('name') ?? c.node, false));
      }
      if (unmapped.length) notes.push(`Struts actions outside the filter's mapping (not served): ${unmapped.slice(0, 10).join(', ')}`);
      if (exts.includes('') && ext && out.length) notes.push(`Struts actions also answer without .${ext}`);
      return out;
    }

    /** The destination prefix of STOMP @MessageMapping methods: setApplicationDestinationPrefixes("/app"). */
    function stompPrefix(): string {
      for (const c of webClasses)
        for (const m of c.methods)
          for (const inv of m.body && /setApplicationDestinationPrefixes/.test(m.body.text) ? descendants(m.body, 'method_invocation') : [])
            if (inv.childForFieldName('name')!.text === 'setApplicationDestinationPrefixes') return evalStr(inv.childForFieldName('arguments')?.namedChildren[0] ?? null, { cls: c, method: m });
      return '';
    }
  }

  /** The HTTP methods a servlet answers. service() without a call to super takes every method itself; with one it is a gate. */
  function servletHandlers(c: JClass): { verb: string; m: JMethod; gate?: JMethod }[] {
    const chain = lineage(c).filter((k) => k.kind !== 'interface');
    const find = (n: string) => chain.flatMap((k) => k.methods).find((m) => m.name === n && m.params.length === 2 && m.body);
    const service = find('service');
    if (service && !/super\s*\.\s*service\s*\(/.test(service.body!.text)) return [{ verb: 'ANY', m: { ...service, self: c } }];
    return ['Get', 'Post', 'Put', 'Delete', 'Patch', 'Head', 'Options'].flatMap((v) => {
      const m = find(`do${v}`);
      return m ? [{ verb: v.toUpperCase(), m: { ...m, self: c }, ...(service ? { gate: { ...service, self: c } } : {}) }] : [];
    });
  }
}

const JDBC_ENGINES_SET = new Set(Object.values(JDBC_ENGINES).concat(['SQL']));

interface SpringConfig {
  flat: Record<string, any>;
  files: string[];
  lineOf: (k: string) => number;
  /** The line that sets a key, in the file whose value counts. */
  cite: (ctx: Ctx, k: string, snippet: string) => Citation[];
}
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
  const from = new Map<string, number>(); // key -> index of the file whose value counts
  for (const f of ['application.properties', 'bootstrap.yml', 'bootstrap.yaml', 'application.yml', 'application.yaml']) {
    const p = path.join(dir, f);
    if (!exists(p)) continue;
    const text = read(p);
    files.push(p);
    texts.push(text);
    const add = (o: Record<string, any>) => { for (const k of Object.keys(o)) from.set(k, texts.length - 1); Object.assign(flat, o); };
    if (f.endsWith('.properties')) add(parseProperties(text));
    else {
      try {
        for (const doc of YAML.parseAllDocuments(text)) add(flatten(doc.toJSON()));
      } catch {
        /* ignore malformed yaml */
      }
    }
  }
  return {
    flat,
    files,
    cite: (ctx, k, snippet) => {
      const i = from.get(k);
      if (i == null) return [];
      const at = [texts[i].indexOf(k), texts[i].indexOf(k.split('.').filter((p) => !/^\d+$/.test(p)).pop()!)].find((x) => x >= 0) ?? 0;
      return [ctx.citeLine(files[i], texts[i].slice(0, at).split('\n').length, snippet)];
    },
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
  /** HttpSecurity rules exist in Java, or Spring Boot's defaults apply. */
  configured: boolean;
  /** HttpSecurity rules were found in Java. */
  java: boolean;
  onClasspath: boolean;
  resolve: (method: string, path: string, m: JMethod, cls: JClass) => { authn: any; authz: any };
}

function parseSecurity(modClasses: JClass[], ctx: Ctx, findClass: (n: string | null, mod: string) => JClass | null, mod: string, pom: string, boot = true): Security {
  /** regex: how the patterns are read. lost: matchers whose patterns are not in this source. */
  type Rule = { method: string | null; patterns: string[]; regex: boolean; lost: string[]; access: string; roles: string[]; cite: Citation };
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
      const invs = [...descendants(m.body, 'method_invocation')].sort((a, b) => a.childForFieldName('name')!.startIndex - b.childForFieldName('name')!.startIndex);
      let pending: { method: string | null; patterns: string[]; regex: boolean; lost: string[]; node: Node } | null = null;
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
      /** The patterns a matcher argument stands for: text, a list or array of it however it is named, a matcher object. null: not readable. */
      const patternsOf = (n: Node, k: JClass = c, depth = 0): (string | null)[] => {
        const args = n.childForFieldName('arguments')?.namedChildren ?? [], each = (ns: Node[]) => ns.flatMap((x) => patternsOf(x, k, depth + 1));
        if (depth > 6) return [null];
        if (n.type === 'string_literal') return [patternLit(n)];
        if (n.type === 'binary_expression') { const [l, r] = [each([n.childForFieldName('left')!]), each([n.childForFieldName('right')!])]; return l.length === 1 && r.length === 1 && l[0] != null && r[0] != null ? [l[0] + r[0]] : [null]; }
        if (n.type === 'array_initializer') return each(n.namedChildren);
        if (n.type === 'array_creation_expression') return n.childForFieldName('value') ? each([n.childForFieldName('value')!]) : [null];
        if (n.type === 'identifier' || n.type === 'field_access') {
          const name = n.text.split('.').pop()!, on = n.type === 'identifier' || n.childForFieldName('object')!.text === 'this' ? k : findClass(n.childForFieldName('object')!.text, mod);
          const local = n.type === 'identifier' && k === c && depth < 5 ? descendants(m.body!, 'variable_declarator').find((d) => d.childForFieldName('name')?.text === name)?.childForFieldName('value') : null;
          const v = local ?? on?.fields.get(name)?.value ?? null;
          return v ? patternsOf(v, local ? k : on!, depth + 1) : [null];
        }
        // Its other location, /*/icon-*, would put every /x/{id} in doubt over ids that begin with "icon-".
        if (/PathRequest\.toStaticResources/.test(n.text)) return ['/css/**', '/js/**', '/images/**', '/webjars/**', '/favicon.*'];
        if (/PathRequest\.toH2Console/.test(n.text)) return ['/h2-console/**'];
        if (/\bEndpointRequest\.to/.test(n.text)) return ['/actuator', '/actuator/**'];
        if (/isPreFlightRequest/.test(n.text)) return [];
        if (n.type === 'object_creation_expression' ? /^(AntPath|Mvc|PathPattern)RequestMatcher$/.test(baseName(n.childForFieldName('type')!.text)) : n.type === 'method_invocation' && /^(antMatcher|pathPattern|matcher|pattern)$/.test(n.childForFieldName('name')!.text)) {
          const texts = args.filter((a) => !/HttpMethod/.test(a.text) && !/^"[A-Z]+"$/.test(a.text)).slice(0, 2).flatMap((a) => patternsOf(a, k, depth + 1)).filter((x) => x != null);
          return texts.length === 1 ? texts : [null];
        }
        if (n.type === 'method_invocation' && /^(of|asList|toArray)$/.test(n.childForFieldName('name')!.text)) return n.childForFieldName('name')!.text === 'toArray' ? each([n.childForFieldName('object')!]) : each(args);
        return [null];
      };
      for (const inv of invs) {
        const name = inv.childForFieldName('name')!.text;
        const args = inv.childForFieldName('arguments')?.namedChildren ?? [];
        if (['antMatchers', 'mvcMatchers', 'requestMatchers', 'regexMatchers', 'pathMatchers'].includes(name)) {
          let method: string | null = null;
          const patterns: string[] = [], lost: string[] = [];
          for (const a of args) {
            const hm = /^(?:\w+\.)*HttpMethod\.(\w+)$/.exec(a.text), inner = hm ? null : /HttpMethod\.(\w+)/.exec(a.text);
            if (hm || inner) method = (hm ?? inner)![1];
            if (hm) continue;
            const ps = patternsOf(a);
            for (const p of ps) if (p != null) patterns.push(p);
            if (ps.includes(null)) { lost.push(a.text); patterns.push(ev(a)); }
          }
          pending = { method, patterns: args.every((a) => /^(?:\w+\.)*HttpMethod\.\w+$/.test(a.text)) ? ['/**'] : patterns, regex: name === 'regexMatchers', lost, node: inv };
        } else if (name === 'anyRequest' || name === 'anyExchange') pending = { method: null, patterns: ['/**'], regex: false, lost: [], node: inv };
        else if (['permitAll', 'authenticated', 'hasRole', 'hasAnyRole', 'hasAuthority', 'hasAnyAuthority', 'denyAll', 'access', 'fullyAuthenticated', 'hasIpAddress'].includes(name) && pending) {
          const roles = args.flatMap((a) => (a.type === 'string_literal' ? [strLit(a)] : a.type === 'identifier' ? [ev(a)] : [a.text])).map((r) => r.replace(/^'|'$/g, ''));
          rules.push({ method: pending.method, patterns: pending.patterns, regex: pending.regex, lost: pending.lost, access: name, roles, cite: ctx.cite(c.file, { startPosition: pending.node.childForFieldName('name')!.startPosition, endPosition: inv.endPosition, text: `${pending.node.childForFieldName('name')!.text}(${pending.node.childForFieldName('arguments')?.text.slice(1, -1) ?? ''}).${name}(${roles.join(', ')})` } as any) });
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
  // Only the modules that build a filter chain: spring-security-crypto alone (BCrypt) protects nothing.
  const deps = uncommented(uncommentedXml(pom)).replace(/<(exclusions|dependencyManagement)>[\s\S]*?<\/\1>/g, '');
  const securityOnClasspath = (boot ? /starter-(security|oauth2)|spring-security-(config|oauth2|saml2|ldap|cas)/ : /starter-security|spring-security-(?!crypto|test|core\b)/).test(deps);
  const mech = oauth2 ? 'OAuth2_Bearer_JWT' : filters.some((f) => /jwt|token|bearer/i.test(f)) ? 'JWT_Custom' : basic ? 'HTTP_Basic' : formLogin ? 'Session_Cookie' : filters.length ? 'Custom_Filter' : 'Unknown';
  const antMatch = (pattern: string, p: string) => {
    const re = '^' + pattern.replace(/[.+?^$()|[\]\\]/g, '\\$&').replace(/\*\*/g, '\u0000').replace(/\*/g, '[^/]*').replace(/\{[^}]+\}/g, '[^/]+').replace(/\u0000/g, '.*') + '$';
    return new RegExp(re).test(p) || (pattern.endsWith('/**') && p === pattern.slice(0, -3));
  };
  return {
    filters,
    filterClasses,
    configured: configFound || (boot && securityOnClasspath),
    java: configFound,
    onClasspath: securityOnClasspath,
    notes: configFound ? `${rules.length} HttpSecurity rule(s); filters: ${filters.join(', ') || 'none'}` : securityOnClasspath ? 'Spring Security on classpath without explicit configuration' : 'No Spring Security configuration found',
    resolve(method, p, m, cls) {
      const pre = [...m.annotations, ...cls.annotations].find((a) => ['PreAuthorize', 'Secured', 'RolesAllowed'].includes(a.name));
      const methodAuthz = pre ? { model: 'RBAC', rules: [pre.node.text], enforcement_point: `@${pre.name} on ${cls.name}.${m.name}`, ownership_check: /#|principal|authentication\.name/.test(pre.node.text) ? true : 'Unknown', source: 'parser', citations: [ctx.cite(cls.file, pre.node)] } : null;
      if (!configFound) {
        // Only Spring Boot secures an application because the jar is there; a plain war needs a configuration we did not find.
        if (securityOnClasspath && !boot)
          return { authn: { mechanism: 'Unknown', notes: 'Spring Security is a dependency but no Java configuration was found, and no XML configuration that this source loads', source: 'parser' }, authz: methodAuthz ?? { model: 'Unknown', ownership_check: 'Unknown', source: 'parser' } };
        if (securityOnClasspath)
          return { authn: { mechanism: 'HTTP_Basic', notes: 'Spring Boot default security (no explicit configuration)', source: 'parser' }, authz: methodAuthz ?? { model: 'Authenticated_Only', ownership_check: 'Unknown', source: 'parser' } };
        return { authn: { mechanism: 'None', notes: 'No Spring Security configuration or dependency in module', source: 'parser' }, authz: methodAuthz ?? { model: 'None', ownership_check: 'Unknown', source: 'parser' } };
      }
      const hits = (r: Rule) => (!r.method || r.method === method || method === 'ANY') && r.patterns.some((pt) => (r.regex ? patternCovers('regex', pt, p) === true : antMatch(pt, p)));
      const rule = rules.find(hits);
      // An open rule further up that takes some values of a path variable, or whose patterns are not in this source: the
      // endpoint is open for those, or may be.
      const earlier = !rule || rule.access === 'permitAll' ? undefined : rules.slice(0, rules.indexOf(rule)).find((r) => r.access === 'permitAll' && (!r.method || r.method === method || method === 'ANY') && (r.lost.length || r.patterns.some((pt) => touches(r.regex ? 'regex' : 'ant', pt, p))));
      if (rule && earlier && !methodAuthz && rule.access !== 'denyAll') {
        const text = `${earlier.patterns.join(', ')} -> permitAll()`, cites = [earlier.cite, rule.cite];
        return { authn: { mechanism: 'Unknown', issuer_or_verifier: filters.join(', ') || null, notes: `${text} ${earlier.lost.length ? `may let this path through: ${earlier.lost.join(', ')} could not be read` : 'lets some of these URLs through'}; for the others: ${rule.patterns.join(', ')} -> ${rule.access}(${rule.roles.join(', ')})`, source: 'parser', citations: cites }, authz: { model: 'Unknown', ownership_check: 'Unknown', source: 'parser', citations: cites } };
      }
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

// ---------------------------------------------------------------- web modules: build files, descriptors, path patterns

interface Unit {
  mod: string; boot: boolean; name: string | null; detectedBy: string; citation: Citation | null;
  /** Library modules of this repo on the service's class path. */
  libs: Set<string>;
  /** Packages a Spring Boot app scans for components. */
  basePackages: string[];
  framework?: string; tier?: string;
}
interface FilterFacts {
  name: string; cls: JClass | null;
  /** The method that filters; null for a filter from a library, which is taken at its word. */
  entry: JMethod | null;
  /** null: the filter does not authenticate. */
  mechanism: string | null;
  /** Set on a filter that reads credentials but never insists on them. */
  idle: string | null;
  note: string; roles: boolean; cite: Citation; at?: Citation;
}
interface Build {
  file: string | null; artifactId: string | null; parent: string | null; packaging: string | null;
  war: { why: string; line: number; text: string } | null;
  /** artifactIds depended on, and Gradle project(':a:b') paths as a/b. */
  deps: string[]; projects: string[];
  /** Modules a declared service folder swallowed. */
  absorbed: string[];
}

// ---------------------------------------------------------------- following a filter for one request

/** A value while a filter is followed. cred: it depends on the caller's credentials; req: on the request's address or input. */
interface Val {
  /** one of: path and verb are the request's own; set is a list; regex is a path pattern; match is a Spring RequestMatcher. */
  k: 'str' | 'path' | 'verb' | 'null' | 'bool' | 'set' | 'regex' | 'match' | 'session' | 'obj';
  s?: string; b?: boolean; items?: string[];
  /** The set has members that could not be read. */
  more?: boolean;
  /** Any one element of the set (a loop variable), or a pattern already applied to the path. */
  one?: boolean;
  cred?: boolean; role?: boolean; req?: boolean;
  /** Holds for part of the URLs, or of the methods, an endpoint answers. */
  part?: boolean; verb?: boolean;
  nn?: boolean; idx?: boolean; text?: string;
  /** The Struts 2 action object. */
  act?: boolean;
  /** Of a path: with the context path in front (uri), below the JAX-RS application (app), or cut somewhere unknown (loose). */
  at?: 'uri' | 'app' | 'loose';
  /** Of a matcher: how it decides, what it is made of, and the one HTTP method it takes. '?': cannot be told. */
  op?: 'ant' | 'matches' | 'or' | 'and' | 'not' | 'any' | 'header' | '?'; of?: Val[]; only?: string;
  /** The matchers in a set, when all its members are. */
  ms?: Val[];
  /** Comes from configuration that this source gives no value for. */
  conf?: boolean;
}
interface Pick { kind: 'cred' | 'req' | 'part' | 'verb' | 'switch' | 'other'; n: number; text: string }
/** passed: the rest of the chain ran. out: how the request was refused. hits: path, method and annotation tests that were decided. */
interface Walk { env: Map<string, Val>; passed: boolean; out: string | null; cred: boolean; role: boolean; picks: Pick[]; hits: { s: string; b: boolean }[] }
interface Step { kind: 'next' | 'return' | 'throw' | 'break' | 'continue'; v: Val; st: Walk; type?: string | null }
/** The request a filter or handler is followed for. gate: a servlet's service() that may call super.service(). */
interface Probe { mode: 'filter' | 'jax' | 'gate' | 'handler' | 'intercept' | /** A gRPC interceptor; paths holds the full method name. */ 'grpc'; /** The Struts 2 action an interceptor runs in front of. */ action?: { cls: JClass | null; name: string; ns: string; method: string }; verb: string; paths: string[]; anns?: { method: Set<string>; cls: Set<string> }; params: Map<string, string>; signed?: boolean; role?: boolean;
  /** paths are what getServletPath() gives. full: with the context path (base) in front, as in getRequestURI(); app: below the JAX-RS application. */
  full?: string[]; app?: string[]; base?: string;
  /** The service's configuration, and which service that is. */
  conf?: { of: string; flat: Record<string, any> } }
/** What happens to it. maybe: that depends on something about the request that could not be read. cred: credentials decide.
 * stops, passes: whether any way through the code refuses a caller without them, or lets one in. */
interface Verdict { v: 'open' | 'maybe' | 'blocked'; notes: string[]; cred: boolean; role: boolean; why: string; stops?: boolean; passes?: boolean }
interface Layer { mechanism: string; by: string; note: string; cites: Citation[] }

const OUT_OF_FUEL = new Error('filter has too many paths');
const AUTH_NAME = /auth|login|sso|token|session|jwt/i;
const OTHER_FILTER = /csrf|xsrf|xss|cors|rate|throttl/i;
const AUTH_WORDS = /auth|log(ged)?_?in\b|sign(ed)?_?in|token|principal|credential|jwt/i;
/** Conditions about which requests a filter is for, even when the code behind them is not in the source. */
const REQUEST_WORDS = /path|uri\b|url|exclu|exempt|white_?list|skip|ignor|public|anonym|permit|bypass|unprotect|unsecur|requires|protected|\bopen|preflight/i;
/** Conditions about configuration rather than the caller. */
const SWITCH_WORDS = /enabl|disabl|config|active|debug|isDev|profile/i;
const CRED_HEADER = /authori[sz]ation|api[-_]?key|token|auth|session|client-?id|signature|jwt|bearer|user|secret|credential|ticket|sso|cert/i;
const USER_KEY = /user|auth|log(ged|in)|principal|account|member|session|token|subject|identity|employee|customer|admin|role|uid|profile|person|sso|cred/i;
const SIGN_IN_PAGE = /log[-_]?[io]n|sign[-_]?in|auth|sso|denied|forbidden|unauth|oidc|saml|expired/i;
const STRING_TEST = /^(startsWith|endsWith|contains|equals|matches)(IgnoreCase)?$/;
const short = (s: string) => { const t = s.replace(/\s+/g, ' '); return t.length > 100 ? `${t.slice(0, 97)}...` : t; };
const uncommented = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:"\w])\/\/.*$/gm, '$1');

/** A string test on an endpoint's path, which may stand for many URLs: true, false, 'part' of them, or null when unreadable. */
function pathTest(op: string, lit: string, paths: string[]): boolean | 'part' | null {
  if (/IgnoreCase$/.test(op)) return pathTest(op.replace(/IgnoreCase$/, ''), lit.toLowerCase(), paths.map((p) => p.toLowerCase()));
  const re = /^(matches|find|ant)$/.test(op) ? pathRegex(op, lit) : null;
  if (/^(matches|find|ant)$/.test(op) && !re) return null;
  const one = (path: string): boolean | 'part' => {
    const p = path.replace(/\{[^}]*\}/g, '\u0001'), star = p.indexOf('*');
    const head = star < 0 ? p : p.slice(0, star), tail = star < 0 ? p : p.slice(p.lastIndexOf('*') + 1);
    if (re) return star < 0 ? re.test(p) : re.test(`${head}x`) && re.test(`${head}x/y.z`) ? true : 'part';
    if (op === 'startsWith') return head.startsWith(lit) || (star >= 0 && lit.startsWith(head) && 'part');
    if (op === 'endsWith') return tail.endsWith(lit) || ((star >= 0 ? lit.endsWith(tail) : tail.endsWith('\u0001') && !lit.includes('/')) && 'part');
    if (op === 'contains') return p.split(/\*+/).some((x) => x.includes(lit)) || (star >= 0 && 'part');
    return star < 0 ? p === lit : (lit.startsWith(head) && lit.endsWith(tail)) || `${lit}/` === head ? 'part' : false;
  };
  const rs = paths.map(one);
  return rs.includes(true) ? true : rs.includes('part') ? 'part' : false;
}
/** A Java regular expression, or an Ant pattern ("/public/**"), as a RegExp. */
function pathRegex(op: string, s: string): RegExp | null {
  const src = op === 'ant' ? s.replace(/[.+^$()|[\]\\]/g, '\\$&').replace(/\{[^}]*\}/g, '[^/]+').replace(/\/\*\*/g, '\u0002').replace(/\*/g, '[^/]*').replace(/\?/g, '[^/]').replace(/\u0002/g, '(/.*)?') : s.replace(/^\(\?i\)/, '');
  try {
    return new RegExp(op === 'find' ? src : `^(?:${src})$`, /^\(\?i\)/.test(s) ? 'i' : '');
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------- build files and deployment descriptors

/** attrs: without the xmlns ones; ns: the namespace URI the element's prefix stands for. */
interface Xml { name: string; text: string; line: number; children: Xml[]; attrs: Map<string, string>; ns: string; xmlns: Map<string, string> }
const unescapeXml = (s: string) => s.replace(/&(lt|gt|quot|apos|amp|#\d{1,7}|#x[\da-fA-F]{1,6});/g, (a, e: string) => {
  const code = e[0] === '#' ? Number(e[1] === 'x' ? `0${e.slice(1)}` : e.slice(1)) : 0;
  return ({ lt: '<', gt: '>', quot: '"', apos: "'", amp: '&' })[e] ?? (code <= 0x10ffff ? String.fromCodePoint(code) : a);
});
/** Enough XML for poms, deployment descriptors and Spring contexts: elements, attributes and text, namespace prefixes resolved. */
function parseXml(src: string): Xml {
  const blank = (s: string) => s.replace(/[^\n]/g, ' ');
  const s = src.replace(/<!--[\s\S]*?-->|<\?[\s\S]*?\?>|<!DOCTYPE[^>[]*(\[[\s\S]*?\])?[^>]*>/g, blank).replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, (_a, t: string) => t.replace(/</g, '&lt;'));
  const root: Xml = { name: '', text: '', line: 1, children: [], attrs: new Map(), ns: '', xmlns: new Map() };
  const stack = [root];
  const re = /<(\/?)([\w.:-]+)((?:"[^"]*"|'[^']*'|[^>"'])*?)(\/?)>|([^<]+)/g;
  let line = 1;
  for (let m = re.exec(s); m; m = re.exec(s)) {
    const top = stack[stack.length - 1];
    if (m[5]) top.text += m[5];
    else if (m[1]) {
      const name = m[2].split(':').pop()!;
      const i = stack.map((x) => x.name).lastIndexOf(name);
      if (i > 0) stack.length = i;
    } else {
      const attrs = new Map<string, string>();
      let xmlns = top.xmlns;
      for (const a of (m[3] ?? '').matchAll(/([\w.:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) {
        const v = unescapeXml(a[2] ?? a[3] ?? '');
        if (!a[1].startsWith('xmlns')) attrs.set(a[1], v);
        else xmlns = new Map(xmlns).set(a[1].slice(6), v);
      }
      const el: Xml = { name: m[2].split(':').pop()!, text: '', line, children: [], attrs, ns: xmlns.get(m[2].includes(':') ? m[2].split(':')[0] : '') ?? '', xmlns };
      top.children.push(el);
      if (!m[4]) stack.push(el);
    }
    line += m[0].split('\n').length - 1;
  }
  return root;
}
function findAll(x: Xml, name: string, out: Xml[] = []): Xml[] {
  for (const c of x.children) {
    if (c.name === name) out.push(c);
    findAll(c, name, out);
  }
  return out;
}
const uncommentedXml = (s: string) => s.replace(/<!--[\s\S]*?-->/g, '');
const kid = (x: Xml | undefined, name: string) => x?.children.find((c) => c.name === name);
const kidText = (x: Xml | undefined, name: string) => kid(x, name)?.text.trim() || null;
const attr = (x: Xml | undefined, name: string) => x?.attrs.get(name)?.trim() || null;

function readBuild(dir: string): Build {
  const none: Build = { file: null, artifactId: null, parent: null, packaging: null, war: null, deps: [], projects: [], absorbed: [] };
  const pom = path.join(dir, 'pom.xml');
  if (exists(pom)) {
    const project = findAll(parseXml(read(pom)), 'project')[0];
    const packaging = kid(project, 'packaging');
    const kind = packaging?.text.trim() || (kid(project, 'modules') ? 'pom' : 'jar');
    return {
      ...none, file: pom, artifactId: kidText(project, 'artifactId'), parent: kidText(kid(project, 'parent'), 'artifactId'), packaging: kind,
      war: kind === 'war' ? { why: 'pom.xml packaging=war', line: packaging!.line, text: '<packaging>war</packaging>' } : null,
      deps: (kid(project, 'dependencies')?.children ?? []).filter((d) => kidText(d, 'scope') !== 'test').map((d) => kidText(d, 'artifactId')).filter((a): a is string => !!a),
    };
  }
  const gradle = ['build.gradle', 'build.gradle.kts'].map((f) => path.join(dir, f)).find((f) => exists(f));
  if (!gradle) return none;
  const text = read(gradle);
  const war = /^.*(?:\bid\s*\(?\s*['"]war['"]|apply\s*\(?\s*plugin\s*[:=]\s*['"]war['"]).*$|^\s*(?:war|`war`)\s*$/m.exec(text);
  const uses = [...text.matchAll(/^\s*(?!test)\w*(?:implementation|api|compile|runtime|compileOnly|runtimeOnly|providedCompile)\b(.*)$/gim)].map((m) => m[1]);
  return {
    ...none, file: gradle,
    war: war ? { why: `${path.basename(gradle)} war plugin`, line: text.slice(0, war.index).split('\n').length + (/^\s*\n/.test(war[0]) ? 1 : 0), text: war[0].trim() } : null,
    deps: uses.flatMap((u) => /['"][\w.-]+:([\w.-]+)(?::|['"])/.exec(u)?.[1] ?? []),
    projects: uses.flatMap((u) => /project\s*\(\s*(?:path\s*[:=]\s*)?['"]:?([^'"]+)['"]/.exec(u)?.[1].replace(/:/g, '/') ?? []),
  };
}

interface WebXml {
  file: string;
  /** metadata-complete="true": the container ignores the annotations of this archive. */
  complete: boolean;
  /** <name> of a web fragment; <absolute-ordering> of a web.xml, with "*" for <others/>. */
  fragment: string | null; ordering: string[] | null;
  contextParams: Map<string, string>; listeners: string[];
  servlets: Map<string, { name: string; type: string; params: Map<string, string>; line: number }>;
  filters: Map<string, { name: string; type: string; params: Map<string, string>; line: number }>;
  servletMappings: { name: string; patterns: string[]; line: number }[];
  filterMappings: { name: string; patterns: string[]; servlets: string[]; dispatchers: string[]; line: number }[];
  /** roles null: no auth-constraint (open); []: an empty one, which denies everybody. */
  constraints: { patterns: string[]; methods: string[]; omissions: string[]; roles: string[] | null; line: number }[];
  login: { method: string; line: number } | null;
}
function readWebXml(file: string): WebXml {
  const x = parseXml(read(file));
  const texts = (n: Xml, name: string) => n.children.filter((c) => c.name === name).map((c) => c.text.trim());
  const named = (tag: string) => new Map(findAll(x, tag).filter((n) => kid(n, `${tag}-name`)).map((n) => {
    const name = kidText(n, `${tag}-name`) ?? '';
    return [name, { name, type: kidText(n, `${tag}-class`) ?? kidText(n, 'jsp-file') ?? '', params: new Map(n.children.filter((c) => c.name === 'init-param').map((p) => [kidText(p, 'param-name') ?? '', kidText(p, 'param-value') ?? ''])), line: n.line }] as const;
  }));
  const login = findAll(x, 'login-config')[0];
  const method = kidText(login, 'auth-method');
  const top = x.children.find((c) => /^web-(app|fragment)$/.test(c.name)), ordering = kid(top, 'absolute-ordering');
  return {
    complete: attr(top, 'metadata-complete') === 'true', fragment: top?.name === 'web-fragment' ? kidText(top, 'name') ?? '' : null,
    ordering: ordering ? ordering.children.map((c) => (c.name === 'others' ? '*' : c.text.trim())) : null,
    contextParams: new Map((top?.children ?? []).filter((c) => c.name === 'context-param').map((p) => [kidText(p, 'param-name') ?? '', kidText(p, 'param-value') ?? ''])),
    listeners: findAll(x, 'listener-class').map((n) => n.text.trim()),
    file, servlets: named('servlet'), filters: named('filter'),
    servletMappings: findAll(x, 'servlet-mapping').map((n) => ({ name: kidText(n, 'servlet-name') ?? '', patterns: texts(n, 'url-pattern'), line: n.line })),
    filterMappings: findAll(x, 'filter-mapping').map((n) => ({ name: kidText(n, 'filter-name') ?? '', patterns: texts(n, 'url-pattern'), servlets: texts(n, 'servlet-name'), dispatchers: texts(n, 'dispatcher'), line: n.line })),
    constraints: findAll(x, 'security-constraint').flatMap((n) => {
      const auth = kid(n, 'auth-constraint');
      return n.children.filter((c) => c.name === 'web-resource-collection').map((c) => ({ patterns: texts(c, 'url-pattern'), methods: texts(c, 'http-method').map((v) => v.toUpperCase()), omissions: texts(c, 'http-method-omission').map((v) => v.toUpperCase()), roles: auth ? texts(auth, 'role-name') : null, line: n.line }));
    }),
    login: login && method ? { method, line: login.line } : null,
  };
}

/** Auth filters that come from a library, by class name; null when the class says nothing about auth. */
function libraryFilter(name: string, type: string, cite: Citation, springConfigured: boolean, unused: string | null = null): FilterFacts | null {
  const facts = (mechanism: string, note: string): FilterFacts => ({ name: baseName(type), cls: null, entry: null, mechanism, idle: null, note, roles: false, cite });
  if (/DelegatingFilterProxy$/.test(type)) return springConfigured && /springSecurity/i.test(name) ? null : facts('Unknown', /springSecurity/i.test(name) ? `Spring Security filter chain; its rules are not in Java configuration${unused ? ` (${unused})` : ' or in XML that this source loads'}` : `Spring bean "${name}" runs as a filter; not analyzed`);
  if (/keycloak|oidc|oauth/i.test(type)) return facts('OAuth2_Bearer_JWT', `${baseName(type)} (library OIDC filter)`);
  if (/(cas|saml|openam|siteminder).*(Authentication|SAML|Agent)\w*Filter$/i.test(type)) return facts('Session_Cookie', `${baseName(type)} (single sign-on filter)`);
  if (/shiro|waffle|spnego|\.auth\w*\.|(Authentication|Login)Filter$/i.test(type)) return facts('Custom_Filter', `${baseName(type)} (library auth filter, not analyzed)`);
  return null;
}

// ---------------------------------------------------------------- Spring Security XML, media types

type Tri = boolean | null;
/** What a Spring Security access attribute grants to a caller without credentials (anon) and to one with every role (full); null: cannot be told. */
interface Access { anon: Tri; full: Tri; roles: string[] }
/**
 * Reads access="...": an expression (hasRole('A') and isFullyAuthenticated()) or the older attribute list
 * (ROLE_A, IS_AUTHENTICATED_ANONYMOUSLY). The text itself tells which: either form is an error to Spring in the other mode.
 */
function readAccess(text: string): Access {
  const roles: string[] = [], t = text.trim();
  if (!/[()@!]|\b(permitAll|denyAll|anonymous|authenticated|fullyAuthenticated)\b|[$#]\{/.test(t)) {
    const items = t.split(',').map((x) => x.trim()).filter(Boolean);
    // One attribute that grants is enough, so a role next to IS_AUTHENTICATED_FULLY asks for no more than a sign-in.
    const signedIn = items.some((x) => /^IS_AUTHENTICATED_(FULLY|REMEMBERED)$/.test(x));
    return { anon: items.some((x) => /^(IS_AUTHENTICATED_ANONYMOUSLY|ROLE_ANONYMOUS)$/.test(x)), full: true, roles: signedIn ? [] : items };
  }
  if (/[$#]\{/.test(t)) return { anon: null, full: null, roles };
  type V = { anon: Tri; full: Tri };
  const both = (a: V, b: V, stop: boolean): V => {
    const one = (x: Tri, y: Tri): Tri => (x === stop || y === stop ? stop : x == null || y == null ? null : !stop);
    return { anon: one(a.anon, b.anon), full: one(a.full, b.full) };
  };
  const tokens = t.match(/&&|\|\||[()]|!(?!=)|@?[\w.]+\s*\((?:[^()'"]|'[^']*'|"[^"]*"|\([^()]*\))*\)|'[^']*'|[^\s()!&|]+/g) ?? [];
  let i = 0;
  const is = (re: RegExp) => i < tokens.length && re.test(tokens[i]);
  const atom = (s: string): V => {
    const name = s.replace(/\s*\([\s\S]*$/, ''), args = [...s.matchAll(/['"]([^'"]*)['"]/g)].map((x) => x[1]);
    if (name === 'permitAll') return { anon: true, full: true };
    if (name === 'denyAll') return { anon: false, full: false };
    if (/^(isAnonymous|anonymous)$/.test(name)) return { anon: true, full: false };
    if (/^(isAuthenticated|authenticated|isFullyAuthenticated|fullyAuthenticated|isRememberMe|rememberMe)$/.test(name)) return { anon: false, full: true };
    if (/^has(Any)?(Role|Authority|Scope)s?$/.test(name) && args.length) {
      if (args.some((r) => /^(ROLE_)?ANONYMOUS$/.test(r))) return { anon: true, full: true };
      roles.push(...args);
      return { anon: false, full: true };
    }
    return { anon: null, full: null };
  };
  const unary = (): V => {
    if (is(/^(!|not)$/i)) {
      i++;
      const v = unary();
      return { anon: v.anon == null ? null : !v.anon, full: v.full == null ? null : !v.full };
    }
    if (is(/^\($/)) {
      i++;
      const v = or();
      if (is(/^\)$/)) i++;
      return v;
    }
    const from = i;
    while (i < tokens.length && !is(/^(&&|\|\||and|or|\(|\)|!|not)$/i)) i++;
    // A comparison (#id == principal.id) is several tokens: nothing we can decide.
    return i - from === 1 ? atom(tokens[from]) : { anon: null, full: null };
  };
  const and = (): V => { let v = unary(); while (is(/^(&&|and)$/i)) { i++; v = both(v, unary(), false); } return v; };
  const or = (): V => { let v = and(); while (is(/^(\|\||or)$/i)) { i++; v = both(v, and(), true); } return v; };
  const v = or();
  return i < tokens.length ? { anon: null, full: null, roles } : { ...v, roles };
}
/** Whether a request-matcher pattern covers an endpoint: all of its URLs, 'part' of them (an endpoint such as /files/**), none, or unreadable (null). */
function patternCovers(kind: string, pattern: string, rel: string): boolean | 'part' | null {
  if (/[$#]\{/.test(pattern)) return null;
  if (/regex/i.test(kind)) {
    // Java's \A and \Z are ^ and $; quoting and other forms JavaScript reads differently are left alone.
    const re = pattern.replace(/\\A/g, '^').replace(/\\[zZ]/g, '$');
    return re === '.*' || (/\\[QEGpPhR]|[*+?}]\+|\(\?[a-z]/.test(re) ? null : pathTest('matches', /^ci/i.test(kind) ? `(?i)${re}` : re, [rel]));
  }
  if (pattern === '/**' || pattern === '**') return true;
  const star = rel.indexOf('*');
  if (star < 0) return pathTest('ant', pattern, [rel]);
  const head = rel.slice(0, star), tail = rel.slice(rel.lastIndexOf('*') + 1), re = pathRegex('ant', pattern);
  if (re && [`${head}x${tail}`, `${head}x/y${tail}`].every((s) => re.test(s))) return true;
  // The two overlap only if one's fixed beginning continues the other's.
  const lit = /^[^*?{]*/.exec(pattern)![0];
  return lit.startsWith(head) || head.startsWith(lit) || `${lit}/` === head ? 'part' : false;
}

/**
 * Whether a pattern with a wildcard inside a path segment also takes some values of an endpoint's path variable: /users/1*
 * or /**\/*.css for /users/{id}. A fixed name such as /users/me is another endpoint's path, not a value of this one's.
 */
function touches(kind: string, pattern: string, rel: string): boolean {
  if (!/\{/.test(rel)) return false;
  if (/regex/i.test(kind)) return regexTouches(pattern, rel, /^ci/i.test(kind));
  const go = (p: string[], r: string[]): boolean => {
    if (!p.length) return !r.length;
    if (p[0] === '**') return go(p.slice(1), r) || (r.length > 0 && go(p, r.slice(1)));
    if (!r.length) return false;
    const glob = /[*?]/.test(p[0]), hit = /\{/.test(r[0]) ? glob || p[0] === r[0] : glob ? pathTest('ant', p[0], [r[0]]) === true : p[0] === r[0];
    return hit && go(p.slice(1), r.slice(1));
  };
  return go(pattern.split('/').filter(Boolean), rel.split('/').filter(Boolean));
}

/**
 * The same for a regular expression: whether some value of the path's variables makes it match, through something that
 * stands for more than one text (\d+, .*, [a-z]) at the place of a variable. The expression becomes a small state machine
 * that is walked along the path, a variable being any text without a slash. What it cannot parse it takes for a yes.
 */
function regexTouches(pattern: string, rel: string, ci: boolean): boolean {
  type Test = (c: string) => boolean;
  /** eps: moves that take no character. on: moves that take one; one: that character is fixed. */
  interface State { eps: number[]; on: { is: Test; one: boolean; to: number }[] }
  const states: State[] = [], add = () => states.push({ eps: [], on: [] }) - 1, fold = (s: string) => (ci ? s.toLowerCase() : s);
  const src = fold(pattern.replace(/\\([dwsDWSAZzbB])/g, (_a, c: string) => `\\${{ D: '\u0001', W: '\u0002', S: '\u0003', A: '\u0004', Z: '\u0004', z: '\u0004', b: '\u0004', B: '\u0004' }[c] ?? c}`));
  const KINDS: Record<string, Test> = { d: (c) => /\d/.test(c), w: (c) => /\w/.test(c), s: (c) => /\s/.test(c), '\u0001': (c) => /\D/.test(c), '\u0002': (c) => /\W/.test(c), '\u0003': (c) => /\S/.test(c) };
  let i = 0;
  const fail = (): never => { throw new Error('regex'); };
  type Part = [number, number];
  const take = (is: Test, one: boolean): Part => { const [a, b] = [add(), add()]; states[a].on.push({ is, one, to: b }); return [a, b]; };
  const nothing = (): Part => { const a = add(); return [a, a]; };
  const set = (): Test => {
    const not = src[i] === '^', tests: Test[] = [];
    if (not) i++;
    for (let first = true; first || src[i] !== ']'; first = false) {
      if (i >= src.length || src[i] === '[' || src.startsWith('&&', i)) fail();
      let c = src[i++];
      if (c === '\\') {
        c = src[i++];
        if (KINDS[c]) { tests.push(KINDS[c]); continue; }
        if (/[a-z0-9]/i.test(c)) fail();
      }
      if (src[i] === '-' && src[i + 1] !== ']') {
        const to = src[i + 1];
        i += 2;
        if (to === '\\' || to === undefined) fail();
        tests.push((x) => x >= c && x <= to);
      } else tests.push((x) => x === c);
    }
    i++;
    return (x) => tests.some((t) => t(x)) !== not;
  };
  const atom = (): Part => {
    const c = src[i++];
    if (c === '(') {
      // A lookahead can only narrow what matches: taken for nothing, the answer errs towards yes.
      const look = /^\?(<?[=!])/.exec(src.slice(i)), plain = /^\?(:|<[a-z]\w*>|>)/i.exec(src.slice(i));
      if (!look && !plain && src[i] === '?') fail();
      i += (look ?? plain)?.[0].length ?? 0;
      const inner = either();
      if (src[i++] !== ')') fail();
      return look ? nothing() : inner;
    }
    if (c === '[') return take(set(), false);
    if (c === '.') return take(() => true, false);
    if (c === '^' || c === '$') return nothing();
    if (c === '\\') {
      const e = src[i++];
      if (e === '\u0004') return nothing();
      if (KINDS[e]) return take(KINDS[e], false);
      if (e === undefined || /[a-z0-9]/i.test(e)) fail();
      return take((x) => x === e, true);
    }
    return take((x) => x === c, true);
  };
  const repeated = (): Part => {
    const from = i, a = atom();
    const q = /^(?:([*+?])|\{(\d+)(,?)(\d*)\})[?+]?/.exec(src.slice(i));
    if (!q) return a;
    const end = i + q[0].length, least = q[1] ? (q[1] === '+' ? 1 : 0) : Math.min(Number(q[2]), 40), most = q[1] ? (q[1] === '?' ? 1 : Infinity) : !q[3] ? least : q[4] ? Math.min(Number(q[4]), 40) : Infinity;
    const [start, stop] = [add(), add()];
    let at = start;
    // The atom is parsed again for every copy it needs.
    const copy = () => { i = from; return atom(); };
    for (let k = 0; k < least; k++) { const p = copy(); states[at].eps.push(p[0]); at = p[1]; }
    if (most === Infinity) { const p = copy(); states[at].eps.push(p[0], stop); states[p[1]].eps.push(p[0], stop); }
    else {
      for (let k = least; k < most; k++) { const p = copy(); states[at].eps.push(p[0], stop); at = p[1]; }
      states[at].eps.push(stop);
    }
    i = end;
    return [start, stop];
  };
  const row = (): Part => {
    const start = add();
    let at = start;
    while (i < src.length && src[i] !== '|' && src[i] !== ')') { const p = repeated(); states[at].eps.push(p[0]); at = p[1]; if (states.length > 5000) fail(); }
    return [start, at];
  };
  const either = (): Part => {
    const [start, stop] = [add(), add()];
    for (;;) {
      const p = row();
      states[start].eps.push(p[0]);
      states[p[1]].eps.push(stop);
      if (src[i] !== '|') return [start, stop];
      i++;
    }
  };
  let whole: Part;
  try {
    whole = either();
    if (i < src.length) fail();
  } catch {
    return true;
  }
  // Where the walk can be, and whether a variable has met anything but fixed characters on the way there: state * 2 + that.
  const close = (at: Set<number>) => { for (const x of at) for (const e of states[x >> 1].eps) at.add(e * 2 + (x & 1)); return at; };
  const ANY = [...Array.from({ length: 95 }, (_x, k) => String.fromCharCode(32 + k)), '\u00e9'].filter((c) => c !== '/').map(fold);
  let at = close(new Set([whole[0] * 2]));
  for (const part of fold(rel).split(/(\{[^}]*\}|\*+)/)) {
    if (/^\{/.test(part)) {
      const seen = new Set<number>();
      for (let now = at; now.size; ) {
        const then = new Set<number>();
        for (const x of now) for (const o of states[x >> 1].on) if (ANY.some(o.is)) then.add(o.to * 2 + (o.one ? x & 1 : 1));
        now = new Set([...close(then)].filter((x) => !seen.has(x)));
        for (const x of now) seen.add(x);
      }
      at = seen;
    } else if (part[0] === '*') return true;
    else for (const c of part) {
      const then = new Set<number>();
      for (const x of at) for (const o of states[x >> 1].on) if (o.is(c)) then.add(o.to * 2 + (x & 1));
      at = close(then);
    }
  }
  return at.has(whole[1] * 2 + 1);
}

/** One of several methods behind a verb and path: what tells it from the others, and how to build it under a key. */
interface Variant { verb: string; full: string; consumes: string[]; produces: string[]; other: string; build: (key: string) => any }
/**
 * Keys for methods that share a verb and path and differ in the media types (or parameters) they take. The plain key goes
 * to the one a client gets without asking for anything special: no restriction, then JSON, then the first by name. The others
 * carry their restriction: "svc|POST|/orders (consumes application/xml)". Source order plays no part, so moving a method
 * does not rename an endpoint.
 */
function variantKeys(all: Variant[], keyOf: (v: Variant) => string): { groups: { v: Variant; key: string }[]; dropped: number } {
  const by = new Map<string, Variant[]>();
  for (const v of all) (by.get(keyOf(v)) ?? by.set(keyOf(v), []).get(keyOf(v))!).push(v);
  const text = (v: Variant) => [v.consumes.length ? `consumes ${[...v.consumes].sort().join(', ')}` : '', v.produces.length ? `produces ${[...v.produces].sort().join(', ')}` : '', v.other].filter(Boolean).join('; ');
  const groups: { v: Variant; key: string }[] = [];
  let dropped = 0;
  for (const [key, vs] of by) {
    const uniq = vs.filter((v, i) => vs.findIndex((w) => text(w) === text(v)) === i);
    dropped += vs.length - uniq.length;
    const rank = (v: Variant) => (!text(v) ? 0 : /json/i.test(text(v)) && !v.other ? 1 : 2);
    const sorted = uniq.length > 1 ? [...uniq].sort((a, b) => rank(a) - rank(b) || (text(a) < text(b) ? -1 : 1)) : uniq;
    // What all of them share says nothing about any one of them.
    const same = (k: 'consumes' | 'produces') => sorted.every((v) => [...v[k]].sort().join() === [...sorted[0][k]].sort().join());
    sorted.forEach((v, i) => groups.push({ v, key: i ? `${key} (${text({ ...v, consumes: same('consumes') ? [] : v.consumes, produces: same('produces') ? [] : v.produces }) || 'no media type'})` : key }));
  }
  return { groups, dropped };
}
const media = (v: Variant) => ({ ...(v.consumes.length ? { consumes: v.consumes } : {}), ...(v.produces.length ? { produces: v.produces } : {}) });

const pkgOf = (c: JClass) => c.fqcn.split('$')[0].split('.').slice(0, -1).join('.');
/** Annotations that say nothing about which resources a filter is for. */
const KNOWN_ANNOTATION = /^((java|javax|jakarta|lombok|org\.(springframework|slf4j|jboss|glassfish|jvnet|eclipse)|com\.google|io\.(swagger|quarkus|micrometer|micronaut))\..*|Provider|Priority|PreMatching|ApplicationScoped|RequestScoped|Singleton|Dependent|Component|Service|Named|Logged|Slf4j|Log4j2?|Log|Secondary|Order|SuppressWarnings|Generated|Deprecated|Path|\w+ArgsConstructor|Data|ConstrainedTo|Unremovable)$/;
const inPkgs = (c: JClass, pkgs: string[]) => pkgs.some((p) => pkgOf(c) === p || pkgOf(c).startsWith(`${p}.`));
const joinUrl = (a: string, b: string) => (b ? `${a.replace(/\/+$/, '')}/${b.replace(/^\/+/, '')}` : a);
/** The path prefix a servlet mapping or @ApplicationPath stands for: "/api/*" and "api" are "/api", "/*" and "/" are "". */
const prefixOf = (p: string) => (p.startsWith('*.') ? '' : joinPath('', p.replace(/\*$/, '')).replace(/^\/$/, ''));
/** A servlet url-pattern as a model path: "/x/*" is "/x/**", "/" (the default servlet) is "/**", "*.do" is "/*.do". */
const servletPath = (p: string) => (p.startsWith('*.') ? `/${p}` : p === '/' || p === '/*' ? '/**' : p.endsWith('/*') ? `${p}*` : joinPath('', p));
/** How specifically a url-pattern matches a path (exact, then longest prefix, extension, default); -1 when it does not. */
function servletRank(pattern: string, p: string): number {
  if (!pattern.endsWith('/**') && (pattern === p || servletPath(pattern) === p)) return 1e6;
  if (pattern === '/') return 0;
  if (pattern.startsWith('*.')) return p.endsWith(pattern.slice(1)) ? 1 : -1;
  if (!pattern.endsWith('/*')) return -1;
  const pre = pattern.slice(0, -2);
  return p === pre || p.startsWith(`${pre}/`) ? 2 + pre.length : -1;
}
/** Path templates without their regular expressions, which may hold braces: "{id: [0-9]{3}}" is "{id}". */
function plainTemplates(p: string): string {
  let out = '';
  for (let i = 0; i < p.length; i++) {
    if (p[i] !== '{') {
      out += p[i];
      continue;
    }
    let depth = 0, j = i;
    for (; j < p.length; j++) if (p[j] === '{') depth++; else if (p[j] === '}' && --depth === 0) break;
    out += `{${p.slice(i + 1, j).split(':')[0].trim()}}`;
    i = j;
  }
  return out;
}
