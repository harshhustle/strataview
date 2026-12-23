/**
 * C# / ASP.NET Core language pack (MVC and API controllers, minimal APIs).
 *
 *  - services: .csproj projects on Microsoft.NET.Sdk.Web (or referencing ASP.NET Core), and worker projects
 *    (Sdk.Worker, hosting or messaging packages) that have a consumer or scheduled job; the class libraries they
 *    reference are indexed with them, for call chains and crypto attribution (library_dirs)
 *  - endpoints: controllers ([Route] with [controller] / [action] tokens, [HttpGet] etc.) and minimal APIs (MapGet /
 *    MapPost / MapGroup, extension methods that map onto a group)
 *  - WebSocket endpoints: SignalR hubs mapped with MapHub<T>("/path"), one per public hub method ("/path Method"), and
 *    Clients.X.SendAsync(...) or typed client calls as WebSocket_Publish; raw sockets accepted with AcceptWebSocketAsync()
 *    in a mapped handler, a controller action or a middleware
 *  - gRPC services mapped with MapGrpcService<T>(), one endpoint per method ("/package.Service/Method")
 *  - auth: [Authorize] (Roles, Policy), [AllowAnonymous], RequireAuthorization / AllowAnonymous, global AuthorizeFilter,
 *    MapControllers().RequireAuthorization() and FallbackPolicy; scheme from AddJwtBearer / AddMicrosoftIdentityWebApi /
 *    AddCookie / AddIdentity
 *  - request fields and validation: [FromBody] / [FromQuery] / [FromRoute] / [FromForm] and the binding defaults,
 *    DTO properties; DataAnnotations under [ApiController], FluentValidation validators
 *  - call chains: handler -> methods of injected services (constructor and primary-constructor parameters, fields,
 *    interfaces resolved to their implementation), depth 4; collecting HttpClient calls, EF Core DbSets, Dapper /
 *    ADO.NET SQL, MongoDB collections, StackExchange.Redis / IDistributedCache, Confluent Kafka, RabbitMQ,
 *    MassTransit, Azure Service Bus, SQS, SNS and Redis pub/sub publishes
 *  - consumers (Confluent Subscribe, RabbitMQ BasicConsume, Service Bus processors, MassTransit IConsumer<T>, SQS
 *    receive loops, Redis Subscribe) and scheduled jobs (Hangfire recurring jobs, Quartz IJob, BackgroundService
 *    loops) walked into their handlers like routes
 *  - connections: appsettings*.json ConnectionStrings, UseSqlServer / UseNpgsql / UseMySql / UseSqlite, MongoClient,
 *    ConnectionMultiplexer
 */
import path from 'node:path';
import { Ctx, underCall, parserFor, read, walkFiles, exists, joinPath, normPath, type Node } from './common.ts';
import { socketAt } from './node.ts';
import { grpcClients, looseCalls, type GrpcClients } from './grpc.ts';
import { caseLabels, judge, pathTest, protoFiles, socketAuth, CRED, NO_VERDICT, type FlowLang, type Proof, type Style } from './python.ts';
import { Stores, Reacher, emitSteps, constantFacts, unresolvedTopic, authOf, validationOf, engineOf, routePath, newSignals, SQL_RE, type Step, type AuthSignals } from './pack.ts';

const VERB_ATTR: Record<string, string> = { HttpGet: 'GET', HttpPost: 'POST', HttpPut: 'PUT', HttpDelete: 'DELETE', HttpPatch: 'PATCH', HttpHead: 'HEAD', HttpOptions: 'OPTIONS' };
const MAP_VERB: Record<string, string> = { MapGet: 'GET', MapPost: 'POST', MapPut: 'PUT', MapDelete: 'DELETE', MapPatch: 'PATCH' };
const EF_WRITE = /^(Add|AddAsync|AddRange|AddRangeAsync|Remove|RemoveRange|Update|UpdateRange|Attach|ExecuteUpdate|ExecuteUpdateAsync|ExecuteDelete|ExecuteDeleteAsync)$/;
const DATA_ANNOTATIONS = /^(Required|StringLength|MaxLength|MinLength|Range|EmailAddress|RegularExpression|Phone|Url|CreditCard|Compare|Length|AllowedValues|DeniedValues|Base64String)$/;
const MONGO_OPS = /^(Find|FindAsync|FindSync|InsertOne|InsertOneAsync|InsertMany|InsertManyAsync|UpdateOne|UpdateOneAsync|UpdateMany|UpdateManyAsync|DeleteOne|DeleteOneAsync|DeleteMany|DeleteManyAsync|ReplaceOne|ReplaceOneAsync|FindOneAndUpdate|FindOneAndUpdateAsync|FindOneAndDelete|FindOneAndDeleteAsync|Aggregate|AggregateAsync|CountDocuments|CountDocumentsAsync|AsQueryable|BulkWrite|BulkWriteAsync)$/;
const SERVICE_TYPE = /^(I[A-Z]\w*|\w*(Context|Db|DbContext|Service|Repository|Repo|Store|Client|Factory|Logger|Options|Manager|Provider|Mediator|Sender|Bus|Cache|Handler|Configuration|Environment))$|^(HttpContext|HttpRequest|HttpResponse|CancellationToken|ClaimsPrincipal|IFormFile|Stream)$/;
const SIMPLE_TYPE = /^(string|int|long|short|byte|bool|decimal|double|float|Guid|DateTime|DateTimeOffset|DateOnly|TimeOnly|uint|ulong|char|object)\??$/;

interface CsFile { file: string; root: Node; text: string }
interface CsClass {
  name: string;
  node: Node;
  file: CsFile;
  kind: string;
  bases: string[];
  attrs: Node[];
  fields: Map<string, string>; // field / property / injected parameter name -> type
  methods: Map<string, Node[]>;
  props: { name: string; attrs: string[]; node: Node }[];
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
/** A C# string literal's value ("..", @"..", """..."""), else null. */
export function csLit(n: Node | null | undefined): string | null {
  if (!n) return null;
  if (n.type === 'string_literal' || n.type === 'verbatim_string_literal' || n.type === 'raw_string_literal') return n.text.replace(/^@?"+|"+$/g, '').replace(/\\"/g, '"').replace(/""/g, n.text.startsWith('@') ? '"' : '""');
  return null;
}
const baseType = (t: string) => t.replace(/\?$/, '').replace(/<.*$/s, '').replace(/\[.*$/, '').replace(/^.*\./, '').trim();
const genericArg = (t: string) => /<\s*([\w.]+)/.exec(t)?.[1] ?? null;
const argsOf = (inv: Node) => inv.childForFieldName('arguments')?.namedChildren.filter((a) => a.type === 'argument').map((a) => a.namedChildren.at(-1)!) ?? [];
const namedArg = (inv: Node, name: string) => inv.childForFieldName('arguments')?.namedChildren.find((a) => a.type === 'argument' && a.namedChildren[0]?.type === 'name_colon' && a.namedChildren[0].namedChildren[0]?.text === name)?.namedChildren.at(-1) ?? null;
const memberName = (n: Node) => (n.type === 'member_access_expression' ? n.childForFieldName('name')!.text.replace(/<.*$/s, '') : n.type === 'generic_name' ? n.namedChildren[0].text : n.text);
const attrName = (a: Node) => a.childForFieldName('name')!.text.replace(/Attribute$/, '').replace(/^.*\./, '');
const attrArgs = (a: Node) => a.namedChildren.find((c) => c.type === 'attribute_argument_list')?.namedChildren.filter((c) => c.type === 'attribute_argument') ?? [];
const attrPos = (a: Node, i: number) => attrArgs(a).filter((x) => !x.namedChildren.some((c) => c.type === 'name_equals' || c.type === 'name_colon'))[i]?.namedChildren.at(-1) ?? null;
const attrNamed = (a: Node, k: string) => attrArgs(a).find((x) => x.namedChildren.some((c) => (c.type === 'name_equals' || c.type === 'name_colon') && c.namedChildren[0]?.text === k))?.namedChildren.at(-1) ?? null;
const attrsOf = (n: Node) => n.namedChildren.filter((c) => c.type === 'attribute_list').flatMap((l) => l.namedChildren.filter((a) => a.type === 'attribute'));

export async function scanCSharp(ctx: Ctx, taken: Set<string>) {
  const skipBinObj = (d: string) => /[\\/](bin|obj|TestResults|packages)$/.test(d);
  const projects = walkFiles(ctx.root, (f) => f.endsWith('.csproj'), skipBinObj);
  if (!projects.length) return null;
  const parser = await parserFor('c_sharp');
  const out = { services: [] as any[], endpoints: [] as any[], outbound_calls: [] as any[], datastores: [] as any[], routing_facts: [] as any[], stats: { csharp_services: 0, csharp_files: 0 } as Record<string, number>, reach: null as any, library_dirs: [] as { name: string; dir: string }[] };
  out.routing_facts.push(...constantFacts(ctx, walkFiles(ctx.root, (f) => f.endsWith('.cs'), (d) => skipBinObj(d) || /[\\/](node_modules|\.git)$/.test(d)), 'csharp', read));
  const reacher = new Reacher();
  const projDirs = projects.map((p) => path.dirname(p));
  const parsed = new Map<string, CsFile>();
  const parse = (f: string): CsFile | null => {
    if (parsed.has(f)) return parsed.get(f)!;
    try {
      const text = read(f);
      const cf = { file: f, root: parser.parse(text).rootNode, text };
      parsed.set(f, cf);
      return cf;
    } catch {
      return null;
    }
  };
  const filesOf = (dir: string) => walkFiles(dir, (f) => f.endsWith('.cs'), (d) => skipBinObj(d) || projDirs.some((p) => p !== dir && d === p));

  for (const proj of projects) {
    const dir = path.dirname(proj);
    if (taken.has(dir)) continue;
    const xml = read(proj);
    const isWeb = /Sdk="Microsoft\.NET\.Sdk\.Web"|Microsoft\.AspNetCore\.App|Microsoft\.AspNetCore\.(Mvc|OpenApi|Authentication)/.test(xml);
    const isWorker = !isWeb && /Sdk="Microsoft\.NET\.Sdk\.Worker"|Microsoft\.Extensions\.Hosting|Confluent\.Kafka|Azure\.Messaging\.ServiceBus|MassTransit|RabbitMQ\.Client|Hangfire|Quartz|AWSSDK\.(SQS|SimpleNotificationService)|StackExchange\.Redis/.test(xml);
    const decl = ctx.declared.find((d) => d.dir === dir);
    if (!(isWeb || isWorker || decl) || /\b(xunit|nunit|MSTest|Microsoft\.NET\.Test\.Sdk)\b/i.test(xml)) continue;
    const svc = path.basename(proj, '.csproj');
    // referenced class libraries, transitively
    const libs: string[] = [];
    const refQ = [proj];
    while (refQ.length) {
      const p = refQ.shift()!;
      for (const m of read(p).matchAll(/<ProjectReference\s+Include="([^"]+)"/g)) {
        const rp = path.resolve(path.dirname(p), m[1].replace(/\\/g, '/'));
        if (exists(rp) && !libs.includes(path.dirname(rp)) && path.dirname(rp) !== dir) {
          libs.push(path.dirname(rp));
          refQ.push(rp);
        }
      }
    }
    for (const l of libs) if (!projDirs.some((p) => p === l && /Sdk\.Web/.test(read(projects[projDirs.indexOf(p)])))) out.library_dirs.push({ name: svc, dir: l });
    const files = [dir, ...libs].flatMap(filesOf).map(parse).filter((x): x is CsFile => !!x);
    out.stats.csharp_files += files.length;
    const service: any = {
      name: svc, repo: ctx.repo, repo_path: ctx.rel(dir) || '.', language: 'C#', framework: isWeb ? 'ASP.NET Core' : '.NET worker',
      detected_by: `${path.basename(proj)} ${isWeb ? (/Sdk="Microsoft\.NET\.Sdk\.Web"/.test(xml) ? 'uses Microsoft.NET.Sdk.Web' : 'references ASP.NET Core') : isWorker ? 'references a hosting or messaging package' : 'is declared in .strataview.yml'}`, aliases: [svc, path.basename(dir)].filter((v, i, a) => a.indexOf(v) === i),
      runtime: { platform: exists(path.join(dir, 'Dockerfile')) ? 'Docker' : null, port: null }, secret_management: [], citations: [ctx.citeLine(proj, 1)],
    };
    if (/gateway|bff|web|ui|frontend/i.test(svc)) service.consumer_type = /bff/i.test(svc) ? 'BFF' : 'Gateway';
    out.services.push(service);
    out.stats.csharp_services++;
    const stores = new Stores(svc);
    let rpcs: GrpcClients | null = null;
    // appsettings.json is the default; ASP.NET lets the environment set Grpc__Quotes over Grpc:Quotes.
    const grpcOut = () => (rpcs ??= grpcClients({ ctx, lang: 'csharp', files, str: (n) => csStr(n).replace(/\$\{cfg:([^}]+)\}/g, (_all, k: string) => `\${env:${k.replace(/:/g, '__')}${config.has(k) ? `:${config.get(k)!.value}` : ''}}`) }));

    // ---- index classes
    const classes = new Map<string, CsClass[]>();
    for (const cf of files)
      for (const c of descend(cf.root, ['class_declaration', 'record_declaration', 'interface_declaration', 'struct_declaration', 'record_struct_declaration'])) {
        const name = c.childForFieldName('name')?.text;
        if (!name) continue;
        const cls: CsClass = { name, node: c, file: cf, kind: c.type, bases: (c.childForFieldName('bases')?.namedChildren ?? []).map((b) => b.text), attrs: attrsOf(c), fields: new Map(), methods: new Map(), props: [] };
        const body = c.childForFieldName('body');
        // primary constructor: class X(IFoo foo, Bar bar) (records parse it; classes leave an ERROR node on older grammars)
        const pctor = c.childForFieldName('parameters') ?? c.namedChildren.find((x) => x.type === 'parameter_list') ?? null;
        if (pctor)
          for (const p of pctor.namedChildren.filter((x) => x.type === 'parameter')) {
            const pn = p.childForFieldName('name')?.text;
            const pt = p.childForFieldName('type')?.text;
            if (pn && pt) {
              cls.fields.set(pn, pt);
              if (c.type.startsWith('record')) cls.props.push({ name: pn, attrs: attrsOf(p).map(attrName), node: p });
            }
          }
        const err = c.namedChildren.find((x) => x.type === 'ERROR');
        if (err && /^\(/.test(err.text)) for (const m of err.text.slice(1, -1).matchAll(/(?:\[[^\]]*\]\s*)?([\w.<>,?\[\] ]+?)\s+(\w+)\s*(?:,|$)/g)) cls.fields.set(m[2], m[1].trim());
        for (const m of body?.namedChildren ?? []) {
          if (m.type === 'field_declaration') {
            const vd = m.namedChildren.find((x) => x.type === 'variable_declaration');
            const t = vd?.childForFieldName('type')?.text ?? '';
            for (const d of vd?.namedChildren.filter((x) => x.type === 'variable_declarator') ?? []) cls.fields.set(d.namedChildren[0].text, t);
          }
          if (m.type === 'property_declaration') {
            const pn = m.childForFieldName('name')!.text;
            cls.fields.set(pn, m.childForFieldName('type')?.text ?? '');
            if (/\bpublic\b/.test(m.namedChildren.filter((x) => x.type === 'modifier').map((x) => x.text).join(' ')) || c.type === 'interface_declaration') cls.props.push({ name: pn, attrs: attrsOf(m).map(attrName), node: m });
          }
          if (m.type === 'method_declaration' || m.type === 'constructor_declaration') {
            const mn = m.type === 'constructor_declaration' ? '.ctor' : m.childForFieldName('name')!.text;
            (cls.methods.get(mn) ?? cls.methods.set(mn, []).get(mn)!).push(m);
            if (m.type === 'constructor_declaration') for (const p of m.childForFieldName('parameters')?.namedChildren.filter((x) => x.type === 'parameter') ?? []) cls.fields.set(p.childForFieldName('name')!.text, p.childForFieldName('type')?.text ?? '');
          }
        }
        // fields assigned from constructor parameters: _svc = svc;
        for (const ctor of cls.methods.get('.ctor') ?? [])
          for (const asg of descend(ctor, 'assignment_expression')) {
            const l = asg.childForFieldName('left')!.text.replace(/^this\./, '');
            const r = asg.childForFieldName('right')!.text.replace(/\s*\?\?.*$/s, '');
            if (cls.fields.has(r) && (!cls.fields.get(l) || /^(var)?$/.test(cls.fields.get(l)!))) cls.fields.set(l, cls.fields.get(r)!);
          }
        (classes.get(name) ?? classes.set(name, []).get(name)!).push(cls);
      }
    const clsByName = (t: string | null | undefined) => (t ? classes.get(baseType(t))?.[0] ?? null : null);
    const isInterface = (t: string) => classes.get(baseType(t))?.some((c) => c.kind === 'interface_declaration') ?? /^I[A-Z]/.test(baseType(t));
    const implsOf = (iface: string) => [...classes.values()].flat().filter((c) => c.kind !== 'interface_declaration' && c.bases.some((b) => baseType(b) === baseType(iface)));
    const classOf = (n: Node): CsClass | null => {
      for (let p: Node | null = n.parent; p; p = p.parent) if (/^(class|record|struct)_declaration$|^record_struct_declaration$/.test(p.type)) return (classes.get(p.childForFieldName('name')!.text) ?? []).find((c) => c.node.startIndex === p!.startIndex) ?? null;
      return null;
    };
    const fnOf = (n: Node) => {
      for (let p: Node | null = n.parent; p; p = p.parent) {
        if (p.type === 'global_statement') return p.parent; // top-level statements share one scope
        if (/^(method_declaration|constructor_declaration|local_function_statement|lambda_expression|anonymous_method_expression|compilation_unit)$/.test(p.type)) return p;
      }
      return null;
    };

    // ---- config: appsettings*.json
    const config = new Map<string, { value: string; file: string; line: number }>();
    for (const f of walkFiles(dir, (x) => /^appsettings(\.[\w-]+)?\.json$/i.test(path.basename(x)), skipBinObj).sort((a, b) => a.length - b.length)) {
      const text = read(f);
      try {
        const json = JSON.parse(text.replace(/^\s*\/\/.*$/gm, '').replace(/,(\s*[}\]])/g, '$1'));
        const flat = (o: any, pre: string) => {
          for (const [k, v] of Object.entries(o ?? {})) {
            const key = pre ? `${pre}:${k}` : k;
            if (v && typeof v === 'object' && !Array.isArray(v)) flat(v, key);
            else if (typeof v === 'string' && !config.has(key)) config.set(key, { value: v, file: f, line: Math.max(1, text.slice(0, text.indexOf(`"${k}"`)).split('\n').length) });
          }
        };
        flat(json, '');
      } catch {
        /* comments or trailing commas we could not strip */
      }
    }

    // ---- evaluation
    function localDecl(fn: Node | null, name: string, before: Node): { type: string | null; value: Node | null } | null {
      if (!fn) return null;
      let best: { type: string | null; value: Node | null } | null = null;
      for (const vd of descend(fn, 'variable_declaration')) {
        if (vd.startIndex >= before.startIndex) continue;
        for (const d of vd.namedChildren.filter((x) => x.type === 'variable_declarator'))
          if (d.namedChildren[0]?.text === name) {
            const t = vd.childForFieldName('type')?.text ?? null;
            best = { type: t === 'var' ? null : t, value: d.namedChildren.find((x) => x.type === 'equals_value_clause')?.namedChildren[0] ?? null };
          }
      }
      for (const p of fn.childForFieldName('parameters')?.namedChildren ?? []) if (p.type === 'parameter' && p.childForFieldName('name')?.text === name) return { type: p.childForFieldName('type')?.text ?? null, value: null };
      return best;
    }
    function csStr(n: Node | null | undefined, depth = 0): string {
      if (!n || depth > 8) return '{?}';
      const lit = csLit(n);
      if (lit != null) return lit;
      switch (n.type) {
        case 'interpolated_string_expression':
          return n.namedChildren.map((c) => (c.type === 'interpolation' ? csStr(c.namedChildren[0], depth + 1) : c.type === 'interpolated_string_text' ? c.text : '')).join('');
        case 'binary_expression':
          return n.childForFieldName('operator')?.text === '+' || /\+/.test(n.text.slice(n.childForFieldName('left')!.endIndex - n.startIndex, n.childForFieldName('right')!.startIndex - n.startIndex)) ? csStr(n.childForFieldName('left'), depth + 1) + csStr(n.childForFieldName('right'), depth + 1) : `{${n.text.slice(0, 20)}}`;
        case 'parenthesized_expression':
          return csStr(n.namedChildren[0], depth + 1);
        case 'element_access_expression': {
          const key = csLit(n.namedChildren.at(-1)?.namedChildren[0]?.namedChildren.at(-1));
          if (key && /config|configuration|_cfg|settings/i.test(n.namedChildren[0].text)) return `\${cfg:${key}}`;
          return `{${n.namedChildren[0].text.replace(/\W/g, '')}}`;
        }
        case 'invocation_expression': {
          const f = n.childForFieldName('function')!;
          const name = memberName(f);
          const a = argsOf(n);
          if (/Environment\.GetEnvironmentVariable$/.test(f.text) && csLit(a[0])) return `\${env:${csLit(a[0])}}`;
          if (name === 'GetConnectionString' && csLit(a[0])) return `\${cfg:ConnectionStrings:${csLit(a[0])}}`;
          if ((name === 'GetValue' || name === 'GetSection') && csLit(a[0]) && /config|configuration|_cfg/i.test(f.text)) return `\${cfg:${csLit(a[0])}}`;
          if (name === 'Format' && /string\.Format$/i.test(f.text) && a.length) return csStr(a[0], depth + 1).replace(/\{(\d+)(:[^}]*)?\}/g, (_, i) => csStr(a[Number(i) + 1], depth + 1));
          if (name === 'Combine' || name === 'Join') return a.map((x) => csStr(x, depth + 1)).join('/');
          if (/^(ToString|Trim|TrimEnd|ToLower|ToLowerInvariant)$/.test(name) && f.type === 'member_access_expression') return csStr(f.childForFieldName('expression'), depth + 1);
          return `{${name}}`;
        }
        case 'identifier': {
          const d = localDecl(fnOf(n), n.text, n);
          if (d?.value) return csStr(d.value, depth + 1);
          const cls = classOf(n);
          const fld = cls ? findFieldInit(cls, n.text) : null;
          return fld ? csStr(fld, depth + 1) : `{${n.text}}`;
        }
        case 'member_access_expression': {
          const e = n.childForFieldName('expression')!;
          const nm = n.childForFieldName('name')!.text;
          if (e.type === 'this_expression') {
            const cls = classOf(n);
            const init = cls ? findFieldInit(cls, nm) : null;
            return init ? csStr(init, depth + 1) : `{${nm}}`;
          }
          const c = clsByName(e.text);
          const init = c ? findFieldInit(c, nm) : null;
          if (init) return csStr(init, depth + 1);
          return `{${nm}}`;
        }
      }
      return `{${n.text.replace(/\W/g, '').slice(0, 20) || '?'}}`;
    }
    /** A field / const / property initializer, or the value a constructor assigns to it. */
    function findFieldInit(cls: CsClass, name: string): Node | null {
      for (const m of cls.node.childForFieldName('body')?.namedChildren ?? []) {
        if (m.type === 'field_declaration')
          for (const d of descend(m, 'variable_declarator')) if (d.namedChildren[0]?.text === name) return d.namedChildren.find((x) => x.type === 'equals_value_clause')?.namedChildren[0] ?? null;
        if (m.type === 'property_declaration' && m.childForFieldName('name')?.text === name) return m.namedChildren.find((x) => x.type === 'equals_value_clause' || x.type === 'arrow_expression_clause')?.namedChildren[0] ?? null;
      }
      for (const ctor of cls.methods.get('.ctor') ?? [])
        for (const asg of descend(ctor, 'assignment_expression')) if (asg.childForFieldName('left')!.text.replace(/^this\./, '') === name) return asg.childForFieldName('right');
      return null;
    }
    /** The type of an expression: parameter, local, field, property, `new T()`, a resolved call's return type. */
    function typeOf(e: Node, depth = 0): string | null {
      if (depth > 5) return null;
      if (e.type === 'identifier') {
        const d = localDecl(fnOf(e), e.text, e);
        if (d?.type) return d.type;
        if (d?.value) return typeOfValue(d.value, depth + 1);
        let cls = classOf(e);
        while (cls) {
          if (cls.fields.has(e.text)) return cls.fields.get(e.text)!;
          cls = clsByName(cls.bases.find((b) => !isInterface(b)) ?? null);
        }
        return null;
      }
      if (e.type === 'member_access_expression') {
        const ex = e.childForFieldName('expression')!;
        const nm = e.childForFieldName('name')!.text;
        if (ex.type === 'this_expression' || ex.type === 'base_expression') return typeOf({ type: 'identifier', text: nm, parent: e.parent, startIndex: e.startIndex } as any, depth + 1);
        const t = typeOf(ex, depth + 1) ?? (clsByName(ex.text) ? ex.text : null);
        const c = clsByName(t);
        return c?.fields.get(nm) ?? null;
      }
      return typeOfValue(e, depth + 1);
    }
    function typeOfValue(v: Node, depth: number): string | null {
      if (v.type === 'object_creation_expression') return v.childForFieldName('type')?.text ?? null;
      if (v.type === 'await_expression') return typeOfValue(v.namedChildren[0], depth);
      if (v.type === 'invocation_expression') {
        const m = resolveCallee(v, depth + 1);
        const rt = m?.node.childForFieldName('type')?.text ?? null;
        return rt ? rt.replace(/^(Task|ValueTask)<(.*)>$/, '$2') : null;
      }
      if (v.type === 'identifier' || v.type === 'member_access_expression') return typeOf(v, depth + 1);
      return null;
    }
    /** The method an invocation goes to (by receiver type; interfaces resolve to their one implementation). */
    function resolveCallee(inv: Node, depth = 0): { node: Node; cls: CsClass } | null {
      const f = inv.childForFieldName('function')!;
      const name = memberName(f);
      const pick = (c: CsClass | null) => (c?.methods.get(name)?.length ? { node: c.methods.get(name)!.find((m) => (m.childForFieldName('parameters')?.namedChildren.filter((x) => x.type === 'parameter').length ?? 0) >= argsOf(inv).length) ?? c.methods.get(name)![0], cls: c } : null);
      if (f.type === 'identifier' || f.type === 'generic_name') {
        let cls = classOf(inv);
        while (cls) {
          const r = pick(cls);
          if (r) return r;
          cls = clsByName(cls.bases[0] ?? null);
        }
        return null;
      }
      if (f.type !== 'member_access_expression') return null;
      const ex = f.childForFieldName('expression')!;
      let t = ex.type === 'this_expression' ? classOf(inv)?.name ?? null : typeOf(ex, depth);
      if (!t && clsByName(ex.text)) t = ex.text; // static call
      if (!t) return null;
      const target = classes.get(baseType(t)) ?? [];
      for (const c of target) {
        if (c.kind === 'interface_declaration') {
          const impls = implsOf(c.name);
          const one = impls.length === 1 ? impls[0] : impls.find((x) => x.name === c.name.replace(/^I(?=[A-Z])/, '')) ?? null;
          const r = pick(one);
          if (r) return r;
        } else {
          const r = pick(c);
          if (r) return r;
        }
      }
      return null;
    }

    // ---- who may open a socket: [Authorize] is enforced by the framework; everything else is judged by what the code does
    type CsFn = { node: Node; cls: CsClass | null };
    const WS_LOOP = /^(while_statement|for_statement|foreach_statement|do_statement)$/;
    const strip = (n: Node): Node => {
      if ((n.type === 'parenthesized_expression' || n.type === 'await_expression') && n.namedChildren[0]) return strip(n.namedChildren[0]);
      // User.Identity?.IsAuthenticated ?? false
      return n.type === 'binary_expression' && opOf(n) === '??' && n.childForFieldName('right')!.text === 'false' ? strip(n.childForFieldName('left')!) : n;
    };
    const opOf = (n: Node) => (n.type === 'binary_expression' ? n.childForFieldName('operator')?.text ?? n.children.find((c) => !c.isNamed)?.text ?? '' : '');
    const csParams = (fn: Node) => fn.childForFieldName('parameters')?.namedChildren.filter((x) => x.type === 'parameter') ?? [];
    /** A function declared among top-level statements or inside a method. */
    const localFn = (name: string, at: Node): Node | null => { let r = at; while (r.parent) r = r.parent; return descend(r, 'local_function_statement').find((x) => x.childForFieldName('name')?.text === name) ?? null; };
    const calleeOf = (c: Node): CsFn | null => { const f = c.childForFieldName('function')!, l = f.type === 'identifier' ? localFn(f.text, c) : null; return l ? { node: l, cls: classOf(c) } : resolveCallee(c); };
    const flow: FlowLang<CsFn> = {
      body: (h) => h.node.childForFieldName('body') ?? h.node.namedChildren.find((c) => c.type === 'arrow_expression_clause') ?? null,
      nested: /^(lambda_expression|anonymous_method_expression|local_function_statement)$/,
      loop: WS_LOOP,
      call: 'invocation_expression',
      throws: true,
      hard: () => /\bthrow\b|\.Abort\(\)|\.Close(?:Output)?Async\(/,
      assigns: (n) => {
        if (n.type === 'variable_declarator') { const v = n.namedChildren.find((x) => x.type === 'equals_value_clause')?.namedChildren[0]; return v && n.namedChildren[0] ? { names: n.namedChildren[0].type === 'tuple_pattern' ? n.namedChildren[0].namedChildren.map((x) => x.text) : [n.namedChildren[0].text], value: v } : null; }
        if (n.type === 'assignment_expression') { const l = n.childForFieldName('left'), r = n.childForFieldName('right'); return l && r ? { names: [l.text], value: r } : null; }
        // headers.TryGetValue("Authorization", out var value)
        if (n.type === 'invocation_expression') { const outs = (n.childForFieldName('arguments')?.namedChildren ?? []).filter((a) => /^out\b/.test(a.text)).map((a) => /(\w+)$/.exec(a.text)?.[1] ?? ''); return outs.length ? { names: outs, value: n } : null; }
        return null;
      },
      // Both hand back a result object for a bad token too.
      only: (name, value) => (/\bValidateTokenAsync\(/.test(value.text) ? new RegExp(`^${name}[?!]?\\.(IsValid|Exception)$`) : /\bAuthenticateAsync\(/.test(value.text) ? new RegExp(`^${name}[?!]?\\.(Succeeded|None|Principal|Failure)$`) : null),
      literal: (n) => (/^(identifier|member_access_expression)$/.test(n.type) ? constPath(n) : null),
      args: argsOf,
      callee: calleeOf,
      bind: (c, to) => { const ps = csParams(to.node).map((p) => p.childForFieldName('name')?.text ?? ''); return argsOf(c).map((a, i): [string, Node] => [ps[i] ?? '', a]).filter(([p]) => p); },
      split: (cond) => {
        const c = strip(cond), op = opOf(c);
        if (op !== '&&' && op !== '||') return { op: null, parts: [c] };
        const flat = (n: Node): Node[] => { const x = strip(n); return opOf(x) === op ? [...flat(x.childForFieldName('left')!), ...flat(x.childForFieldName('right')!)] : [x]; };
        return { op: op === '&&' ? 'and' : 'or', parts: flat(c) };
      },
      negative: function neg(n0: Node): boolean {
        const n = strip(n0), op = opOf(n), t = n.text;
        if (n.type === 'prefix_unary_expression' && t.startsWith('!')) return !neg(n.namedChildren[0]);
        if (op === '&&' || op === '||') return neg(n.childForFieldName('left')!) && neg(n.childForFieldName('right')!);
        if (op === '==') return /^(null|false|0|401|403|StatusCodes\.\w*40[13]\w*)$/.test(n.childForFieldName('right')!.text);
        if (op === '!=') return !/^(null|false)$/.test(n.childForFieldName('right')!.text);
        return n.type === 'is_pattern_expression' && (/\bis\s+(null|false)$/.test(t) || /\bis\s+not\s+(true|\{)/.test(t));
      },
      reads: (n) => {
        if (/^(_?\w*(config|configuration|settings|options)\b|[\w.]*\.(Configuration|Options|Value)\b|Environment\.GetEnvironmentVariable)/i.test(n.text) && !/string_literal$/.test(n.type)) return false;
        if (!/string_literal$/.test(n.type)) return undefined;
        const l = n.parent?.type === 'argument' ? n.parent.parent : null;
        return CRED.test(n.text) && (l?.type === 'bracketed_argument_list' || /\.(TryGetValue|GetValue|Get|GetValueOrDefault|GetTokenAsync)$/.test(l?.parent?.childForFieldName('function')?.text ?? ''));
      },
      identity: (n) => {
        const t = n.text;
        if (n.type === 'invocation_expression') return /\.AuthenticateAsync\([^()]*\)$/.test(t) ? 'header' : /^[\w.!?]*\bUser[?!]?\.(IsInRole|HasClaim)\(/.test(t) ? 'user' : /\bSession\.Get(String|Int32)?\(\s*"\w*(user|uid|account|auth|login|email)\w*"\s*\)$/i.test(t) ? 'session' : null;
        if (n.type === 'is_pattern_expression') return /\bUser\b[\s\S]*\bIsAuthenticated:\s*true/.test(t) ? 'user' : null;
        return /access_expression$/.test(n.type) && /^[\w.!?]*\bUser[?!]*\.Identity[?!]*\.IsAuthenticated$|^(this\.)?Context\.UserIdentifier$/.test(t) ? 'user' : null;
      },
      equal: (n) => (/^[!=]=$/.test(opOf(n)) ? [n.childForFieldName('left')!, n.childForFieldName('right')!] : null),
      constant: (n) => /literal$/.test(n.type) || /^(null|true|false|string\.Empty|StatusCodes\.\w+)$/.test(n.text),
      catches: (n, body) => {
        for (let p = n.parent, c = n; p && p.id !== body.id; c = p, p = p.parent)
          if (p.type === 'try_statement' && c.id === p.childForFieldName('body')?.id) return p.namedChildren.filter((x) => x.type === 'catch_clause').map((x) => x.childForFieldName('body') ?? x);
        return null;
      },
      shortCircuit: (n) => n.type === 'conditional_expression' || /^(&&|\|\||\?\?)$/.test(opOf(n)),
      through: (style) => (style === 'mw' ? /\b_?(?:next|continuation)(?:\.Invoke)?\(|\bbase\.\w+Handler\(/ : /\.AcceptWebSocketAsync\(/),
    };
    const check = (h: CsFn, style: Style, full?: string) => judge(flow, h, style, { full });
    const acceptsRaw = files.some((f) => /\.AcceptWebSocketAsync\(/.test(f.text));
    /** The handler, or a method it hands the request to, accepts a raw WebSocket. */
    const upgrades = (h: CsFn, depth = 0): boolean => /\.AcceptWebSocketAsync\(/.test(h.node.text) || (depth < 3 && acceptsRaw && descend(h.node, 'invocation_expression').some((c) => { const t = calleeOf(c); return !!t && t.node.id !== h.node.id && upgrades(t, depth + 1); }));
    /** The function a middleware registration runs: app.Use(lambda or method), app.UseMiddleware<T>(). */
    function middlewareOf(inv: Node): CsFn | null {
      const f = inv.childForFieldName('function')!, name = memberName(f);
      if (f.type !== 'member_access_expression') return null;
      if (name === 'UseMiddleware') { const c = clsByName(genericArg(f.childForFieldName('name')!.text)), m = c?.methods.get('InvokeAsync')?.[0] ?? c?.methods.get('Invoke')?.[0]; return m ? { node: m, cls: c } : null; }
      if (name !== 'Use' && name !== 'Run') return null;
      const a = argsOf(inv)[0];
      if (!a) return null;
      if (/lambda|anonymous_method/.test(a.type)) return { node: a, cls: classOf(inv) };
      const m = a.type === 'identifier' ? localFn(a.text, inv) ?? classOf(inv)?.methods.get(a.text)?.[0] : null;
      return m ? { node: m, cls: classOf(inv) } : null;
    }
    const lambdaAround = (n: Node): Node | null => { for (let p = n.parent; p; p = p.parent) if (/lambda|anonymous_method|method_declaration/.test(p.type)) return p; return null; };
    /** Middleware registered before a socket on the same application, in the order it runs. */
    function earlier(cf: CsFile, at: Node, full: string): Proof[] {
      const home = lambdaAround(at);
      /** app.UseWhen(c => c.Request.Path..., b => b.UseMiddleware<X>()): joins the main pipeline again, but runs for some requests only. */
      const when = (l: Node | null): Node | null => { const c = l?.parent?.parent?.parent; return c?.type === 'invocation_expression' && memberName(c.childForFieldName('function')!) === 'UseWhen' && lambdaAround(c)?.id === home?.id ? argsOf(c)[0] : null; };
      return descend(cf.root, 'invocation_expression').filter((c) => c.endIndex < at.startIndex && /^(Use|UseMiddleware)$/.test(memberName(c.childForFieldName('function')!))).filter((c) => { const l = lambdaAround(c); return !l || l.id === home?.id || holdsNode(l, at) || !!when(l); })
        .flatMap((c): Proof[] => {
          const h = middlewareOf(c), only = when(lambdaAround(c)), runs = only ? pathTest((only.childForFieldName('body') ?? only).text, full) : true;
          if (!h || runs === false) return [];
          const v = check(h, 'mw', full);
          return [{ v: v.by && runs == null ? { ...NO_VERDICT, maybe: `it only runs when ${only!.text.replace(/\s+/g, ' ').slice(0, 80)}` } : v, name: h.node.type === 'method_declaration' ? h.cls?.name ?? 'middleware' : 'inline middleware' }];
        });
    }
    const holdsNode = (o: Node, n: Node) => n.startIndex >= o.startIndex && n.endIndex <= o.endIndex;

    // ---- service-wide settings (Program.cs / Startup.cs and friends)
    const startupText = files.filter((f) => /\b(WebApplication\.CreateBuilder|ConfigureServices|AddControllers|AddAuthentication|MapControllers)\b/.test(f.text)).map((f) => f.text).join('\n');
    const scheme = /AddMicrosoftIdentityWebApi|AddJwtBearer[\s\S]{0,600}?\.Authority\s*=|AddOpenIdConnect/.test(startupText) ? 'OAuth2_Bearer_JWT' : /AddJwtBearer/.test(startupText) ? 'JWT_Custom' : /AddCookie|AddIdentity|AddDefaultIdentity/.test(startupText) ? 'Session_Cookie' : /ApiKey/i.test(startupText) && /AddScheme|AuthenticationHandler/.test(startupText) ? 'API_Key' : /AddCertificate/.test(startupText) ? 'mTLS_Client_Cert' : null;
    const controllersGlobal = /MapControllers\(\)\s*\.RequireAuthorization\(/.test(startupText) || /new\s+AuthorizeFilter\(/.test(startupText) ? ['global AuthorizeFilter'] : [];
    const fallback = /FallbackPolicy\s*=/.test(startupText) && !/FallbackPolicy\s*=\s*null/.test(startupText) ? ['FallbackPolicy (authenticated users)'] : [];
    const efEngine = engineOf(/\.(UseSqlServer|UseNpgsql|UseMySql|UseMySQL|UseSqlite|UseOracle|UseCosmos|UseInMemoryDatabase)\b/.exec(startupText)?.[1] ?? '') ?? (/UseInMemoryDatabase/.test(startupText) ? 'In-Memory' : null) ?? engineOf(xml) ?? 'SQL';
    const fluentAuto = /AddFluentValidationAutoValidation|AddFluentValidation\(/.test(startupText);
    const validatorsFor = new Map<string, string>(); // DTO -> FluentValidation
    for (const c of [...classes.values()].flat()) for (const b of c.bases) if (/^AbstractValidator</.test(b) && genericArg(b)) validatorsFor.set(baseType(genericArg(b)!), 'FluentValidation');

    // ---- connections
    const connCfg = (n: Node | null | undefined) => {
      const s = csStr(n);
      const m = /^\$\{cfg:([^}]+)\}$/.exec(s);
      if (m && config.has(m[1])) return { url: config.get(m[1])!.value, cite: ctx.citeLine(config.get(m[1])!.file, config.get(m[1])!.line) };
      return { url: s, cite: null };
    };
    for (const cf of files)
      for (const inv of descend(cf.root, ['invocation_expression', 'object_creation_expression'])) {
        const name = inv.type === 'invocation_expression' ? memberName(inv.childForFieldName('function')!) : baseType(inv.childForFieldName('type')?.text ?? '');
        const a = inv.type === 'invocation_expression' ? argsOf(inv) : inv.childForFieldName('arguments')?.namedChildren.map((x) => x.namedChildren.at(-1)!) ?? [];
        const cite = ctx.cite(cf.file, inv);
        const eng = /^Use(SqlServer|Npgsql|MySql|MySQL|Sqlite|Oracle)$/.test(name) ? engineOf(name) : name === 'MongoClient' ? 'MongoDB' : /^ConnectionMultiplexer$/.test(inv.childForFieldName('function')?.text.split('.')[0] ?? '') && /^Connect(Async)?$/.test(name) ? 'Redis' : /^(NpgsqlConnection|NpgsqlDataSource)$/.test(name) ? 'PostgreSQL' : /^SqlConnection$/.test(name) ? 'SQL Server' : /^MySqlConnection$/.test(name) ? 'MySQL' : null;
        if (!eng || !a[0]) continue;
        const c = connCfg(a[0]);
        stores.connect(eng, c.cite ?? cite, { url: c.url });
      }
    // appsettings connection strings nobody referenced in code
    for (const [k, v] of config)
      if (/^ConnectionStrings:/.test(k)) {
        const eng = engineOf(`${k} ${v.value}`) ?? (/(Server|Data Source)=/i.test(v.value) ? (/Port=5432|Host=/i.test(v.value) ? 'PostgreSQL' : efEngine) : null);
        if (eng && !stores.map.has(`${svc}|${eng}|default`)) stores.connect(eng, ctx.citeLine(v.file, v.line), { url: v.value });
      }
    // AddStackExchangeRedisCache(o => o.Configuration = ...)
    for (const m of startupText.matchAll(/AddStackExchangeRedisCache/g)) if (m && !stores.map.has(`${svc}|Redis|default`)) stores.get('Redis');

    const dbSets = new Map<string, { entity: string; ctx: string }>(); // DbSet property -> entity
    for (const c of [...classes.values()].flat()) for (const [fname, ft] of c.fields) if (/^(DbSet|IDbSet|IQueryable)</.test(ft) && c.bases.some((b) => /DbContext|IdentityDbContext/.test(b)) || /^DbSet</.test(ft)) dbSets.set(fname, { entity: baseType(genericArg(ft) ?? fname), ctx: c.name });
    const tableOf = (entity: string, prop: string) => {
      const ec = clsByName(entity);
      const t = ec?.attrs.find((a) => attrName(a) === 'Table');
      if (t && csLit(attrPos(t, 0))) return csLit(attrPos(t, 0))!;
      const m = new RegExp(`Entity<${entity}>\\(\\)[\\s\\S]{0,200}?\\.ToTable\\(\\s*"([^"]+)"`).exec(files.map((f) => f.text).join('\n'));
      return m?.[1] ?? prop;
    };
    const entityFields = (entity: string) => (clsByName(entity)?.props ?? []).map((p) => ({ name: p.name }));
    const forwards = (t: string) => /Headers\.Authorization\s*=|DefaultRequestHeaders\.Authorization|Headers\.Add\(\s*"Authorization"/.test(t) && /(Request\.Headers|HttpContext|GetTokenAsync|_httpContextAccessor)/.test(t);
    // ---- endpoints
    let expected = 0;
    const seen = new Set<string>();
    const bodyTypes = new Set<string>();
    /** File of the lambda being walked: a minimal API handler belongs to no class. */
    let lambdaFile = '';
    let protos: ReturnType<typeof protoFiles> | null = null;
    /** raw: an accepted WebSocket rather than a hub. proofs: middleware that ran before it. authn: what the connection proved, for a message. */
    interface SocketOpts { event: string | null; raw?: boolean; any?: boolean; proofs?: Proof[]; authn?: any }
    function addEndpoint(o: { method: string; path: string; handler: Node | null; handlerCls: CsClass | null; cite: any; symbol: string; guards: string[]; global: string[]; anonymous: boolean; roles: string[]; params: Node[]; apiController: boolean; socket?: SocketOpts; grpc?: { fields: string[]; proofs: Proof[]; mapped: any } }) {
      expected++;
      const full = normPath(routePath(o.path.replace(/^~/, '')));
      const at = o.socket?.event ? `${full} ${o.socket.event}` : full;
      const key = `${svc}|${o.method}|${at}`;
      if (seen.has(key)) return;
      seen.add(key);
      const fields = new Map<string, any>();
      const signals = newSignals();
      const steps: Step[] = [];
      const routeParams = new Set([...full.matchAll(/\{(\w+)\}/g)].map((m) => m[1].toLowerCase()));
      for (const p of o.params) {
        const pn = p.childForFieldName('name')?.text ?? '';
        const pt = p.childForFieldName('type')?.text ?? '';
        const from = attrsOf(p).map(attrName).find((x) => /^From(Body|Query|Route|Form|Header|Services|Keyed\w*)$/.test(x)) ?? null;
        if (from === 'FromServices' || /^FromKeyed/.test(from ?? '') || (!from && SERVICE_TYPE.test(baseType(pt)))) continue;
        const simple = SIMPLE_TYPE.test(pt) || /^(IEnumerable|List|IList|ICollection|\w+\[\])/.test(pt) && SIMPLE_TYPE.test(genericArg(pt) ?? pt.replace(/\[\]$/, ''));
        const loc = from === 'FromBody' ? 'body' : from === 'FromForm' ? 'body' : from === 'FromQuery' ? 'query' : from === 'FromRoute' ? 'path' : from === 'FromHeader' ? 'header' : routeParams.has(pn.toLowerCase()) ? 'path' : simple ? 'query' : o.method === 'GET' || o.method === 'DELETE' ? 'query' : 'body';
        if (simple || loc === 'path' || loc === 'header') fields.set(`${loc}.${pn}`, { name: pn, location: loc, ...(loc === 'path' ? { required: true } : {}) });
        else {
          const dto = clsByName(pt);
          if (loc === 'body') bodyTypes.add(baseType(pt));
          for (const pr of dto?.props ?? []) {
            fields.set(`${loc}.${pr.name}`, { name: pr.name, location: loc });
            if (pr.attrs.some((x) => DATA_ANNOTATIONS.test(x)) && (o.apiController || /AddValidation\(\)/.test(startupText))) signals.validators.add('DataAnnotations');
          }
          if (validatorsFor.has(baseType(pt)) && (fluentAuto || (o.handler && /\.Validate(Async|AndThrowAsync)?\(/.test(o.handler.text)))) signals.validators.add('FluentValidation');
        }
      }
      lambdaFile = path.join(ctx.root, o.cite.file_path);
      if (o.handler) walk(o.handler, o.handlerCls, key, steps, fields, signals, new Set(), 0);
      for (const f of o.grpc?.fields ?? []) fields.set(`body.${f}`, { name: f, location: 'body' });
      for (const p of routeParams) if (![...fields.values()].some((f: any) => f.location === 'path' && f.name.toLowerCase() === p)) {
        const orig = [...full.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).find((x) => x.toLowerCase() === p)!;
        fields.set(`path.${orig}`, { name: orig, location: 'path', required: true });
      }
      const ep: any = {
        key, service: svc, protocol: o.socket ? 'WebSocket' : o.grpc ? 'gRPC' : 'REST', method: o.method, path: at, ...(o.socket && !o.socket.event && !o.socket.raw ? { handshake: true } : {}), ...(o.socket?.any ? { any_path: true } : {}),
        handler: { file: ctx.rel(o.handlerCls?.file.file ?? lambdaFile), symbol: o.symbol, ...(o.handler ? { line_start: o.handler.startPosition.row + 1, line_end: o.handler.endPosition.row + 1 } : {}) },
        citations: o.grpc ? [o.cite, o.grpc.mapped] : [o.cite], request_schema: [...fields.values()],
      };
      Object.assign(ep, authOf(o.cite, { route: o.guards, global: o.global, anonymous: o.anonymous, scheme, signals: o.socket || o.grpc ? newSignals() : signals, roles: o.roles.length ? o.roles : undefined }));
      if ((o.socket || o.grpc) && ep.authn.mechanism === 'None') {
        // Nothing the framework enforces: what the code itself does, and for a message what the connection proved.
        const own = o.handler ? [{ v: check({ node: o.handler, cls: o.handlerCls }, o.socket && !o.socket.event && !o.socket.raw ? 'connect' : 'fn', full), ...(o.socket?.event ? { note: 'Checked inside the hub method; the connection itself is open' } : o.grpc ? { note: 'Checked inside the method' } : {}) }] : [];
        const by = socketAuth(o.cite, [...(o.socket?.proofs ?? []), ...(o.grpc?.proofs ?? []), ...own], o.grpc ? 'No [Authorize] on the service or its method and no interceptor that checks the caller' : o.socket!.raw ? 'No check found before the socket is accepted' : 'No [Authorize] on the hub or its method and no RequireAuthorization() where it is mapped', scheme ?? 'Custom_Middleware');
        if (by.authn.mechanism !== 'None' || !o.anonymous) Object.assign(ep, by);
        if (o.socket?.event && o.socket.authn && o.socket.authn.mechanism !== 'None' && /^(None|Unknown)$/.test(ep.authn.mechanism)) Object.assign(ep, { authn: o.socket.authn, authz: { model: 'Unknown', source: 'parser' } });
      }
      // Hub method arguments come from one message; model validation does not run for hubs unless the code calls it.
      if (o.socket && !o.socket.raw) for (const f of ep.request_schema) if (f.location !== 'path') f.location = 'message';
      ep.input_validation = validationOf(o.cite, signals.validators, ep.request_schema, !!o.socket);
      ep.execution_steps = emitSteps(svc, key, steps, stores, out.outbound_calls);
      out.endpoints.push(ep);
    }
    const authFrom = (attrs: Node[]) => {
      const guards: string[] = [];
      const roles: string[] = [];
      let anonymous = false;
      for (const a of attrs) {
        const n = attrName(a);
        if (n === 'AllowAnonymous') anonymous = true;
        if (n === 'Authorize') {
          guards.push(a.text.replace(/^\[|\]$/g, ''));
          const r = csLit(attrNamed(a, 'Roles'));
          const p = csLit(attrNamed(a, 'Policy')) ?? csLit(attrPos(a, 0));
          if (r) roles.push(...r.split(',').map((x) => `role:${x.trim()}`));
          if (p) roles.push(`policy:${p}`);
        }
        if (/^(RequiredScope|RequiredScopeOrAppPermission)$/.test(n)) roles.push(`scope:${csLit(attrPos(a, 0)) ?? '?'}`);
      }
      return { guards, roles, anonymous };
    };

    /** A route path: a literal, or a constant such as Routes.Ops. Null when it is only known at run time. */
    function constPath(n: Node | null | undefined): string | null {
      const v = n ? csLit(n) ?? (/^(member_access_expression|identifier|binary_expression|interpolated_string_expression)$/.test(n.type) ? csStr(n) : null) : null;
      return v == null || (n!.type !== 'string_literal' && csLit(n) == null && /\$\{|(^|[^/])\{/.test(v)) ? null : v;
    }
    /** Hub class -> the path it is mapped to, for pushes made outside the hub. */
    const hubPaths = new Map<string, string>();
    for (const cf of files) for (const inv of descend(cf.root, 'invocation_expression')) {
      const f = inv.childForFieldName('function')!;
      const hub = memberName(f) === 'MapHub' && f.type === 'member_access_expression' ? genericArg(f.childForFieldName('name')!.text) : null;
      const at = hub ? constPath(argsOf(inv)[0]) : null;
      if (hub && at != null) hubPaths.set(baseType(hub), normPath(at));
    }

    // controllers
    for (const cls of [...classes.values()].flat()) {
      if (cls.kind !== 'class_declaration') continue;
      const isApi = cls.attrs.some((a) => attrName(a) === 'ApiController');
      const isCtl = isApi || /Controller$/.test(cls.name) && cls.bases.some((b) => /^(Controller|ControllerBase|ApiController|\w+Controller)$/.test(baseType(b)));
      if (!isCtl || /\babstract\b/.test(cls.node.namedChildren.filter((x) => x.type === 'modifier').map((x) => x.text).join(' '))) continue;
      // [Route] and [Authorize] are inherited from base controllers
      const chain: CsClass[] = [cls];
      for (let b = clsByName(cls.bases[0] ?? null); b && chain.length < 5; b = clsByName(b.bases[0] ?? null)) chain.push(b);
      const classAttrs = chain.flatMap((c) => c.attrs);
      const apiController = isApi || chain.some((c) => c.attrs.some((a) => attrName(a) === 'ApiController'));
      const ctlName = cls.name.replace(/Controller$/, '');
      const classRoutes = classAttrs.filter((a) => attrName(a) === 'Route').map((a) => csLit(attrPos(a, 0)) ?? '');
      const area = csLit(attrPos(classAttrs.find((a) => attrName(a) === 'Area') ?? cls.node, 0) ?? null) ?? '';
      const cAuth = authFrom(classAttrs);
      for (const [mn, ms] of cls.methods)
        for (const m of ms) {
          if (mn === '.ctor') continue;
          const mattrs = attrsOf(m);
          const verbs = mattrs.filter((a) => VERB_ATTR[attrName(a)] || attrName(a) === 'AcceptVerbs');
          const mroutes = mattrs.filter((a) => attrName(a) === 'Route').map((a) => csLit(attrPos(a, 0)) ?? '');
          if (!verbs.length && !mroutes.length) continue;
          if (mattrs.some((a) => attrName(a) === 'NonAction')) continue;
          const mAuth = authFrom(mattrs);
          const pairs: { method: string; tpl: string | null }[] = [];
          for (const v of verbs) {
            const an = attrName(v);
            if (an === 'AcceptVerbs') for (const x of attrArgs(v).map((y) => csLit(y.namedChildren.at(-1))).filter(Boolean)) pairs.push({ method: x!.toUpperCase(), tpl: csLit(attrNamed(v, 'Route')) });
            else pairs.push({ method: VERB_ATTR[an], tpl: csLit(attrPos(v, 0)) ?? csLit(attrNamed(v, 'template')) });
          }
          if (!pairs.length) pairs.push({ method: 'ANY', tpl: null });
          const cite = ctx.cite(cls.file.file, m);
          for (const { method, tpl } of pairs)
            for (const mt of tpl != null ? [tpl] : mroutes.length ? mroutes : [null])
              for (const ct of classRoutes.length ? classRoutes : ['']) {
                const tok = (s: string) => s.replace(/\[controller\]/gi, ctlName).replace(/\[action\]/gi, mn.replace(/Async$/, '')).replace(/\[area\]/gi, area);
                const p = mt != null && /^~?\//.test(mt) ? tok(mt) : joinPath(`/${tok(ct)}`, tok(mt ?? ''));
                // [AllowAnonymous] anywhere on an endpoint switches authorization off, whatever [Authorize] stands next to it.
                const raw = /^(GET|ANY)$/.test(method) && upgrades({ node: m, cls });
                addEndpoint({ ...(raw ? { socket: { event: null, raw } } : {}), method: raw ? 'WS' : method, path: p, handler: m, handlerCls: cls, cite, symbol: `${cls.name}.${mn}`, guards: [...cAuth.guards, ...mAuth.guards], global: [...controllersGlobal, ...fallback], anonymous: mAuth.anonymous || cAuth.anonymous, roles: [...cAuth.roles, ...mAuth.roles], params: m.childForFieldName('parameters')?.namedChildren.filter((x) => x.type === 'parameter') ?? [], apiController });
              }
        }
    }

    // minimal APIs
    interface GroupEnv { prefix: string; guards: string[]; roles: string[]; anonymous: boolean }
    const builderish = /^(app|application|builder|endpoints|routes|group|api|v\d|web|webapp|e|r|g)$|(Group|Endpoints|Routes|App|Api|Builder)$/i;
    /** What a route-builder expression denotes: app, a MapGroup chain, a variable holding one, or an extension method's `this` parameter. */
    function groupOf(n: Node, depth = 0): GroupEnv | null {
      if (depth > 6) return null;
      if (n.type === 'identifier') {
        const fn = fnOf(n);
        const d = localDecl(fn, n.text, n);
        if (d?.value) return groupOf(d.value, depth + 1);
        // parameter of a method: find callers (group.MapX() extension or MapX(group))
        const owner = fn && fn.type === 'method_declaration' ? fn : null;
        if (owner && d && !d.value) {
          const mname = owner.childForFieldName('name')!.text;
          const params = owner.childForFieldName('parameters')!.namedChildren.filter((x) => x.type === 'parameter');
          const idx = params.findIndex((p) => p.childForFieldName('name')?.text === n.text);
          const isThis = /^this\b/.test(params[0]?.text ?? '') && idx === 0;
          for (const cf of files)
            for (const inv of descend(cf.root, 'invocation_expression')) {
              const f = inv.childForFieldName('function')!;
              if (memberName(f) !== mname) continue;
              const recv = isThis && f.type === 'member_access_expression' ? f.childForFieldName('expression') : argsOf(inv)[idx - (isThis ? 0 : 0)] ?? null;
              const g = recv ? groupOf(recv, depth + 1) : null;
              if (g) return g;
            }
          return /IEndpointRouteBuilder|WebApplication|RouteGroupBuilder/.test(d.type ?? '') ? { prefix: '', guards: [], roles: [], anonymous: false } : null;
        }
        if (/^(app|application|endpoints)$/i.test(n.text)) return { prefix: '', guards: [], roles: [], anonymous: false };
        return null;
      }
      if (n.type === 'invocation_expression') {
        const f = n.childForFieldName('function')!;
        const name = memberName(f);
        if (/^(WebApplication\.Create|.*\.Build)$/.test(f.text) || name === 'Build' && /builder/i.test(f.text)) return { prefix: '', guards: [], roles: [], anonymous: false };
        if (f.type !== 'member_access_expression') return null;
        const base = groupOf(f.childForFieldName('expression')!, depth + 1);
        if (!base) return null;
        const a = argsOf(n);
        if (name === 'MapGroup') return { ...base, prefix: joinPath(base.prefix, csLit(a[0]) ?? ''), guards: [...base.guards], roles: [...base.roles] };
        if (name === 'RequireAuthorization') return { ...base, guards: [...base.guards, 'RequireAuthorization()'], roles: [...base.roles, ...a.map(csLit).filter(Boolean).map((x) => `policy:${x}`)] };
        if (name === 'AllowAnonymous') return { ...base, anonymous: true };
        if (/^(With\w*|Produces\w*|Accepts|AddEndpointFilter\w*|RequireCors|RequireRateLimiting|DisableAntiforgery|CacheOutput|ExcludeFromDescription|MapToApiVersion|HasApiVersion|RequireHost)$/.test(name)) return base;
        return null;
      }
      return null;
    }
    for (const cf of files)
      for (const inv of descend(cf.root, 'invocation_expression')) {
        const f = inv.childForFieldName('function')!;
        if (f.type !== 'member_access_expression') continue;
        const name = memberName(f);
        const a = argsOf(inv);
        let methods: string[] = [];
        let tplNode = a[0];
        let handlerNode = a[1];
        const hub = name === 'MapHub' ? clsByName(genericArg(f.childForFieldName('name')!.text)) : null;
        const grpc = name === 'MapGrpcService' ? clsByName(genericArg(f.childForFieldName('name')!.text)) : null;
        // app.Map("/ws", branch => branch.Run(...)): a branch of middleware, read below, not a handler.
        if (name === 'Map' && a[1] && /lambda/.test(a[1].type) && descend(a[1], 'invocation_expression').some((x) => /^(Use|Run|UseMiddleware)$/.test(memberName(x.childForFieldName('function')!)) && upgrades(middlewareOf(x) ?? { node: x, cls: null }))) continue;
        if (hub) methods = ['WS'];
        else if (grpc) methods = ['POST'];
        else if (name === 'MapGrpcService') { expected++; continue; }
        else if (MAP_VERB[name]) methods = [MAP_VERB[name]];
        else if (name === 'MapMethods') {
          methods = descend(a[1] ?? inv, 'string_literal').map((s) => csLit(s)!.toUpperCase());
          handlerNode = a[2];
        } else if (name === 'Map' && csLit(a[0]) != null && a[1] && /lambda|identifier|member_access/.test(a[1].type) && !/Controller/.test(a[1].text)) methods = ['ANY'];
        else continue;
        const recv = f.childForFieldName('expression')!;
        const tpl = grpc ? '' : constPath(tplNode);
        if (tpl == null) {
          // A hub whose path is not in the code is still a way in: counted, so the coverage shows it is missing.
          if (hub) expected++;
          continue;
        }
        const g = groupOf(recv) ?? (builderish.test(recv.text) ? { prefix: '', guards: [], roles: [], anonymous: false } : null);
        if (!g) continue;
        // route-level conventions: .RequireAuthorization(...).AllowAnonymous()
        const guards = [...g.guards];
        const roles = [...g.roles];
        let anonymous = g.anonymous;
        for (let p: Node = inv; p.parent?.type === 'member_access_expression' && p.parent.parent?.type === 'invocation_expression'; p = p.parent.parent) {
          const nm = p.parent.childForFieldName('name')!.text;
          if (nm === 'RequireAuthorization') {
            guards.push('RequireAuthorization()');
            roles.push(...argsOf(p.parent.parent).map(csLit).filter(Boolean).map((x) => `policy:${x}`));
          }
          if (nm === 'AllowAnonymous') anonymous = true;
        }
        if (hub) {
          if (hub.kind !== 'class_declaration') continue;
          mapHub(cf, inv, hub, joinPath(g.prefix, tpl), { guards, roles, anonymous });
          continue;
        }
        if (grpc) {
          mapGrpc(cf, inv, grpc, { guards, roles, anonymous });
          continue;
        }
        let handler: Node | null = null;
        let hcls: CsClass | null = classOf(inv);
        let params: Node[] = [];
        if (handlerNode?.type === 'lambda_expression' || handlerNode?.type === 'anonymous_method_expression') {
          handler = handlerNode;
          params = (handlerNode.childForFieldName('parameters')?.namedChildren ?? []).filter((x) => x.type === 'parameter');
          guards.push(...attrsOf(handlerNode).filter((x) => attrName(x) === 'Authorize').map((x) => x.text));
          if (attrsOf(handlerNode).some((x) => attrName(x) === 'AllowAnonymous')) anonymous = true;
        } else if (handlerNode) {
          const nm = handlerNode.type === 'member_access_expression' ? handlerNode.childForFieldName('name')!.text : handlerNode.text;
          const owner = handlerNode.type === 'member_access_expression' ? clsByName(handlerNode.childForFieldName('expression')!.text) : classOf(inv);
          const m = owner?.methods.get(nm)?.[0] ?? null;
          if (m) {
            handler = m;
            hcls = owner;
            params = m.childForFieldName('parameters')?.namedChildren.filter((x) => x.type === 'parameter') ?? [];
            const ma = authFrom(attrsOf(m));
            guards.push(...ma.guards);
            roles.push(...ma.roles);
            anonymous ||= ma.anonymous;
          } else if (handlerNode.type === 'identifier') {
            const l = localFn(handlerNode.text, inv);
            if (l && upgrades({ node: l, cls: hcls })) { handler = l; params = csParams(l); }
          }
        }
        const cite = ctx.cite(cf.file, inv);
        const full = normPath(routePath(joinPath(g.prefix, tpl)));
        const raw = !!handler && methods.some((x) => /^(GET|ANY|CONNECT)$/.test(x)) && upgrades({ node: handler, cls: hcls });
        for (const method of raw ? ['WS'] : methods) addEndpoint({ ...(raw ? { socket: { event: null, raw, proofs: earlier(cf, inv, full) } } : {}), method, path: joinPath(g.prefix, tpl), handler, handlerCls: hcls, cite, symbol: handlerNode?.type === 'lambda_expression' ? `${name} lambda` : handlerNode?.text.slice(0, 80) ?? name, guards, global: fallback, anonymous, roles, params, apiController: false });
      }

    // Raw WebSockets accepted in a middleware: app.Use(async (context, next) => { if (context.Request.Path == "/ws") ... }),
    // app.Map("/ws", b => b.Run(handler)), app.UseMiddleware<SocketMiddleware>(). No endpoint, so no [Authorize] or policy.
    for (const cf of files)
      for (const inv of descend(cf.root, 'invocation_expression')) {
        if (!/^(Use|Run|UseMiddleware)$/.test(memberName(inv.childForFieldName('function')!))) continue;
        const h = middlewareOf(inv);
        if (!h || !upgrades(h)) continue;
        let prefix = '', unknown = false;
        const around: { cond: Node; when: boolean }[] = [];
        for (let p = inv.parent; p; p = p.parent) {
          if (p.type !== 'invocation_expression') continue;
          const nm = memberName(p.childForFieldName('function')!), pa = argsOf(p);
          if (nm === 'Map' && pa[1] && holdsNode(pa[1], inv)) { const at = constPath(pa[0]); if (at == null) unknown = true; else prefix = joinPath(at, prefix); }
          if (/^(MapWhen|UseWhen)$/.test(nm) && pa[1] && holdsNode(pa[1], inv)) around.push({ cond: pa[0].childForFieldName('body') ?? pa[0], when: true });
        }
        // One endpoint per path an accept hangs on: inside if (path == "/ws") or case "/ws":, or after if (path != "/ws") { await next(); return; }
        const own = h.node.type === 'method_declaration' ? h.cls : null, done = new Set<string>();
        const accepts = descend(h.node, 'invocation_expression').filter((c) => /\.AcceptWebSocketAsync$/.test(c.childForFieldName('function')!.text) || (() => { const t = calleeOf(c); return !!t && t.node.id !== h.node.id && upgrades(t); })());
        for (const accept of accepts) {
          // Outermost first: the test closest to the accept is the most exact.
          const tests = around.map((x) => pathsIn(x.cond, x.when));
          for (const i of descend(h.node, ['if_statement', 'switch_section'])) {
            if (i.type === 'switch_section') {
              const on = i.parent!.parent!.childForFieldName('value');
              if (!holdsNode(i, accept) || !on || !isPath(on)) continue;
              const paths = caseLabels(i);
              tests.push({ paths, unknown: !paths.length && !i.namedChildren.some((x) => x.type === 'default_switch_label') });
              continue;
            }
            const cond = i.childForFieldName('condition')!, cons = i.childForFieldName('consequence')!, alt = i.childForFieldName('alternative');
            if (holdsNode(cons, accept)) tests.push(pathsIn(cond, true));
            else if ((alt && holdsNode(alt, accept)) || (i.endIndex < accept.startIndex && /\breturn\b/.test(cons.text))) tests.push(pathsIn(cond, false));
          }
          const paths = tests.reverse().find((x) => x.paths.length)?.paths ?? [];
          if (!paths.length && !prefix && (unknown || tests.some((x) => x.unknown))) { expected++; continue; }
          for (const at of paths.length ? paths : [null]) {
            const full = normPath(routePath(joinPath(prefix, at ?? '') || '/'));
            if (done.has(full)) continue;
            done.add(full);
            addEndpoint({ method: 'WS', path: full, handler: h.node, handlerCls: own ?? classOf(inv), cite: ctx.cite(cf.file, inv), symbol: own ? `${own.name}.${h.node.childForFieldName('name')!.text}` : `${memberName(inv.childForFieldName('function')!)} lambda`, guards: [], global: [], anonymous: false, roles: [], params: [], apiController: false, socket: { event: null, raw: true, any: at == null && !prefix, proofs: earlier(cf, inv, full) } });
          }
        }
      }
    /** The request path, or a variable that holds it. */
    function isPath(n: Node): boolean {
      return /\bRequest\.Path(\.Value)?[?!]?(\.ToString\(\)|\.ToLower(Invariant)?\(\))?$/.test(n.text) || (n.type === 'identifier' && (() => { const v = localDecl(fnOf(n), n.text, n)?.value; return !!v && v.text !== n.text && isPath(v); })());
    }
    /** The request paths for which a condition holds (or, with when = false, fails). */
    function pathsIn(cond: Node, when: boolean): { paths: string[]; unknown: boolean } {
      const paths: string[] = [];
      let unknown = false;
      for (const c of [cond, ...descend(cond, ['binary_expression', 'invocation_expression', 'is_pattern_expression'])]) {
        const op = opOf(c), f = c.type === 'invocation_expression' ? c.childForFieldName('function')! : null;
        const not = c.parent?.type === 'prefix_unary_expression' || c.parent?.parent?.type === 'prefix_unary_expression' && c.parent.type === 'parenthesized_expression';
        if (c.type === 'is_pattern_expression') {
          if (!isPath(c.namedChildren[0]) || (/\bis\s+not\b/.test(c.text) !== not) === when) continue;
          const lits = [...c.text.matchAll(/"([^"]*)"/g)].map((x) => x[1]);
          if (lits.length) paths.push(...lits); else unknown = true;
          continue;
        }
        const sides = op === '==' || op === '!=' ? [c.childForFieldName('left')!, c.childForFieldName('right')!] : f?.type === 'member_access_expression' && /^(StartsWithSegments|Equals|StartsWith)$/.test(memberName(f)) ? [f.childForFieldName('expression')!, argsOf(c)[0]] : [];
        const arg = sides.length && sides.some((x) => x && isPath(x)) ? sides.find((x) => x && !isPath(x)) : null;
        // paths.Contains(context.Request.Path): some set of paths that is not read here.
        if (!arg) { if (f && memberName(f) !== 'StartsWithSegments' && argsOf(c).some(isPath) && !not === when) unknown = true; continue; }
        if ((op === '!=' || not) === when) continue;
        const at = constPath(arg);
        if (at == null) unknown = true; else paths.push(at);
      }
      return { paths, unknown };
    }

    // gRPC: app.MapGrpcService<QuotesService>(), one endpoint per method of the generated base class
    function mapGrpc(cf: CsFile, inv: Node, impl: CsClass, g: { guards: string[]; roles: string[]; anonymous: boolean }) {
      protos ??= protoFiles(walkFiles(ctx.root, (f) => f.endsWith('.proto'), skipBinObj));
      const chain: CsClass[] = [impl];
      for (let b = clsByName(impl.bases[0] ?? null); b && chain.length < 5; b = clsByName(b.bases[0] ?? null)) chain.push(b);
      const name = chain.flatMap((c) => c.bases).map((b) => /(\w+)\.\1Base$/.exec(b)?.[1] ?? /^(?:\w+\.)*(\w+)Base$/.exec(b)?.[1]).find(Boolean) ?? impl.name.replace(/Service$/, '');
      const sv = protos.services.get(name), own = authFrom(chain.flatMap((c) => c.attrs));
      const found = chain.flatMap((c) => [...c.methods].filter(([, ms]) => /\bServerCallContext\b/.test(ms[0].childForFieldName('parameters')?.text ?? '') && /\boverride\b/.test(ms[0].text.slice(0, 300))).map(([n, ms]) => ({ n, m: ms[0], c })));
      expected += Math.max(0, (sv?.methods.size ?? (found.length ? 0 : 1)) - found.length);
      const interceptors = [...startupText.matchAll(/Interceptors\.Add<\s*([\w.]+)\s*>/g)].map((x) => x[1]);
      for (const { n, m, c } of found) {
        const auth = authFrom(attrsOf(m)), ps = m.childForFieldName('parameters')!.text;
        const kind = /IAsyncStreamReader/.test(ps) ? (/IServerStreamWriter/.test(ps) ? 'DuplexStreaming' : 'ClientStreaming') : /IServerStreamWriter/.test(ps) ? 'ServerStreaming' : 'Unary';
        const full = `/${sv?.full ?? name}/${n}`;
        const proofs = interceptors.flatMap((i): Proof[] => {
          const ic = clsByName(i), im = ic?.methods.get(`${kind}ServerHandler`)?.[0];
          return ic ? (im ? [{ v: check({ node: im, cls: ic }, 'mw', full), name: i, note: 'gRPC interceptor' }] : []) : [{ v: { ...NO_VERDICT, maybe: 'this interceptor is not in the repository' }, name: i }];
        });
        const req = sv?.methods.get(n)?.request, dto = req ? protos.fields.get(req) ?? [] : [];
        addEndpoint({ method: 'POST', path: full, handler: m, handlerCls: c, cite: ctx.cite(c.file.file, m), symbol: `${impl.name}.${n}`, guards: [...g.guards, ...own.guards, ...auth.guards], global: fallback, anonymous: auth.anonymous || g.anonymous || own.anonymous, roles: [...g.roles, ...own.roles, ...auth.roles], params: [], apiController: false, grpc: { fields: dto, proofs, mapped: ctx.cite(cf.file, inv) } });
      }
    }

    // SignalR: app.MapHub<ChatHub>("/chat")
    function mapHub(cf: CsFile, inv: Node, hub: CsClass, full: string, g: { guards: string[]; roles: string[]; anonymous: boolean }) {
      const chain: CsClass[] = [hub];
      for (let b = clsByName(hub.bases[0] ?? null); b && chain.length < 5; b = clsByName(b.bases[0] ?? null)) chain.push(b);
      const own = authFrom(chain.flatMap((c) => c.attrs));
      const base = { path: full, handlerCls: hub, global: fallback, apiController: false, method: 'WS' };
      const conn = chain.map((c) => c.methods.get('OnConnectedAsync')?.[0]).find(Boolean) ?? null;
      const at = normPath(routePath(full)), proofs = earlier(cf, inv, at);
      const guards = [...g.guards, ...own.guards], roles = [...g.roles, ...own.roles];
      addEndpoint({ ...base, handler: conn, cite: ctx.cite(cf.file, inv), symbol: conn ? `${hub.name}.OnConnectedAsync` : hub.name, guards, roles, anonymous: g.anonymous || own.anonymous, params: [], socket: { event: null, proofs } });
      const authn = out.endpoints.find((e) => e.key === `${svc}|WS|${at}`)?.authn;
      for (const c of chain) for (const [name, ms] of c.methods) {
        const mods = ms[0].namedChildren.filter((x) => x.type === 'modifier').map((x) => x.text);
        if (name === '.ctor' || !mods.includes('public') || mods.includes('override') || mods.includes('static')) continue;
        const attrs = attrsOf(ms[0]);
        const auth = authFrom(attrs);
        const event = csLit(attrPos(attrs.find((x) => attrName(x) === 'HubMethodName') ?? ms[0], 0)) ?? name;
        addEndpoint({ ...base, handlerCls: c, handler: ms[0], cite: ctx.cite(c.file.file, ms[0]), symbol: `${hub.name}.${name}`, guards: [...guards, ...auth.guards], roles: [...roles, ...auth.roles], anonymous: auth.anonymous || (!auth.guards.length && (g.anonymous || own.anonymous)), params: ms[0].childForFieldName('parameters')?.namedChildren.filter((x) => x.type === 'parameter' && !/CancellationToken/.test(x.text)) ?? [], socket: { event, authn } });
      }
    }

    // ---------------------------------------------------------------- handler walk
    function walk(fn: Node, cls: CsClass | null, epKey: string, steps: Step[], fields: Map<string, any>, signals: AuthSignals, visiting: Set<string>, depth: number) {
      const sig = `${cls?.file.file ?? ''}:${fn.startIndex}`;
      if (visiting.has(sig) || depth > 4) return;
      visiting.add(sig);
      if (cls) reacher.mark(ctx, cls.file.file, fn, epKey);
      const text = fn.text;
      if (/Headers\[\s*"Authorization"\s*\]|Headers\.Authorization|TryGetValue\(\s*"Authorization"/.test(text)) signals.authHeader = true;
      if (/\.ValidateToken(Async)?\(|\.ReadJwtToken\(/.test(text)) signals.jwt = true;
      if (/HttpContext\.Session|Session\.Get/.test(text)) signals.session = true;
      if (/Request\.Cookies/.test(text)) signals.cookie = true;
      if (/ModelState\.IsValid|Validator\.TryValidateObject/.test(text)) signals.validators.add('DataAnnotations');
      if (/\.Validate(Async|AndThrowAsync)\(/.test(text) && [...validatorsFor.keys()].some((k) => bodyTypes.has(k))) signals.validators.add('FluentValidation');
      for (const k of ['Query', 'Form', 'RouteValues'] as const)
        for (const m of text.matchAll(new RegExp(`Request\\.${k}\\[\\s*"([^"]+)"`, 'g'))) fields.set(`${k === 'Form' ? 'body' : k === 'Query' ? 'query' : 'path'}.${m[1]}`, { name: m[1], location: k === 'Form' ? 'body' : k === 'Query' ? 'query' : 'path' });
      const nodes = descend(fn, ['invocation_expression', 'object_creation_expression']);
      for (const inv of nodes) {
        const cite = ctx.cite(cls?.file.file ?? lambdaFile, inv);
        if (inv.type === 'object_creation_expression') {
          const t = baseType(inv.childForFieldName('type')?.text ?? '');
          const a = inv.childForFieldName('arguments')?.namedChildren.map((x) => x.namedChildren.at(-1)!) ?? [];
          if (/Command$/.test(t) && a[0] && SQL_RE.test(csStr(a[0]))) {
            const sql = csStr(a[0]);
            const mm = SQL_RE.exec(sql)!;
            steps.push({ kind: 'db', engine: /^Npgsql/.test(t) ? 'PostgreSQL' : /^MySql/.test(t) ? 'MySQL' : /^Sqlite/.test(t) ? 'SQLite' : /^Sql/.test(t) ? 'SQL Server' : efEngine, container: mm[2], op: /^select/i.test(mm[1]) ? 'read' : 'write', summary: sql.replace(/\s+/g, ' ').slice(0, 120), citation: cite });
          }
          continue;
        }
        const f = inv.childForFieldName('function')!;
        const name = memberName(f);
        const a = argsOf(inv);
        const recv = f.type === 'member_access_expression' ? f.childForFieldName('expression')! : null;
        const recvText = recv?.text ?? '';
        // SignalR: Clients.Group(x).SendAsync("Event", ...) in a hub, _hub.Clients.All.SendAsync(...) through IHubContext<T>,
        // or a typed client method: Clients.All.ReceiveMessage(...)
        // var group = Clients.Group(room); await group.SendAsync(...)
        const kept = recv?.type === 'identifier' ? localDecl(fnOf(inv), recvText, inv)?.value?.text ?? '' : '';
        const clients = recv ? /^(?:this\.)?(?:(\w+)\.)?Clients\.(All|Caller|Others|\w+\()/.exec(/Clients\./.test(kept) ? kept : recvText) : null;
        const sock = socketAt(epKey);
        // Raw sockets: ws.SendAsync(bytes, ...) to the client that connected, ClientWebSocket to another server
        if (recv && name === 'ConnectAsync' && /ClientWebSocket/.test(`${typeOf(recv) ?? ''} ${kept}`) && a[0]) {
          const u = a[0].type === 'identifier' ? localDecl(fnOf(inv), a[0].text, inv)?.value ?? a[0] : a[0];
          const url = csStr(u.type === 'object_creation_expression' ? u.childForFieldName('arguments')?.namedChildren[0]?.namedChildren.at(-1) : u);
          steps.push({ kind: 'call', protocol: 'WebSocket', method: 'WS', url, summary: `Connect ${url}`, citation: cite, forwardsAuth: false });
          continue;
        }
        if (recv && sock != null && name === 'SendAsync' && !clients && !/ClientWebSocket/.test(`${typeOf(recv) ?? ''} ${kept}`) && (/^WebSocket\??$/.test(typeOf(recv) ?? '') || /AcceptWebSocketAsync/.test(kept))) {
          steps.push({ kind: 'publish', protocol: 'WebSocket_Publish', topic: sock, summary: `Push ${sock} to connected clients`, citation: cite, fields: [] });
          continue;
        }
        if (sock != null && /^Deserialize(Object|Async)?$/.test(name) && genericArg(f.text) && !/ /.test(epKey.split('|WS|')[1])) for (const p of clsByName(genericArg(f.text))?.props ?? []) fields.set(`message.${p.name}`, { name: p.name, location: 'message' });
        if (clients) {
          const ctxType = clients[1] ? baseType((/IHubContext<\s*([\w.]+)/.exec(typeOf({ type: 'identifier', text: clients[1], parent: inv.parent, startIndex: inv.startIndex } as any) ?? cls?.fields.get(clients[1]) ?? '') ?? new RegExp(`IHubContext<\\s*([\\w.]+)[^()]*?>\\s+${clients[1]}\\b`).exec(fn.text))?.[1] ?? '') || null : null;
          const at = ctxType ? hubPaths.get(ctxType) ?? null : clients[1] ? null : socketAt(epKey);
          const event = /^Send(Core)?Async$/.test(name) ? csLit(a[0]) : name;
          if (at && event) {
            const dto = clsByName(typeOf(a.at(-1)!) ?? '');
            steps.push({ kind: 'publish', protocol: 'WebSocket_Publish', topic: `${at} ${event}`, summary: `Push ${at} ${event} to connected clients`, citation: cite, fields: (dto?.props ?? []).map((p) => ({ name: p.name })) });
            continue;
          }
        }
        const rpc = grpcOut().step(inv, cls?.file.file ?? lambdaFile);
        if (rpc) { steps.push(...rpc); continue; }
        // HttpClient
        const hm = /^(Get|Post|Put|Delete|Patch)(Async|AsJsonAsync|FromJsonAsync|StringAsync|ByteArrayAsync|StreamAsync)$/.exec(name);
        if (hm && recv && (/http|client|_api|api$/i.test(recvText) || /HttpClient/.test(typeOf(recv) ?? '')) && a[0]) {
          const method = hm[1].toUpperCase();
          const url = withBase(csStr(a[0]), recv, cls);
          steps.push({ kind: 'call', protocol: 'REST', method, url, summary: `${method} ${url}`, citation: cite, forwardsAuth: forwards(text) });
          continue;
        }
        if (name === 'SendAsync' && recv && /http|client/i.test(recvText)) {
          const req = a[0]?.type === 'identifier' ? localDecl(fnOf(inv), a[0].text, inv)?.value : a[0];
          if (req?.type === 'object_creation_expression' && /HttpRequestMessage/.test(req.text)) {
            const ra = req.childForFieldName('arguments')?.namedChildren.map((x) => x.namedChildren.at(-1)!) ?? [];
            const method = (/HttpMethod\.(\w+)/.exec(ra[0]?.text ?? '')?.[1] ?? 'GET').toUpperCase();
            const url = withBase(csStr(ra[1]), recv, cls);
            steps.push({ kind: 'call', protocol: 'REST', method, url, summary: `${method} ${url}`, citation: cite, forwardsAuth: forwards(text) });
            continue;
          }
        }
        // SQL: Dapper / EF raw SQL
        if (/^(Query|QueryAsync|QueryFirst|QueryFirstAsync|QueryFirstOrDefault|QueryFirstOrDefaultAsync|QuerySingle|QuerySingleAsync|QuerySingleOrDefault|QuerySingleOrDefaultAsync|QueryMultiple|QueryMultipleAsync|Execute|ExecuteAsync|ExecuteScalar|ExecuteScalarAsync|FromSqlRaw|FromSqlInterpolated|FromSql|ExecuteSqlRaw|ExecuteSqlRawAsync|ExecuteSqlInterpolated|ExecuteSqlInterpolatedAsync|ExecuteSql|ExecuteSqlAsync|SqlQuery|SqlQueryRaw)$/.test(name)) {
          const sqlNode = a.find((x) => SQL_RE.test(csStr(x)));
          if (sqlNode) {
            const sql = csStr(sqlNode);
            const mm = SQL_RE.exec(sql)!;
            steps.push({ kind: 'db', engine: efEngine, container: mm[2], op: /^select/i.test(mm[1]) ? 'read' : 'write', summary: sql.replace(/\s+/g, ' ').slice(0, 120), citation: cite });
            continue;
          }
        }
        // EF Core: _db.Accounts.Where(...).FirstOrDefaultAsync(), _db.Accounts.Add(x) (outermost call of a chain only)
        if (recv && !(inv.parent?.type === 'member_access_expression' && inv.parent.parent?.type === 'invocation_expression')) {
          const set = [...dbSetsIn(inv)].at(-1);
          if (set) {
            const names = descend(inv, 'member_access_expression').map((m) => m.childForFieldName('name')!.text.replace(/<.*$/s, '')).concat(name);
            const op = names.some((x) => EF_WRITE.test(x)) ? 'write' : 'read';
            steps.push({ kind: 'db', engine: efEngine, container: tableOf(set.entity, set.prop), op, summary: `${set.prop}.${name}`, citation: cite, fields: entityFields(set.entity) });
            continue;
          }
        }
        if (recv && /^(Add|AddAsync|Remove|Update|AddRange|Attach)$/.test(name) && a[0] && /db|context|ctx/i.test(recvText) && dbSets.size) {
          const t = baseType(typeOf(a[0]) ?? '');
          const set = [...dbSets].find(([, v]) => v.entity === t);
          if (set) {
            steps.push({ kind: 'db', engine: efEngine, container: tableOf(t, set[0]), op: 'write', summary: `${name} ${t}`, citation: cite, fields: entityFields(t) });
            continue;
          }
        }
        // MongoDB
        if (MONGO_OPS.test(name) && recv) {
          const coll = mongoColl(recv, cls, inv);
          if (coll) {
            steps.push({ kind: 'db', engine: 'MongoDB', container: coll, op: /^(Insert|Update|Delete|Replace|FindOneAnd|Bulk)/.test(name) ? 'write' : 'read', summary: `${coll}.${name}`, citation: cite });
            continue;
          }
        }
        // Redis / distributed cache
        if (recv && /^(String|Hash|List|Set|SortedSet|Key)(Get|Set|Increment|Decrement|Delete|Exists|Expire|Append|Add|Remove|Members|Length|Range|Push|Pop|GetAll)\w*(Async)?$/.test(name) && /redis|_db|database|cache|IDatabase/i.test(`${recvText} ${typeOf(recv) ?? ''}`) && a[0]) {
          const k = csStr(a[0]).replace(/\{[^}]*\}/g, '*');
          steps.push({ kind: 'db', engine: 'Redis', container: k, op: /Get|Exists|Members|Length|Range/.test(name) ? 'read' : 'write', summary: `${name} ${k}`, citation: cite });
          continue;
        }
        if (recv && /^(Get|GetString|Set|SetString|Remove|Refresh)(Async)?$/.test(name) && /IDistributedCache/.test(typeOf(recv) ?? '') && a[0]) {
          const k = csStr(a[0]).replace(/\{[^}]*\}/g, '*');
          steps.push({ kind: 'db', engine: stores.map.has(`${svc}|Redis|default`) ? 'Redis' : 'Distributed Cache', container: k, op: /^Get/.test(name) ? 'read' : 'write', summary: `${name} ${k}`, citation: cite });
          continue;
        }
        // Azure Service Bus: sender.SendMessage(s)Async(...) where sender = client.CreateSender("queue")
        if (/^(SendMessage|SendMessages|ScheduleMessage)Async$/.test(name) && recv && /ServiceBusSender|CreateSender/.test(`${typeOf(recv) ?? ''} ${cls?.node.text ?? ''}`) && !/SQS|Sqs/.test(typeOf(recv) ?? '')) {
          const rn = recv.text.replace(/^this\./, '');
          const dm = new RegExp(`\\b${rn.replace(/\W/g, '')}\\s*=\\s*[\\w.]+\\.CreateSender\\(\\s*([^)]+?)\\s*\\)`).exec(`${fn.text}\n${cls?.node.text ?? ''}`) ?? /\.CreateSender\(\s*([^)]+?)\s*\)/.exec(cls?.node.text ?? '');
          const lit = dm ? /^"([^"]*)"$/.exec(dm[1]) : null;
          const t = lit ? lit[1] : dm ? `{${dm[1].replace(/\W/g, '')}}` : '{?}';
          steps.push({ kind: 'publish', protocol: 'ServiceBus_Publish', topic: t, summary: `Service Bus ${t}`, citation: cite });
          continue;
        }
        // SQS / SNS (AWSSDK)
        if (/^SendMessage(Batch)?Async$/.test(name) && a[0] && /SQS|Sqs|SendMessageRequest/.test(`${recv ? typeOf(recv) ?? '' : ''} ${a[0].text}`)) {
          const t = csStr(initKey(a[0], 'QueueUrl') ?? a[0]);
          steps.push({ kind: 'publish', protocol: 'SQS_Publish', topic: t, summary: `SQS ${t}`, citation: cite });
          continue;
        }
        if (/^Publish(Batch)?Async$/.test(name) && a[0] && /SimpleNotificationService|PublishRequest|TopicArn/.test(`${recv ? typeOf(recv) ?? '' : ''} ${a[0].text}`)) {
          const t = csStr(initKey(a[0], 'TopicArn') ?? initKey(a[0], 'TargetArn') ?? a[0]);
          steps.push({ kind: 'publish', protocol: 'SNS_Publish', topic: t, summary: `SNS ${t}`, citation: cite });
          continue;
        }
        // StackExchange.Redis pub/sub: sub.Publish(Async)(RedisChannel.Literal("ch"), msg)
        if (/^Publish(Async)?$/.test(name) && a.length >= 2 && recv && /ISubscriber|GetSubscriber|RedisChannel/.test(`${typeOf(recv) ?? ''} ${recv.text} ${a[0].text}`)) {
          const t = redisChannel(a[0])!.name;
          steps.push({ kind: 'publish', protocol: 'Redis_Publish', topic: t, summary: `Redis PUBLISH ${t}`, citation: cite });
          continue;
        }
        // Publishing
        if (/^Produce(Async)?$/.test(name) && a[0]) {
          const t = csStr(a[0]);
          steps.push({ kind: 'publish', protocol: 'Kafka_Produce', topic: t, summary: `Kafka ${t}`, citation: cite });
          continue;
        }
        if (/^BasicPublish(Async)?$/.test(name)) {
          const ex = csStr(namedArg(inv, 'exchange') ?? a[0]);
          const rk = csStr(namedArg(inv, 'routingKey') ?? a[1]);
          const t = ex && ex !== '' && !/^\{/.test(ex) ? ex : rk;
          steps.push({ kind: 'publish', protocol: 'RabbitMQ_Publish', topic: t, summary: `AMQP ${t}`, citation: cite });
          continue;
        }
        if (/^(Publish|Send)$/.test(name) && recv && /bus|publish|endpoint|sender/i.test(`${recvText} ${typeOf(recv) ?? ''}`) && /IPublishEndpoint|IBus|ISendEndpoint|MassTransit/.test(`${typeOf(recv) ?? ''} ${cls?.file.text.slice(0, 2000) ?? ''}`)) {
          const t = a[0]?.type === 'object_creation_expression' ? baseType(a[0].childForFieldName('type')?.text ?? '') : genericArg(f.text) ?? baseType(typeOf(a[0] ?? inv) ?? '?');
          steps.push({ kind: 'publish', protocol: 'RabbitMQ_Publish', topic: t, summary: `MassTransit ${t}`, citation: cite });
          continue;
        }
        // Recurse
        const target = sock != null ? calleeOf(inv) : resolveCallee(inv);
        if (target) underCall(inv, () => walk(target.node, target.cls, epKey, steps, fields, signals, visiting, depth + 1));
      }
      visiting.delete(sig);
    }
    function* dbSetsIn(inv: Node): Generator<{ prop: string; entity: string }> {
      for (const m of [inv.childForFieldName('function')!, ...descend(inv, 'member_access_expression')]) {
        if (m.type !== 'member_access_expression') continue;
        const prop = m.childForFieldName('name')!.text;
        const ds = dbSets.get(prop);
        if (!ds) continue;
        const ex = m.childForFieldName('expression')!;
        const t = baseType(typeOf(ex) ?? '');
        if (t === ds.ctx || clsByName(t)?.bases.some((b) => /DbContext/.test(b)) || /db|context|ctx/i.test(ex.text)) yield { prop, entity: ds.entity };
      }
    }
    function mongoColl(recv: Node, cls: CsClass | null, at: Node): string | null {
      const val = recv.type === 'identifier' ? localDecl(fnOf(at), recv.text, at)?.value ?? (cls ? findFieldInit(cls, recv.text) : null) : recv.type === 'member_access_expression' && recv.childForFieldName('expression')!.type === 'this_expression' && cls ? findFieldInit(cls, recv.childForFieldName('name')!.text) : recv;
      const gm = val ? /GetCollection<[^>]+>\(\s*([^)]+)\)/.exec(val.text) : null;
      if (!gm) return null;
      const lit = /^"([^"]+)"$/.exec(gm[1].trim());
      return lit ? lit[1] : `{${gm[1].trim().replace(/\W/g, '')}}`;
    }
    /** A relative URL on a client with a BaseAddress (set on the client or in AddHttpClient<T>(c => c.BaseAddress = ...)). */
    function withBase(url: string, recv: Node, cls: CsClass | null): string {
      if (/^(https?:|\$\{|\{)/.test(url) && !/^\{\?\}/.test(url)) return url;
      const all = files.map((f) => f.text).join('\n');
      const own = cls ? new RegExp(`AddHttpClient<\\s*(I?${cls.name.replace(/^I/, '')}|${cls.name})\\s*(,\\s*\\w+)?>\\([\\s\\S]{0,300}?BaseAddress\\s*=\\s*new\\s+Uri\\(([^;]+?)\\)\\s*;`).exec(all) : null;
      const local = cls ? /BaseAddress\s*=\s*new\s+Uri\(([^;]+?)\)\s*;/.exec(cls.node.text) : null;
      const expr = own?.[3] ?? local?.[1];
      if (!expr) return url;
      const cfg = /\[\s*"([^"]+)"\s*\]|GetValue<\w+>\(\s*"([^"]+)"|Environment\.GetEnvironmentVariable\(\s*"([^"]+)"|^"([^"]+)"$/.exec(expr.trim());
      const base = cfg ? (cfg[4] ?? (cfg[3] ? `\${env:${cfg[3]}}` : `\${cfg:${cfg[1] ?? cfg[2]}}`)) : '{BaseAddress}';
      return `${base.replace(/\/$/, '')}/${url.replace(/^\//, '')}`;
    }
    // ---- message consumers and scheduled jobs, walked into their handlers like routes
    type H = { node: Node; cls: CsClass | null };
    const methodOf = (n: Node): H | null => {
      for (let p = n.parent; p; p = p.parent) if (p.type === 'method_declaration' || p.type === 'local_function_statement') return { node: p, cls: classOf(p) };
      return null;
    };
    /** A delegate argument: a lambda, or a method group naming a method of the class at `at`. */
    const delegateOf = (n: Node | null | undefined, at: Node): H | null => {
      if (!n) return null;
      if (/lambda/.test(n.type)) return { node: n, cls: classOf(at) };
      const cls = classOf(at);
      const m = n.type === 'identifier' ? cls?.methods.get(n.text)?.[0] : n.type === 'member_access_expression' ? clsByName(typeOf(n.childForFieldName('expression')!) ?? '')?.methods.get(n.childForFieldName('name')!.text)?.[0] : undefined;
      return m ? { node: m, cls: n.type === 'identifier' ? cls : clsByName(typeOf(n.childForFieldName('expression')!) ?? '') } : null;
    };
    /** `x.Event += Handler` in the class: the handler delegate. */
    const eventHandler = (at: Node, event: RegExp): H | null => {
      const cls = classOf(at);
      for (const asg of descend(cls?.node ?? at, 'assignment_expression'))
        if ((asg.children.find((x) => x.type === 'assignment_operator') ?? asg.childForFieldName('operator'))?.text === '+=' && event.test(asg.childForFieldName('left')!.text)) return delegateOf(asg.childForFieldName('right'), asg);
      return null;
    };
    const symbolOf = (h: H) => `${h.cls ? h.cls.name + '.' : ''}${h.node.childForFieldName('name')?.text ?? `lambda:${h.node.startPosition.row + 1}`}`;
    /** `new XRequest { Key = v }` or `new XRequest(v)` under n: v. */
    const initKey = (n: Node | null | undefined, key: string): Node | null => {
      if (!n) return null;
      for (const asg of descend(n, 'assignment_expression')) if (asg.childForFieldName('left')!.text === key) return asg.childForFieldName('right');
      return null;
    };
    const redisChannel = (n: Node | null | undefined): { name: string; pattern: boolean } | null => {
      if (!n) return null;
      const t = n.text;
      if (n.type === 'invocation_expression' && /RedisChannel\.(Literal|Pattern)$/.test(n.childForFieldName('function')!.text)) return { name: csStr(argsOf(n)[0]), pattern: /Pattern$/.test(n.childForFieldName('function')!.text) };
      if (n.type === 'object_creation_expression' && /RedisChannel/.test(t)) { const a = n.childForFieldName('arguments')?.namedChildren.map((x) => x.namedChildren.at(-1)!) ?? []; return { name: csStr(a[0]), pattern: /Pattern(Mode)?\.Pattern|PatternMode\.Auto/.test(t) && /[*?[]/.test(csStr(a[0])) }; }
      return { name: csStr(n), pattern: false };
    };
    const addTriggered = (protocol: string, topic: string, h: H | null, at: Node, extra: Record<string, any> = {}) => {
      if (!topic || (unresolvedTopic(topic) && protocol !== 'Scheduled')) return;
      expected++;
      const key = `${svc}|N/A|${topic}`;
      if (seen.has(key)) return;
      seen.add(key);
      const steps: Step[] = [];
      if (h) walk(h.node, h.cls, key, steps, new Map(), newSignals(), new Set(), 0);
      const job = protocol === 'Scheduled';
      const cf = classOf(at)?.file.file ?? '';
      out.endpoints.push({
        key, service: svc, protocol, method: 'N/A', path: topic, ...extra,
        handler: h ? { file: ctx.rel(h.cls?.file.file ?? cf), symbol: symbolOf(h), line_start: h.node.startPosition.row + 1, line_end: h.node.endPosition.row + 1 } : { file: ctx.rel(cf), symbol: null },
        authn: { mechanism: 'N/A', notes: job ? "Scheduled job; runs with the service's own identity" : `Message consumer${h ? '' : '; the handler could not be resolved, so its steps are not in the model'}`, source: 'parser' },
        authz: { model: 'N/A', source: 'parser' }, input_validation: { library: 'N/A', source: 'parser' },
        citations: [ctx.cite(cf, at)], execution_steps: emitSteps(svc, key, steps, stores, out.outbound_calls),
      });
    };
    const consumerLoops = new Set<Node>();
    for (const cf of files)
      for (const inv of descend(cf.root, 'invocation_expression')) {
        const f = inv.childForFieldName('function')!;
        const name = memberName(f);
        const a = argsOf(inv);
        const recv = f.type === 'member_access_expression' ? f.childForFieldName('expression')! : null;
        const rt = recv ? typeOf(recv) ?? '' : '';
        const loop = methodOf(inv);
        // Confluent.Kafka: consumer.Subscribe("t") / Subscribe(new[] { "a", "b" }); the method with the Consume loop handles it.
        if (name === 'Subscribe' && a[0] && /IConsumer|Consumer<|ConsumerBuilder/.test(`${rt} ${cf.text.includes('Confluent.Kafka') ? 'Consumer<' : ''}`) && !/RedisChannel|ISubscriber/.test(`${a[0].text} ${rt}`)) {
          const ts = /array|collection|implicit/.test(a[0].type) ? descend(a[0], ['string_literal', 'verbatim_string_literal', 'identifier', 'member_access_expression']).filter((x) => x.parent?.type !== 'member_access_expression').map((x) => csStr(x)) : [csStr(a[0])];
          for (const t of ts) addTriggered('Kafka_Consumer', t, loop, inv);
          if (loop) consumerLoops.add(loop.node);
        }
        // RabbitMQ.Client: channel.BasicConsume(queue: "q", ..., consumer) with consumer.Received(Async) += handler
        else if (/^BasicConsume(Async)?$/.test(name)) {
          addTriggered('RabbitMQ_Consumer', csStr(namedArg(inv, 'queue') ?? a[0]), eventHandler(inv, /\.Received(Async)?$/) ?? loop, inv);
          if (loop) consumerLoops.add(loop.node);
        }
        // Azure Service Bus: client.CreateProcessor("queue") or ("topic", "subscription") with ProcessMessageAsync += handler
        else if (/^Create(Session)?Processor$/.test(name) && a[0]) {
          addTriggered('ServiceBus_Consumer', csStr(a[0]), eventHandler(inv, /\.ProcessMessageAsync$/) ?? loop, inv, a[1] && a[1].type !== 'object_creation_expression' ? { subscription: csStr(a[1]) } : {});
          if (loop) consumerLoops.add(loop.node);
        }
        // SQS receive loop
        else if (/^ReceiveMessage(Async)?$/.test(name) && a[0] && /SQS|Sqs/.test(`${rt} ${a[0].text}`)) {
          addTriggered('SQS_Consumer', csStr(initKey(a[0], 'QueueUrl') ?? a[0]), loop, inv);
          if (loop) consumerLoops.add(loop.node);
        }
        // StackExchange.Redis: sub.Subscribe(RedisChannel.Literal("ch"), handler)
        else if (/^Subscribe(Async)?$/.test(name) && a.length >= 2 && /ISubscriber|GetSubscriber|RedisChannel/.test(`${rt} ${recv?.text ?? ''} ${a[0].text} ${cf.text.includes('StackExchange.Redis') ? 'GetSubscriber' : ''}`)) {
          const ch = redisChannel(a[0]);
          if (ch) addTriggered('Redis_Consumer', ch.name, delegateOf(a[1], inv), inv, ch.pattern ? { topic_pattern: true } : {});
        }
        // Hangfire: RecurringJob.AddOrUpdate<T>("id", x => x.Run(), Cron.Daily) / AddOrUpdate("id", () => Run(), "0 3 * * *")
        else if (name === 'AddOrUpdate' && /RecurringJob|recurring/i.test(recv?.text ?? f.text)) {
          const lam = a.find((x) => /lambda/.test(x.type));
          const call = lam ? descend(lam, 'invocation_expression')[0] : null;
          const t = genericArg(f.text);
          const mn = call ? memberName(call.childForFieldName('function')!) : null;
          const cls = t ? clsByName(t) : classOf(inv);
          const m = mn ? (cls?.methods.get(mn)?.[0] ?? (t && isInterface(t) ? implsOf(t)[0]?.methods.get(mn)?.[0] : undefined)) : undefined;
          const mcls = m ? classOf(m) : null;
          const h = m ? { node: m, cls: mcls } : null;
          const when = a[a.indexOf(lam!) + 1];
          const spec = when ? (csLit(when) != null ? `cron ${csLit(when)}` : when.text.replace(/\(\)$/, '')) : 'schedule not resolved';
          addTriggered('Scheduled', h ? symbolOf(h) : `hangfire:${csStr(a[0])}`, h, inv, { schedule: spec });
        }
      }
    for (const c of [...classes.values()].flat()) {
      if (c.kind === 'interface_declaration' || !files.includes(c.file)) continue;
      // MassTransit consumers: the message type name is the topic, as on the publishing side.
      for (const b of c.bases) {
        const mt = /^(?:MassTransit\.)?IConsumer<\s*([\w.]+)\s*>$/.exec(b.trim());
        const consume = c.methods.get('Consume')?.[0];
        if (mt && consume) addTriggered('MassTransit_Consumer', baseType(mt[1]), { node: consume, cls: c }, consume);
      }
      // Quartz: IJob.Execute, with the cron from AddJob<T> ... WithCronSchedule("...") when the registration has one.
      if (c.bases.some((b) => /^(Quartz\.)?IJob$/.test(b.trim())) && c.methods.get('Execute')?.[0]) {
        const all = files.map((x) => x.text).join('\n');
        const cron = new RegExp(`(?:AddJob|ForJob|JobBuilder\\.Create)<\\s*${c.name}\\s*>[\\s\\S]{0,800}?WithCronSchedule\\(\\s*"([^"]+)"`).exec(all)?.[1];
        const ex = c.methods.get('Execute')![0];
        addTriggered('Scheduled', `${c.name}.Execute`, { node: ex, cls: c }, ex, { schedule: cron ? `cron ${cron}` : 'Quartz job (trigger defined elsewhere)' });
      }
      // BackgroundService loops that are not message consumers: periodic jobs.
      if (c.bases.some((b) => /^(BackgroundService|IHostedService)$/.test(b.trim()))) {
        const ex = c.methods.get('ExecuteAsync')?.[0] ?? c.methods.get('StartAsync')?.[0];
        if (ex && !consumerLoops.has(ex) && /Task\.Delay\(|PeriodicTimer|WaitForNextTickAsync|new\s+Timer\(/.test(ex.text)) {
          const span = /(?:PeriodicTimer|Task\.Delay)\(\s*(TimeSpan\.From\w+\([^)]*\)|\d+)/.exec(ex.text)?.[1];
          addTriggered('Scheduled', `${c.name}.${ex.childForFieldName('name')!.text}`, { node: ex, cls: c }, ex, { schedule: span ? `every ${span.replace(/^TimeSpan\.From/, '').replace(/^(\w+)\((.*)\)$/, '$2 $1').toLowerCase()}${/^\d+$/.test(span) ? ' ms' : ''}` : 'background loop (hosted service)' });
        }
      }
    }
    service.coverage = { expected_endpoints: expected, extracted_endpoints: seen.size, estimated: false };
    if (isWorker && !decl && !seen.size) {
      // Hosting or messaging packages but no consumer or job: a library, not a service.
      out.services.pop();
      out.stats.csharp_services--;
      continue;
    }
    out.outbound_calls.push(...looseCalls(svc, grpcOut().rest()));
    out.datastores.push(...stores.list());
  }
  out.reach = reacher.reach();
  return out;
}
