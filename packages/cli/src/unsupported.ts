/**
 * What the scan did not read. After the language packs ran, this looks for frameworks and languages none of them
 * handles, source files outside every service, and services that seem to define endpoints although none came out.
 * An empty result must not pass for a clean one.
 *
 * To support a new framework in a pack, delete its row here; to report another one, add a row to MARKERS. Markers are
 * matched on the code alone (see codeOf): one inside a comment or a string does not count.
 */
import path from 'node:path';
import { statSync } from 'node:fs';
import { isTestPath } from '@strataview/schema';
import { openRouteLines, type OpenRoute } from './node-dispatch.ts';
import { Ctx, parserFor, read, walkFiles, type Citation, type Node } from './common.ts';

/** Languages by extension. `pack`: a language pack parses it. */
const LANGS: { label: string; ext: RegExp; pack?: boolean }[] = [
  { label: 'Java', ext: /\.java$/, pack: true },
  { label: 'JavaScript', ext: /\.[cm]?jsx?$/, pack: true },
  { label: 'TypeScript', ext: /\.[cm]?tsx?$/, pack: true },
  { label: 'Python', ext: /\.py$/, pack: true },
  { label: 'Go', ext: /\.go$/, pack: true },
  { label: 'C#', ext: /\.cs$/, pack: true },
  { label: 'Kotlin', ext: /\.kt$/ },
  { label: 'Scala', ext: /\.scala$/ },
  { label: 'Groovy', ext: /\.groovy$/ },
  { label: 'Clojure', ext: /\.clj[sc]?$/ },
  { label: 'Ruby', ext: /\.rb$/ },
  { label: 'PHP', ext: /\.php$/ },
  { label: 'Rust', ext: /\.rs$/ },
  { label: 'Elixir', ext: /\.exs?$/ },
  { label: 'Erlang', ext: /\.erl$/ },
  { label: 'F#', ext: /\.fs$/ },
  { label: 'Visual Basic', ext: /\.vb$/ },
  { label: 'C/C++', ext: /\.(c|cc|cpp|cxx)$/ },
  { label: 'Swift', ext: /\.swift$/ },
  { label: 'Dart', ext: /\.dart$/ },
  { label: 'Vue', ext: /\.vue$/, pack: true },
  { label: 'Svelte', ext: /\.svelte$/, pack: true },
];

interface Marker {
  id: string;
  label: string;
  files: RegExp;
  /** In the file's code. */
  text: RegExp;
  /** server: requests come in here, so missing endpoints are missing coverage. client: a front end, whose calls are missing. */
  kind: 'server' | 'client';
  /** Counts only below a folder with one of these files (path, text): too common a shape to mean anything alone. */
  weak?: { text: RegExp; project: RegExp; content?: RegExp };
  /** Not reported for a file a pack did extract an endpoint of this protocol from. */
  unless?: RegExp;
}
const JVM = /\.(java|kt|scala|groovy)$/;
const JS = /\.([cm]?[jt]sx?|vue|svelte)$/;
const js = (pkg: string) => new RegExp(`(?:from\\s*|require\\(\\s*|import\\s*\\(?\\s*)["'](?:${pkg})(?:/[^"']*)?["']`);
/**
 * Frameworks no pack handles. Handled ones stay out: Spring (MVC, Cloud Gateway, Stream), JAX-RS, JAX-WS, Struts and
 * servlets; Express, Koa, Fastify, Restify, hapi, NestJS; React, Vue, Angular and Svelte with Next.js, Nuxt and SvelteKit;
 * Flask, FastAPI, Django, Starlette, aiohttp, Tornado; net/http, gin, echo, chi, gorilla, fiber, httprouter; ASP.NET Core.
 */
const MARKERS: Marker[] = [
  // JVM
  { id: 'play', label: 'Play Framework', files: JVM, text: /import\s+play\.(api\.)?(mvc|routing)\b/, kind: 'server' },
  { id: 'vertx', label: 'Vert.x', files: JVM, text: /import\s+io\.vertx\./, kind: 'server' },
  { id: 'micronaut', label: 'Micronaut', files: JVM, text: /import\s+io\.micronaut\.http\./, kind: 'server' },
  { id: 'ktor', label: 'Ktor', files: /\.kt$/, text: /import\s+io\.ktor\.(server|routing|application)\b/, kind: 'server' },
  { id: 'helidon', label: 'Helidon', files: JVM, text: /import\s+io\.helidon\./, kind: 'server' },
  { id: 'javalin', label: 'Javalin', files: JVM, text: /import\s+io\.javalin\./, kind: 'server' },
  { id: 'spark-java', label: 'Spark Java', files: JVM, text: /import\s+(static\s+)?spark\.(Spark|Request|Response|Route)\b/, kind: 'server' },
  { id: 'akka-http', label: 'Akka HTTP / Pekko HTTP', files: JVM, text: /import\s+(akka|org\.apache\.pekko)\.http\.(scaladsl|javadsl)\.server/, kind: 'server' },
  // gRPC, GraphQL and functions, any language
  { id: 'grpc', label: 'gRPC services', files: /\.(java|kt|scala|go|py|cs|[cm]?[jt]s)$/, text: /\bextends\s+\w+ImplBase\b|\bRegister\w+Server\(|\badd_\w+_to_server\(|\bMapGrpcService<|@GrpcService\b|\.addService\(\s*[\w.]+\.service\b/, kind: 'server', unless: /grpc/i },
  { id: 'graphql', label: 'GraphQL servers', files: /\.(java|kt|go|py|cs|rb|[cm]?[jt]s)$/, text: new RegExp(`${js('@apollo/server|apollo-server[\\w-]*|graphql-yoga|type-graphql|mercurius|express-graphql|graphql-http|@nestjs/graphql').source}|import\\s+(graphene|strawberry|ariadne)\\b|from\\s+(graphene|strawberry|ariadne)[\\w.]*\\s+import|99designs/gqlgen|graphql-go/graphql|AddGraphQLServer\\(|@(QueryMapping|MutationMapping|SchemaMapping|DgsComponent)\\b`), kind: 'server', unless: /graphql/i },
  { id: 'lambda', label: 'AWS Lambda handlers', files: /\.(java|kt|go|py|cs|[cm]?[jt]s)$/, text: new RegExp(`${js('aws-lambda|@middy/core|@aws-lambda-powertools/[\\w-]+').source}|${/(\bexports\.handler\s*=|\bexport\s+const\s+handler\s*(:[^=]+)?=)\s*(async\s*)?(function\s*\w*\s*)?\(?\s*_?event\b|\bexport\s+(async\s+)?function\s+handler\(\s*_?event\b/.source}|${/\bdef\s+\w*handler\(\s*event\s*(:[^,]+)?,\s*_?context\b|implements\s+Request(Stream)?Handler\b|\blambda\.Start(WithOptions)?\(|\bAmazon\.Lambda\.Core\b/.source}`),
    weak: { text: /\bexports\.handler\s*=|\bexport\s+(const|(async\s+)?function)\s+handler\b|\bexport\s*\{[^}]*\bhandler\b/, project: /^(serverless\.(ya?ml|[jt]s)|samconfig\.toml|template\.ya?ml)$/, content: /AWS::Serverless|AWS::Lambda|^\s*(service|provider|functions)\s*:|deploy/m }, kind: 'server', unless: /./ },
  // Node.js
  { id: 'hono', label: 'Hono', files: JS, text: js('hono'), kind: 'server' },
  { id: 'trpc', label: 'tRPC routers', files: JS, text: js('@trpc/server'), kind: 'server' },
  { id: 'feathers', label: 'Feathers', files: JS, text: js('@feathersjs/(?:feathers|express|koa)'), kind: 'server' },
  { id: 'loopback', label: 'LoopBack', files: JS, text: js('@loopback/(?:rest|core)|loopback'), kind: 'server' },
  { id: 'adonis', label: 'AdonisJS', files: JS, text: js('@adonisjs/core|@ioc:Adonis/Core'), kind: 'server' },
  { id: 'remix', label: 'Remix', files: JS, text: js('@remix-run/(?:node|server-runtime)'), kind: 'server' },
  // Python
  { id: 'py-other', label: 'Sanic, Falcon, Bottle, Pyramid, CherryPy or Litestar', files: /\.py$/, text: /^\s*(from|import)\s+(sanic|falcon|bottle|pyramid|cherrypy|litestar)\b/m, kind: 'server' },
  { id: 'wsgi', label: 'bare WSGI / ASGI apps', files: /\.py$/, text: /def\s+\w+\(\s*(self\s*,\s*)?environ\s*,\s*start_response\b|async\s+def\s+\w+\(\s*scope\s*,\s*receive\s*,\s*send\b/, kind: 'server' },
  // Go
  { id: 'go-other', label: 'Beego, Iris, fasthttp, go-zero or Hertz', files: /\.go$/, text: /"github\.com\/(astaxie\/beego|beego\/beego|kataras\/iris|valyala\/fasthttp|zeromicro\/go-zero|cloudwego\/hertz)/, kind: 'server' },
  // .NET
  { id: 'aspnet-classic', label: 'ASP.NET on .NET Framework (MVC 5, Web API 2)', files: /\.(cs|vb)$/, text: /\b(using|Imports)\s+System\.Web\.(Http|Mvc)\b/, kind: 'server' },
  { id: 'wcf', label: 'WCF services', files: /\.(cs|vb)$/, text: /[[<]ServiceContract\b/, kind: 'server' },
  { id: 'azure-functions', label: 'Azure Functions', files: /\.cs$/, text: /\[(Function|FunctionName)\(/, kind: 'server', unless: /./ },
  { id: 'servicestack', label: 'ServiceStack or Nancy', files: /\.cs$/, text: /\busing\s+(ServiceStack|Nancy)\b/, kind: 'server' },
  // Ruby, PHP, Rust, Elixir
  { id: 'rails', label: 'Ruby on Rails', files: /\.rb$/, text: /\bRails\.application\b|<\s*(ApplicationController|ActionController::(Base|API))\b/, kind: 'server' },
  { id: 'sinatra', label: 'Sinatra or Grape', files: /\.rb$/, text: /^\s*require\s+['"](sinatra|grape)|<\s*(Sinatra::Base|Grape::API)\b/m, kind: 'server' },
  { id: 'laravel', label: 'Laravel', files: /\.php$/, text: /\bIlluminate\\/, kind: 'server' },
  { id: 'symfony', label: 'Symfony', files: /\.php$/, text: /^\s*use\s+Symfony\\/m, kind: 'server' },
  { id: 'rust-web', label: 'Actix, Axum, Rocket or Warp', files: /\.rs$/, text: /\b(actix_web|axum|rocket|warp)::|#\[macro_use\]\s*extern crate rocket/, kind: 'server' },
  { id: 'phoenix', label: 'Phoenix', files: /\.exs?$/, text: /^\s*use\s+(Phoenix\.\w+|\w+Web\s*,\s*:(router|controller))/m, kind: 'server' },
];

/** Code that reads like an endpoint definition in the languages the packs parse. */
const ROUTE_LIKE = /@(Get|Post|Put|Delete|Patch|Request)Mapping\b|@(jakarta\.ws\.rs\.|javax\.ws\.rs\.)?Path\(|@WebServlet\b|\bextends\s+HttpServlet\b|\b(app|router|routes?|server|mux|api|blueprint|bp)\.(get|post|put|delete|patch|route|GET|POST|PUT|DELETE|PATCH|HandleFunc)\(\s*["'`]\/|\[Http(Get|Post|Put|Delete|Patch)\b|\.Map(Get|Post|Put|Delete|Patch)\(|\bhttp\.HandleFunc\(/;

export interface UnsupportedRow { id: string; label: string; kind: string; files: number; folders: Record<string, number>; services: string[]; example: Citation }
export interface ScanReport {
  /** One sentence per thing the scan could not read, most files first. */
  lines: string[];
  unsupported: UnsupportedRow[];
  /** Files in languages no pack parses. */
  languages: Record<string, number>;
  /** Source files outside every service: language totals, and per top-level folder. */
  outside: { files: number; by_language: Record<string, number>; by_folder: Record<string, Record<string, number>> };
  /** Services with code that looks like endpoints, but no endpoint extracted. */
  silent_services: { service: string; files: number; example: Citation }[];
  /** Declared in .strataview.yml, and no language pack recognised the code there. */
  declared_only: string[];
  /** Node.js routes that run something the scan could not follow, and show no call. */
  open_routes: { service: string; endpoint: string; why: OpenRoute['why']; example: Citation }[];
  /** `other`: settings of compose containers that are no service of this scan. */
  facts?: { attached: number; unattached: number; dropped: number; other: number; containers: string[] };
}

const plural = (n: number, one: string) => `${n} ${one}${n === 1 ? '' : 's'}`;
const byCount = (r: Record<string, number>) => Object.entries(r).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
const listed = (r: Record<string, number>, max = 5) => { const e = byCount(r); return e.slice(0, max).map(([k, n]) => `${k} ${n}`).join(', ') + (e.length > max ? `, and ${e.length - max} more` : ''); };
const inc = (r: Record<string, number>, k: string) => { r[k] = (r[k] ?? 0) + 1; };

const NOT_SOURCE = /\.min\.js$|\.d\.ts$|\.pb\.go$|_pb2(_grpc)?\.py$|\.(g|designer)\.cs$|(^|\/)[^/]*\.config\.[cm]?[jt]s$|(^|\/)(gulpfile|gruntfile)\.[jt]s$|(^|\/)(venv|env|site-packages|__pycache__|bin\/(Debug|Release)|obj|testdata|migrations|third[-_]?party|3rdparty|vendored|Pods)\//i;
const MAX_BYTES = 1_000_000;
/** Source files (tests, generated and minified files left out), relative to the scan root. */
function sources(ctx: Ctx, ignore: string[]) {
  return walkFiles(ctx.root, (f) => LANGS.some((l) => l.ext.test(f)))
    .map((f) => ({ file: f, rel: ctx.rel(f) }))
    .filter(({ rel }) => !isTestPath(rel) && !NOT_SOURCE.test(rel) && !ignore.some((d) => rel === d || rel.startsWith(`${d}/`)));
}
const langOf = (rel: string) => LANGS.find((l) => l.ext.test(rel));
// ---------------------------------------------------------------- code without its comments and strings
const GRAMMAR: [RegExp, Parameters<typeof parserFor>[0]][] = [[/\.java$/, 'java'], [/\.(tsx|[cm]?jsx?)$/, 'tsx'], [/\.[cm]?ts$/, 'typescript'], [/\.py$/, 'python'], [/\.go$/, 'go'], [/\.cs$/, 'c_sharp']];
const COMMENT = /^(comment|line_comment|block_comment|html_comment)$/;
const STRING = /^(string|template_string|string_literal|character_literal|text_block|interpreted_string_literal|raw_string_literal|rune_literal|verbatim_string_literal|interpolated_string_expression|regex|jsx_text)$/;
/** Same length and line breaks, so positions in the result are positions in the file. */
const blank = (s: string) => s.replace(/[^\n]/g, ' ');

/** The module name of an import, export-from, require() or Go import: a string that is code. */
function isModuleName(n: Node): boolean {
  const p = n.parent;
  if (!p) return false;
  if (/^(import_statement|export_statement|import_require_clause|import_spec)$/.test(p.type)) return true;
  const call = p.type === 'arguments' ? p.parent : null;
  return call?.type === 'call_expression' && /^(require|import|require\.resolve)$/.test(call.childForFieldName('function')?.text ?? '');
}
/** A string blanked but for its quotes; a leading "/" stays, because ROUTE_LIKE looks for a call with a path. */
const hollow = (s: string) => { const m = /^([^"'`]{0,3})(["'`]+)(\/?)([\s\S]*?)(["'`]*)$/.exec(s); return m ? blank(m[1]) + m[2] + m[3] + blank(m[4]) + m[5] : blank(s); };

/** Comments and strings of the languages without a grammar here. A plain string ends at its line, so an odd quote cannot hide the rest of a file. */
function blankByLine(text: string, rel: string): string {
  const ruby = /\.rb$/.test(rel), hash = /\.(rb|exs?)$/.test(rel), php = /\.php$/.test(rel), page = /\.(vue|svelte)$/.test(rel);
  const parts = [
    ruby && /^=begin\b[\s\S]*?^=end\b.*/,
    ruby && /<<[~-]?["']?([A-Z_]\w*)\b[^\n]*\n[\s\S]*?^[ \t]*\1\b/,
    php && /<<<[ \t]*["']?([A-Za-z_]\w*)\b[^\n]*\n[\s\S]*?^[ \t]*\1\b/,
    /"{3}[\s\S]*?"{3}/,
    page && /<!--[\s\S]*?-->/,
    hash ? /#[^\n]*/ : /\/\/[^\n]*|\/\*[\s\S]*?\*\//,
    php && /#(?!\[)[^\n]*/,
    /"(?:\\.|[^"\\\n])*"/,
    // Elsewhere a single quote is a character, a Rust lifetime or a Scala symbol.
    hash || php || page || /\.(groovy|dart)$/.test(rel) ? /'(?:\\.|[^'\\\n])*'/ : /'(?:\\[^\n']+|[^'\\\n])'/,
  ].filter((p): p is RegExp => !!p);
  // Only one of the two heredoc forms is ever in use, so \1 stays the first group.
  return text.replace(new RegExp(parts.map((p) => p.source).join('|'), 'gm'), (m, ...a) => {
    if (!/^["']/.test(m) || m.startsWith('"'.repeat(3))) return blank(m);
    // The name in "require 'sinatra'" or "from 'hono'" is code.
    const at = a.find((x) => typeof x === 'number') as number;
    return /(^|[^\w.])(require|require_relative|from|import)\s*\(?\s*$/.test(text.slice(Math.max(0, at - 40), at)) ? m : hollow(m);
  });
}

/**
 * C# raw strings, and before them everything that can hold quotes of its own, so that the closing quotes of one string
 * are never taken for the opening ones of the next. Group 1: the quotes of a raw string, closed by as many.
 */
const CS_QUOTED = /\/\/[^\n]*|\/\*[\s\S]*?\*\/|(?:@\$?|\$@)"(?:[^"]|"")*"|\$*("{3,})(?!")[\s\S]*?(?<!")\1(?!")|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])+'/g;

/**
 * A file's code with comments and strings blanked, module names of imports kept: from the syntax tree where there is a
 * grammar, by line patterns elsewhere. A file that cannot be parsed counts as it is: better one report too many than a
 * gap nobody sees.
 */
export async function codeOf(text: string, rel: string): Promise<string> {
  const lang = GRAMMAR.find(([re]) => re.test(rel))?.[1];
  if (!lang) return blankByLine(text, rel);
  try {
    // The C# grammar predates raw strings and would read their lines as code.
    if (lang === 'c_sharp') text = text.replace(CS_QUOTED, (m, raw) => (raw ? `""${blank(m.slice(2))}` : m));
    const tree = (await parserFor(lang)).parse(text);
    const out: string[] = [];
    let at = 0;
    const walk = (n: Node) => {
      const comment = COMMENT.test(n.type);
      if (comment || STRING.test(n.type)) {
        const s = text.slice(n.startIndex, n.endIndex);
        out.push(text.slice(at, n.startIndex), comment || n.type === 'jsx_text' ? blank(s) : isModuleName(n) ? s : hollow(s));
        at = n.endIndex;
      } else for (const k of n.children) walk(k);
    };
    walk(tree.rootNode);
    tree.delete();
    return out.join('') + text.slice(at);
  } catch {
    return text;
  }
}

/** The language most files of a folder are in. */
export function mainLanguage(ctx: Ctx, dir: string): string | null {
  const n: Record<string, number> = {};
  for (const f of walkFiles(dir, () => true)) { const l = langOf(f); if (l && !isTestPath(ctx.rel(f))) inc(n, l.label); }
  return byCount(n)[0]?.[0] ?? null;
}

/** Whether a folder holds source files outside its subfolder `except`. */
export const hasSources = (ctx: Ctx, dir: string, except: string) => walkFiles(dir, (f) => !!langOf(f) && !isTestPath(ctx.rel(f)) && !NOT_SOURCE.test(ctx.rel(f)), (d) => d === except).length > 0;

/** Folders whose own files say a weak marker is meant, per marker. */
function projectDirs(ctx: Ctx, m: Marker): string[] {
  return walkFiles(ctx.root, (f) => m.weak!.project.test(path.basename(f))).filter((f) => !m.weak!.content || m.weak!.content.test(read(f))).map((f) => ctx.rel(path.dirname(f)) || '.');
}

/** Builds the report and marks the coverage of services whose code was not fully understood as unknown. */
export async function reportSkipped(ctx: Ctx, bundle: any, o: { ignore: string[]; declaredOnly: Set<any>; extraDirs: string[]; openRoutes?: OpenRoute[] }): Promise<ScanReport> {
  const services = bundle.services.map((s: any) => ({ s, dir: (s.repo_path ?? '.') as string })).sort((a: any, b: any) => b.dir.length - a.dir.length);
  const inside = (rel: string, dir: string) => dir === '.' || rel.startsWith(`${dir}/`);
  const libs = o.extraDirs.map((d) => ctx.rel(d));
  const extracted = new Map<string, string>(); // file -> protocols of the endpoints in it
  const epCount = new Map<string, number>();
  for (const e of bundle.endpoints) {
    epCount.set(e.service, (epCount.get(e.service) ?? 0) + 1);
    for (const f of new Set([e.handler?.file, ...(e.citations ?? []).slice(0, e.protocol === 'gRPC' ? 2 : 1).map((c: any) => c?.file_path)])) if (f) extracted.set(f, `${extracted.get(f) ?? ''} ${e.protocol ?? 'REST'}`);
  }
  const rows = new Map<string, UnsupportedRow>();
  const languages: Record<string, number> = {};
  const outside = { files: 0, by_language: {} as Record<string, number>, by_folder: {} as Record<string, Record<string, number>> };
  const found = new Map<any, { server: Set<string>; labels: Set<string>; client: boolean }>();
  const routes = new Map<any, { n: number; example: Citation }>();

  const projects = new Map(MARKERS.filter((m) => m.weak).map((m) => [m, projectDirs(ctx, m)]));
  for (const { file, rel } of sources(ctx, o.ignore)) {
    const lang = langOf(rel);
    const svc = services.find((x: any) => inside(rel, x.dir))?.s ?? null;
    const top = rel.includes('/') ? rel.split('/')[0] : '.';
    if (lang && !lang.pack) inc(languages, lang.label);
    if (lang && !svc && !libs.some((d) => inside(rel, d))) {
      outside.files++;
      inc(outside.by_language, lang.label);
      inc((outside.by_folder[top] ??= {}), lang.label);
    }
    let raw: string;
    try {
      if (statSync(file).size > MAX_BYTES) continue;
      raw = read(file);
    } catch {
      continue;
    }
    const markers = MARKERS.filter((m) => m.files.test(rel) && (m.text.test(raw) || m.weak?.text.test(raw)));
    const silent = svc && lang?.pack && !epCount.get(svc.name) && !/^(Browser|Mobile)$/.test(svc.runtime?.platform ?? '') && ROUTE_LIKE.test(raw);
    // Parsed only when a marker is somewhere in the text: most files hold none.
    if (!markers.length && !silent) continue;
    const text = await codeOf(raw, rel);
    const cite = (re: RegExp) => {
      const i = re.exec(text)?.index ?? 0;
      // Matches that start with whitespace (multi-line anchors) begin on the line before.
      const line = text.slice(0, i + (/^\s*/.exec(text.slice(i))?.[0].length ?? 0)).split('\n').length;
      return ctx.citeLine(file, line, raw.split('\n')[line - 1]?.trim().slice(0, 200));
    };
    for (const m of markers) {
      const by = m.text.test(text) ? m.text : m.weak?.text.test(text) && projects.get(m)!.some((d) => inside(rel, d)) ? m.weak.text : null;
      if (by === null || (m.unless && m.unless.test(extracted.get(rel) ?? ''))) continue;
      const r = rows.get(m.id) ?? rows.set(m.id, { id: m.id, label: m.label, kind: m.kind, files: 0, folders: {}, services: [], example: cite(by) }).get(m.id)!;
      r.files++;
      inc(r.folders, top);
      if (!svc) continue;
      if (!r.services.includes(svc.name)) r.services.push(svc.name);
      const f = found.get(svc) ?? found.set(svc, { server: new Set(), labels: new Set(), client: false }).get(svc)!;
      f.labels.add(m.label);
      if (m.kind === 'server') f.server.add(rel);
      else f.client = true;
    }
    if (silent && ROUTE_LIKE.test(text)) {
      const r = routes.get(svc) ?? routes.set(svc, { n: 0, example: cite(ROUTE_LIKE) }).get(svc)!;
      r.n++;
    }
  }

  const open = (o.openRoutes ?? []).filter((x) => bundle.endpoints.includes(x.endpoint));
  const report: ScanReport = {
    lines: [], unsupported: [...rows.values()].sort((a, b) => b.files - a.files || a.id.localeCompare(b.id)), languages, outside,
    silent_services: [...routes].map(([s, r]) => ({ service: s.name, files: r.n, example: r.example })), declared_only: [...o.declaredOnly].map((s) => s.name),
    open_routes: open.map((x) => ({ service: x.endpoint.service, endpoint: x.endpoint.key, why: x.why, example: x.at })),
  };

  for (const s of bundle.services) {
    const f = found.get(s);
    const silent = routes.get(s);
    const got = epCount.get(s.name) ?? 0;
    const declared = o.declaredOnly.has(s);
    const missed = new Set([...(f?.server ?? [])]).size || silent?.n || 0;
    if (!missed && !declared && !(f?.client && !got)) continue;
    const why = [
      declared && 'declared in .strataview.yml; no language pack recognised its code',
      f && `uses ${[...f.labels].join(', ')}, which no pack handles`,
      silent && `${plural(silent.n, 'file')} ${silent.n === 1 ? 'looks' : 'look'} like endpoint definitions (e.g. ${silent.example.file_path}:${silent.example.line_start}), but none were extracted`,
    ].filter(Boolean).join('; ');
    const cov = s.coverage ?? { expected_endpoints: 0, extracted_endpoints: 0 };
    // At least one endpoint per file that defines some: a floor, hence estimated.
    s.coverage = { ...cov, expected_endpoints: (cov.expected_endpoints ?? 0) + missed, extracted_endpoints: cov.extracted_endpoints ?? got, estimated: true, status: 'unknown', notes: why };
  }

  const L = report.lines;
  if (!bundle.services.length) L.push('no service was recognised in this folder');
  for (const r of report.unsupported) L.push(`${plural(r.files, 'file')} ${r.files === 1 ? 'uses' : 'use'} ${r.label}; no pack handles ${r.files === 1 ? 'it' : 'them'} (${listed(r.folders)})`);
  for (const [l, n] of byCount(languages)) L.push(`${n} ${l} file${n === 1 ? '' : 's'}; no pack reads ${l}`);
  if (outside.files) L.push(`${plural(outside.files, 'source file')} outside every service: ${byCount(Object.fromEntries(Object.entries(outside.by_folder).map(([k, v]) => [k, Object.values(v).reduce((a, b) => a + b, 0)]))).slice(0, 8).map(([k]) => `${k === '.' ? 'scan root' : k} (${listed(outside.by_folder[k])})`).join('; ')}${Object.keys(outside.by_folder).length > 8 ? `; and ${Object.keys(outside.by_folder).length - 8} more folders` : ''}`);
  for (const s of report.silent_services) L.push(`service "${s.service}": ${plural(s.files, 'file')} ${s.files === 1 ? 'looks' : 'look'} like endpoint definitions, but no endpoint was extracted (e.g. ${s.example.file_path}:${s.example.line_start})`);
  L.push(...openRouteLines(open));
  for (const s of o.declaredOnly) {
    const inner = services.filter((x: any) => x.s !== s && inside(x.dir, s.repo_path)).map((x: any) => `${x.s.name} (${x.dir})`);
    L.push(`declared service "${s.name}" (${s.repo_path}): ${inner.length ? `its folder holds the ${inner.length === 1 ? 'service' : 'services'} ${inner.join(', ')}, and no language pack recognised the rest; declare the folder of the one you mean` : 'no language pack recognised its code'}. It is on the map without endpoints`);
  }
  return report;
}

/** The fact counts as report lines, added once the facts have their owners. */
export function reportFacts(report: ScanReport, f: NonNullable<ScanReport['facts']>) {
  report.facts = f;
  if (f.dropped) report.lines.push(`${plural(f.dropped, 'environment or config value')} left out: the scan found no service they could belong to`);
  if (f.unattached) report.lines.push(`${plural(f.unattached, 'routing fact')} ${f.unattached === 1 ? 'belongs' : 'belong'} to no service (constants in shared code, .env files outside every service)`);
  if (f.other) report.lines.push(`${plural(f.other, 'environment value')} of compose containers that are not services in this scan: ${f.containers.slice(0, 8).join(', ')}${f.containers.length > 8 ? `, and ${f.containers.length - 8} more` : ''}`);
}

// ---------------------------------------------------------------- scan --explain
export interface Considered { path: string; service: string | null; framework: string | null; reason: string }

const PKG_HANDLED = /^(express|koa|@koa\/router|koa-router|fastify|restify|hapi|@hapi\/hapi|@nestjs\/core)$/;
const PKG_WORKER = /^(kafkajs|amqplib|amqp-connection-manager|sqs-consumer|@aws-sdk\/client-sqs|node-cron|node-schedule|cron|bullmq|bull|@nestjs\/(microservices|schedule)|@grpc\/grpc-js|grpc)$/;
const BUILD_FILE = /^(package\.json|pom\.xml|build\.gradle(\.kts)?|go\.mod|.+\.csproj|requirements[\w.-]*\.txt|pyproject\.toml|Pipfile|setup\.py|setup\.cfg|manage\.py|Cargo\.toml|composer\.json|Gemfile|build\.sbt|mix\.exs)$/;

/** Why a build file did not make its folder a service. */
function passedOver(ctx: Ctx, f: string): string {
  const name = path.basename(f);
  const dir = path.dirname(f);
  let text = '';
  try {
    text = read(f);
  } catch {
    return `${name} cannot be read`;
  }
  const has = (ext: RegExp) => walkFiles(dir, (x) => ext.test(x)).length > 0;
  if (name === 'package.json') {
    let pkg: any;
    try {
      pkg = JSON.parse(text);
    } catch {
      return 'package.json is not valid JSON';
    }
    const deps = Object.keys({ ...pkg?.dependencies, ...pkg?.devDependencies });
    const other = deps.filter((d) => /^(hono|@apollo\/server|apollo-server|@feathersjs\/feathers|@loopback\/rest|@adonisjs\/core)$/.test(d));
    if (other.length) return `package.json depends on ${other.join(', ')}, which no pack handles`;
    const worker = deps.filter((d) => PKG_WORKER.test(d));
    if (worker.length) return `package.json depends on ${worker.join(', ')}, but no consumer or scheduled job was found`;
    const fw = deps.find((d) => PKG_HANDLED.test(d));
    if (fw) return `package.json depends on ${fw}, but no pack made it a service`;
    const ui = ['react-dom', 'vue', 'svelte', '@angular/core', 'solid-js', 'preact'].find((d) => deps.includes(d));
    if (ui) return `package.json has ${ui} without a page to mount on: a component library`;
    return `package.json has no server framework, browser framework or worker dependency${pkg?.workspaces ? ' (workspace root)' : ''}`;
  }
  if (name === 'pom.xml') {
    if (/<packaging>\s*pom\s*<\/packaging>/.test(text)) return 'pom.xml packaging=pom (parent)';
    return has(/\.java$/) ? 'library module: pom.xml without an application the Java pack recognises' : 'pom.xml without Java sources';
  }
  if (name.startsWith('build.gradle')) return has(/\.java$/) ? `library module: ${name} without an application the Java pack recognises` : `${name} without Java sources`;
  if (name === 'go.mod') return 'go.mod names no HTTP router or worker library, and nothing calls http.ListenAndServe, or no consumer or job was found';
  if (name.endsWith('.csproj')) return /\b(xunit|nunit|MSTest|Microsoft\.NET\.Test\.Sdk)\b/i.test(text) ? `${name} is a test project` : `library module: ${name} is not a web or worker project with endpoints, consumers or jobs`;
  if (/^(Cargo\.toml|composer\.json|Gemfile|build\.sbt|mix\.exs)$/.test(name)) return `${name}: no pack reads ${({ 'Cargo.toml': 'Rust', 'composer.json': 'PHP', Gemfile: 'Ruby', 'build.sbt': 'Scala', 'mix.exs': 'Elixir' } as Record<string, string>)[name]}`;
  return `${name} names no Python web framework, or worker libraries without a consumer or job`;
}

/** Every service, folder with a build file, and folder with source code but no build file, with the reason it was or was not taken. */
export function explainFolders(ctx: Ctx, services: any[], ignore: string[], libs: { name: string; dir: string }[] = []): Considered[] {
  const out: Considered[] = services.map((s) => ({ path: s.repo_path ?? '.', service: s.name, framework: s.framework ?? null, reason: s.detected_by }));
  const chosen = new Set(out.map((c) => c.path));
  const dirs = new Map<string, string[]>();
  for (const f of walkFiles(ctx.root, (f) => BUILD_FILE.test(path.basename(f)))) {
    const rel = ctx.rel(path.dirname(f)) || '.';
    if (!chosen.has(rel)) dirs.set(rel, [...(dirs.get(rel) ?? []), f]);
  }
  for (const [rel, files] of dirs) {
    const ignored = ignore.some((d) => rel === d || rel.startsWith(`${d}/`));
    const lib = libs.find((l) => (ctx.rel(l.dir) || '.') === rel)?.name;
    // One reason per kind of build file: setup.py next to requirements.txt says nothing new.
    out.push({ path: rel, service: null, framework: null, reason: ignored ? 'ignored in .strataview.yml' : isTestPath(rel) ? 'test folder' : lib ? `library that is part of service ${lib}` : [...new Set(files.map((f) => passedOver(ctx, f)))].join('; ') });
  }
  for (const p of ignore) if (!out.some((c) => c.path === p) && statSync(path.join(ctx.root, p), { throwIfNoEntry: false })) out.push({ path: p, service: null, framework: null, reason: 'ignored in .strataview.yml' });
  // Source files no folder above accounts for, under their topmost folder. A parent or root build file does not account for them.
  const within = (rel: string, dir: string) => dir === '.' || rel === dir || rel.startsWith(`${dir}/`);
  const known = out.filter((c) => c.service || (c.path !== '.' && !/\(parent\)|\(workspace root\)/.test(c.reason))).map((c) => c.path);
  const loose = sources(ctx, ignore).filter(({ rel }) => langOf(rel) && !known.some((d) => within(rel, d)));
  const holders = [...new Set(loose.map(({ rel }) => path.posix.dirname(rel)))].sort((a, b) => a.length - b.length);
  const tops: string[] = [];
  for (const d of holders) if (!tops.some((t) => t !== '.' && within(d, t))) tops.push(d);
  for (const top of tops) {
    if (out.some((c) => c.path === top)) continue;
    const n: Record<string, number> = {};
    for (const { rel } of loose) if (top === '.' ? !rel.includes('/') : within(rel, top)) inc(n, langOf(rel)!.label);
    const unread = Object.keys(n).filter((l) => !LANGS.find((x) => x.label === l)!.pack);
    out.push({ path: top, service: null, framework: null, reason: `${byCount(n).map(([l, c]) => `${c} ${l} file${c === 1 ? '' : 's'}`).join(', ')} without a build file${unread.length ? `; no pack reads ${unread.join(', ')}` : ' (package.json, pom.xml, requirements.txt, go.mod, ...), and no service found in the code'}` });
  }
  return out.sort((a, b) => a.path.localeCompare(b.path));
}
