/**
 * gRPC client calls, for every server language pack.
 *
 * A call is `stub.Method(request)`. Three things have to be found for it, usually in three different places:
 *  - the service: from the stub's constructor (`pb.NewQuotesClient(conn)`, `new Quotes.QuotesClient(channel)`,
 *    `QuotesStub(channel)`, `QuotesGrpc.newBlockingStub(channel)`, `new proto.Quotes(addr, creds)`) or its declared type;
 *  - the full method name, "/package.Service/Method": from the .proto files of the repository, or generated code;
 *  - the address: from the channel the stub was made with, through variables, fields, parameters and helper functions.
 *
 * Code is followed by name, nearest scope first: this function, its parameters (the arguments its callers pass), this
 * file, then the service. A call is recorded only when the receiver leads to a stub; one whose address cannot be read is
 * recorded with a placeholder host, and the linker can still place it by its full method name.
 */
import { read, walkFiles, type Ctx, type Node } from './common.ts';
import type { Step } from './pack.ts';

export type GrpcLang = 'go' | 'csharp' | 'python' | 'node' | 'java';

// ---------------------------------------------------------------- service definitions

/** `kind`: what streams, as Python names it: unary_unary, stream_unary, ... Unknown from generated code. */
export interface RpcDef { request: string | null; streams: boolean; kind?: string }
export interface ServiceDef { name: string; full: string; file: string; methods: Map<string, RpcDef>; fields: Map<string, string[]> }

/** Comments removed, strings kept: an option may hold a URL. */
const uncomment = (t: string) => t.replace(/"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, (m) => (/^["']/.test(m) ? m : ' '));
/** Blocks `<word> Name { ... }`, braces matched: an rpc can hold options with objects in them. */
export function protoBlocks(text: string, word: string): { name: string; body: string }[] {
  const out: { name: string; body: string }[] = [];
  for (const m of text.matchAll(new RegExp(`\\b${word}\\s+(\\w+)\\s*\\{`, 'g'))) {
    let depth = 1, i = m.index! + m[0].length;
    const from = i;
    for (let quote = ''; i < text.length && depth; i++) {
      const c = text[i];
      if (quote) { if (c === '\\') i++; else if (c === quote) quote = ''; } else if (c === '"' || c === "'") quote = c;
      else if (c === '{') depth++;
      else if (c === '}') depth--;
    }
    out.push({ name: m[1], body: text.slice(from, i - 1) });
  }
  return out;
}
export function parseProto(file: string, source: string): { services: ServiceDef[]; fields: Map<string, string[]> } {
  const t = uncomment(source);
  const pkg = /(?:^|[;}\n])\s*package\s+([\w.]+)\s*;/.exec(t)?.[1];
  const fields = new Map<string, string[]>();
  for (const b of protoBlocks(t, 'message')) fields.set(b.name, [...b.body.matchAll(/(?:^|[;{}\n])\s*(?:repeated\s+|optional\s+|required\s+)?(?:map\s*<[^>]*>|[\w.]+)\s+(\w+)\s*=\s*\d+/g)].map((x) => x[1]));
  const services = protoBlocks(t, 'service').map((b) => ({
    name: b.name, full: `${pkg ? `${pkg}.` : ''}${b.name}`, file, fields,
    methods: new Map([...b.body.matchAll(/\brpc\s+(\w+)\s*\(\s*(stream\s+)?([\w.]+)\s*\)\s*returns\s*\(\s*(stream\s+)?/g)].map((r): [string, RpcDef] => [r[1], { request: r[3].split('.').pop()!, streams: !!(r[2] || r[4]), kind: `${r[2] ? 'stream' : 'unary'}_${r[4] ? 'stream' : 'unary'}` }])),
  }));
  return { services, fields };
}

const GENERATED = /(\.pb\.go|_pb2(_grpc)?\.py|_pb\.(js|d\.ts|ts)|_grpc_pb\.(js|d\.ts)|Grpc\.(java|cs))$/;
/** Services named by generated code: a repository may hold that and not the .proto file it came from. */
function fromGenerated(file: string, t: string): ServiceDef[] {
  const by = new Map<string, ServiceDef>();
  const add = (full: string, method: string) => {
    const name = full.split('.').pop()!;
    (by.get(full) ?? by.set(full, { name, full, file, methods: new Map(), fields: new Map() }).get(full)!).methods.set(method, { request: null, streams: false });
  };
  for (const m of t.matchAll(/["']\/([\w.]+)\/(\w+)["']/g)) add(m[1], m[2]);
  const own = /\bSERVICE_NAME\s*=\s*"([\w.]+)"/.exec(t)?.[1] ?? /\b__ServiceName\s*=\s*"([\w.]+)"/.exec(t)?.[1];
  if (own) for (const m of t.matchAll(/SERVICE_NAME\s*(?:,|\+\s*'\/'\s*\+)\s*"(\w+)"|__ServiceName\s*,\s*"(\w+)"/g)) add(own, m[1] ?? m[2]);
  return [...by.values()];
}

const indexes = new WeakMap<Ctx, Map<string, ServiceDef[]>>();
/** Every gRPC service the repository defines, by simple name. */
function definitions(ctx: Ctx): Map<string, ServiceDef[]> {
  const had = indexes.get(ctx);
  if (had) return had;
  const by = new Map<string, ServiceDef[]>(), messages = new Map<string, string[]>();
  const put = (d: ServiceDef) => (by.get(d.name) ?? by.set(d.name, []).get(d.name)!).push(d);
  for (const f of walkFiles(ctx.root, (x) => x.endsWith('.proto') || GENERATED.test(x), (d) => /[\\/](bin|venv|site-packages)$/.test(d))) {
    let t: string;
    try { t = read(f); } catch { continue; }
    if (!f.endsWith('.proto')) { fromGenerated(f, t).forEach(put); continue; }
    const p = parseProto(f, t);
    p.services.forEach(put);
    for (const [k, v] of p.fields) if (!messages.has(k)) messages.set(k, v);
  }
  // A request message may live in another file than the service.
  for (const l of by.values()) for (const d of l) for (const r of d.methods.values()) if (r.request && !d.fields.has(r.request) && messages.has(r.request)) d.fields.set(r.request, messages.get(r.request)!);
  indexes.set(ctx, by);
  return by;
}
/** The service a server implements: of several with one name, the one with most of its methods, then the nearest file. */
export function servedBy(ctx: Ctx, name: string, methods: string[], file: string): ServiceDef {
  const same = (a: string) => a.replace(/_/g, '').toLowerCase(), have = new Set(methods.map(same));
  const fit = (d: ServiceDef) => [...d.methods.keys()].filter((m) => have.has(same(m))).length;
  const l = [...(definitions(ctx).get(name) ?? [])].sort((a, b) => fit(b) - fit(a) || Number(b.file.endsWith('.proto')) - Number(a.file.endsWith('.proto')) || shared(b.file, file) - shared(a.file, file));
  return l[0] ?? { name, full: name === 'Health' ? 'grpc.health.v1.Health' : name, file, methods: new Map(), fields: new Map() };
}
/** Whether the repository defines a gRPC service of this name. */
export const isService = (ctx: Ctx, name: string): boolean => definitions(ctx).has(name);
/** The name a method has in the .proto file: generated code may spell getQuote what is GetQuote there. */
export const rpcName = (d: ServiceDef, m: string): string | null => [...d.methods.keys()].find((k) => k === m) ?? [...d.methods.keys()].find((k) => k.replace(/_/g, '').toLowerCase() === m.replace(/_/g, '').toLowerCase()) ?? null;
export const rpcFields = (d: ServiceDef, m: string) => (d.fields.get(d.methods.get(m)?.request ?? '') ?? []).map((name) => ({ name, location: 'body' }));
/** Code that answers UNAUTHENTICATED somewhere checks something, even when the check could not be followed. */
export const DENIES = /\bUNAUTHENTICATED\b|\bPERMISSION_DENIED\b/;
export const UNREAD = 'it can answer UNAUTHENTICATED or PERMISSION_DENIED, on a condition that could not be followed';

const shared = (a: string, b: string) => { const x = a.split(/[\\/]/), y = b.split(/[\\/]/); let i = 0; while (i < x.length && x[i] === y[i]) i++; return i; };

// ---------------------------------------------------------------- code, by name

interface P { n: Node; file: string }
interface Call extends P { recv: Node | null; name: string; made: boolean; args: Node[]; kw: Map<string, Node>; text: string }
interface Fn extends P { name: string; params: string[] }
interface Bound extends P { /** Where it is assigned. */ at: Node }
/** The calls a value was followed through: a parameter then means what that call passed. */
type Via = Map<number, Call>;

const CALLS: Record<GrpcLang, string[]> = {
  go: ['call_expression'], python: ['call'], node: ['call_expression', 'new_expression'],
  csharp: ['invocation_expression', 'object_creation_expression', 'implicit_object_creation_expression'], java: ['method_invocation', 'object_creation_expression'],
};
const FUNCS = ['function_declaration', 'method_declaration', 'func_literal', 'function_definition', 'lambda', 'method_definition', 'arrow_function', 'function_expression', 'function', 'generator_function_declaration', 'constructor_declaration', 'local_function_statement', 'lambda_expression', 'anonymous_method_expression'];
const BINDS: Record<GrpcLang, string[]> = {
  go: ['short_var_declaration', 'assignment_statement', 'var_spec', 'const_spec', 'keyed_element', 'parameter_declaration', 'field_declaration'],
  python: ['assignment', 'as_pattern', 'named_expression', 'typed_parameter', 'typed_default_parameter', 'default_parameter'],
  node: ['variable_declarator', 'assignment_expression', 'pair', 'public_field_definition', 'field_definition', 'required_parameter', 'optional_parameter'],
  // tuple_element: how the grammar in use reads the parameters of a primary constructor, class X(Quotes.QuotesClient client)
  csharp: ['variable_declaration', 'assignment_expression', 'parameter', 'property_declaration', 'tuple_element'],
  java: ['field_declaration', 'local_variable_declaration', 'assignment_expression', 'formal_parameter'],
};
const NAME = /^(identifier|field_identifier|property_identifier|type_identifier|private_property_identifier|package_identifier)$/;
const MEMBER = /^(selector_expression|attribute|member_expression|member_access_expression|field_access|conditional_access_expression)$/;
/** Methods every stub or channel has: not calls to the service. */
const BUILTIN = /^(close|getChannel|getCallOptions|waitForReady|makeUnaryRequest|on|once|emit|then|catch|finally|toString|equals|hashCode|GetHashCode|WithHost|with[A-Z]\w*|build|shutdown\w*|Close|Dispose(Async)?|getService|bind|call|apply)$/;
/** Calls that hand on what they are called on, or their first argument. */
const PASSES = /^(with[A-Z]\w*|build|usePlaintext|useTransportSecurity|[iI]ntercept|CreateCallInvoker|executor|keepAlive\w*|maxInbound\w*|defaultLoadBalancingPolicy|enableRetry|disableRetry|userAgent|overrideAuthority|negotiationType|sslContext|idleTimeout)$/;
const WRAPS = /intercept|promisifyAll|wrap|instrument|\bnotNull\b|requireNonNull/i;
const ENV_READ = /(^|\.)(Getenv|LookupEnv|getenv|GetEnvironmentVariable)$/;
const GATE: Record<GrpcLang, RegExp> = { go: /google\.golang\.org\/grpc|pb\.New\w+Client\(/, python: /\bgrpc\b/, node: /grpc/i, csharp: /Grpc/, java: /Grpc\b|\bGrpcClient\b/ };
const open = (s: string) => /(^|[^$])\{/.test(s);

/** "dns:///quotes:50051" and the like name how to find the host, not where the call goes. */
export const bareTarget = (a: string) => a.trim().replace(/^(?:dns|passthrough|xds|discovery|kubernetes|consul|ipv4)(?::\/\/[^/]*\/|:(?!\/\/))/i, '').replace(/^(?:static|direct|kubernetes|k8s|consul|discovery):\/\//i, '');

export interface GrpcOptions {
  ctx: Ctx; lang: GrpcLang; files: { file: string; root: Node }[];
  /** The pack's own reading of a string expression. */
  str: (n: Node, file: string) => string;
  /** A value of the service's configuration. */
  cfg?: (key: string) => string | null;
}
export interface GrpcClients {
  /** What a call in a handler does, when it is a gRPC call; null when it is something else. */
  step: (call: Node, file: string) => Step[] | null;
  /** The gRPC calls no handler reached. */
  rest: () => Step[];
}
const NONE: GrpcClients = { step: () => null, rest: () => [] };

export function grpcClients(o: GrpcOptions): GrpcClients {
  const { ctx, lang } = o;
  const files = o.files.filter((f) => !GENERATED.test(f.file));
  if (!files.some((f) => GATE[lang].test(f.root.text))) return NONE;
  const defs = definitions(ctx);
  const has = (s: string) => defs.has(s);

  // ---- syntax, the same for every language from here on
  const kids = (n: Node | null | undefined) => (n?.namedChildren ?? []).filter((c) => c.type !== 'comment' && !/_comment$/.test(c.type));
  function bare(n: Node): Node {
    for (let i = 0; i < 8; i++) {
      const k = kids(n);
      if (/^(parenthesized_expression|await_expression|await|non_null_expression|postfix_unary_expression|literal_element|expression_list|equals_value_clause|argument)$/.test(n.type) && k.length) n = n.type === 'argument' || n.type === 'equals_value_clause' ? k.at(-1)! : k[0];
      else if (n.type === 'unary_expression' && /^[&*]/.test(n.text) && k.length) n = k[0];
      else if (/^(as_expression|satisfies_expression|type_assertion_expression)$/.test(n.type) && k.length) n = k[0];
      else if (n.type === 'cast_expression') n = n.childForFieldName('value') ?? k.at(-1)!;
      else break;
    }
    return n;
  }
  const tail = (n: Node): string => {
    n = bare(n);
    if (NAME.test(n.type)) return n.text;
    if (n.type === 'object_pattern' || n.type === 'array_pattern') return '';
    return MEMBER.test(n.type) ? /([\w$#]+)\s*$/.exec(n.text)?.[1] ?? '' : '';
  };
  const isMember = (n: Node) => MEMBER.test(bare(n).type);
  function parse(n: Node, file: string): Call | null {
    if (!CALLS[lang].includes(n.type)) return null;
    const made = /^(object_creation_expression|implicit_object_creation_expression|new_expression)$/.test(n.type);
    const raw = kids(n.childForFieldName('arguments') ?? n.namedChildren.find((c) => /argument_list|arguments/.test(c.type)));
    const kw = new Map<string, Node>();
    for (const a of raw) if (a.type === 'keyword_argument') kw.set(a.childForFieldName('name')!.text, a.childForFieldName('value')!);
    const args = raw.filter((a) => a.type !== 'keyword_argument').map(bare);
    const f = n.childForFieldName('function') ?? n.childForFieldName('constructor') ?? n.childForFieldName('type');
    const text = f?.text ?? '';
    if (n.type === 'method_invocation') return { n, file, recv: n.childForFieldName('object'), name: n.childForFieldName('name')!.text, made, args, kw, text: `${n.childForFieldName('object')?.text ?? ''}.${n.childForFieldName('name')!.text}` };
    if (!f) return { n, file, recv: null, name: '', made, args, kw, text };
    const g = made ? null : bare(f);
    const recv = g && MEMBER.test(g.type) ? g.childForFieldName('operand') ?? g.childForFieldName('object') ?? g.childForFieldName('expression') ?? kids(g)[0] : null;
    return { n, file, recv, name: /([\w$]+)\s*(?:<[\s\S]*>)?\s*$/.exec(text.replace(/<[\s\S]*>\s*$/, ''))?.[1] ?? '', made, args, kw, text };
  }
  const push = <T>(m: Map<string, T[]>, k: string, v: T) => { if (k) (m.get(k) ?? m.set(k, []).get(k)!).push(v); };
  const fnsAt = (n: Node): Node[] => { const l: Node[] = []; for (let p = n.parent; p; p = p.parent) if (FUNCS.includes(p.type)) l.push(p); return l; };
  const inside = (n: Node, f: Node) => n.startIndex >= f.startIndex && n.endIndex <= f.endIndex;

  const values = new Map<string, Bound[]>(), types = new Map<string, (P & { type: string; note: string })[]>();
  const fns = new Map<string, Fn[]>(), fnById = new Map<string, Fn>(), sites = new Map<string, Call[]>(), outs = new Map<string, { c: Call; i: number }[]>();
  const all: Call[] = [];
  const bind = (name: string, value: Node | null | undefined, at: Node, file: string) => { if (name && value) push(values, name, { n: bare(value), file, at }); };
  const typed = (name: string, type: string | null | undefined, at: Node, file: string, note = '') => { if (name && type) push(types, name, { n: at, file, type: type.replace(/^:\s*/, '').trim(), note }); };
  const paramName = (p: Node): string[] => {
    if (p.type === 'parameter_declaration' || p.type === 'variadic_parameter_declaration') return kids(p).filter((c) => c.type === 'identifier').map((c) => c.text);
    const nm = p.childForFieldName('name') ?? p.childForFieldName('pattern') ?? (NAME.test(p.type) ? p : kids(p).find((c) => NAME.test(c.type)));
    return nm ? [nm.text] : [];
  };
  for (const { file, root } of files) {
    for (const n of root.descendantsOfType([...new Set([...CALLS[lang], ...FUNCS, ...BINDS[lang]])]) as Node[]) {
      const c = parse(n, file);
      if (c) {
        all.push(c);
        push(sites, c.name, c);
        if (lang === 'go') (n.childForFieldName('arguments')?.namedChildren ?? []).forEach((a, i) => { if (a.type === 'unary_expression' && a.text.startsWith('&')) push(outs, tail(a), { c, i }); });
        continue;
      }
      if (FUNCS.includes(n.type)) {
        let name = n.childForFieldName('name')?.text ?? '';
        if (name === '__init__' || name === 'constructor') for (let p = n.parent; p; p = p.parent) if (/^class/.test(p.type) && p.childForFieldName('name')) { name = p.childForFieldName('name')!.text; break; }
        if (!name && n.parent?.type === 'variable_declarator') name = n.parent.childForFieldName('name')?.text ?? '';
        if (!name && n.parent && /field_definition$/.test(n.parent.type)) name = (n.parent.childForFieldName('name') ?? n.parent.childForFieldName('property'))?.text ?? '';
        const ps = n.childForFieldName('parameters');
        const params = (ps && !NAME.test(ps.type) ? kids(ps) : [ps ?? n.childForFieldName('parameter')].filter((x): x is Node => !!x)).flatMap(paramName).filter((x) => !(lang === 'python' && /^(self|cls)$/.test(x)));
        const f: Fn = { n, file, name, params };
        fnById.set(`${file}:${n.startIndex}:${n.endIndex}`, f);
        push(fns, name, f);
        continue;
      }
      switch (n.type) {
        case 'short_var_declaration': case 'assignment_statement': {
          const l = kids(n.childForFieldName('left')), r = kids(n.childForFieldName('right'));
          l.forEach((x, i) => bind(tail(x), r.length === l.length ? r[i] : i ? null : r[0], n, file));
          break;
        }
        case 'var_spec': case 'const_spec': {
          const v = n.childForFieldName('value'), vs = v?.type === 'expression_list' ? kids(v) : v ? [v] : [];
          kids(n).filter((c) => c.type === 'identifier').forEach((x, i) => { bind(x.text, vs[i], n, file); typed(x.text, n.childForFieldName('type')?.text, n, file); });
          break;
        }
        case 'keyed_element': { const k = kids(n); if (k.length === 2) bind(tail(k[0]), k[1], n, file); break; }
        case 'parameter_declaration': case 'field_declaration':
          if (lang === 'go') { for (const x of kids(n).filter((c) => c.type === 'identifier' || c.type === 'field_identifier')) typed(x.text, n.childForFieldName('type')?.text, n, file); break; }
        // falls through: a Java field
        case 'local_variable_declaration': {
          const note = kids(n).find((c) => c.type === 'modifiers')?.text ?? '';
          for (const d of kids(n).filter((c) => c.type === 'variable_declarator')) {
            const nm = d.childForFieldName('name')?.text ?? '';
            bind(nm, d.childForFieldName('value'), n, file);
            typed(nm, n.childForFieldName('type')?.text, n, file, note);
          }
          break;
        }
        case 'variable_declaration':
          for (const d of kids(n).filter((c) => c.type === 'variable_declarator')) {
            const k = kids(d), nm = (d.childForFieldName('name') ?? k[0])?.text ?? '';
            if (k.length > 1) bind(nm, k.at(-1), d, file);
            typed(nm, n.childForFieldName('type')?.text, d, file);
          }
          break;
        case 'as_pattern': { const k = kids(n); if (k.length > 1) bind(k.at(-1)!.text, k[0], n, file); break; }
        case 'pair': bind((n.childForFieldName('key')?.text ?? '').replace(/^['"]|['"]$/g, ''), n.childForFieldName('value'), n, file); break;
        default: {
          const left = n.childForFieldName('left') ?? n.childForFieldName('name') ?? n.childForFieldName('property') ?? n.childForFieldName('pattern') ?? kids(n)[0];
          const nm = left ? tail(left) : '';
          bind(nm, n.childForFieldName('right') ?? n.childForFieldName('value'), n, file);
          typed(nm, n.childForFieldName('type')?.text, n, file, kids(n).find((c) => c.type === 'modifiers')?.text ?? '');
        }
      }
    }
  }

  /** What a name stands for at a place in the code: values assigned to it, or the parameter it is. */
  function meaning(name: string, at: P, member: boolean): { values: Bound[] } | { fn: Fn; i: number } | null {
    const cands = (values.get(name) ?? []).filter((v) => !(v.file === at.file && inside(at.n, v.at)));
    if (!member) {
      for (const f of fnsAt(at.n)) {
        const own = cands.filter((v) => v.file === at.file && inside(v.at, f));
        const before = own.filter((v) => v.at.startIndex < at.n.startIndex);
        if (before.length || own.length) return { values: before.length ? before : own };
        const fn = fnById.get(`${at.file}:${f.startIndex}:${f.endIndex}`), i = fn?.params.indexOf(name) ?? -1;
        if (fn && i >= 0) return { fn, i };
      }
    }
    const here = cands.filter((v) => v.file === at.file);
    if (here.length) return { values: here };
    // A constructor parameter that is a field at once: constructor(private quotes: ...), class X(channel)
    if (member || lang === 'csharp') for (const l of fns.values()) for (const fn of l) if (fn.file === at.file && /^(method_definition|constructor_declaration)$/.test(fn.n.type) && fn.params.includes(name)) return { fn, i: fn.params.indexOf(name) };
    return cands.length ? { values: cands } : null;
  }
  const returned = (fn: Fn): P[] => {
    const body = fn.n.childForFieldName('body') ?? kids(fn.n).find((c) => c.type === 'arrow_expression_clause');
    if (!body) return [];
    if (body.type === 'arrow_expression_clause') return [{ n: bare(kids(body)[0]), file: fn.file }];
    if (!/block|body/.test(body.type)) return [{ n: bare(body), file: fn.file }];
    return (body.descendantsOfType(['return_statement', 'yield']) as Node[]).filter((r) => fnsAt(r)[0]?.id === fn.n.id || fnsAt(r)[0]?.startIndex === fn.n.startIndex).map((r) => kids(r)[0]).filter(Boolean).map((r) => ({ n: bare(kids(r)[0] && r.type === 'expression_list' ? kids(r)[0] : r), file: fn.file }));
  };
  const argOf = (c: Call, fn: Fn, i: number): Node | null => c.args[i] ?? c.kw.get(fn.params[i]) ?? null;
  const callersOf = (fn: Fn, via: Via) => (via.has(fn.n.startIndex) ? [via.get(fn.n.startIndex)!] : (sites.get(fn.name) ?? []).slice(0, 12));
  const calledFns = (c: Call) => (fns.get(c.name) ?? []).filter((f) => f.params.length >= c.args.length || !f.params.length);
  const step1 = (via: Via, fn: Fn, c: Call): Via => new Map(via).set(fn.n.startIndex, c);

  /** Follows an expression back to the calls `want` recognises. */
  function trace<T>(p: P, want: (c: Call, via: Via) => T | null, via: Via = new Map(), seen = new Set<string>(), depth = 0): T[] {
    const n = bare(p.n), id = `${p.file}:${n.startIndex}:${n.endIndex}:${[...via.values()].map((c) => c.n.startIndex)}`;
    if (depth > 10 || seen.has(id)) return [];
    seen.add(id);
    const go = (q: P, v = via) => trace(q, want, v, seen, depth + 1);
    if (/^(conditional_expression|ternary_expression|binary_expression|boolean_operator|assignment_expression)$/.test(n.type)) return kids(n).flatMap((k) => go({ n: k, file: p.file }));
    const c = parse(n, p.file);
    if (c) {
      const hit = want(c, via);
      if (hit) return [hit];
      if (c.recv && PASSES.test(c.name)) { const r = go({ n: c.recv, file: p.file }); if (r.length) return r; }
      if (WRAPS.test(c.name)) { const r = c.args.slice(0, 2).flatMap((a) => go({ n: a, file: p.file })); if (r.length) return r; }
      if (c.made) return [];
      return calledFns(c).flatMap((f) => returned(f).flatMap((r) => go(r, step1(via, f, c))));
    }
    const name = tail(n);
    if (!name) return [];
    const m = meaning(name, { n, file: p.file }, isMember(n));
    if (m && 'values' in m) { const r = m.values.flatMap((v) => go({ n: v.n, file: v.file })); if (r.length) return r; }
    // Go: connect(ctx, &s.quotesConn, addr) fills the variable
    for (const { c: by, i } of outs.get(name) ?? []) for (const f of calledFns(by)) {
      const r = (values.get(f.params[i]) ?? []).filter((v) => v.file === f.file && inside(v.at, f.n)).flatMap((v) => go({ n: v.n, file: v.file }, step1(via, f, by)));
      if (r.length) return r;
    }
    if (m && 'fn' in m) return callersOf(m.fn, via).flatMap((s) => { const a = argOf(s, m.fn, m.i); return a ? go({ n: a, file: s.file }) : []; });
    return [];
  }

  /** An address as text, with ${env:X} and ${cfg:x} for what is set at deployment and {name} for what could not be read. */
  function text(p: P, via: Via = new Map(), depth = 0): string {
    const n = bare(p.n);
    if (/^[\d_]+$/.test(n.text)) return n.text.replace(/_/g, '');
    if (depth > 10) return '{?}';
    const at = (x: Node, v = via): string => text({ n: x, file: p.file }, v, depth + 1);
    const c = parse(n, p.file);
    if (c) {
      if (ENV_READ.test(c.text) && c.args[0]) { const k = at(c.args[0]); if (!open(k)) return `\${env:${k}}`; }
      if (/^Ur[il]$/.test(c.name) && c.made && c.args[0]) return at(c.args[0]);
      if (/(^|\.)URI\.create$|(^|\.)strings\.TrimSpace$/.test(c.text) && c.args[0]) return at(c.args[0]);
      if (/(^|\.)JoinHostPort$/.test(c.text) && c.args.length === 2) return `${at(c.args[0])}:${at(c.args[1])}`;
      if (/^(flag|pflag)\.String$/.test(c.text) && c.args[1]) return at(c.args[1]);
      const fmt = /(^|\.)(Sprintf|format|Format)$/.test(c.text) && c.args.length > 1 ? at(c.args[0]) : null;
      if (fmt && /%[-+0-9.]*[svdq]|\{\d*\}/.test(fmt)) { let i = 1; return fmt.replace(/%[-+0-9.]*[svdq]|(?<!\$)\{(\d*)\}/g, (_x, k) => { const a = c.args[k ? Number(k) + 1 : i++]; return a ? at(a) : '{?}'; }); }
    }
    if (/^binary_(expression|operator)$/.test(n.type) && n.childForFieldName('left') && n.childForFieldName('right')) {
      const l = n.childForFieldName('left')!, r = n.childForFieldName('right')!;
      const op = n.text.slice(l.endIndex - n.startIndex, r.startIndex - n.startIndex);
      if (/\+/.test(op)) return at(l) + at(r);
      if (/\?\?|\|\|/.test(op)) { const lv = at(l), env = /^\$\{env:([^}:]+)\}$/.exec(lv)?.[1]; return env ? `\${env:${env}:${at(r)}}` : open(lv) ? at(r) : lv; }
    }
    // Every value a name may have, before the pack's own answer: that one takes the last.
    const nm = tail(n), direct = nm ? named(nm, isMember(n)) : null;
    if (direct != null) return direct;
    const s = o.str(n, p.file).replace(/(^|[^$])\{(\d+)\}/g, '$1$2');
    if (!open(s)) return s;
    function named(name: string, member: boolean): string | null {
      const m = meaning(name, { n, file: p.file }, member);
      const got: string[] = [];
      if (m && 'values' in m) for (const v of m.values) got.push(text({ n: v.n, file: v.file }, via, depth + 1));
      for (const { c: by, i } of outs.get(name) ?? []) {
        if (/(^|\.)StringVar$/.test(by.text) && by.args[2]) got.push(text({ n: by.args[2], file: by.file }, via, depth + 1));
        for (const f of calledFns(by)) for (const v of (values.get(f.params[i]) ?? []).filter((x) => x.file === f.file && inside(x.at, f.n))) got.push(text({ n: v.n, file: v.file }, step1(via, f, by), depth + 1));
      }
      if (m && 'fn' in m) for (const x of callersOf(m.fn, via)) { const a = argOf(x, m.fn, m.i); if (a) got.push(text({ n: a, file: x.file }, via, depth + 1)); }
      const known = [...new Set(got.filter((x) => x && !open(x)))];
      // An address read from the environment, with a default assigned when it is empty.
      const env = known.find((x) => /^\$\{env:[^}:]+\}$/.test(x));
      if (env && known.length === 2) return `${env.slice(0, -1)}:${known.find((x) => x !== env)}}`;
      return known.length === 1 ? known[0] : null;
    }
    if (nm) return `{${nm}}`;
    if (c) {
      const got = [...new Set(calledFns(c).flatMap((f) => returned(f).map((r) => text(r, step1(via, f, c), depth + 1))).filter((x) => x && !open(x)))];
      return got.length === 1 ? got[0] : s;
    }
    return s.replace(/(^|[^$])\{([A-Za-z_][\w.]*)\}/g, (all0, pre, x: string) => { const v = named(x.split('.').pop()!, x.includes('.')); return v == null ? all0 : pre + v; });
  }

  // ---- stubs and channels, per language
  interface Target { addr: string; tls: boolean | null }
  interface Stub extends Target { service: string }
  const around = (c: Call) => fnsAt(c.n)[0]?.text ?? c.n.parent?.parent?.text ?? c.n.text;
  const conf = (name: string): Target | null => {
    const get = (k: string) => o.cfg?.(k) ?? null;
    const q = get(`quarkus.grpc.clients.${name}.host`);
    if (q) return { addr: `${q}:${get(`quarkus.grpc.clients.${name}.port`) ?? '9000'}`, tls: null };
    const a = get(`grpc.client.${name}.address`) ?? get(`spring.grpc.client.channels.${name}.address`) ?? get('grpc.client.GLOBAL.address');
    const mode = get(`grpc.client.${name}.negotiationType`) ?? get(`grpc.client.${name}.negotiation-type`) ?? get(`spring.grpc.client.channels.${name}.negotiation-type`);
    return a ? { addr: a, tls: mode ? !/plaintext/i.test(mode) : null } : null;
  };
  function channel(c: Call, via: Via): Target | null {
    const at = (n: Node | null | undefined) => (n ? text({ n, file: c.file }, via) : '{?}');
    if (lang === 'go' && /^(Dial|DialContext|DialInsecure|NewClient)$/.test(c.name) && /grpc/i.test(c.recv?.text ?? '')) {
      const t = around(c);
      const a = c.args[c.name === 'DialContext' || (c.name === 'DialInsecure' && c.args.length > 1) ? 1 : 0];
      const end = /WithEndpoint\(/.test(a?.text ?? '') ? parse(a, c.file)?.args[0] : a;
      return { addr: at(end), tls: /insecure\.NewCredentials|WithInsecure\(|DialInsecure/.test(t) ? false : /WithTransportCredentials/.test(t) ? true : null };
    }
    if (lang === 'python' && /^(in)?secure_channel$/.test(c.name)) return { addr: at(c.args[0] ?? c.kw.get('target')), tls: c.name === 'secure_channel' };
    if (lang === 'csharp') {
      if (c.name === 'ForAddress' && /GrpcChannel$/.test(c.recv?.text ?? '')) return { addr: at(c.args[0]), tls: null };
      if (c.made && c.name === 'Channel' && /Credentials/.test(c.n.text)) return { addr: c.args.length > 2 ? `${at(c.args[0])}:${at(c.args[1])}` : at(c.args[0]), tls: !/ChannelCredentials\.Insecure/.test(c.n.text) };
    }
    if (lang === 'java') {
      if (/^createChannel$/.test(c.name) && c.args[0]) { const n = at(c.args[0]); return conf(n) ?? { addr: n, tls: null }; }
      const pair = /^(forAddress|newChannelBuilderForAddress)$/.test(c.name), one = /^(forTarget|newChannelBuilder)$/.test(c.name);
      if (!(pair || one) || !/ChannelBuilder$|(^|\.)Grpc$/.test(c.recv?.text ?? '')) return null;
      const t = around(c);
      return { addr: pair && c.args.length > 1 ? `${at(c.args[0])}:${at(c.args[1])}` : at(c.args[0]), tls: /usePlaintext\(\s*(true)?\s*\)|InsecureChannelCredentials/.test(t) ? false : /useTransportSecurity|TlsChannelCredentials|sslContext/.test(t) ? true : null };
    }
    return null;
  }
  /** Service named by a client type or constructor. */
  function clientType(t: string): string | null {
    t = t.replace(/\?$/, '').replace(/^\*/, '').trim();
    const go = lang === 'go' ? /^(?:(\w+)\.)?(\w+)Client$/.exec(t) : null;
    if (go) return has(go[2]) || /pb\d*$/i.test(go[1] ?? '') ? go[2] : null;
    if (lang === 'csharp') { const m = /(?:^|\.)(\w+)\.\1Client$/.exec(t)?.[1]; if (m) return m; const s = /(?:^|\.)(\w+)Client$/.exec(t)?.[1]; return s && has(s) ? s : null; }
    if (lang === 'java') return /(?:^|\.)(\w+)Grpc\.\w*Stub$/.exec(t)?.[1] ?? null;
    if (lang === 'python') { const m = /^['"]?(?:(\w+)\.)*?(\w+?)(?:Async)?Stub['"]?$/.exec(t); return m && (has(m[2]) || /_pb2_grpc\b/.test(t)) ? m[2] : null; }
    if (lang === 'node') { const s = /(?:^|\.)(\w+)Client$/.exec(t)?.[1]; return s && has(s) ? s : null; }
    return null;
  }
  const only = (l: Target[]): Target[] => [...new Map(l.map((x) => [x.addr, x])).values()].slice(0, 3);
  const noAddress = (service: string): Target => ({ addr: `{${service} address}`, tls: null });
  /** NestJS: options of the gRPC client registered in a module or a @Client decorator. */
  const nestTargets = (): Target[] => files.flatMap(({ file, root }) => (/Transport\.GRPC/.test(root.text) ? (root.descendantsOfType('object') as Node[]) : []).filter((x) => kids(x).some((k) => k.type === 'pair' && /Transport\.GRPC/.test(k.childForFieldName('value')?.text ?? ''))).flatMap((x) => {
    const url = (x.descendantsOfType('pair') as Node[]).find((k) => k.childForFieldName('key')?.text === 'url')?.childForFieldName('value');
    // The same shape in connectMicroservice() is the address this service listens on.
    const listens = (() => { for (let q = x.parent; q; q = q.parent) if (/createMicroservice|connectMicroservice/.test(q.type === 'call_expression' ? q.childForFieldName('function')!.text : '')) return true; return false; })();
    return url && !listens ? [{ addr: text({ n: url, file }), tls: /createSsl/.test(x.text) }] : [];
  }));
  function stub(c: Call, via: Via): Stub[] | null {
    const of = (service: string, chan: Node | null | undefined): Stub[] => {
      let t = chan ? only(trace({ n: chan, file: c.file }, channel, via)) : [];
      // A channel handed in by dependency injection: nobody calls this function, and the service makes one channel.
      if (!t.length && chan && /^(java|csharp)$/.test(lang) && tail(chan)) {
        const m = meaning(tail(chan), { n: chan, file: c.file }, isMember(chan));
        if (m && 'fn' in m && !callersOf(m.fn, via).length) { const every = only(all.map((x) => channel(x, new Map())).filter((x): x is Target => !!x)); if (every.length === 1) t = every; }
      }
      return (t.length ? t : [noAddress(service)]).map((x) => ({ service, ...x }));
    };
    if (lang === 'go') {
      const s = !c.made && c.args.length === 1 ? /^New(\w+)Client$/.exec(c.name)?.[1] : null;
      if (!s) return null;
      if (has(s) || (/pb\d*$/i.test(c.recv?.text ?? '') && s !== 'Health')) return of(s, c.args[0]);
      const t = s === 'Health' ? [] : only(trace({ n: c.args[0], file: c.file }, channel, via));
      return t.length ? t.map((x) => ({ service: s, ...x })) : null;
    }
    if (lang === 'java') { const s = /^new\w*Stub$/.test(c.name) ? /(?:^|\.)(\w+)Grpc$/.exec(c.recv?.text ?? '')?.[1] : null; return s ? of(s, c.args[0]) : null; }
    if (lang === 'python') { const s = /Stub$/.test(c.name) ? clientType(c.text) ?? (trace({ n: c.args[0] ?? c.n, file: c.file }, channel, via).length ? c.name.slice(0, -4) : null) : null; return s ? of(s, c.args[0] ?? c.kw.get('channel')) : null; }
    if (lang === 'csharp') { const s = c.made ? clientType(c.text) : null; return s ? of(s, c.args[0]) : null; }
    if (c.name === 'getService' && c.args[0] && /ClientGrpc|Transport\.GRPC/.test(files.find((f) => f.file === c.file)!.root.text)) {
      const s = text({ n: c.args[0], file: c.file }, via), t = only(nestTargets());
      return open(s) ? null : (t.length === 1 ? t : [noAddress(s)]).map((x) => ({ service: s, ...x }));
    }
    if (!c.made || !c.args.length || !/^[A-Z]/.test(c.name)) return null;
    const cred = c.args[1] ? [c.args[1].text, ...(tail(c.args[1]) ? (values.get(tail(c.args[1])) ?? []).map((v) => v.n.text) : [])].join(' ') : '';
    const s = has(c.name) ? c.name : /Client$/.test(c.name) ? c.name.slice(0, -6) : c.name;
    if (!/credentials\b|createInsecure|createSsl/i.test(cred) || !s) return null;
    return [{ service: s, addr: text({ n: c.args[0], file: c.file }, via), tls: /createInsecure/.test(cred) ? false : /createSsl|combineChannel/.test(cred) ? true : null }];
  }

  // Where the stubs of each service go, for code that only knows a stub by its type.
  const made = new Map<string, Target[]>();
  for (const c of all) {
    for (const s of stub(c, new Map()) ?? []) push(made, s.service, s as Target);
    // C#: services.AddGrpcClient<Quotes.QuotesClient>(o => o.Address = new Uri(...))
    const g = lang === 'csharp' ? /AddGrpcClient<\s*([\w.]+)\s*>$/.exec(c.text)?.[1] : null;
    const s = g ? clientType(g) : null;
    if (!s) continue;
    const a = (c.n.descendantsOfType('assignment_expression') as Node[]).find((x) => tail(x.childForFieldName('left')!) === 'Address')?.childForFieldName('right');
    push(made, s, a ? { addr: text({ n: a, file: c.file }), tls: null } : noAddress(s));
  }
  for (const l of types.values()) for (const t of l) {
    const s = clientType(t.type);
    if (!s) continue;
    // Spring and Quarkus: @GrpcClient("quotes") on the stub; without a configured address the name is the host
    const by = /@GrpcClient\s*(?:\(\s*(?:value\s*=\s*)?"([^"]+)"\s*\))?/.exec(t.note);
    if (by) push(made, s, conf(by[1] ?? '') ?? { addr: by[1] ?? `{${s} address}`, tls: null });
    else if (!made.has(s)) made.set(s, []);
  }
  if (!made.size) return NONE;
  // Methods worth a closer look; a stub of a service nothing defines can have any.
  const known = new Set([...made.keys()].flatMap((s) => (defs.get(s) ?? []).flatMap((d) => [...d.methods.keys()].map((m) => m.toLowerCase()))));
  const anything = [...made.keys()].some((s) => !has(s));

  function rpc(service: string, name: string, file: string): { path: string; def: RpcDef | null; fields: string[] } | null {
    const plain = lang === 'csharp' ? name.replace(/Async$/, '') : name;
    const l = (defs.get(service) ?? []).flatMap((d) => {
      const m = [...d.methods.keys()].find((k) => k === name) ?? [...d.methods.keys()].find((k) => k === plain) ?? (lang === 'node' || lang === 'java' ? [...d.methods.keys()].find((k) => k.replace(/_/g, '').toLowerCase() === plain.toLowerCase()) : undefined);
      return m ? [{ d, m }] : [];
    }).sort((a, b) => shared(b.d.file, file) - shared(a.d.file, file) || Number(b.d.file.endsWith('.proto')) - Number(a.d.file.endsWith('.proto')));
    if (l[0]) { const def = l[0].d.methods.get(l[0].m)!; return { path: `/${l[0].d.full}/${l[0].m}`, def, fields: def.request ? l[0].d.fields.get(def.request) ?? [] : [] }; }
    if (has(service) || BUILTIN.test(name)) return null;
    return { path: `/${service}/${lang === 'node' || lang === 'java' ? plain[0].toUpperCase() + plain.slice(1) : plain}`, def: null, fields: [] };
  }
  const FORWARDS = /FromIncomingContext|\.Header\.Get\(|GetHeader\(|req(uest)?\.(headers|get\()|invocation_metadata|Request\.Headers|RequestHeaders|call\.metadata|getHeader\(/;
  const hit = new Set<string>(), idOf = (n: Node, file: string) => `${file}:${n.startIndex}:${n.endIndex}`;

  function step(node: Node, file: string): Step[] | null {
    let c = parse(node, file);
    if (!c || c.made) return null;
    // promisify(client.getQuote).bind(client)(request), at the call or kept in a variable
    if (lang === 'node' && (!c.recv || !known.has(c.name.toLowerCase()))) {
      const f = bare(node.childForFieldName('function')!);
      const [method] = trace({ n: f, file }, (x) => (/(^|\.)promisify$/.test(x.text) && x.args[0] && isMember(x.args[0]) ? { n: x.args[0], file: x.file } : x.name === 'bind' && x.recv ? trace({ n: x.recv, file: x.file }, (y) => (/(^|\.)promisify$/.test(y.text) && y.args[0] && isMember(y.args[0]) ? { n: y.args[0], file: y.file } : null))[0] ?? null : null));
      if (method && !/(^|\.)promisify$/.test(c.text)) c = { ...c, file: method.file, recv: method.n.childForFieldName('object'), name: tail(method.n) };
    }
    if (!c.recv || !c.name || (!anything && !known.has(c.name.toLowerCase()) && !known.has(c.name.replace(/Async$/, '').toLowerCase()))) return null;
    let stubs = trace({ n: c.recv, file: c.file }, stub).flat();
    if (!stubs.length) {
      let r = bare(c.recv);
      for (let q = parse(r, c.file); q?.recv && PASSES.test(q.name); q = parse(r, c.file)) r = bare(q.recv);
      const fs = fnsAt(node), nm = tail(r), member = isMember(r);
      // A parameter's type holds inside its function; a constructor's parameter also speaks for the field it fills.
      const l = (nm ? types.get(nm) ?? [] : []).filter((t) => {
        if (!/parameter/.test(t.n.type)) return true;
        const f = fnsAt(t.n)[0];
        return !f || (t.file === c!.file && inside(node, f)) || ((member || lang === 'csharp') && t.file === c!.file && /^(constructor|__init__)$|^$/.test(f.type === 'constructor_declaration' ? '' : f.childForFieldName('name')?.text ?? 'x'));
      });
      const near = [...fs.map((f) => l.filter((t) => t.file === c!.file && inside(t.n, f))), l.filter((t) => t.file === c!.file), l].find((x) => x.length) ?? [];
      const services = [...new Set(near.map((t) => clientType(t.type)))];
      if (services.length !== 1 || !services[0]) return null;
      const s = services[0], by = near.map((t) => /@GrpcClient\s*\(\s*(?:value\s*=\s*)?"([^"]+)"/.exec(t.note)?.[1]).find(Boolean);
      const t = by ? [conf(by) ?? { addr: by, tls: null }] : only((made.get(s) ?? []).filter((x) => !open(x.addr)));
      // Several addresses for one service: which one this stub uses is not known.
      stubs = [{ service: s, ...(t.length === 1 ? t[0] : noAddress(s)) }];
    }
    const out: Step[] = [];
    const cite = ctx.cite(file, node), fn = fnsAt(node).at(-1)?.text ?? '';
    for (const s of new Map(stubs.map((x) => [`${x.service}|${x.addr}`, x])).values()) {
      const m = rpc(s.service, c.name, file);
      if (!m) continue;
      let addr = bareTarget(s.addr);
      const web = /^(https?):\/\//i.exec(addr)?.[1].toLowerCase();
      addr = addr.replace(/^https?:\/\//i, '').replace(/\/+$/, '');
      const tls = web ? web === 'https' : s.tls;
      out.push({
        kind: 'call', protocol: 'gRPC', method: 'POST', url: `${tls ? 'grpcs' : 'grpc'}://${addr}${m.path}`, path: m.path, tls: tls ?? undefined, summary: `gRPC ${m.path.slice(1)}`, citation: cite,
        forwardsAuth: /authorization/i.test(fn) && /metadata|Headers/i.test(fn) && FORWARDS.test(fn), fields: m.fields.map((name) => ({ name })),
      });
    }
    if (!out.length) return null;
    hit.add(idOf(node, file));
    return out;
  }
  return {
    step,
    rest: () => all.filter((c) => !c.made && !hit.has(idOf(c.n, c.file))).flatMap((c) => step(c.n, c.file) ?? []),
  };
}

/** Outbound calls no endpoint makes: at start-up, in a job, or in a handler that could not be reached. */
export function looseCalls(svc: string, steps: Step[]): any[] {
  const seen = new Set<string>();
  return steps.flatMap((s) => {
    const key = `${svc}|${s.citation.file_path}:${s.citation.line_start}|${s.url}`;
    if (seen.has(key)) return [];
    seen.add(key);
    return [{ key, service: svc, source_endpoint: null, protocol: s.protocol, method: s.method, url_template: s.url, path: s.path, ...(s.tls != null ? { tls: s.tls } : {}), auth: { identity_propagation: s.forwardsAuth ? 'forwarded_user_token' : 'Unknown', source: 'parser' }, request_fields: s.fields ?? [], citations: [s.citation] }];
  });
}
