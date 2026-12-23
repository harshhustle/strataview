/**
 * Pieces shared by the Python, Go and C# language packs: datastores per service, turning the steps a handler's call
 * chain collected into execution steps and outbound calls, auth summaries, and the call-chain reach record that
 * binds crypto uses to endpoints.
 */
import { callKeys, conditionField, type Ctx, type Node, type Citation } from './common.ts';
import type { Reach } from '@strataview/schema';

export const SQL_RE = /\b(select\b[\s\S]*?\bfrom|insert\s+into|update|delete\s+from)\s+[`"\[]?([\w.]+)[`"\]]?/i;
export const AUTH_NAME = /auth|jwt|token|login|logged|session|guard|protect|permission|role|admin|require_?user|current_?user|verify|bearer|oauth|secur/i;
export const ROLE_NAME = /role|admin|permission|scope|policy|claim/i;

/** One step a handler's call chain reaches: a datastore operation, an outbound call or a publish. */
export interface Step {
  kind: 'db' | 'call' | 'publish';
  engine?: string;
  container?: string | null;
  op?: string;
  protocol?: string;
  method?: string;
  url?: string;
  /** gRPC: the full method name, known even when the address is not. */
  path?: string;
  tls?: boolean;
  topic?: string;
  summary: string;
  citation: Citation;
  forwardsAuth?: boolean;
  fields?: { name: string }[];
}

/** Datastores of one service, keyed "<service>|<engine>|default". */
export class Stores {
  map = new Map<string, any>();
  constructor(public svc: string) {}
  get(engine: string, cite?: Citation) {
    const key = `${this.svc}|${engine}|default`;
    let ds = this.map.get(key);
    if (!ds) {
      ds = { key, service: this.svc, engine, instance_name: null, connection: { credential_source: 'Unknown' }, containers: [], access: [], citations: cite ? [cite] : [] };
      this.map.set(key, ds);
    }
    return ds;
  }
  /** Records a connection (host, credentials, TLS) found in code or config. */
  connect(engine: string, cite: Citation, c: { host?: string | null; password?: string | null; user?: string | null; tls?: boolean | null; url?: string | null }) {
    const ds = this.get(engine, cite);
    const conn: any = { citations: [cite], auth_method: 'Unknown', credential_source: 'Unknown' };
    const url = c.url ?? null;
    const pw = c.password ?? (url ? /:\/\/[^:/@]+:([^@]+)@/.exec(url)?.[1] ?? /(?:^|;)\s*(?:password|pwd)\s*=\s*([^;]+)/i.exec(url)?.[1] ?? null : null);
    const host = c.host ?? (url ? url.replace(/\/\/[^@/]*@/, '//').replace(/(?:^|;)\s*(?:password|pwd)\s*=[^;]*/gi, '') : null);
    if (host) conn.host = { kind: /\$\{env:/.test(host) ? 'env' : /\$\{cfg:/.test(host) ? 'config' : 'literal', value: host };
    if (pw) {
      conn.auth_method = 'Password';
      conn.credential_source = /\$\{env:/.test(pw) ? 'env' : /\$\{cfg:/.test(pw) ? 'config' : 'static_config';
      conn.has_literal_default_password = !/^\$\{(env|cfg):[^}:]+\}$/.test(pw) && !/^\{/.test(pw);
    } else if (url && !/\{|\$\{/.test(url) && /:\/\//.test(url)) conn.auth_method = 'None';
    conn.tls = c.tls ?? (url && /ssl(mode)?=(true|require|verify)|tls=true|^rediss:|encrypt=true/i.test(url) ? true : null);
    ds.connection = conn;
    return ds;
  }
  list() {
    return [...this.map.values()];
  }
}

/** Endpoints reached by each function a call chain walks through (file:start), for binding crypto uses. */
export class Reacher {
  private m = new Map<string, { file: string; start: number; end: number; eps: Set<string> }>();
  mark(ctx: Ctx, file: string, fn: Node, ep: string) {
    const rel = ctx.rel(file);
    const start = fn.startPosition.row + 1;
    const k = `${rel}:${start}`;
    const r = this.m.get(k) ?? this.m.set(k, { file: rel, start, end: fn.endPosition.row + 1, eps: new Set() }).get(k)!;
    r.eps.add(ep);
  }
  reach(): Reach {
    return { methods: [...this.m.values()].map((r) => ({ file: r.file, start: r.start, end: r.end, endpoints: [...r.eps] })), beans: [], type_uses: {} };
  }
}

/** Turns collected steps into execution steps, datastore access and outbound calls (pushed onto `calls`). */
export function emitSteps(svc: string, epKey: string, steps: Step[], stores: Stores, calls: any[]) {
  const exec: any[] = [];
  let order = 1;
  const seen = new Set<string>();
  const keyFor = callKeys();
  for (const s of steps) {
    if (s.kind === 'db') {
      const ds = stores.get(s.engine!);
      const container = s.container ?? null;
      if (container && !ds.containers.some((c: any) => c.name === container))
        ds.containers.push({ name: container, kind: s.engine === 'MongoDB' ? 'collection' : s.engine === 'Redis' ? 'key_pattern' : 'table', schema_source: 'inferred_from_code', fields: s.fields ?? [], citations: [s.citation] });
      const sk = `db:${s.citation.file_path}:${s.citation.line_start}`;
      if (seen.has(sk)) continue;
      seen.add(sk);
      exec.push({ step_order: order++, step_type: 'DB_Query', target_type: 'datastore', target_ref: `${ds.key}#${container ?? ''}`, operation: s.op, summary: s.summary, citation: s.citation, ...conditionField(s.citation) });
      if (container && !ds.access.some((a: any) => a.endpoint === epKey && a.container === container && a.operation === s.op)) ds.access.push({ endpoint: epKey, container, operation: s.op });
    } else {
      const ck = keyFor(`${s.citation.file_path}:${s.citation.line_start}@${epKey}`, s);
      if (!ck) continue;
      calls.push({
        key: ck, service: svc, source_endpoint: epKey, step_order: order, protocol: s.protocol, method: s.method, url_template: s.url, ...(s.path ? { path: s.path } : {}), ...(s.tls != null ? { tls: s.tls } : {}), topic: s.topic, is_async: s.kind === 'publish' || undefined,
        auth: { identity_propagation: s.forwardsAuth ? 'forwarded_user_token' : 'Unknown', source: 'parser' }, request_fields: s.fields ?? [], citations: [s.citation], ...conditionField(s.citation),
      });
      exec.push({ step_order: order++, step_type: s.kind === 'publish' ? 'Publish_Event' : 'Outbound_Call', target_type: 'outbound_call', target_ref: ck, summary: s.summary, citation: s.citation, ...conditionField(s.citation) });
    }
  }
  return exec;
}

export interface AuthSignals { jwt: boolean; authHeader: boolean; session: boolean; cookie: boolean; validators: Set<string> }
export const newSignals = (): AuthSignals => ({ jwt: false, authHeader: false, session: false, cookie: false, validators: new Set() });

/**
 * AuthN / AuthZ for an endpoint from what guards it: route-level guards (decorators, attributes, middleware),
 * service-wide guards, an explicit anonymous marker, the scheme the service configures, and what the handler reads.
 */
export function authOf(cite: Citation, o: { route: string[]; global: string[]; anonymous?: boolean; scheme?: string | null; signals: AuthSignals; roles?: string[]; /** A socket: what is read is the handshake. */ socket?: boolean }) {
  const guards = [...o.route, ...(o.anonymous ? [] : o.global)];
  const s = o.signals;
  let authn: any;
  if (o.anonymous) authn = { mechanism: 'None', notes: `Explicitly anonymous (${o.route.find((r) => /anonym|public|permit/i.test(r)) ?? 'allow anonymous'})`, source: 'parser', citations: [cite] };
  else if (guards.length)
    authn = {
      mechanism: o.scheme ?? (s.jwt || guards.some((g) => /jwt|token|bearer/i.test(g)) ? 'JWT_Custom' : guards.some((g) => /key_?auth|api_?key/i.test(g)) ? 'API_Key' : guards.some((g) => /session|login/i.test(g)) ? 'Session_Cookie' : 'Custom_Middleware'),
      issuer_or_verifier: guards.join(', ').slice(0, 200), source: 'parser', citations: [cite],
    };
  else if (s.jwt || s.authHeader) authn = { mechanism: s.jwt ? 'JWT_Custom' : 'Bearer_Header_Custom', notes: o.socket ? 'Token checked while the socket connects (no guard)' : 'Token read inside the handler (no guard)', source: 'parser', citations: [cite] };
  else if (s.session || s.cookie) authn = { mechanism: 'Session_Cookie', notes: `Handler reads the ${s.session ? 'session' : 'cookies'} for identity; enforcement is not a guard, check whether anonymous requests are rejected`, source: 'parser', citations: [cite] };
  else authn = { mechanism: 'None', notes: 'No auth guard, session or token handling detected for this route', source: 'parser', citations: [cite] };
  const roles = o.roles ?? guards.filter((g) => ROLE_NAME.test(g));
  const authz = {
    model: roles.length ? 'RBAC' : authn.mechanism === 'None' ? 'None' : guards.length ? 'Authenticated_Only' : 'Unknown',
    rules: roles.length ? roles : undefined, ownership_check: 'Unknown', source: 'parser',
  };
  return { authn, authz };
}

/** Input validation summary from the validators the chain used and whether the endpoint takes a body, or a socket a message. */
export function validationOf(cite: Citation, validators: Set<string> | string[], fields: { location: string }[], socket = false) {
  const v = [...validators];
  const input = socket ? 'message' : 'body';
  const surfaces = socket ? [input] : [...new Set(fields.map((f) => f.location).filter((l) => l === 'body' || l === 'query' || l === 'path'))];
  if (v.length) return { library: v[0], validated_surfaces: surfaces.length ? surfaces : [input], source: 'parser', citations: [cite] };
  return { library: fields.some((f) => f.location === input) ? 'None' : 'N/A', source: 'parser' };
}

/** Engine name for a connection URL scheme or driver name. */
export function engineOf(s: string): string | null {
  const t = s.toLowerCase();
  if (/postgres|psycopg|asyncpg|pgx|lib\/pq|npgsql|\bpq\b/.test(t)) return 'PostgreSQL';
  if (/mysql|mariadb|pymysql/.test(t)) return 'MySQL';
  if (/sqlserver|mssql|sqlclient|pyodbc/.test(t)) return 'SQL Server';
  if (/sqlite/.test(t)) return 'SQLite';
  if (/oracle|cx_oracle|godror/.test(t)) return 'Oracle';
  if (/mongo/.test(t)) return 'MongoDB';
  if (/redis/.test(t)) return 'Redis';
  if (/cassandra|gocql/.test(t)) return 'Cassandra';
  if (/dynamo/.test(t)) return 'DynamoDB';
  if (/elastic/.test(t)) return 'Elasticsearch';
  return null;
}

/** Python/Flask/Django "<int:id>", Go "{id:[0-9]+}" / ":id", C# "{id:int}" / "{id?}" -> "{id}". */
export function routePath(p: string): string {
  return p
    .replace(/<(?:[\w.]+:)?(\w+)>/g, '{$1}')
    .replace(/\{\*?(\w+)(?::[^}]*)?\??\}/g, '{$1}')
    .replace(/:([A-Za-z_]\w*)/g, '{$1}')
    .replace(/\*(\w+)$/, '{$1}');
}

/** Names that look like a messaging destination: constants named this way are kept for topic resolution. */
export const MSG_CONST = /topic|queue|exchange|channel|stream|event|destination|subject|binding|routing/i;
/** A consumer topic the scanner could not evaluate. Constant-looking names ({ORDERS}, {Orders}) are kept for the linker. */
export const unresolvedTopic = (t: string) => /^\{.*\}$/.test(t) && !/^\{[A-Z]\w*\}$/.test(t);

/**
 * `constant` routing facts for string constants that name a topic, queue or channel, from every source file of the
 * repo (shared libraries included), so a publish or subscribe that uses a constant defined in another repo resolves.
 * The linker looks them up by qualified and bare name.
 */
export function constantFacts(ctx: Ctx, files: string[], lang: 'python' | 'go' | 'csharp', read: (f: string) => string): any[] {
  const out: any[] = [];
  for (const f of files) {
    let text: string;
    try {
      text = read(f);
    } catch {
      continue;
    }
    const lines = text.split(/\r?\n/);
    const owner = lang === 'go' ? /^package\s+(\w+)/m.exec(text)?.[1] ?? '' : f.replace(/\\/g, '/').split('/').pop()!.replace(/\.\w+$/, '');
    let cls: { name: string; indent: number } | null = null;
    lines.forEach((line, i) => {
      let m: RegExpExecArray | null;
      let name = '';
      let value = '';
      let scope = owner;
      if (lang === 'python') {
        const c = /^(\s*)class\s+(\w+)/.exec(line);
        if (c) return void (cls = { name: c[2], indent: c[1].length });
        const indent = /^\s*/.exec(line)![0].length;
        if (cls && indent <= cls.indent && line.trim()) cls = null;
        if (!(m = /^(\s*)([A-Z][A-Z0-9_]*)\s*(?::[^=]+)?=\s*(['"])([^'"{}]*)\3\s*(#.*)?$/.exec(line))) return;
        if (m[1].length && !cls) return;
        [name, value, scope] = [m[2], m[4], cls?.name ?? owner];
      } else if (lang === 'go') {
        if (!(m = /^\s*(?:const\s+|var\s+)?([A-Z]\w*)\s*(?:string\s*)?=\s*"([^"{}]*)"\s*(\/\/.*)?$/.exec(line))) return;
        [name, value] = [m[1], m[2]];
      } else {
        const c = /\b(?:class|struct|record)\s+(\w+)/.exec(line);
        if (c) cls = { name: c[1], indent: 0 };
        if (!(m = /\b(?:const|static\s+readonly)\s+string\s+(\w+)\s*=\s*"([^"{}]*)"\s*;/.exec(line))) return;
        [name, value, scope] = [m[1], m[2], cls?.name ?? owner];
      }
      if (!value || !MSG_CONST.test(`${scope} ${name}`)) return;
      out.push({ key: `constant|${scope}.${name}`, kind: 'constant', scope: null, name: `${scope}.${name}`, value, citations: [ctx.citeLine(f, i + 1, line.trim())] });
    });
  }
  return out;
}
