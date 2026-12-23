/**
 * The server half of SvelteKit and Nuxt apps: which files run only on the server, the endpoints they define (the file is
 * the path), and what each endpoint does and checks.
 *
 *  - SvelteKit: src/routes/**\/+server.ts exports one function per method; `actions` in +page.server.ts answer form posts
 *  - Nuxt: server/api/** and server/routes/**, with the method in the file name (users.post.ts)
 *
 * An endpoint counts as authenticated only when code that surely runs before or in the handler finds out who is calling
 * and turns strangers away. Reading a cookie, or a check whose condition cannot be read, gives Unknown with the reason.
 */
import path from 'node:path';
import { Ctx, conditionField, exists, joinPath, type Node } from './common.ts';
import { descend, argsOf, strVal } from './node.ts';
import { FN, callsIn, lastDecl, member, patternParts, paramNodes, paramParts, returned, unwrap, type Mod } from './frontend-modules.ts';
import type { Ref, Values } from './frontend-values.ts';
import type { Http } from './react.ts';

/** A condition's value when `leaf` knows some of its parts; null when it cannot be told. */
function truth(n: Node, leaf: (n: Node) => boolean | null): boolean | null {
  const e = unwrap(n);
  if (e.type === 'unary_expression' && e.text.startsWith('!')) { const v = truth(e.namedChildren[0], leaf); return v === null ? null : !v; }
  const op = e.type === 'binary_expression' ? e.childForFieldName('operator')?.text : null;
  if (op === '&&' || op === '||') {
    const [a, b] = [truth(e.childForFieldName('left')!, leaf), truth(e.childForFieldName('right')!, leaf)];
    const stop = op === '||';
    return a === stop || b === stop ? stop : a === null || b === null ? null : !stop;
  }
  return leaf(e);
}

const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];
const relOf = (dir: string, f: string) => path.relative(dir, f).split(path.sep).join('/');

/** Files that run only on the server, and those that define endpoints. Null when the framework has no server half. */
export function serverSplit(framework: string, mods: Map<string, Mod>, dir: string): { files: Set<string>; routes: Set<string> } | null {
  if (framework !== 'SvelteKit' && framework !== 'Nuxt') return null;
  const kit = framework === 'SvelteKit';
  const starts = [...mods.keys()].filter((f) => (kit ? /(^|\/)\+(server|page\.server|layout\.server)\.[jt]s$|(^|\/)hooks\.server\.[jt]s$|(^|\/)lib\/server\/|\.server\.[jt]s$/ : /^(src\/|app\/)?server\//).test(relOf(dir, f)));
  const files = new Set(starts);
  const next = (m: Mod) => [...[...m.imports.values()].map((i) => i.from), ...[...m.reexports.values()].map((r) => r.from), ...m.stars];
  /** What a browser file imports runs in the browser too, unless it is server code by its name. */
  const shared = new Set([...mods.keys()].filter((f) => !files.has(f) && (/\.(svelte|vue)$/.test(f) || (kit ? /(^|\/)(\+(page|layout)|hooks(\.client)?)\.[jt]s$/ : /^(app\/|src\/)?(pages|components|composables|plugins|middleware|layouts|stores|app\.)/).test(relOf(dir, f)))));
  for (const f of shared) for (const to of mods.has(f) ? next(mods.get(f)!) : []) if (mods.has(to) && !files.has(to)) shared.add(to);
  for (const f of files) for (const to of mods.has(f) ? next(mods.get(f)!) : []) if (mods.has(to) && !shared.has(to)) files.add(to);
  const routes = new Set(starts.filter((f) => (kit ? /(^|\/)routes\/(.*\/)?\+(server|page\.server)\.[jt]s$/ : /^(src\/|app\/)?server\/(api|routes)\/.*\.[cm]?[jt]s$/).test(relOf(dir, f))));
  return { files, routes };
}

interface Opts {
  ctx: Ctx; svc: string; dir: string; framework: string; /** SvelteKit's kit.paths.base: "/shop". */ base: string; mods: Map<string, Mod>; routes: Set<string>; values: Values; deps: Record<string, string>;
  requestsAt: (m: Mod, call: Node) => Http[]; target: (h: Http) => string | null; fieldsOf: (h: Http, m: Mod) => { name: string }[];
}
interface Route { m: Mod; method: string; path: string; /** The path with `{*}` for one segment and `{**}` for any number of them, for conditions on the path. */ shape: string; fn: Ref | null; at: Node; symbol: string; /** Functions that run first and wrappers around the handler. */ before: { name: string; ref: Ref | null; /** Runs by itself, rather than handing back the function that does. */ hook?: boolean }[] }

/** A session or token library's function that says who is calling, or null / undefined for nobody. */
const WHO = /^(getServerSession|getUserSession|getSession|validateSession\w*|validateRequest|validateToken|getUserFrom\w+|getUserBy(Session|Token)\w*|getCurrentUser|currentUser|safeGetSession|getAuthUser|serverSupabaseUser|auth|getAuth)$/i;
/** Of those, the ones that always hand back an object, with the user in it or not: `if (!session)` never holds. */
const BOX = /^(getUserSession|validateSession\w*|validateRequest|safeGetSession|getAuth)$/i;
/** The same, and it throws when there is nobody. */
const INSISTS = /^(requireUserSession)$/;
const VERIFY = /(^|\.)(jwtVerify|verifyIdToken|verifyJwt|verifyJWT|verifyToken|verifyAccessToken)$|(^|\.)(jwt|jsonwebtoken|jose|JWT)\.verify$/;
const CRED = /cookies?\b|authorization|token|session|jwt|api[-_]?key|bearer/i;
const REFUSES = /\berror\(\s*40[13]\b|\bstatusCode\s*:\s*40[13]\b|\bstatus\s*:\s*40[13]\b|\bfail\(\s*40[13]\b|\bredirect\(|\bsendRedirect\(|\bsetResponseStatus\(\s*\w+\s*,\s*40[13]\b|\bUnauthori[sz]ed|\bForbidden/i;
const IN_BOX = /^(user|session|account|auth|userId|loggedInAt)$/;
const DECODES = /^(JSON\.parse|atob|decode|jwtDecode|jwt_decode|jwt\.decode|decodeJwt|Buffer\.from)$/;
const GUARDY = /auth|guard|protect|require|ensure|login|session|user/i;

/** What a cookie or header is called when its value is a secret nobody can guess, once what names the user is ruled out: `user_id`, `x-user-email-token`. */
const SECRET = /sess|token|jwt|\bsid\b|auth|api[-_]?key|bearer/i;
const NAMES_USER = /mail|name|role|phone|tenant|account|user[-_]?(id)?$/i;
const secretName = (n: string) => { const x = n.replace(/[-_]?cookie([-_]?name)?/gi, ''); return SECRET.test(x) && !NAMES_USER.test(x.replace(/[{}]/g, '')); };
/** Lookups that hand back one record or nothing, and those that hand back a list or a result object, which is never empty enough to be falsy. */
const ONE = /^(find\w*|get|validate\w*|verify\w*|lookup\w*)$/;
const MANY = /^(findMany|findAll|query|execute|select|all)$/;
const NOTHING = /^(null|undefined|false|void 0|''|""|0)$/;

/** Names in a function: `who` is calling, checked (`jwt`: by a signature); `raw`: only what the caller sent (`secret`: and nobody can guess it); `box`: an object or promise that is there whoever calls. */
interface Known { who: Set<string>; raw: Set<string>; secret: Set<string>; jwt: Set<string>; box: Set<string> }
type Kind = 'session' | 'jwt' | 'raw' | 'secret' | 'box' | null;
const isRaw = (k: Kind) => k === 'raw' || k === 'secret';
/** What several sources of one value amount to. One nobody checked is enough to doubt it. */
const mixed = (kinds: Kind[]): Kind => (!kinds.some(Boolean) ? null : kinds.includes(null) || kinds.includes('raw') ? 'raw' : kinds.includes('box') ? 'box' : kinds.includes('secret') ? (kinds.every((k) => k === 'secret') ? 'secret' : 'raw') : kinds.every((k) => k === 'jwt') ? 'jwt' : 'session');
/** How a function ends a request: a handler or SvelteKit's handle by returning, Nuxt middleware by returning a value, an onRequest hook only by throwing or sending. */
type Mode = 'handler' | 'middleware' | 'hook';
/** Whether a path of this shape meets a comparison: always, never, or null when it depends on the parameters. */
export function pathIs(shape: string, how: 'equals' | 'startsWith' | 'endsWith' | 'includes', lit: string): boolean | null {
  if (!shape.includes('{*')) return how === 'equals' ? shape === lit : shape[how](lit);
  const bits = shape.split(/(\{\*{1,2}\})/).filter(Boolean);
  const last = bits.at(-1)!;
  if (how === 'includes') return bits.some((b) => !b.startsWith('{*') && b.includes(lit)) || null;
  if (how === 'endsWith') return last.startsWith('{*') ? null : last.endsWith(lit) ? true : last.length >= lit.length ? false : null;
  if (how === 'equals') return new RegExp(`^${bits.map((b) => (b === '{**}' ? '.*' : b === '{*}' ? '[^/]+' : b.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))).join('').replace(/\/\.\*/g, '(/.*)?')}$`).test(lit) ? null : false;
  const can = (i: number, rest: string): boolean => {
    if (!rest || bits[i] === '{**}') return true;
    if (i >= bits.length) return false;
    if (bits[i] !== '{*}') return rest.startsWith(bits[i]) ? can(i + 1, rest.slice(bits[i].length)) : bits[i].startsWith(rest);
    const seg = /^[^/]*/.exec(rest)![0].length;
    return seg === rest.length || Array.from({ length: seg }, (_x, n) => n + 1).some((n) => can(i + 1, rest.slice(n)));
  };
  return bits[0].startsWith(lit) ? true : can(0, lit) ? null : false;
}
type Verdict = { state: 'yes'; how: 'JWT_Custom' | 'Session_Cookie'; role: boolean; note: string; at: Node; mod: Mod; /** It ends the request by throwing, wherever it is called from. */ throws: boolean; /** It throws into a promise: only a caller that waits for it stops. */ later: boolean } | { state: 'unsure'; note: string; at?: Node; mod?: Mod } | { state: 'no' };

export function serverRoutes(o: Opts) {
  const { ctx, svc, dir, mods, values } = o;
  const { resolve, settle, id, ev } = values;
  const kit = o.framework === 'SvelteKit';
  const out = { endpoints: [] as any[], datastores: [] as any[], outbound_calls: [] as any[], reach: [] as any[] };
  const fnOf = (n: Node | null | undefined, m: Mod): Ref | null => { const r = n ? settle(resolve(n, m)) : null; return r && FN.has(r.node.type) ? r : null; };

  // ---------------- routes ----------------

  /** A handler behind the wrappers around it: withAuth(handler), defineEventHandler({ onRequest, handler }). */
  function unwrapped(n: Node, m: Mod): { fn: Ref | null; before: Route['before'] } {
    const before: Route['before'] = [];
    let at: Ref | null = { node: unwrap(n), mod: m };
    for (let i = 0; at && i < 6; i++) {
      if (FN.has(at.node.type)) return { fn: at, before };
      if (at.node.type === 'identifier') { const r = resolve(at.node, at.mod); if (!r || r.node.id === at.node.id) break; at = r; continue; }
      if (at.node.type !== 'call_expression') break;
      const f = at.node.childForFieldName('function')!;
      const plain = /^(define(Cached|Lazy)?EventHandler|(cached|lazy)?EventHandler|defineWebSocketHandler)$/i.test(f.text);
      const mod: Mod = at.mod;
      if (!plain) before.push({ name: f.text, ref: fnOf(f, mod) });
      const args = argsOf(at.node);
      const opts = args[0]?.type === 'object' ? args[0] : null;
      if (opts) {
        for (const k of ['onRequest']) { const v = member(opts, k); for (const x of v?.type === 'array' ? v.namedChildren : v ? [v] : []) before.push({ name: x.type === 'identifier' ? x.text : k, ref: fnOf(x, mod), hook: true }); }
        const h = member(opts, 'handler');
        at = h ? { node: h, mod } : null;
      } else {
        const h: Node | undefined = args.find((a) => FN.has(a.type) || a.type === 'call_expression') ?? args.find((a) => a.type === 'identifier');
        at = h ? { node: h, mod } : null;
      }
    }
    return { fn: null, before };
  }
  const routes: Route[] = [];
  const parts = (p: string) => p.split('/').filter((x) => x && !/^\(.*\)$/.test(x)).map((x) => x.replace(/\[x\+([\da-f]{2})\]/gi, (_a, h) => String.fromCodePoint(parseInt(h, 16))).replace(/\[u\+([\da-f]{4,6}(?:-[\da-f]{4,6})*)\]/gi, (_a, h) => String.fromCodePoint(...h.split('-').map((c: string) => parseInt(c, 16)))));
  const segments = (p: string) => parts(p).map((x) => x.replace(/\[{1,2}(?:\.{3})?(\w+)(?:=\w+)?\]{1,2}/g, '{$1}').replace(/^\[\.{3}\]$/, '**')).join('/');
  const shape = (p: string) => parts(p).map((x) => x.replace(/\[\[[^\]]*\]\]|\[\.{3}\w*(?:=\w+)?\]/g, '{**}').replace(/\[\w+(?:=\w+)?\]/g, '{*}')).join('/');
  const add = (m: Mod, method: string, p: string, form: string, n: Node, symbol: string) => routes.push({ m, method, path: p, shape: form, at: FN.has(n.type) || n.type === 'call_expression' ? n : resolve(n, m)?.node ?? n, symbol, ...unwrapped(n, m) });
  for (const f of o.routes) {
    const m = mods.get(f);
    if (!m) continue;
    const rel = relOf(dir, f);
    if (kit) {
      const at = /(?:^|\/)routes\/(.*)$/.exec(rel)![1].replace(/\/?\+[\w.]+$/, '');
      const p = joinPath(o.base || '/', segments(at)), form = joinPath(o.base || '/', shape(at));
      if (/\+server\.[jt]s$/.test(rel)) {
        for (const v of METHODS) { const n = m.exports.get(v); if (n) add(m, v, p, form, n, `${v} ${p}`); else if (m.reexports.has(v)) { const r = values.exported(mods.get(m.reexports.get(v)!.from), m.reexports.get(v)!.name, 1); if (r) routes.push({ m: r.mod, method: v, path: p, shape: form, at: r.node, symbol: `${v} ${p}`, fn: FN.has(r.node.type) ? r : null, before: [] }); } }
        if (m.exports.has('fallback')) add(m, 'ANY', p, form, m.exports.get('fallback')!, `fallback ${p}`);
      } else {
        // Form actions answer a POST to the page; a named one is picked by the query: /login?/register
        const a = m.exports.get('actions');
        const obj = a ? settle(resolve(a, m)) : null;
        for (const x of obj?.node.type === 'object' ? obj.node.namedChildren : []) {
          const name = (x.childForFieldName('key') ?? x.childForFieldName('name') ?? x).text.replace(/['"]/g, '');
          const v = x.type === 'pair' ? x.childForFieldName('value')! : x;
          if (/^(pair|method_definition|shorthand_property_identifier)$/.test(x.type)) add(obj!.mod, 'POST', `${p}${name === 'default' ? '' : `?/${name}`}`, form, v, `action ${name}`);
        }
      }
      continue;
    }
    const x = /^(?:src\/|app\/)?server\/(api|routes)\/(.*)\.[cm]?[jt]s$/.exec(rel)!;
    const [, name, verb] = /^(.*?)(?:\.(get|post|put|patch|delete|head|options))?(?:\.(?:dev|prod|prerender))?$/.exec(x[2])!;
    const h = m.exports.get('default');
    const at = name.replace(/(^|\/)index$/, ''), root = x[1] === 'api' ? '/api' : '/';
    if (h) add(m, verb?.toUpperCase() ?? 'ANY', joinPath(root, segments(at)), joinPath(root, shape(at)), h, path.posix.basename(rel));
  }

  // ---------------- who is calling ----------------

  const isParam = values.isParam;
  /** Every major version the range allows has to throw by itself; "latest" and "workspace:*" are taken as current. */
  const kit2 = kit && !(o.deps['@sveltejs/kit'] ?? '').split('||').some((v) => /^\s*[\^~>=v]*\s*[01](\.|\s*$)|^\s*next\s*$/.test(v));
  /** Whether a token check is known to throw for a bad token. One of the same name from another package may say no by handing back false. */
  const throwsAt = (f: Node, m: Mod) => {
    const from = m.imports.get(f.text.split(/[.?]/)[0])?.from;
    return /(^|\.)(verifyIdToken|jwtVerify)$/.test(f.text) || (/\.verify$/.test(f.text) ? !from || /^pkg:(jsonwebtoken|jose)\b/.test(from) || !from.startsWith('pkg:') : /^pkg:(@clerk\/|jose\b|aws-jwt-verify)/.test(from ?? ''));
  };

  const isNothing = (n: Node) => NOTHING.test(unwrap(n).text);
  /** Values a function returns itself, `return null` and the like left out. */
  const results = (fn: Node): Node[] => {
    const body = fn.childForFieldName('body');
    if (!body) return [];
    const all = body.type !== 'statement_block' ? [body] : descend(body, 'return_statement').filter((r) => { for (let p = r.parent; p; p = p.parent) if (FN.has(p.type)) return p.id === fn.id; return false; }).map((r) => r.namedChildren[0]).filter(Boolean);
    return all.filter((r) => !isNothing(r));
  };
  /** What becomes of the promise a call hands back: whether somebody waits for it, and whether its failure is caught on the way there. */
  function fate(c: Node): { waits: boolean; caught: boolean } {
    let caught = false;
    for (let x = c, p = c.parent; p; x = p, p = p.parent) {
      if (/^(parenthesized_expression|as_expression|satisfies_expression|non_null_expression|array)$/.test(p.type)) continue;
      if (p.type === 'await_expression' || p.type === 'return_statement' || FN.has(p.type)) return { waits: true, caught };
      const call = p.parent;
      if (call?.type !== 'call_expression') break;
      if (p.type === 'member_expression' && p.childForFieldName('object')!.id === x.id && /^(then|catch|finally)$/.test(p.childForFieldName('property')!.text)) {
        const name = p.childForFieldName('property')!.text;
        const on = argsOf(call)[name === 'catch' ? 0 : name === 'then' ? 1 : 9];
        caught ||= !!on && !(FN.has(on.type) && /^\{\s*throw\b[^{}]*\}$/.test(on.childForFieldName('body')?.text ?? ''));
      } else if (p.type === 'arguments' && /^Promise\.(all|allSettled|any|race)$/.test(call.childForFieldName('function')!.text)) caught ||= !/\.all$/.test(call.childForFieldName('function')!.text);
      else break;
      p = call;
    }
    return { waits: false, caught };
  }
  /** Whether a call hands back a promise. jsonwebtoken's verify and Clerk's getAuth do not. */
  function isLater(c: Node, m: Mod, depth = 0): boolean {
    const f = c.childForFieldName('function')!;
    const last = f.type === 'member_expression' ? f.childForFieldName('property')!.text : f.text;
    const to = fnOf(f, m);
    if (to) return runsLater(to, depth + 1);
    return INSISTS.test(last) || (VERIFY.test(f.text) && !/(^|\.)(jwt|jsonwebtoken|JWT)\.verify$/.test(f.text)) || (WHO.test(last) && !/^getAuth$/i.test(last)) || /^find(Unique|First|One|Many)/.test(last);
  }
  function runsLater(fn: Ref, depth = 0): boolean {
    if (fn.node.children.some((x) => x.type === 'async')) return true;
    return depth < 4 && results(fn.node).map(unwrap).some((r) => r.type === 'call_expression' && isLater(r, fn.mod, depth));
  }

  /** Names a function binds to who is calling, or to a credential nobody has checked. `given`: what is known of its parameters or of the scope around it. */
  function names(fn: Ref, seen: Set<string>, given?: Partial<Known>): Known {
    const known: Known = { who: new Set(given?.who), raw: new Set(given?.raw), secret: new Set(given?.secret), jwt: new Set(given?.jwt), box: new Set(given?.box) };
    const doubt = new Set<string>();
    const body = fn.node.childForFieldName('body');
    const bind = (local: string, kind: Kind, v: Node) => {
      if (kind === 'box') known.box.add(local);
      else if (isRaw(kind)) { known.raw.add(local); if (kind === 'secret') known.secret.add(local); }
      else if (kind) { known.who.add(local); if (kind === 'jwt') known.jwt.add(local); }
      else if (!isNothing(v)) doubt.add(local);
    };
    for (const d of body ? descend(body, 'variable_declarator') : []) {
      const n = d.childForFieldName('name')!, v = d.childForFieldName('value');
      if (!v) continue;
      if (n.type === 'object_pattern' && /\blocals$|\bcontext$/.test(unwrap(v).text)) { for (const p of patternParts(n)) if (/user|session|account|auth/i.test(p.key)) bind(p.local, sharedIdentity(p.key.split('.')[0]) ? 'session' : 'raw', v); continue; }
      const kind = identity(v, fn, known, seen);
      if (n.type === 'object_pattern') for (const p of patternParts(n)) bind(p.local, kind === 'box' && IN_BOX.test(p.key.split('.').pop()!) ? 'session' : /^(parseCookies|getHeaders)\(/.test(unwrap(v).text) ? (secretName(p.key) ? 'secret' : 'raw') : kind, v);
      // const [rows] = await db.query(...): a list, or its first row
      else if (n.type === 'array_pattern') { if (kind) for (const x of descend(n, 'identifier')) bind(x.text, isRaw(kind) ? kind : 'box', v); }
      else bind(n.text, kind, v);
    }
    for (const a of body ? descend(body, 'assignment_expression') : []) if (a.childForFieldName('left')!.type === 'identifier') bind(a.childForFieldName('left')!.text, identity(a.childForFieldName('right')!, fn, known, seen), a.childForFieldName('right')!);
    // Checked in one place and set to something else in another: `user = { id: 'guest' }`.
    for (const n of doubt) if (known.who.has(n) || known.box.has(n) || known.secret.has(n)) { for (const s of Object.values(known)) s.delete(n); known.raw.add(n); }
    return known;
  }
  /** What a function of the app says about who is calling. `args`: what is known of its arguments. */
  function result(to: Ref, args: Kind[], seen: Set<string>, around?: Known): Kind {
    // Supabase reads the session out of the cookie without asking the server whether it is real.
    if (/\.auth\.getSession\(/.test(to.node.text) && !/\.auth\.(getUser|getClaims)\(/.test(to.node.text)) return 'raw';
    const given: Known = { who: new Set(around?.who), raw: new Set(around?.raw), secret: new Set(around?.secret), jwt: new Set(around?.jwt), box: new Set(around?.box) };
    paramNodes(to.node).forEach((p, i) => { const n = paramParts(p).pattern; if (n?.type !== 'identifier') return; for (const s of Object.values(given)) s.delete(n.text); const k = args[i]; if (k === 'box') given.box.add(n.text); else if (isRaw(k)) { given.raw.add(n.text); if (k === 'secret') given.secret.add(n.text); } else if (k) { given.who.add(n.text); if (k === 'jwt') given.jwt.add(n.text); } });
    const mine = new Set([...seen, id(to.node, to.mod)]);
    const known = names(to, mine, given);
    return mixed(results(to.node).map((r) => identity(r, to, known, mine) ?? (unwrap(r).type === 'object' && unwrap(r).namedChildren.some((x) => IN_BOX.test((x.childForFieldName('key') ?? x).text)) ? 'box' : null)));
  }
  /** Whether an expression says who is calling: checked ("session", "jwt"), or only what the caller sent ("raw", "secret"). */
  function identity(v: Node, fn: Ref, known: Known, seen: Set<string>): Kind {
    const e = unwrap(v);
    const shared = /\b(?:locals|context)\??\.(\w+)/.exec(e.text)?.[1];
    if (e.type === 'member_expression' && shared && /user|session|account|auth/i.test(shared)) return sharedIdentity(shared) ? 'session' : 'raw';
    if (e.type === 'identifier' || e.type === 'shorthand_property_identifier') return known.jwt.has(e.text) ? 'jwt' : known.who.has(e.text) ? 'session' : known.secret.has(e.text) ? 'secret' : known.raw.has(e.text) ? 'raw' : known.box.has(e.text) ? 'box' : null;
    if (e.type === 'member_expression') {
      const k = identity(e.childForFieldName('object')!, fn, known, seen);
      return k === 'box' ? (IN_BOX.test(e.childForFieldName('property')!.text) ? 'session' : null) : k;
    }
    if (e.type === 'subscript_expression') { const k = identity(e.childForFieldName('object')!, fn, known, seen); return k === 'box' ? 'session' : k; } // rows[0]
    if (e.type === 'call_expression') {
      const f = e.childForFieldName('function')!;
      const last = f.type === 'member_expression' ? f.childForFieldName('property')!.text : f.text;
      const args = argsOf(e);
      if (f.type === 'member_expression' && /^(then|catch|finally)$/.test(last)) {
        const k = identity(f.childForFieldName('object')!, fn, known, seen);
        if (!k || last === 'finally') return k;
        const on = args[last === 'then' ? 1 : 0];
        // .catch(() => null) leaves nothing, .catch(() => ({})) leaves something for everybody
        const kept = on && !(FN.has(on.type) && !results(on).length) ? 'box' : k;
        return last === 'then' && kept === k && args[0] ? (FN.has(args[0].type) ? result({ node: args[0], mod: fn.mod }, [k], seen, known) ?? 'box' : 'box') : kept;
      }
      if (DECODES.test(f.text)) return args.some((a) => CRED.test(a.text) || sent(a, fn, known, seen)) ? 'raw' : null;
      const to = fnOf(f, fn.mod) ?? onLocals(f);
      // A promise nobody waited for is there whoever calls.
      const waited = (k: Kind): Kind => (k && isLater(e, fn.mod) && !fate(e).waits ? 'box' : k);
      if (!to && VERIFY.test(f.text)) return waited('jwt');
      if (/\b(cookies?|headers)\b.*\.get$|^(getCookie|getHeader|getRequestHeader|parseCookies|getHeaders)$/.test(f.text)) {
        const name = args[/\.get$/.test(f.text) ? 0 : 1];
        return !CRED.test(e.text) ? null : name && secretName(ev(name, fn.mod, null)) ? 'secret' : 'raw';
      }
      const sends = args.map((a) => sent(a, fn, known, seen));
      const from: Kind = sends.includes('raw') ? 'raw' : sends.includes('secret') ? 'secret' : null;
      if (to && !seen.has(id(to.node, to.mod))) {
        // The app's own getUser(event): what it hands back.
        const g = 'gate' in to ? (to as Ref & { gate: Ref }).gate : null;
        const k = result(to, args.map((a) => identity(a, fn, known, seen) ?? sent(a, fn, known, seen)), seen, g && !seen.has(id(g.node, g.mod)) ? names(g, new Set([...seen, id(g.node, g.mod), id(to.node, to.mod)])) : undefined);
        if (k) return waited(k);
        // It looks something up by what the caller sent, in a way that cannot be followed.
        return WHO.test(last) ? 'box' : (from || args.some((a) => /cookies|event|request|locals/.test(a.text))) && /\.(find\w*|query|select|get|execute|verify|validate\w*)\s*\(/.test(to.node.text) && CRED.test(to.node.text) ? 'raw' : null;
      }
      if (to) return null;
      if (/\.auth\.getSession$/.test(f.text)) return 'raw';
      if (/\.auth\.getUser$/.test(f.text)) return 'box';
      if (WHO.test(last)) return from === 'raw' ? 'raw' : BOX.test(last) ? 'box' : waited('session');
      // token.slice(7), a hash of the token: as hard to guess as the token
      const on = f.type === 'member_expression' ? sent(f.childForFieldName('object')!, fn, known, seen) : null;
      if (on && /^(split|slice|substring|substr|replace|trim|at|toString|match|pop)$/.test(last)) return on;
      if (/hash|sha\d|hmac|digest|decodeURIComponent/i.test(f.text) && (from ?? on)) return from ?? on;
      // A lookup keyed by the credential: a guess at the token finds nothing. A guess at a user id does.
      if (from && (ONE.test(last) || MANY.test(last))) return from === 'raw' ? 'raw' : MANY.test(last) || (last === 'find' && !FN.has(args[0].type)) ? 'box' : waited('session');
      return null;
    }
    // `id ? await lookup(id) : null`, `id && lookup(id)`: what comes out, not what is asked. One unchecked source is enough to doubt it.
    const parts = e.type === 'ternary_expression' ? ['consequence', 'alternative'] : e.type === 'binary_expression' && /^(&&|\|\||\?\?)$/.test(e.childForFieldName('operator')?.text ?? '') ? (e.childForFieldName('operator')!.text === '&&' ? ['right'] : ['left', 'right']) : [];
    return mixed(parts.map((x) => e.childForFieldName(x)!).filter((x) => !isNothing(x)).map((x) => identity(x, fn, known, seen)));
  }
  /** What a caller sent that an expression is made of: { where: { id: token } }. */
  function sent(n: Node, fn: Ref, known: Known, seen: Set<string>): 'raw' | 'secret' | null {
    const e = unwrap(n);
    if (/^(identifier|shorthand_property_identifier|member_expression|subscript_expression|call_expression)$/.test(e.type)) {
      const k = identity(e, fn, known, seen);
      if (k) return isRaw(k) ? (k as 'raw' | 'secret') : null;
    }
    const kinds = (e.type === 'pair' ? [e.childForFieldName('value')!] : e.type === 'member_expression' ? [e.childForFieldName('object')!] : e.namedChildren).map((x) => sent(x, fn, known, seen));
    return kinds.includes('raw') ? 'raw' : kinds.includes('secret') ? 'secret' : null;
  }
  /** event.locals.getSession(): the function a hook put there. */
  function onLocals(f: Node): (Ref & { gate: Ref }) | null {
    const name = /\b(?:locals|context)\??\.(\w+)$/.exec(f.text)?.[1];
    if (!name) return null;
    for (const g of gates) for (const a of descend(g.node, 'assignment_expression')) if (new RegExp(`\\b(locals|context)\\.${name}$`).test(a.childForFieldName('left')!.text)) { const r = fnOf(a.childForFieldName('right')!, g.mod); if (r) return { ...r, gate: g }; }
    return null;
  }
  const mentions = (n: Node, set: Set<string>) => set.size > 0 && [n, ...descend(n, 'identifier'), ...descend(n, 'shorthand_property_identifier')].some((x) => set.has(x.text));

  /** hooks.server.ts `handle` (each part of a sequence) or the files of server/middleware/, which run before every route. */
  const gates: Ref[] = [];
  for (const m of mods.values()) {
    const rel = relOf(dir, m.file);
    if (kit && /(^|\/)hooks\.server\.[jt]s$/.test(rel)) {
      const h = m.exports.get('handle');
      const v = h ? unwrap(resolve(h, m)?.node ?? h) : null;
      for (const x of v?.type === 'call_expression' && /sequence$/.test(v.childForFieldName('function')!.text) ? argsOf(v) : h ? [h] : []) { const f = fnOf(x, m); if (f) gates.push(f); }
    } else if (!kit && /^(src\/|app\/)?server\/middleware\//.test(rel) && m.exports.has('default')) { const f = unwrapped(m.exports.get('default')!, m).fn; if (f) gates.push(f); }
  }
  /** Does the code that fills locals.user / event.context.user check the caller, or only copy what was sent? */
  const sharedCache = new Map<string, boolean>();
  function sharedIdentity(name: string): boolean {
    const hit = sharedCache.get(name);
    if (hit != null) return hit;
    sharedCache.set(name, false);
    let ok = false;
    for (const g of gates) {
      const body = g.node.childForFieldName('body');
      const self = new Set([id(g.node, g.mod)]);
      const known = body ? names(g, self) : null;
      for (const a of body ? descend(body, 'assignment_expression') : []) {
        const l = a.childForFieldName('left')!, r = unwrap(a.childForFieldName('right')!);
        if (!new RegExp(`\\b(locals|context)\\.${name}$`).test(l.text) || isNothing(r)) continue;
        // locals.auth = () => session: calling it gives the identity
        const k = FN.has(r.type) ? result({ node: r, mod: g.mod }, [], self, known!) : identity(r, g, known!, self);
        if (k !== 'session' && k !== 'jwt') { ok = false; sharedCache.set(name, false); return false; }
        ok = true;
      }
    }
    // Auth.js puts locals.auth there itself.
    if (name === 'auth' && [...mods.values()].some((m) => /hooks\.server/.test(m.file) && [...m.imports.values()].some((i) => /^pkg:@auth\/sveltekit/.test(i.from) || [...(mods.get(i.from)?.imports.values() ?? [])].some((j) => /^pkg:@auth\/sveltekit/.test(j.from))))) ok = true;
    sharedCache.set(name, ok);
    return ok;
  }

  /**
   * Whether a function turns away callers it does not know, on the path `full`. Reads its statements in order: only what
   * surely runs counts. A path condition that lets this path out first means no.
   */
  function guards(fn: Ref, full: string | null, seen: Set<string>, mode: Mode = 'handler'): Verdict & { open?: boolean } {
    const k = id(fn.node, fn.mod);
    const body = fn.node.childForFieldName('body');
    if (!body || seen.has(k) || seen.size > 6) return { state: 'no' };
    const mine = new Set([...seen, k]);
    const known = names(fn, mine);
    let unsure: string | null = null;
    /** A way out before the check, on a condition nobody can read here: what comes after it is not sure to run. */
    let leak: string | null = null;
    const leaves = (n: Node) => descend(n, 'return_statement').concat(n.type === 'return_statement' ? [n] : []).some((x) => { for (let p = x.parent; p; p = p.parent) if (FN.has(p.type)) return p.id === fn.node.id && !REFUSES.test(x.text) && !/\b(fail|error)\(\s*[45]\d\d|\bstatus(Code)?\s*:\s*[45]\d\d/.test(x.text); return false; }) || callsIn(n).some(goesOn);
    /** `throws`: by an exception, rather than by an answer it returns. `later`: into a promise. */
    const yes = (at: Node, how: 'JWT_Custom' | 'Session_Cookie', throws: boolean, role = false, later = false): Verdict => (leak ? { state: 'unsure', note: leak, at, mod: fn.mod } : { state: 'yes', how, role, note: '', at, mod: fn.mod, throws, later: later || fn.node.children.some((x) => x.type === 'async') });
    /** Runs what this function stands in front of: resolve(event) in SvelteKit's handle, h(event) in withAuth(h). */
    const goesOn = (c: Node): boolean => {
      const f = c.childForFieldName('function')!;
      if (f.type !== 'identifier') return kit && full != null && /^\w+\.resolve$/.test(f.text) && isParam(f.childForFieldName('object')!, fn.mod);
      let inside = true;
      for (let p = c.parent; p; p = p.parent) {
        if (!FN.has(p.type)) continue;
        const bound = paramNodes(p).map((x) => paramParts(x).pattern).find((x) => x && (x.text === f.text || (x.type === 'object_pattern' && patternParts(x).some((y) => y.local === f.text))));
        if (bound) return !inside || (p.id === fn.node.id && bound.type === 'object_pattern' && patternParts(bound).some((y) => y.local === f.text && y.key === 'resolve'));
        if (p.id === fn.node.id) inside = false;
      }
      return false;
    };
    /** error(401) and redirect() throw by themselves from SvelteKit 2 on; before, they make an object somebody has to throw. */
    const bare = (n: Node | null | undefined) => n?.type === 'call_expression' && /^(error|redirect)$/.test(n.childForFieldName('function')!.text) && fn.mod.imports.get(n.childForFieldName('function')!.text)?.from === 'pkg:@sveltejs/kit';
    const block = (n: Node) => (n.type === 'statement_block' ? n.namedChildren : [n]);
    /** How a statement ends the request: "throw" or "return"; null when what comes after it still runs. */
    const ends = (x: Node): 'throw' | 'return' | null => {
      const v = x.namedChildren[0];
      if (x.type === 'throw_statement') return 'throw';
      if (x.type === 'expression_statement') return kit2 && bare(unwrap(v)) ? 'throw' : null;
      if (x.type !== 'return_statement') return null;
      if (kit2 && v && bare(unwrap(v))) return 'throw';
      if (mode === 'hook') return v && /^send(Redirect|Error)?\(/.test(unwrap(v).text) ? 'return' : null;
      return mode === 'middleware' && (!v || /^(undefined|void 0)$/.test(v.text)) ? null : 'return';
    };
    /** How a catch block refuses whatever went wrong; null when some failure gets past it. */
    const refusal = (stmts: Node[]): 'throw' | 'return' | null => {
      for (const x of stmts) {
        if (x.type === 'if_statement') {
          const other = x.childForFieldName('alternative');
          const [a, b] = [refusal(block(x.childForFieldName('consequence')!)), other ? refusal(block(other.type === 'else_clause' ? other.namedChildren[0] : other)) : null];
          if (a && b) return a === b ? a : 'return';
          if (!a && leaves(x.childForFieldName('consequence')!)) return null;
          if (!b && other && leaves(other)) return null;
          continue;
        }
        const e = ends(x);
        if (e) return e === 'throw' || (REFUSES.test(stmts.map((y) => y.text).join('\n')) && !callsIn(x).some(goesOn)) ? e : null;
        if (!/^(expression_statement|lexical_declaration|variable_declaration|comment)$/.test(x.type)) return null;
      }
      return null;
    };
    const pathOf = (n: Node): boolean => /pathname|\bevent\.path\b|\breq\.url\b|getRequestPath|\burl\.path\b/.test(n.text) || descend(n, 'identifier').concat(n.type === 'identifier' ? [n] : []).some((x) => { const v = lastDecl(fn.mod, x.text, x); const p = fn.mod.parts.get(x.text); return (!!v && v.id !== n.id && /pathname|\bevent\.path\b|getRequestPath|\breq\.url\b/.test(v.text)) || p?.key === 'pathname'; });
    /** A condition as a caller nobody knows meets it. `weak`: it only asks whether something was sent. */
    let weak = false;
    /** Set to leave what a caller only sent out of it. */
    let strict = false;
    /** The condition compares event.path, which still has the query string: "/api/x?a=1" is another string and the same route. */
    let loose = false;
    const rawPath = (n: Node): boolean => { const e = unwrap(n); return /(\bevent\??\.path|\breq\??\.url|\bgetRequestPath\(\w*\))$/.test(e.text) || (e.type === 'identifier' && !isParam(e, fn.mod) && (() => { const v = lastDecl(fn.mod, e.text, e); return !!v && v.id !== e.id && v.type !== 'identifier' && rawPath(v); })()); };
    const path_ = (n: Node, how: Parameters<typeof pathIs>[1], lits: string[]): boolean | null => {
      const all = lits.map((x) => pathIs(full!, how, x));
      const v = all.includes(true) ? true : all.includes(null) ? null : false;
      if (how !== 'startsWith' && v !== null && (how !== 'equals' || v) && rawPath(n)) loose = true;
      if (v === null) varies = true;
      return v;
    };
    /** The path has parameters, and the condition holds for some of their values. */
    let varies = false;
    const leaf = (n: Node): boolean | null => {
      const kind = identity(n, fn, known, mine);
      if (isRaw(kind)) { if (strict) return null; weak = true; }
      if (kind === 'box') return null;
      if (kind) return false;
      if (n.type === 'identifier' && !isParam(n, fn.mod)) { const v = lastDecl(fn.mod, n.text, n); return v && !v.text.includes(n.text) ? truth(v, leaf) : null; }
      if (n.type === 'binary_expression') {
        const op = n.childForFieldName('operator')?.text ?? '', l = n.childForFieldName('left')!, r = n.childForFieldName('right')!;
        const who = identity(l, fn, known, mine);
        if (who && who !== 'box' && /^[!=]==?$/.test(op)) { if (isRaw(who)) { if (strict) return null; weak = true; } const none = /^(null|undefined)$/.test(r.text); return none === op.startsWith('='); }
        const lit = strVal(r) ?? strVal(l);
        // A CORS preflight or HEAD request is no route of the map.
        if (/^(OPTIONS|HEAD)$/.test(lit ?? '') && /\bmethod$/.test(l.text) && /^[!=]==?$/.test(op)) return !op.startsWith('=');
        if (full == null || lit == null || !/^[!=]==?$/.test(op) || !pathOf(n)) return null;
        const is = path_(strVal(r) != null ? l : r, 'equals', [lit]);
        return is === null ? null : is === op.startsWith('=');
      }
      if (n.type !== 'call_expression' || full == null) return null;
      const f = n.childForFieldName('function')!;
      const [a] = argsOf(n);
      if (f.type !== 'member_expression' || !a) return null;
      const p = f.childForFieldName('property')!.text, obj = unwrap(f.childForFieldName('object')!);
      if (/^(startsWith|endsWith|includes)$/.test(p) && pathOf(obj) && strVal(a) != null && !a.text.includes('${')) return path_(obj, p as 'startsWith', [strVal(a)!]);
      const list = settle(resolve(obj, fn.mod));
      if (list?.node.type === 'regex' && p === 'test' && pathOf(a)) {
        // /^\/api\//: a prefix, which can be told for a path with parameters too
        const prefix = /^\^((?:\\\/|[\w-])+)$/.exec(list.node.childForFieldName('pattern')!.text)?.[1].replace(/\\/g, '');
        if (prefix && !list.node.childForFieldName('flags')) return path_(a, 'startsWith', [prefix]);
        if (full.includes('{*')) { varies = true; return null; }
        try { return new RegExp(list.node.childForFieldName('pattern')!.text, (list.node.childForFieldName('flags')?.text ?? '').replace(/[gy]/g, '')).test(full); } catch { return null; } }
      if (list?.node.type !== 'array' || !list.node.namedChildren.every((x) => strVal(x) != null)) return null;
      const all = list.node.namedChildren.map((x) => strVal(x)!);
      if (p === 'includes' && pathOf(a)) return path_(a, 'equals', all);
      return p === 'some' && /\.startsWith\(\s*\w+\s*\)/.test(a.text) && pathOf(a) && !/[&|!]/.test(a.text) ? path_(a, 'startsWith', all) : null;
    };
    const aboutCaller = (n: Node) => mentions(n, known.who) || mentions(n, known.raw) || mentions(n, known.box) || /\b(locals|context)\??\.(user|session|auth|account)/.test(n.text) || [n, ...descend(n, 'call_expression'), ...descend(n, 'member_expression')].some((x) => /^(call|member)_expression$/.test(x.type) && !!identity(x, fn, known, mine));
    const hasCheck = (n: Node) => REFUSES.test(n.text) && (aboutCaller(n) || VERIFY.test(callsIn(n).map((c) => c.childForFieldName('function')!.text).find((t) => VERIFY.test(t)) ?? ''));
    const mayCheck = (n: Node) => hasCheck(n) || callsIn(n).some((c) => { const f = c.childForFieldName('function')!; const to = fnOf(f, fn.mod); return to ? guards(to, null, mine).state !== 'no' : VERIFY.test(f.text) || INSISTS.test(f.text); });
    /** Calls a statement surely makes: not in a function, a branch or behind && / ?. */
    const sure = (s: Node) => callsIn(s).filter((c) => { for (let p = c.parent, x: Node = c; p && x.id !== s.id; x = p, p = p.parent) if (FN.has(p.type) || p.type === 'if_statement' || (p.type === 'ternary_expression' && x.id !== p.childForFieldName('condition')?.id) || (p.type === 'binary_expression' && /^(&&|\|\||\?\?)$/.test(p.childForFieldName('operator')?.text ?? '') && x.id !== p.childForFieldName('left')?.id)) return false; return true; });
    /** The check whose other side is for callers it does not know: `if (user) { ... } else throw error(401)`. */
    let asked: Node | null = null;
    /** `tried`: what a catch around these statements makes of a failure in them. */
    const walk = (stmts: Node[], tried: 'no' | 'return' | 'lost'): Verdict | 'open' | null => {
      for (const s of stmts) {
        if (s.type === 'try_statement') {
          const c = s.childForFieldName('handler');
          // A catch that lets some failure go lets that caller through.
          const r = c ? refusal(c.childForFieldName('body')!.namedChildren) : 'throw';
          const v = walk(s.childForFieldName('body')!.namedChildren, !r ? 'lost' : r === 'return' ? 'return' : tried);
          if (v) return v;
          continue;
        }
        if (s.type === 'if_statement') {
          const cond = s.childForFieldName('condition')!, then = s.childForFieldName('consequence')!, other = s.childForFieldName('alternative');
          weak = loose = varies = false;
          const v = truth(cond, leaf);
          const byPath = loose ? 'it compares event.path, which has the query string in it, so a "?" gets past the comparison' : null;
          const some = varies ? 'which paths it covers depends on the parameters of this route' : null;
          const exit = block(then).map(ends).find(Boolean) ?? null;
          if (REFUSES.test(then.text) && !block(then).some((x) => x.type === 'if_statement') && aboutCaller(cond) && !(v === false && other)) {
            strict = true;
            const surely = truth(cond, leaf) === true;
            strict = false;
            if (!exit) unsure ??= kit && !kit2 && block(then).some((x) => x.type === 'expression_statement' && bare(unwrap(x.namedChildren[0]))) ? 'error() and redirect() only throw by themselves from SvelteKit 2 on, and here nothing throws what they make' : 'where its login check fails it does not end the request, which goes on';
            else if (surely && byPath) unsure ??= byPath;
            else if (surely && exit === 'throw' && tried === 'lost') unsure ??= 'the error its login check throws is caught, and the request goes on';
            else if (surely) return yes(s, mentions(cond, known.jwt) ? 'JWT_Custom' : 'Session_Cookie', exit === 'throw' && tried !== 'return', /role|admin|permission|scope/i.test(cond.text));
            else if (v === true) unsure ??= 'it only asks whether a credential was sent; nothing was found that checks it';
            else if (v === null) unsure ??= some ?? 'the condition of its login check could not be read';
            continue;
          }
          if (v === true) {
            const inner = walk(block(then), tried);
            if (inner && inner !== 'open' && inner.state === 'yes' && byPath) { unsure ??= byPath; continue; }
            if (inner) return inner;
            if (exit || block(then).some((x) => x.type === 'return_statement')) return 'open'; // let through (or answered) before any check
          } else if (v === false) {
            if (byPath && leaves(then)) leak ??= byPath;
            strict = true;
            if (aboutCaller(cond) && truth(cond, leaf) === false) asked = cond;
            strict = false;
            const inner = other ? walk(block(other.type === 'else_clause' ? other.namedChildren[0] : other), tried) : null;
            if (inner && inner !== 'open' && inner.state === 'yes' && byPath) { unsure ??= byPath; continue; }
            if (inner) return inner;
          } else {
            if (mayCheck(then) || (other && mayCheck(other))) unsure ??= some ?? 'whether its login check applies here could not be read';
            else if (leaves(then) || (other && leaves(other))) leak ??= some ?? (full != null && pathOf(cond) ? 'which paths it lets through first could not be read' : `it returns first when \`${cond.text.replace(/\s+/g, ' ').slice(0, 60)}\``);
          }
          continue;
        }
        if (/^(for_statement|for_in_statement|while_statement|do_statement|switch_statement)$/.test(s.type)) {
          if (leaves(s)) leak ??= 'it can return from a loop or switch before the check';
          if (mayCheck(s)) unsure ??= 'its login check sits in a loop or switch';
          continue;
        }
        const end = asked && REFUSES.test(s.text) ? ends(s) : null;
        if (end && !(end === 'throw' && tried === 'lost')) return yes(s, mentions(asked!, known.jwt) ? 'JWT_Custom' : 'Session_Cookie', end === 'throw' && tried !== 'return', /role|admin|permission|scope/i.test(asked!.text));
        for (const c of sure(s)) {
          const f = c.childForFieldName('function')!;
          const last = f.type === 'member_expression' ? f.childForFieldName('property')!.text : f.text;
          const to = fnOf(f, fn.mod);
          const { waits, caught } = fate(c);
          const lost = tried === 'lost' || caught;
          const refuses = to ? guards(to, null, mine) : null;
          const checks = !to && VERIFY.test(f.text), insists = !to && INSISTS.test(last);
          if (refuses?.state === 'yes' ? refuses.throws : checks || insists) {
            const later = refuses?.state === 'yes' ? refuses.later : isLater(c, fn.mod);
            // A hook that tries a token only fills in who is calling; in a handler the swallowed failure is worth a look.
            if (lost) { if (full == null && !seen.size) unsure ??= 'a failed token check is caught, and nothing was found that refuses the caller then'; }
            else if (later && !waits) unsure ??= `it calls ${f.text} without waiting for it, so the request goes on whatever comes out`;
            // Given a callback, it reports a bad token there and does not throw.
            else if (checks && (argsOf(c).some((a) => FN.has(a.type)) || !throwsAt(f, fn.mod))) unsure ??= 'what its token check does with a bad token could not be read';
            else if (refuses?.state === 'yes') return leak ? { state: 'unsure', note: leak, at: c, mod: fn.mod } : { ...refuses, at: c, mod: fn.mod, throws: tried !== 'return', later: later || fn.node.children.some((x) => x.type === 'async') };
            else return yes(c, checks ? 'JWT_Custom' : 'Session_Cookie', tried !== 'return', false, later);
          } else if (refuses?.state === 'yes') unsure ??= `it calls ${f.text}, which hands its refusal back, and nothing was found that acts on it`; // `return` in a helper only ends the helper
          else if (refuses?.state === 'unsure') unsure ??= `it calls ${f.text}, and ${refuses.note}`;
          else if (!to && /^(require|ensure|assert|check|protect)\w*(auth|user|session|login|role)/i.test(last)) unsure ??= `it calls ${f.text}, whose code is not in this repository`;
        }
        if (s.type === 'return_statement') break;
        if (callsIn(s).some(goesOn)) leak ??= 'its login check comes after the route has already run';
      }
      return null;
    };
    const v = walk(body.type === 'statement_block' ? body.namedChildren : [body], 'no');
    if (v === 'open') return { state: 'no', open: true };
    if (v) return v;
    return unsure ? { state: 'unsure', note: unsure, at: fn.node, mod: fn.mod } : { state: 'no' };
  }

  function authn(r: Route, reads: boolean, cite: any): { authn: any; authz: any } {
    const base = { source: 'parser', citations: [cite] };
    const where = (v: { at?: Node; mod?: Mod }) => (v.at && v.mod ? [ctx.cite(v.mod.file, v.at)] : [cite]);
    const good = (v: Extract<Verdict, { state: 'yes' }>, by: string, note: string) => ({ authn: { mechanism: v.how, issuer_or_verifier: by, notes: note, source: 'parser', citations: where(v) }, authz: { model: v.role ? 'RBAC' : 'Unknown', ownership_check: 'Unknown', source: 'parser' } });
    const notes: string[] = [];
    const own = r.fn ? guards(r.fn, null, new Set()) : ({ state: 'no' } as Verdict);
    if (own.state === 'yes') return good(own, 'handler', 'Checked in the handler, which refuses callers it does not know');
    if (own.state === 'unsure') notes.push(`The handler was read, but ${own.note}`);
    for (const b of r.before) {
      // withAuth(handler) hands back the function that runs: that one has to refuse.
      const inner = b.ref ? returned(b.ref.node) : null;
      const run = (inner && /^(call_expression|arrow_function|function_expression)$/.test(unwrap(inner).type) ? unwrapped(inner, b.ref!.mod).fn : null) ?? (b.hook ? b.ref : null);
      const v = run ? guards(run, null, new Set(), b.hook ? 'hook' : 'handler') : null;
      if (v?.state === 'yes') return good(v, b.name, `Checked by ${b.name}, which runs before the handler`);
      if (v?.state === 'unsure') notes.push(`${b.name} runs before the handler, but ${v.note}`);
      else if (!run && GUARDY.test(b.name)) notes.push(`${b.name} runs before the handler, and what it does could not be read`);
    }
    for (const g of gates) {
      const file = path.basename(g.mod.file);
      const v = guards(g, r.shape, new Set(), kit ? 'handler' : 'middleware');
      if (v.state === 'yes') return good(v, file, `Checked in ${file}, which runs before this route`);
      if (v.state === 'unsure') notes.push(`${file} runs before this route, but ${v.note}`);
    }
    if (!r.fn) notes.push('The handler could not be found in this repository');
    else if (reads && !notes.length) notes.push('The handler reads a credential, and nothing was found that checks it and refuses other callers');
    const none = !notes.length;
    return { authn: { mechanism: none ? 'None' : 'Unknown', notes: none ? 'No session, token or login check found in the handler or in code that runs before it' : notes.join('. '), ...base }, authz: { model: none ? 'None' : 'Unknown', ownership_check: 'Unknown', source: 'parser' } };
  }

  // ---------------- what a handler does ----------------

  const stores = new Map<string, any>();
  const reach = new Map<string, { file: string; start: number; end: number; eps: Set<string> }>();
  const engineOf = () => ('pg' in o.deps || 'postgres' in o.deps || '@vercel/postgres' in o.deps || '@neondatabase/serverless' in o.deps ? 'PostgreSQL' : 'mysql' in o.deps || 'mysql2' in o.deps ? 'MySQL' : 'better-sqlite3' in o.deps ? 'SQLite' : 'SQL');
  const prisma = (() => { for (let d = dir; ; d = path.dirname(d)) { const f = path.join(d, 'prisma', 'schema.prisma'); if (exists(f)) return f; if (d === ctx.root || d === path.dirname(d)) return null; } })();
  /** A table or collection a call reads or writes. */
  function dataAt(c: Node, m: Mod): { engine: string; container: string; op: 'read' | 'write'; summary: string } | null {
    const f = c.childForFieldName('function')!;
    if (f.type !== 'member_expression') return null;
    const last = f.childForFieldName('property')!.text;
    const obj = f.childForFieldName('object')!;
    if (/^(query|execute|prepare|unsafe)$/.test(last) && argsOf(c)[0]) {
      const sql = ev(argsOf(c)[0], m, null);
      const x = /\b(select\b[\s\S]*?\bfrom|insert\s+into|update|delete\s+from)\s+[`"]?([\w.]+)/i.exec(sql);
      return x ? { engine: engineOf(), container: x[2], op: /^select/i.test(x[1]) ? 'read' : 'write', summary: sql.replace(/\s+/g, ' ').slice(0, 120) } : null;
    }
    const coll = /\.collection\(\s*['"`]([\w.-]+)['"`]\s*\)$/.exec(obj.text)?.[1];
    if (coll && 'mongodb' in o.deps) return { engine: 'MongoDB', container: coll, op: /^(insert|update|delete|replace|bulk|findOneAnd)/.test(last) ? 'write' : 'read', summary: `${coll}.${last}` };
    // prisma.user.findMany()
    if (('@prisma/client' in o.deps || prisma) && obj.type === 'member_expression' && /^(find\w*|create\w*|update\w*|upsert|delete\w*|count|aggregate|groupBy)$/.test(last) && /^(\w*prisma\w*|db)$/i.test(obj.childForFieldName('object')!.text)) return { engine: 'SQL', container: obj.childForFieldName('property')!.text, op: /^(create|update|upsert|delete)/.test(last) ? 'write' : 'read', summary: `${obj.childForFieldName('property')!.text}.${last}` };
    return null;
  }
  const seen = new Set<string>();
  for (const r of routes) {
    const key = `${svc}|${r.method}|${r.path}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const cite = ctx.cite(r.m.file, r.at);
    const steps: any[] = [];
    const fields = new Map<string, any>();
    let validator: string | null = null;
    let reads = false;
    const done = new Set<string>();
    const visit = (fn: Ref, depth: number) => {
      const k = id(fn.node, fn.mod);
      if (done.has(k) || depth > 4) return;
      done.add(k);
      const file = ctx.rel(fn.mod.file), start = fn.node.startPosition.row + 1;
      const at = `${file}:${start}`;
      (reach.get(at) ?? reach.set(at, { file, start, end: fn.node.endPosition.row + 1, eps: new Set() }).get(at)!).eps.add(key);
      const body = fn.node.childForFieldName('body') ?? fn.node;
      reads ||= depth === 0 && /\bcookies\.get\(\s*['"][^'"]*(sess|token|auth|jwt|sid)|get(Request)?Header\([^)]*authorization|headers\.get\(\s*['"](authorization|x-api-key)|getCookie\([^)]*(sess|token|auth|jwt|sid)/i.test(body.text);
      if (/\.(safeParse|parseAsync|safeParseAsync)\(|\breadValidatedBody\(|\bsuperValidate\(|\.parse\(\s*await/.test(body.text)) validator ??= 'zod' in o.deps ? 'zod' : 'valibot' in o.deps ? 'valibot' : 'yup' in o.deps ? 'yup' : 'schema';
      if (depth === 0) {
        const event = paramNodes(fn.node)[0] ? paramParts(paramNodes(fn.node)[0]).pattern?.text ?? 'event' : 'event';
        const addField = (name: string, location: string) => { if (!fields.has(`${location}.${name}`)) fields.set(`${location}.${name}`, { name, location }); };
        for (const d of descend(body, 'variable_declarator')) {
          const v = unwrap(d.childForFieldName('value') ?? d).text, n = d.childForFieldName('name')!;
          const loc = /^(event\.)?request\.json\(\)|^read(Validated)?Body\b/.test(v) ? 'body' : /^getQuery\(|^getValidatedQuery\(/.test(v) ? 'query' : /^(event\.)?request\.formData\(\)/.test(v) ? 'form' : null;
          if (!loc) continue;
          if (n.type === 'object_pattern') for (const p of patternParts(n)) addField(p.key.split('.')[0], loc);
          else if (loc === 'form') for (const c of callsIn(body)) { const g = c.childForFieldName('function')!; if (g.text === `${n.text}.get` && strVal(argsOf(c)[0])) addField(strVal(argsOf(c)[0])!, 'body'); }
          else for (const x of descend(body, 'member_expression')) if (x.childForFieldName('object')!.text === n.text) addField(x.childForFieldName('property')!.text, loc);
        }
        for (const c of callsIn(body)) {
          const g = c.childForFieldName('function')!.text, a = argsOf(c);
          if (/searchParams\.get$/.test(g) && strVal(a[0])) addField(strVal(a[0])!, 'query');
          if (/^getRouterParam$/.test(g) && strVal(a[1]) && a[0].text === event) addField(strVal(a[1])!, 'path');
        }
      }
      for (const c of callsIn(body)) {
        const data = dataAt(c, fn.mod);
        if (data) { steps.push({ data, cite: ctx.cite(fn.mod.file, c) }); continue; }
        const hs = o.requestsAt(fn.mod, c).map((h) => ({ h, url: o.target(h) })).filter((x) => x.url != null);
        if (hs.length) { for (const x of hs) steps.push({ call: x, cite: ctx.cite(fn.mod.file, c), mod: fn.mod }); continue; }
        const to = fnOf(c.childForFieldName('function')!, fn.mod);
        if (to) visit(to, depth + 1);
      }
    };
    for (const b of r.before) if (b.ref) visit(b.ref, 1);
    if (r.fn) visit(r.fn, 0);
    for (const p of [...r.path.matchAll(/\{(\w+)\}/g)].map((x) => x[1])) fields.set(`path.${p}`, { name: p, location: 'path', required: true });
    const exec: any[] = [];
    const lines = new Map<string, number>();
    for (const s of steps) {
      const step_order = exec.length + 1;
      if (s.data) {
        const ds = stores.get(s.data.engine) ?? stores.set(s.data.engine, { key: `${svc}|${s.data.engine}|default`, service: svc, engine: s.data.engine, instance_name: null, connection: { credential_source: 'Unknown' }, containers: [], access: [], citations: [s.cite] }).get(s.data.engine)!;
        if (!ds.containers.some((c: any) => c.name === s.data.container)) ds.containers.push({ name: s.data.container, kind: s.data.engine === 'MongoDB' ? 'collection' : 'table', schema_source: 'inferred_from_code', fields: [], citations: [s.cite] });
        if (!ds.access.some((a: any) => a.endpoint === key && a.container === s.data.container && a.operation === s.data.op)) ds.access.push({ endpoint: key, container: s.data.container, operation: s.data.op });
        exec.push({ step_order, step_type: 'DB_Query', target_type: 'datastore', target_ref: `${ds.key}#${s.data.container}`, operation: s.data.op, summary: s.data.summary, citation: s.cite, ...conditionField(s.cite) });
        continue;
      }
      const { h, url } = s.call;
      const at = `${s.cite.file_path}:${s.cite.line_start}@${key}`;
      const n = (lines.get(at) ?? 0) + 1;
      lines.set(at, n);
      const ck = n > 1 ? `${at}#${n}` : at;
      const method = /^\{/.test(h.method) ? 'GET' : h.method;
      out.outbound_calls.push({ key: ck, service: svc, source_endpoint: key, step_order, protocol: h.protocol ?? 'REST', method, url_template: url, auth: { identity_propagation: h.auth ? 'forwarded_user_token' : 'Unknown', source: 'parser' }, request_fields: o.fieldsOf(h, s.mod), citations: [s.cite], runs_on: 'server' });
      exec.push({ step_order, step_type: 'Outbound_Call', target_type: 'outbound_call', target_ref: ck, summary: `${method} ${url}`, citation: s.cite, ...conditionField(s.cite) });
    }
    const hasBody = [...fields.values()].some((f) => f.location === 'body');
    out.endpoints.push({
      key, service: svc, protocol: 'REST', method: r.method, path: r.path,
      handler: { file: ctx.rel((r.fn?.mod ?? r.m).file), symbol: r.symbol, ...(r.fn ? { line_start: r.fn.node.startPosition.row + 1, line_end: r.fn.node.endPosition.row + 1 } : {}) },
      citations: [cite], request_schema: [...fields.values()], ...authn(r, reads, cite),
      input_validation: validator ? { library: validator, validated_surfaces: ['body'], source: 'parser', citations: [cite] } : { library: hasBody ? 'None' : 'N/A', source: 'parser' },
      execution_steps: exec,
    });
  }
  out.datastores.push(...stores.values());
  out.reach.push(...[...reach.values()].map((r) => ({ file: r.file, start: r.start, end: r.end, endpoints: [...r.eps] })));
  return out;
}
