/**
 * Values in Node.js code, followed through the functions they are handed to.
 *
 * The handler walk (node.ts) enters local functions one call at a time. Here each entered function remembers what it was
 * called with, so `url` inside post(url) is what this caller passed, and an options object can be read wherever it was
 * put together. Used for the URL and method of HTTP calls made through wrappers, shared clients and client classes, and
 * for settings: config.get('a.b') becomes ${cfg:a.b}.
 *
 * What cannot be followed is null, never a guess: the caller then writes a {placeholder}.
 */
import type { Node, Citation } from './common.ts';
import { argsOf, descend, strVal, prop, lastDecl, paramNodes, requireTarget, enclosingClass, fieldName, CLASS, FIELD, FN_NODE, HTTP_LIBS, type Mod } from './node.ts';

/** What the entered functions were called with: "<file>:<function>#<parameter>", and "this:<file>:<class>" for `new X(...)`. */
export type Given = Map<string, { arg: Held | null; site: Citation | null }>;
/** An expression, the module it is in, and the arguments in force there. With `key`: that property of it, when only its name is known. */
export interface Held { n: Node; m: Mod; given: Given; key?: string }
export interface Client { /** The URL it puts before a path. */ base: Held | null; up: Client | null }
type Fn = { node: Node; mod: Mod };

const MAX = 14;
const VERB = /^(get|post|put|delete|patch|del|head|options|request)$/;
const MERGE = /^(Object\.assign|(_|lodash|R|underscore)\.(assign|assignIn|extend|merge|cloneDeep|clone)|extend|merge|deepmerge|structuredClone)$/;
/** Names that settings objects go by. */
const SETTINGS = /^(this\.)?_?(app|server|node)?_?(config|conf|cfg|nconf|settings|configuration)(service|provider)?$/i;
const SETTING_LIBS = /^pkg:(config|nconf|convict|@nestjs\/config)$/;
const same = (a: Node, b: Node) => a.startIndex <= b.startIndex && a.endIndex >= b.endIndex;
const text = (n: Node | null | undefined) => n?.text ?? '';

export function nodeValues(mods: () => Map<string, Mod>, localFn: (name: string, m: Mod) => Fn | null, evalAt: (h: Held, depth: number) => string) {
  /** The calls that supplied the values looked up since the last reset, innermost first. */
  let sites: Citation[] = [];
  const patterns = new WeakMap<Mod, Map<string, { of: Node; key: string; def: Node | null; at: Node }[]>>();

  /** const { url, base: host = 'x' } = options; each name with the property it takes. */
  function taken(m: Mod, name: string) {
    let all = patterns.get(m);
    if (!all) {
      all = new Map();
      for (const d of descend(m.root, 'variable_declarator')) {
        const p = d.childForFieldName('name'), of = d.childForFieldName('value');
        if (p?.type === 'object_pattern' && of) for (const x of fromPattern(p)) all.set(x.name, [...(all.get(x.name) ?? []), { of, key: x.key, def: x.def, at: d }]);
      }
      patterns.set(m, all);
    }
    return all.get(name) ?? [];
  }
  function fromPattern(p: Node): { name: string; key: string; def: Node | null }[] {
    return p.namedChildren.flatMap((c) => {
      if (c.type === 'shorthand_property_identifier_pattern') return [{ name: c.text, key: c.text, def: null }];
      if (c.type === 'object_assignment_pattern') return [{ name: text(c.childForFieldName('left')), key: text(c.childForFieldName('left')), def: c.childForFieldName('right') }];
      if (c.type !== 'pair_pattern') return [];
      const v = c.childForFieldName('value')!, key = text(c.childForFieldName('key')).replace(/['"]/g, '');
      return v.type === 'identifier' ? [{ name: v.text, key, def: null }] : v.type === 'assignment_pattern' ? [{ name: text(v.childForFieldName('left')), key, def: v.childForFieldName('right') }] : [];
    });
  }
  const before = <T>(xs: T[], at: Node, node: (x: T) => Node): T | null => xs.filter((x) => node(x).startIndex < at.startIndex).at(-1) ?? xs[0] ?? null;

  /** What a name stands for. Null: a parameter or variable whose value is not known. */
  function lookup(h: Held, depth: number): Held | null {
    const { n, m, given } = h, name = n.text;
    const of = (x: { of: Node; key: string; def: Node | null }): Held =>
      get({ n: x.of, m, given }, x.key, depth + 1) ?? (x.def ? { n: x.def, m, given } : { n: x.of, m, given, key: x.key });
    for (let p = n.parent; p; p = p.parent) {
      if (!FN_NODE.has(p.type)) continue;
      const fn = p;
      const local = before((m.decls.get(name) ?? []).filter((d) => same(fn, d) && !same(d, n)), n, (d) => d);
      if (local) return { n: local, m, given };
      const pat = before(taken(m, name).filter((x) => same(fn, x.at) && !same(x.at, n)), n, (x) => x.at);
      if (pat) return of(pat);
      const ps = paramNodes(fn);
      for (let i = 0; i < ps.length; i++) {
        let q: Node | null = ps[i], def: Node | null = null;
        if (/^(required|optional)_parameter$/.test(q.type)) { def = q.childForFieldName('value'); q = q.childForFieldName('pattern'); }
        if (q?.type === 'assignment_pattern') { def = q.childForFieldName('right'); q = q.childForFieldName('left'); }
        const inner = q?.type === 'object_pattern' ? fromPattern(q).find((x) => x.name === name) : null;
        if (!inner && !(q?.type === 'identifier' && q.text === name)) continue;
        const e = given.get(`${m.file}:${fn.startIndex}#${i}`);
        if (!e) return null; // walked from here: nobody is known to call it
        const whole = e.arg ?? (def ? { n: def, m, given } : null);
        const v = !inner ? whole : whole ? get(whole, inner.key, depth + 1) ?? (inner.def ? { n: inner.def, m, given } : { ...whole, key: inner.key }) : inner.def ? { n: inner.def, m, given } : null;
        if (v && e.arg && e.site && !sites.includes(e.site)) sites.push(e.site);
        return v;
      }
    }
    const v = lastDecl(m, name, n);
    if (v && !requireTarget(v, m.file)) return same(v, n) ? null : { n: v, m, given };
    const pat = before(taken(m, name).filter((x) => !same(x.at, n) && !requireTarget(x.of, m.file)), n, (x) => x.at);
    if (pat && !v) return of(pat);
    return imported(name, m) ?? (v && !same(v, n) ? { n: v, m, given } : null);
  }
  /** A value another module of the service exports. */
  function imported(name: string, m: Mod): Held | null {
    const mod = mods().get(m.requires.get(name) ?? '');
    const v = mod?.exportVals.get(m.imported.get(name) ?? 'default') ?? (mod && !m.imported.has(name) ? mod.exportsObj : null);
    return mod && v ? { n: v, m: mod, given: new Map() } : null;
  }

  /** The object, call or literal an expression comes down to. */
  function resolve(h: Held | null, depth = 0): Held | null {
    if (!h || h.key != null || depth > MAX) return null;
    const { n, m, given } = h;
    switch (n.type) {
      case 'parenthesized_expression': case 'await_expression': case 'as_expression': case 'non_null_expression': case 'satisfies_expression':
        return resolve({ n: n.namedChildren[0], m, given }, depth + 1);
      case 'identifier': case 'shorthand_property_identifier':
        return resolve(lookup(h, depth + 1), depth + 1);
      case 'member_expression':
        return resolve(member(h, depth + 1), depth + 1);
      case 'binary_expression': {
        if (!/^(\|\||\?\?)$/.test(text(n.childForFieldName('operator')))) return h;
        return resolve({ n: n.childForFieldName('left')!, m, given }, depth + 1) ?? resolve({ n: n.childForFieldName('right')!, m, given }, depth + 1);
      }
      case 'call_expression':
        return resolve(returned(h, depth + 1), depth + 1) ?? h;
      default:
        return h;
    }
  }
  /** The value of a.b, this.b or module.b. */
  function member(h: Held, depth: number): Held | null {
    const o = h.n.childForFieldName('object')!, key = text(h.n.childForFieldName('property'));
    return o.type === 'this' ? field(h, key, depth) : get({ ...h, n: o }, key, depth + 1);
  }

  /** The last plain `<name>.<key> = value` before a place, in its function. `sure`: not under a condition. */
  function assigned(h: Held, target: string, sure: boolean): Held | null {
    let fn: Node = h.m.root;
    for (let p = h.n.parent; p; p = p.parent) if (FN_NODE.has(p.type)) { fn = p; break; }
    const under = (a: Node) => { for (let p = a.parent; p && p.id !== fn.id; p = p.parent) if (/^(if_statement|switch_case|ternary_expression|catch_clause|for_statement|for_in_statement|while_statement)$/.test(p.type) || FN_NODE.has(p.type)) return true; return false; };
    const a = descend(fn, 'assignment_expression').filter((x) => x.endIndex <= h.n.startIndex && text(x.childForFieldName('left')) === target && under(x) !== sure).at(-1);
    return a ? { n: a.childForFieldName('right')!, m: h.m, given: h.given } : null;
  }

  /** A property of an object, wherever the object was put together. */
  function get(h: Held | null, key: string, depth = 0): Held | null {
    if (!h || h.key != null || depth > MAX) return null;
    const { n, m, given } = h;
    const at = (x: Node | null): Held | null => (x ? { n: x, m, given } : null);
    switch (n.type) {
      case 'object':
        for (const p of [...n.namedChildren].reverse()) {
          if (p.type === 'spread_element') { const v = get(at(p.namedChildren[0]), key, depth + 1); if (v) return v; }
          const v = p.type === 'pair' || p.type === 'shorthand_property_identifier' ? prop({ namedChildren: [p] } as unknown as Node, key) : null;
          if (v) return at(v);
        }
        return null;
      case 'identifier': case 'shorthand_property_identifier': {
        const own = assigned(h, `${n.text}.${key}`, true);
        if (own) return own;
        const v = lookup(h, depth + 1);
        // import * as api, or const api = require('./api'): a name the module exports.
        const mod = mods().get(m.requires.get(n.text) ?? '');
        const ex = mod?.exportVals.get(key);
        return get(v, key, depth + 1) ?? (mod && ex && !m.imported.has(n.text) ? { n: ex, m: mod, given: new Map() } : null) ?? assigned(h, `${n.text}.${key}`, false);
      }
      case 'member_expression':
        return get(member(h, depth + 1), key, depth + 1);
      case 'binary_expression':
        return /^(\|\||\?\?)$/.test(text(n.childForFieldName('operator'))) ? get(at(n.childForFieldName('left')), key, depth + 1) ?? get(at(n.childForFieldName('right')), key, depth + 1) : null;
      case 'parenthesized_expression': case 'await_expression': case 'as_expression': case 'non_null_expression': case 'satisfies_expression':
        return get(at(n.namedChildren[0]), key, depth + 1);
      case 'call_expression': {
        const f = text(n.childForFieldName('function')), a = argsOf(n);
        if (MERGE.test(f)) { for (const x of a.reverse()) { const v = get(at(x), key, depth + 1); if (v) return v; } return null; }
        if (/^(_|lodash|underscore)\.defaults(Deep)?$/.test(f)) { for (const x of a) { const v = get(at(x), key, depth + 1); if (v) return v; } return null; }
        return get(returned(h, depth + 1), key, depth + 1);
      }
    }
    return null;
  }

  /** What a call to a local function with one plain result returns. */
  function returned(h: Held, depth: number): Held | null {
    if (depth > MAX) return null;
    const t = callee(h, depth);
    if (!t) return null;
    const body = t.node.childForFieldName('body');
    const own = (r: Node) => { for (let p = r.parent; p; p = p.parent) if (FN_NODE.has(p.type)) return p.id === t.node.id; return false; };
    const rs = !body ? [] : body.type === 'statement_block' ? descend(body, 'return_statement').filter(own).map((r) => r.namedChildren[0]) : [body];
    return rs.length === 1 && rs[0] ? { n: rs[0], m: t.mod, given: enter(t, h, null) } : null;
  }
  /** The local function a call runs: by name, from a module, or a method of an object made with `new`. */
  function callee(h: Held, depth = 0): (Fn & { made?: Held }) | null {
    const f = h.n.childForFieldName('function');
    if (f?.type === 'identifier') {
      // A parameter of the same name hides the module's function.
      const v = resolveName({ ...h, n: f }, depth);
      return v && FN_NODE.has(v.n.type) ? { node: v.n, mod: v.m } : v ? null : localFn(f.text, h.m);
    }
    if (f?.type !== 'member_expression') return null;
    const o = f.childForFieldName('object')!, name = text(f.childForFieldName('property'));
    if (o.type === 'identifier') {
      const mod = mods().get(h.m.requires.get(o.text) ?? '');
      const x = mod && !h.m.imported.has(o.text) ? mod.exportFns.get(name) : null;
      if (mod && x) return { node: x, mod };
    }
    if (o.type === 'this') {
      const cls = enclosingClass(f);
      const x = cls ? method(cls, name) : null;
      return x ? { node: x, mod: h.m } : null;
    }
    const v = resolve({ ...h, n: o }, depth + 1);
    if (v?.n.type === 'object') {
      const p = v.n.namedChildren.find((c) => c.type === 'method_definition' && text(c.childForFieldName('name')) === name);
      const x = p ? { ...v, n: p } : get(v, name, depth + 1);
      const y = x && x.n.type === 'identifier' ? localFn(x.n.text, x.m) : null;
      return y ?? (x && FN_NODE.has(x.n.type) ? { node: x.n, mod: x.m } : null);
    }
    if (v?.n.type !== 'new_expression') return null;
    const c = classOf(v), x = c ? method(c.node, name) : null;
    return c && x ? { node: x, mod: c.mod, made: v } : null;
  }
  /** A name bound to a function value by a caller: wrap(send) and then send(...). */
  function resolveName(h: Held, depth: number): Held | null {
    const v = lookup(h, depth + 1);
    return v && (v.n.type !== 'identifier' || v.n.text !== h.n.text || v.m !== h.m) ? resolve(v, depth + 1) : null;
  }
  function method(cls: Node, name: string): Node | null {
    const x = cls.childForFieldName('body')!.namedChildren.find((k) => (k.type === 'method_definition' && text(k.childForFieldName('name')) === name) || (FIELD.test(k.type) && fieldName(k) === name));
    const node = x?.type === 'method_definition' ? x : x?.childForFieldName('value');
    return node && FN_NODE.has(node.type) ? node : null;
  }
  function classOf(made: Held): Fn | null {
    const name = text(made.n.childForFieldName('constructor'));
    const local = (['class_declaration', 'class'] as const).flatMap((t) => descend(made.m.root, t)).find((c) => text(c.childForFieldName('name')) === name);
    if (local) return { node: local, mod: made.m };
    const mod = mods().get(made.m.requires.get(name) ?? '');
    let c = mod?.exportVals.get(made.m.imported.get(name) ?? 'default');
    if (c?.type === 'identifier') { const at = c.text; c = descend(mod!.root, 'class_declaration').find((x) => text(x.childForFieldName('name')) === at); }
    return mod && c && CLASS.test(c.type) ? { node: c, mod } : null;
  }
  /** this.x: set in the constructor, or where the field is declared. */
  function field(h: Held, name: string, depth: number): Held | null {
    const cls = enclosingClass(h.n);
    if (!cls || depth > MAX) return null;
    const body = cls.childForFieldName('body')!.namedChildren;
    const made = h.given.get(`this:${h.m.file}:${cls.startIndex}`)?.arg ?? null;
    const ctor = body.find((x) => x.type === 'method_definition' && text(x.childForFieldName('name')) === 'constructor');
    if (ctor) {
      const given = made ? enter({ node: ctor, mod: h.m }, made, null) : h.given;
      const a = descend(ctor, 'assignment_expression').filter((x) => text(x.childForFieldName('left')) === `this.${name}`).at(-1);
      if (a) return { n: a.childForFieldName('right')!, m: h.m, given };
      // constructor(private readonly base: string)
      const i = paramNodes(ctor).findIndex((p) => /^(private|public|protected|readonly)\b/.test(p.text) && text(p.childForFieldName('pattern')) === name);
      const e = i >= 0 ? given.get(`${h.m.file}:${ctor.startIndex}#${i}`) : null;
      if (e?.arg) return e.arg;
    }
    const v = body.find((x) => FIELD.test(x.type) && fieldName(x) === name)?.childForFieldName('value');
    return v ? { n: v, m: h.m, given: h.given } : null;
  }

  /** The arguments in force inside a function that is entered through a call (or a constructor, through `new`). */
  function enter(t: Fn & { made?: Held }, call: Held, at: Citation | null): Given {
    const args = argsOf(call.n), out: Given = new Map(call.given), spread = args.findIndex((a) => a.type === 'spread_element');
    paramNodes(t.node).forEach((_p, i) => {
      const k = `${t.mod.file}:${t.node.startIndex}#${i}`;
      if (spread >= 0 && i >= spread) out.delete(k);
      else out.set(k, { arg: args[i] ? { n: args[i], m: call.m, given: call.given } : null, site: at });
    });
    const cls = t.made ? enclosingClass(t.node) : null;
    if (cls) out.set(`this:${t.mod.file}:${cls.startIndex}`, { arg: t.made!, site: at });
    return out;
  }

  /** A setting's name: config.get('a.b').c, config.a.b.c or const { c } = config.get('a.b'). '' for the settings object itself. */
  function setting(h: Held, depth = 0): { key: string; env?: boolean; def?: Node | null } | null {
    if (depth > MAX) return null;
    if (h.key != null) { const o = setting({ ...h, key: undefined }, depth + 1); return o && !o.env ? { key: join(o.key, h.key) } : null; }
    const { n, m } = h;
    if (n.type === 'identifier') {
      if (m.requires.get(n.text) === 'pkg:config' && !m.imported.has(n.text)) return { key: '' };
      const v = lookup(h, depth + 1);
      return v ? setting(v, depth + 1) : null;
    }
    if (n.type === 'member_expression') {
      const o = n.childForFieldName('object')!, p = text(n.childForFieldName('property'));
      const v = member(h, depth + 1);
      if (v) return setting(v, depth + 1);
      const s = o.type === 'this' ? null : setting({ ...h, n: o }, depth + 1);
      return s && !s.env ? { key: join(s.key, p) } : null;
    }
    if (n.type !== 'call_expression') return null;
    if (requireTarget(n, m.file) === 'pkg:config') return { key: '' };
    const f = n.childForFieldName('function')!, [a, def] = argsOf(n);
    if (f.type === 'member_expression' && /^(get|getOrThrow)$/.test(text(f.childForFieldName('property'))) && a) {
      const o = f.childForFieldName('object')!, key = strVal(resolve({ ...h, n: a }, depth + 1)?.n);
      const inner = setting({ ...h, n: o }, depth + 1);
      if (!key || !/^[\w.:-]+$/.test(key) || !(inner || SETTINGS.test(o.text) || SETTING_LIBS.test(m.requires.get(o.text) ?? ''))) return null;
      // NestJS reads PROVIDER_URL from the environment.
      if (!inner && /^[A-Z][A-Z0-9_]*$/.test(key)) return { key, env: true, def };
      return { key: join(inner?.key ?? '', key.replace(/:/g, '.')), def };
    }
    const r = returned(h, depth + 1);
    return r ? setting(r, depth + 1) : null;
  }
  const join = (a: string, b: string) => (a ? `${a}.${b}` : b);

  /** An HTTP library, or something made from one: axios.create(...), got.extend(...), request.defaults(...), promisify(request). */
  function client(h: Held | null, depth = 0): Client | null {
    if (!h || h.key != null || depth > MAX) return null;
    const { n, m } = h, lib = (s: string | null | undefined) => !!s && s.startsWith('pkg:') && HTTP_LIBS.has(s.slice(4));
    if (n.type === 'identifier') {
      if (lib(m.requires.get(n.text))) {
        const v = lastDecl(m, n.text, n);
        // const http = require('axios').create({ baseURL })
        return v?.type === 'call_expression' && v.childForFieldName('function')?.type === 'member_expression' ? client({ ...h, n: v }, depth + 1) : { base: null, up: null };
      }
      return client(lookup(h, depth + 1), depth + 1);
    }
    if (n.type === 'member_expression') {
      const o = n.childForFieldName('object')!, p = text(n.childForFieldName('property'));
      const v = member(h, depth + 1);
      if (v) return client(v, depth + 1);
      if (o.type === 'this') {
        // NestJS: constructor(private readonly http: HttpService)
        const cls = enclosingClass(n), ctor = cls?.childForFieldName('body')!.namedChildren.find((x) => x.type === 'method_definition' && text(x.childForFieldName('name')) === 'constructor');
        return ctor && paramNodes(ctor).some((x) => text(x.childForFieldName('pattern')) === p && /:\s*HttpService$/.test(text(x.childForFieldName('type')))) ? { base: null, up: null } : null;
      }
      return /^(axiosRef|default)$/.test(p) || VERB.test(p) ? client({ ...h, n: o }, depth + 1) : null;
    }
    if (/^(parenthesized|await|as|non_null|satisfies)_expression$/.test(n.type)) return client({ ...h, n: n.namedChildren[0] }, depth + 1);
    if (n.type !== 'call_expression') return null;
    const f = n.childForFieldName('function')!, a = argsOf(n);
    if (f.text === 'require') return lib(requireTarget(n, m.file)) ? { base: null, up: null } : null;
    if (/(^|\.)promisify(All)?$/.test(f.text)) return client(a[0] ? { ...h, n: a[0] } : null, depth + 1);
    if (f.type === 'member_expression' && /^(create|extend|defaults|instance)$/.test(text(f.childForFieldName('property')))) {
      const up = client({ ...h, n: f.childForFieldName('object')! }, depth + 1);
      return up ? { base: a[0] ? baseOf({ ...h, n: a[0] }) : null, up } : null;
    }
    const r = returned(h, depth + 1);
    return r ? client(r, depth + 1) : null;
  }
  const baseOf = (o: Held | null) => get(o, 'baseURL') ?? get(o, 'baseUrl') ?? get(o, 'prefixUrl');

  /** The client and verb of a call: axios(...), client.post(...), axios[method](...). */
  function request(call: Held): { client: Client; verb: string | null; unsure?: boolean } | null {
    const f = call.n.childForFieldName('function')!;
    if (f.type === 'identifier') {
      const c = client({ ...call, n: f });
      const v = call.m.imported.get(f.text);
      return c ? { client: c, verb: v && VERB.test(v) && v !== 'request' ? v : null } : null;
    }
    const o = f.childForFieldName('object');
    if (!o || !/^(member|subscript)_expression$/.test(f.type)) return null;
    const p = f.type === 'member_expression' ? text(f.childForFieldName('property')) : evalAt({ ...call, n: f.childForFieldName('index')! }, 0).toLowerCase();
    if (f.type === 'member_expression' && !VERB.test(p)) {
      // clients.send(options), where send is itself a client
      const own = p === 'create' || p === 'extend' || p === 'defaults' ? null : member({ ...call, n: f }, 0);
      const c = own ? client(own) : null;
      return c ? { client: c, verb: null } : null;
    }
    const c = client({ ...call, n: o });
    return c ? { client: c, verb: VERB.test(p) && p !== 'request' ? p : null, unsure: !VERB.test(p) } : null;
  }

  const string = (h: Held | null) => (h ? evalAt(h, 0) : null);
  /** Method, URL and body of a request, from its arguments as they stand after all wrappers around it. */
  function read(call: Held, r: { client: Client; verb: string | null; unsure?: boolean } | null) {
    sites = [];
    const args = argsOf(call.n).map((n): Held => ({ ...call, n }));
    const first = args[0], whole = resolve(first);
    const given = get(first, 'url') ?? get(first, 'uri'), host = get(first, 'hostname') ?? get(first, 'host');
    const isOptions = whole?.n.type === 'object' || !!given || !!host;
    const verb = r?.verb ?? null;
    const opts = isOptions ? first : args[verb && /^(post|put|patch)$/.test(verb) && args[2] ? 2 : 1] ?? null;
    const m = verb ? null : get(opts, 'method');
    const said = m ? evalAt(m, 0).replace(/^\$\{[^}]*?:([A-Za-z]+)\}$/, '$1').toUpperCase() : null;
    const method = verb ? (verb === 'del' ? 'DELETE' : verb.toUpperCase()) : said ? (/^[A-Z]+$/.test(said) ? said : null) : r?.unsure ? null : 'GET';
    let url = !isOptions ? string(first)! : given ? string(given)! : host ? `${string(get(first, 'protocol')) ?? (/https/.test(call.n.childForFieldName('function')!.text) ? 'https:' : 'http:')}//${string(host)}${get(first, 'port') ? `:${string(get(first, 'port'))}` : ''}${string(get(first, 'path')) ?? '/'}` : '{?}';
    let base = baseOf(opts);
    for (let c = r?.client ?? null; c && !base; c = c.up) base = c.base;
    // A complete URL is not put behind the client's base.
    if (base && !/^([a-z][a-z0-9+.-]*:)?\/\/|^\$\{/i.test(url)) url = `${string(base)!.replace(/\/+$/, '')}/${(url === '{?}' ? '' : url).replace(/^\/+/, '')}`.replace(/\/$/, '');
    const at = [...sites];
    // Body: the options' body, or the second argument of client.post(url, body).
    let body: Held | null = null;
    for (const k of ['json', 'body', 'data', 'form']) if (!body) body = object(get(opts, k));
    if (!body && !isOptions && verb && /^(post|put|patch)$/.test(verb)) body = object(args[1] ?? null);
    const heads = resolve(get(opts, 'headers'));
    return { method, url, sites: at, body: body?.n ?? null, text: [text(whole?.n.type === 'object' ? whole.n : null), text(resolve(args[1] ?? null)?.n), text(opts?.n), heads ? `headers ${heads.n.text}` : ''].join('\n') };
  }
  function object(h: Held | null): Held | null {
    const v = resolve(h);
    if (v?.n.type === 'call_expression' && v.n.childForFieldName('function')?.text === 'JSON.stringify' && argsOf(v.n)[0]) return object({ ...v, n: argsOf(v.n)[0] });
    return v?.n.type === 'object' ? v : null;
  }

  return { get, lookup, member, returned, callee, enter, setting, request, read };
}
export type NodeValues = ReturnType<typeof nodeValues>;
