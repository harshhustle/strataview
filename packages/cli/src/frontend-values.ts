/**
 * What an expression in a browser app refers to, and the string it amounts to. Follows names across modules, classes
 * (fields, constructor parameters, inheritance), objects whose methods use `this`, composables that return functions,
 * and the places frameworks keep shared values: Angular's injector, Vue's provide / globalProperties, Nuxt's plugins,
 * runtimeConfig and auto-imports, SvelteKit's $env modules.
 */
import type { Node } from './common.ts';
import { descend, argsOf, strVal } from './node.ts';
import { FN, CLASS, unwrap, member, returned, lastDecl, paramNodes, paramParts, patternParts, typeName, join, type Mod } from './frontend-modules.ts';

/** A node and where to read it. `inst`: an instance of the class `node`, not the class. `http`: an injected HTTP client. `pkg`: the package an import comes from. */
export interface Ref { node: Node; mod: Mod; env?: Env; inst?: boolean; http?: 'angular' | 'axios'; pkg?: string; name?: string }
export interface Inst { cls: Node; mod: Mod; /** Constructor arguments; null when a framework or unknown code makes it. */ args: Ref[] | null }
/** While a function body is read: parameter -> "{@index}" (or "{@index.key}"); `nodes`: parameters whose value is known; `self`: what `this` is. */
export type Env = (Map<string, string> & { nodes?: Map<string, Ref>; self?: Inst }) | null;

export const envOf = (marks: Iterable<[string, string]> = [], nodes?: Map<string, Ref>, self?: Inst): NonNullable<Env> => Object.assign(new Map(marks), { nodes, self });
/** Vue options and store parts whose functions share one `this`. */
const GROUPS = ['methods', 'computed', 'data', 'state', 'actions', 'getters', 'setup', 'watch', 'props'];
const SEE_THROUGH = /^(ref|shallowRef|reactive|shallowReactive|readonly|markRaw|toRaw|useRef|useState|signal|freeze|toValue|unref|\$state|writable|readable|defineNuxtConfig|defineNuxtPlugin|defineComponent|defineConfig)$/;
const COMPUTED = /^(computed|useMemo|\$derived|createMemo|useCallback)$/;

interface ClassInfo { fields: Map<string, { value: Node | null; type: Node | null }>; methods: Map<string, Node>; ctor: Node | null; assigns: Map<string, Node>; superArgs: Node[] | null; parent: Node | null }

export function createValues(mods: Map<string, Mod>, o: { framework: string; /** Modules whose exports are in scope without an import. */ auto?: Map<string, { file: string; name: string }>; nuxt?: Mod | null; /** svelte.config.js */ kit?: Mod | null }) {
  const id = (n: Node, m: Mod) => `${m.file}:${n.startIndex}:${n.endIndex}`;

  // ---------------- parameters ----------------

  const paramCache = new Map<string, { names: (string | null)[]; bound: Set<string>; marks: [string, string][] }>();
  /** Positional parameter names (null for a destructured one), every name the parameters bind, and the mark each stands for. */
  function paramsOf(fn: Node, m: Mod) {
    const k = id(fn, m);
    let p = paramCache.get(k);
    if (!p) {
      const names: (string | null)[] = [];
      const bound = new Set<string>();
      const marks: [string, string][] = [];
      paramNodes(fn).forEach((c, i) => {
        const t = paramParts(c).pattern;
        names.push(t?.type === 'identifier' ? t.text : null);
        if (t?.type === 'identifier') { bound.add(t.text); marks.push([t.text, `{@${i}}`]); }
        else if (t) {
          for (const ty of ['identifier', 'shorthand_property_identifier_pattern']) for (const x of descend(t, ty)) bound.add(x.text);
          if (t.type === 'object_pattern') for (const x of patternParts(t)) if (/^\w+$/.test(x.key)) marks.push([x.local, `{@${i}.${x.key}}`]);
        }
      });
      paramCache.set(k, (p = { names, bound, marks }));
    }
    return p;
  }
  /** The function whose parameter the name at `n` is: its value is only known per call. */
  function paramFn(n: Node, m: Mod): Node | null {
    for (let p = n.parent; p; p = p.parent) if (FN.has(p.type) && paramsOf(p, m).bound.has(n.text)) return p;
    return null;
  }
  const isParam = (n: Node, m: Mod) => !!paramFn(n, m);
  /** Parameter names with the values a call gives them. A missing argument takes the default; `inject` supplies what is left. */
  function bindArgs(fn: Node, m: Mod, args: Ref[] | null, outer: Env, inject?: (p: Node) => Ref | null): Map<string, Ref> {
    const nodes = new Map(outer?.nodes ?? []);
    paramNodes(fn).forEach((p, i) => {
      const { pattern, def } = paramParts(p);
      const own = (d: Node | null): Ref | null => (d ? { node: d, mod: m, env: outer } : null);
      const v = args?.[i] ?? own(def) ?? inject?.(p) ?? null;
      if (pattern?.type === 'identifier') { if (v) nodes.set(pattern.text, v); else nodes.delete(pattern.text); }
      else if (pattern?.type === 'object_pattern') {
        const obj = v ? settle(resolve(v.node, v.mod, 1, v.env ?? null)) : null;
        for (const x of patternParts(pattern)) {
          const got = obj?.node.type === 'object' ? member(obj.node, x.key) : null;
          const r = got ? { node: got, mod: obj!.mod, env: obj!.env } : own(x.def);
          if (r) nodes.set(x.local, r); else nodes.delete(x.local);
        }
      }
    });
    return nodes;
  }

  // ---------------- classes ----------------

  const classCache = new Map<string, ClassInfo>();
  function classInfo(cls: Node, m: Mod): ClassInfo {
    const k = id(cls, m);
    let c = classCache.get(k);
    if (c) return c;
    c = { fields: new Map(), methods: new Map(), ctor: null, assigns: new Map(), superArgs: null, parent: null };
    for (const x of cls.childForFieldName('body')?.namedChildren ?? []) {
      const name = x.childForFieldName('name')?.text ?? '';
      if (x.type === 'method_definition') { if (name === 'constructor') c.ctor = x; else if (!x.children.some((y) => y.type === 'set')) c.methods.set(name, x); }
      else if (x.type === 'public_field_definition') c.fields.set(name, { value: x.childForFieldName('value'), type: x.childForFieldName('type') });
    }
    const body = c.ctor?.childForFieldName('body');
    for (const a of body ? descend(body, 'assignment_expression') : []) {
      const l = a.childForFieldName('left')!;
      if (l.type === 'member_expression' && l.childForFieldName('object')!.type === 'this') c.assigns.set(l.childForFieldName('property')!.text, a.childForFieldName('right')!);
    }
    // static instance; getInstance() { this.instance = new Api() }
    const own = cls.childForFieldName('name')?.text;
    for (const a of descend(cls, 'assignment_expression')) {
      const l = a.childForFieldName('left')!, p = l.type === 'member_expression' ? l.childForFieldName('property')!.text : '';
      if (p && !c.assigns.has(p) && !c.fields.get(p)?.value && (l.childForFieldName('object')!.text === own || l.childForFieldName('object')!.type === 'this') && /^(\w+\s*(\?\?|\|\|)\s*)?new\s/.test(a.childForFieldName('right')!.text)) c.assigns.set(p, a.childForFieldName('right')!);
    }
    const sup = body ? descend(body, 'call_expression').find((x) => x.childForFieldName('function')!.type === 'super') : null;
    c.superArgs = sup ? argsOf(sup) : null;
    const ext = cls.namedChildren.find((x) => x.type === 'class_heritage')?.namedChildren.find((x) => x.type === 'extends_clause');
    c.parent = ext?.childForFieldName('value') ?? null;
    classCache.set(k, c);
    return c;
  }
  const parentClass = (cls: Node, m: Mod): Ref | null => {
    const p = classInfo(cls, m).parent;
    const r = p ? resolve(p, m, 1) : null;
    return r && CLASS.has(r.node.type) ? r : null;
  };
  /** A class and everything it extends, as ids. */
  const lineCache = new Map<string, string[]>();
  function lineage(cls: Node, m: Mod): string[] {
    const k = id(cls, m);
    const hit = lineCache.get(k);
    if (hit) return hit;
    const out: string[] = [];
    lineCache.set(k, out);
    for (let c: Ref | null = { node: cls, mod: m }; c && !out.includes(id(c.node, c.mod)) && out.length < 8; c = parentClass(c.node, c.mod)) out.push(id(c.node, c.mod));
    return out;
  }
  /** What a constructor parameter gets from a framework: the token it asks for, or its type. */
  const injected = (m: Mod) => (p: Node): Ref | null => {
    const deco = p.namedChildren.filter((c) => c.type === 'decorator').map((d) => d.namedChildren[0]).find((d) => d?.type === 'call_expression' && d.childForFieldName('function')!.text === 'Inject');
    const t = deco ? argsOf(deco)[0] : null;
    return t ? token(t, m) : typed(paramParts(p).type, m);
  };
  /** An instance of the class a type annotation names, or an injected HTTP client. */
  function typed(t: Node | null, m: Mod): Ref | null {
    const name = typeName(t);
    if (!name) return null;
    if (name === 'HttpClient' && (m.imports.get(name)?.from ?? '') === 'pkg:@angular/common/http') return { node: t!, mod: m, http: 'angular' };
    if (/^(AxiosInstance|AxiosStatic|NuxtAxiosInstance)$/.test(name)) return { node: t!, mod: m, http: 'axios' };
    const imp = m.imports.get(name);
    const cls = m.classes.get(name) ? { node: m.classes.get(name)!, mod: m } : imp ? exported(mods.get(imp.from), imp.name, 1) : null;
    return cls && CLASS.has(cls.node.type) ? asInstance(cls) : null;
  }
  /** Angular may hand out another class than the one asked for: { provide: ApiBase, useClass: RealApi }. */
  const asInstance = (cls: Ref): Ref => {
    const name = cls.node.childForFieldName('name')?.text ?? '';
    const p = tokens.get(name);
    const real = p?.inst && p.node.id !== cls.node.id ? p : cls;
    return { node: real.node, mod: real.mod, inst: true };
  };
  /** The value behind an injection token, a class given to inject(), or a Vue provide() key. */
  function token(t: Node, m: Mod): Ref | null {
    const e = unwrap(t);
    if (e.text === 'HttpClient' && m.imports.get('HttpClient')?.from === 'pkg:@angular/common/http') return { node: e, mod: m, http: 'angular' };
    const known = tokens.get(strVal(e) ?? e.text);
    if (known) return known;
    const r = resolve(e, m, 1);
    if (r && CLASS.has(r.node.type)) return asInstance(r);
    // new InjectionToken('API_URL', { factory: () => environment.apiUrl })
    const opts = r?.node.type === 'new_expression' ? argsOf(r.node)[1] : null;
    const f = opts?.type === 'object' ? member(opts, 'factory') : null;
    const v = f && FN.has(f.type) ? returned(f) : null;
    return v ? { node: v, mod: r!.mod } : null;
  }

  /** The class or object that `this` at `at` belongs to. */
  function ownerOf(at: Node): { cls: Node } | { obj: Node } | null {
    for (let p = at.parent; p; p = p.parent) {
      if (CLASS.has(p.type)) return { cls: p };
      if (p.type === 'method_definition' && p.parent?.type === 'object') return { obj: p.parent };
      if ((p.type === 'function_expression' || p.type === 'function') && p.parent?.type === 'pair') return { obj: p.parent.parent! };
    }
    return null;
  }
  /** The instances `this` can be inside a class: every `new` of it or of a class that extends it, else one a framework makes. */
  let made: { inst: Inst; line: string[] }[] | null = null;
  const candCache = new Map<string, Inst[]>();
  function candidates(cls: Node, m: Mod): Inst[] {
    const k = id(cls, m);
    const hit = candCache.get(k);
    if (hit) return hit;
    if (!made) {
      made = [];
      const has = new Set<string>();
      for (const x of mods.values()) for (const n of descend(x.root, 'new_expression')) {
        const c = resolve(n.childForFieldName('constructor')!, x, 1);
        if (!c || !CLASS.has(c.node.type)) continue;
        made.push({ inst: { cls: c.node, mod: c.mod, args: argsOf(n).map((a) => ({ node: a, mod: x })) }, line: lineage(c.node, c.mod) });
        has.add(id(c.node, c.mod));
      }
      for (const x of mods.values()) for (const c of x.classes.values()) if (!has.has(id(c, x)) && c.type !== 'abstract_class_declaration') made.push({ inst: { cls: c, mod: x, args: null }, line: lineage(c, x) });
    }
    const all = made.filter((x) => x.line.includes(k));
    // A base class nobody makes itself: only what extends it counts.
    const real = all.length > 1 ? all.filter((x) => x.inst.args || x.line[0] !== k) : all;
    const out = (real.length ? real : all).map((x) => x.inst);
    if (!out.length) out.push({ cls, mod: m, args: null });
    candCache.set(k, out);
    return out;
  }
  const selfOf = (cls: Node, m: Mod, env: Env): Inst => (env?.self && lineage(env.self.cls, env.self.mod).includes(id(cls, m)) ? env.self : candidates(cls, m)[0]);

  /** A field, getter or method of an instance, looked up from its class through what it extends. `above`: start past this class (super.x). */
  function field(inst: Inst, name: string, depth: number, above?: Node): Ref | null {
    let at: Inst | null = inst;
    let on = !above;
    for (let i = 0; at && i < 8; i++) {
      const c = classInfo(at.cls, at.mod);
      const m: Mod = at.mod;
      const nodes: Map<string, Ref> = c.ctor ? bindArgs(c.ctor, m, at.args, null, injected(m)) : new Map();
      const env: Env = envOf([], nodes, inst);
      if (on) {
        const md = c.methods.get(name);
        if (md) {
          const get = md.children.some((x) => x.type === 'get') ? returned(md) : null;
          return get ? follow({ node: get, mod: m, env: envOf([], undefined, inst) }, depth) : { node: md, mod: m, env: envOf([], undefined, inst) };
        }
        const set = c.assigns.get(name);
        const viaCtor = set ? follow({ node: set, mod: m, env }, depth) : null;
        if (viaCtor) return viaCtor;
        for (const p of c.ctor ? paramNodes(c.ctor) : []) {
          const { pattern, type } = paramParts(p);
          if (pattern?.text !== name || !p.children.some((x) => /^(accessibility_modifier|readonly|override_modifier)$/.test(x.type))) continue;
          const v = nodes.get(name);
          return (v ? follow(v, depth) : null) ?? typed(type, m);
        }
        const f = c.fields.get(name);
        if (f?.value) return follow({ node: f.value, mod: m, env: envOf([], undefined, inst) }, depth);
        if (f?.type) { const t = typed(f.type, m); if (t) return t; }
      }
      if (above && at.cls.id === above.id) on = true;
      const up = parentClass(at.cls, m);
      at = up ? { cls: up.node, mod: up.mod, args: c.ctor ? c.superArgs?.map((a) => ({ node: a, mod: m, env })) ?? null : at.args } : null;
    }
    return null;
  }
  const special = (r: Ref) => !!(r.http || r.inst || r.pkg) || FN.has(r.node.type) || CLASS.has(r.node.type);
  /** A reference that is known, read as far as it goes. */
  function follow(r: Ref, depth: number): Ref | null {
    return special(r) ? r : resolve(r.node, r.mod, depth + 1, r.env ?? null);
  }

  // ---------------- values frameworks share ----------------

  /** Angular providers and Vue provide(): token or key -> value. */
  const tokens = new Map<string, Ref>();
  /** this.$x, useNuxtApp().$x. */
  const globals = new Map<string, Ref>();
  for (const m of mods.values()) {
    for (const p of descend(m.root, 'pair')) {
      const obj = p.parent!;
      const key = p.childForFieldName('key')!.text;
      const v = p.childForFieldName('value')!;
      if (key === 'provide' && v.type !== 'object' && !FN.has(v.type)) {
        const use = member(obj, 'useValue') ?? null;
        const f = member(obj, 'useFactory');
        const cls = member(obj, 'useClass') ?? member(obj, 'useExisting');
        const name = strVal(v) ?? v.text;
        if (name === 'HTTP_INTERCEPTORS') continue;
        const c = cls ? m.classes.get(cls.text) ?? null : null;
        const imp = cls && !c ? m.imports.get(cls.text) : null;
        const at = c ? { node: c, mod: m } : imp ? mods.get(imp.from)?.classes.get(imp.name) && { node: mods.get(imp.from)!.classes.get(imp.name)!, mod: mods.get(imp.from)! } : null;
        if (use) tokens.set(name, { node: use, mod: m });
        else if (f && FN.has(f.type) && returned(f)) tokens.set(name, { node: returned(f)!, mod: m });
        else if (at) tokens.set(name, { ...at, inst: true });
      } else if (key === 'provide') {
        // Nuxt plugin: return { provide: { api } }; Vue component: provide: { api }
        const vals = v.type === 'object' ? v : returned(v);
        const plugin = /defineNuxtPlugin/.test(m.root.text);
        if (vals && unwrap(vals).type === 'object') for (const x of unwrap(vals).namedChildren) share(plugin ? globals : tokens, plugin ? '$' : '', x, m);
      }
    }
    for (const a of descend(m.root, 'assignment_expression')) {
      const x = /^(?:Vue\.prototype|[\w.]*\bglobalProperties)\.(\$?\w+)$/.exec(a.childForFieldName('left')!.text);
      if (x) globals.set(x[1], { node: a.childForFieldName('right')!, mod: m });
    }
    for (const c of descend(m.root, 'call_expression')) {
      const f = c.childForFieldName('function')!;
      const [k, v] = argsOf(c);
      if (!v) continue;
      // Nuxt 2: export default ({ $axios }, inject) => { inject('api', api) }
      if (/^\w+\.use$/.test(f.text) && /^pkg:vue-axios$/.test(m.imports.get(k.text)?.from ?? '')) {
        // vue-axios: Vue.use(VueAxios, axios) installs this.axios and this.$http; with an object, one client per name
        const set = v.type === 'object' ? v.namedChildren.map((x) => [(x.childForFieldName('key') ?? x).text.replace(/['"]/g, ''), x.childForFieldName('value') ?? x] as const) : (['axios', '$http'] as const).map((n) => [n, v] as const);
        for (const [n, node] of set) globals.set(n, { node, mod: m });
      } else if (f.text === 'inject' && strVal(k) && isParam(f, m)) globals.set(`$${strVal(k)}`, { node: v, mod: m });
      else if (/(^|\.)provide$/.test(f.text)) (/nuxtApp/i.test(f.text) ? globals : tokens).set(/nuxtApp/i.test(f.text) ? `$${strVal(k)}` : strVal(k) ?? k.text, { node: v, mod: m });
    }
  }
  function share(to: Map<string, Ref>, prefix: string, x: Node, m: Mod) {
    if (x.type === 'pair') to.set(prefix + x.childForFieldName('key')!.text.replace(/['"]/g, ''), { node: x.childForFieldName('value')!, mod: m });
    else if (x.type === 'shorthand_property_identifier') to.set(prefix + x.text, { node: x, mod: m });
    else if (x.type === 'method_definition') to.set(prefix + x.childForFieldName('name')!.text, { node: x, mod: m });
  }
  const global = (name: string, depth: number) => { const g = globals.get(name); return g && depth < 10 ? follow(g, depth) : null; };

  // ---------------- references ----------------

  function exported(m: Mod | undefined, name: string, depth: number): Ref | null {
    if (!m || depth > 10) return null;
    // require() of a module: what it exports as a whole, which for `exports.x = ...` is only reachable by name.
    if (name === '=') name = 'default';
    const own = m.exports.get(name);
    if (own) return resolve(own, m, depth + 1);
    const re = m.reexports.get(name);
    if (re) return exported(mods.get(re.from), re.name, depth + 1);
    for (const s of m.stars) {
      const r = exported(mods.get(s), name, depth + 1);
      if (r) return r;
    }
    // module.exports = { get, post }: imported by name
    const whole = name !== 'default' ? m.exports.get('default') : null;
    if (whole && unwrap(whole).type === 'object') { const v = member(unwrap(whole), name); if (v) return resolve(v, m, depth + 1); }
    return null;
  }
  const imported = (imp: { from: string; name: string }, e: Node, m: Mod, depth: number): Ref | null => (imp.from.startsWith('pkg:') ? { node: e, mod: m, pkg: imp.from, name: imp.name } : exported(mods.get(imp.from), imp.name, depth + 1));

  /** The value an expression refers to: a name or property access followed to its declaration, else the expression. */
  function resolve(expr: Node, m: Mod, depth = 0, env: Env = null): Ref | null {
    const e = unwrap(expr);
    if (depth > 12) return null;
    if (e.type === 'identifier' || e.type === 'shorthand_property_identifier' || e.type === 'shorthand_property_identifier_pattern') {
      const name = e.text;
      const fn = paramFn(e, m);
      if (fn) {
        const v = env?.nodes?.get(name);
        if (v) return follow(v, depth);
        // Nuxt 2 hands its plugins and asyncData a context: ({ $axios, $api })
        return name.startsWith('$') ? global(name, depth) : null;
      }
      const decl = lastDecl(m, name, e);
      const local = decl && !/^(null|undefined)$/.test(decl.text) ? decl : m.assigned.get(name) ?? decl;
      if (local) return local.startIndex <= e.startIndex && local.endIndex >= e.endIndex ? null : resolve(local, m, depth + 1, env);
      const f = m.functions.get(name);
      if (f) return { node: f, mod: m, env };
      const cls = m.classes.get(name);
      if (cls) return { node: cls, mod: m };
      const imp = m.imports.get(name);
      if (imp) return imp.name === '*' ? null : imported(imp, e, m, depth);
      const part = m.parts.get(name);
      if (part) {
        let r: Ref | null = null;
        const seen = part.value.startIndex <= e.startIndex && part.value.endIndex >= e.endIndex;
        if (!seen) { r = resolveOrTyped(part.value, m, depth + 1, env); for (const k of part.key.split('.')) r = r ? prop(r, k, depth + 1) : null; }
        return r ?? (part.key.startsWith('$') ? global(part.key, depth) : null);
      }
      const auto = o.auto?.get(name);
      return auto && auto.file !== m.file ? exported(mods.get(auto.file), auto.name, depth + 1) : null;
    }
    if (e.type === 'member_expression') {
      const obj = unwrap(e.childForFieldName('object')!);
      const p = e.childForFieldName('property')!.text;
      if (obj.type === 'this' || obj.type === 'super') return thisMember(obj, p, m, depth, env) ?? global(p, depth);
      const ns = obj.type === 'identifier' && !isParam(obj, m) ? m.imports.get(obj.text) : null;
      if (ns?.name === '*' || ns?.name === '=') {
        const r = ns.from.startsWith('pkg:') ? null : exported(mods.get(ns.from), p, depth + 1);
        if (r || ns.name === '*') return r;
      }
      const owner = resolveOrTyped(obj, m, depth + 1, env);
      const r = (owner ? prop(owner, p, depth + 1) : null) ?? (p.startsWith('$') || (obj.type === 'identifier' && /^pkg:(@vue\/composition-api|vue)$/.test(m.imports.get(obj.text)?.from ?? '')) ? global(p, depth) : null);
      // const BASE = import.meta.env.VITE_API: not followed further, but ev knows what it is.
      return r ?? (/^(process\.env|import\.meta\.env)\.\w+$|\blocation\.(origin|host|hostname|protocol)$/.test(e.text) || /^pkg:\$env\/dynamic\//.test(m.imports.get(obj.text)?.from ?? '') ? { node: e, mod: m } : null);
    }
    return { node: e, mod: m, env };
  }
  /** Like resolve, and a parameter counts as an instance of the class it is annotated with. */
  function resolveOrTyped(expr: Node, m: Mod, depth: number, env: Env): Ref | null {
    const r = settle(resolve(expr, m, depth, env), depth);
    if (r) return r;
    const e = unwrap(expr);
    const fn = e.type === 'identifier' ? paramFn(e, m) : null;
    const p = fn && paramNodes(fn).find((x) => paramParts(x).pattern?.text === e.text);
    return p ? typed(paramParts(p).type, m) : null;
  }
  /** A property of a value: of an object literal, an instance, or a class (static). */
  function prop(owner: Ref, p: string, depth: number): Ref | null {
    const inst = instance(owner);
    if (inst) return field(inst, p, depth);
    if (p === 'value' && owner.node.type !== 'object') return owner; // a ref
    const v = owner.node.type === 'object' ? member(owner.node, p) ?? shared(owner.node, p) : null;
    if (v) return resolve(v, owner.mod, depth + 1, owner.env ?? null);
    // { ...base, x }
    for (const s of owner.node.type === 'object' ? owner.node.namedChildren.filter((x) => x.type === 'spread_element') : []) {
      const b = resolveOrTyped(s.namedChildren[0], owner.mod, depth + 1, owner.env ?? null);
      const r = b && depth < 10 ? prop(b, p, depth + 1) : null;
      if (r) return r;
    }
    return null;
  }
  function instance(r: Ref | null): Inst | null {
    if (!r) return null;
    if (CLASS.has(r.node.type)) return { cls: r.node, mod: r.mod, args: null };
    if (r.node.type !== 'new_expression') return null;
    const c = resolve(r.node.childForFieldName('constructor')!, r.mod, 2, r.env ?? null);
    return c && CLASS.has(c.node.type) ? { cls: c.node, mod: c.mod, args: argsOf(r.node).map((a) => ({ node: a, mod: r.mod, env: r.env })) } : null;
  }
  /** A name kept in one of the option groups of a Vue component or a Pinia store: methods.load, data().base, state().base. */
  function shared(obj: Node, p: string): Node | null {
    for (const g of GROUPS) {
      const v = member(obj, g);
      const at = v && FN.has(v.type) ? returned(v) : v;
      const hit = at && unwrap(at).type === 'object' ? member(unwrap(at), p) : null;
      if (hit) return g === 'computed' && FN.has(hit.type) ? returned(hit) ?? hit : hit;
    }
    return null;
  }
  function thisMember(self: Node, p: string, m: Mod, depth: number, env: Env): Ref | null {
    const own = ownerOf(self);
    if (!own) return null;
    if ('cls' in own) return field(selfOf(own.cls, m, env), p, depth, self.type === 'super' ? own.cls : undefined);
    const v = member(own.obj, p) ?? shared(own.obj, p);
    if (v) return resolve(v, m, depth + 1, env);
    const group = own.obj.parent?.type === 'pair' && GROUPS.includes(own.obj.parent.childForFieldName('key')!.text) ? own.obj.parent.parent! : null;
    const w = group ? member(group, p) ?? shared(group, p) : null;
    return w ? resolve(w, m, depth + 1, env) : null;
  }
  /** Sees through calls that hand back a value: useApi(), ref(x), computed(() => x), inject(TOKEN), a Pinia store. */
  function settle(r: Ref | null, depth = 0): Ref | null {
    if (!r || depth > 11) return r;
    // instance ?? (instance = new Api())
    const via = r.node.type === 'assignment_expression' ? ['right'] : r.node.type === 'binary_expression' && /^(\?\?|\|\|)$/.test(r.node.childForFieldName('operator')?.text ?? '') ? ['left', 'right'] : null;
    if (via) {
      for (const side of via) {
        const v = settle(resolve(r.node.childForFieldName(side)!, r.mod, depth + 1, r.env ?? null), depth + 1);
        if (v && (v.inst || v.http || /^(new_expression|object|call_expression)$/.test(v.node.type))) return v;
      }
      return r;
    }
    if (r.node.type !== 'call_expression') return r;
    const f = unwrap(r.node.childForFieldName('function')!);
    const args = argsOf(r.node);
    const name = f.type === 'member_expression' ? f.childForFieldName('property')!.text : f.text;
    const next = (n: Node, m = r.mod, env = r.env ?? null) => settle(resolve(n, m, depth + 1, env), depth + 1) ?? r;
    if (args[0] && COMPUTED.test(name)) { const v = FN.has(args[0].type) ? returned(args[0]) : null; return v ? next(v) : r; }
    if (args[0] && SEE_THROUGH.test(name)) return FN.has(args[0].type) ? { node: args[0], mod: r.mod, env: r.env } : next(args[0]);
    if (name === 'inject' && args[0]) { const t = token(args[0], r.mod); return t ? settle(follow(t, depth), depth + 1) ?? t : args[1] ? next(args[1]) : r; }
    const to = f.type === 'identifier' || f.type === 'member_expression' ? settle(resolve(f, r.mod, depth + 1, r.env ?? null), depth + 1) : f.type === 'call_expression' ? settle({ node: f, mod: r.mod, env: r.env }, depth + 1) : null;
    if (!to) return r;
    if (FN.has(to.node.type)) {
      const v = returned(to.node);
      const given = args.map((a) => ({ node: a, mod: r.mod, env: r.env }));
      return v ? settle(resolve(v, to.mod, depth + 1, envOf([], bindArgs(to.node, to.mod, given, to.env ?? null), to.env?.self)), depth + 1) ?? r : r;
    }
    // const useCart = defineStore('cart', { state, actions }) and useCart()
    if (to.node.type === 'call_expression' && /^define\w*Store$/.test(to.node.childForFieldName('function')!.text)) {
      const def = argsOf(to.node).at(-1);
      const v = def && FN.has(def.type) ? returned(def) : def;
      return v ? { node: unwrap(v), mod: to.mod } : r;
    }
    return r;
  }

  // ---------------- strings ----------------

  /** Keys after useRuntimeConfig() (or $config): config.public.apiBase -> ["public", "apiBase"]. */
  function configKeys(n: Node, m: Mod, depth = 0): string[] | null {
    const e = unwrap(n);
    if (depth > 6) return null;
    if (e.type === 'call_expression') return /^useRuntimeConfig$/.test(e.childForFieldName('function')!.text) ? [] : null;
    if (e.type === 'member_expression') {
      const p = e.childForFieldName('property')!.text;
      if (p === '$config') return [];
      const up = configKeys(e.childForFieldName('object')!, m, depth + 1);
      return up && [...up, p];
    }
    if (e.type !== 'identifier' && e.type !== 'shorthand_property_identifier') return null;
    if (e.text === '$config') return [];
    if (isParam(e, m)) return null;
    const v = lastDecl(m, e.text, e);
    if (v) return configKeys(v, m, depth + 1);
    const part = m.parts.get(e.text);
    const up = part ? (part.key === '$config' ? [] : configKeys(part.value, m, depth + 1)) : null;
    return up && part!.key !== '$config' ? [...up, ...part!.key.split('.')] : up;
  }
  /** A runtimeConfig value: Nuxt lets NUXT_PUBLIC_API_BASE replace public.apiBase when the app starts. */
  function runtimeConfig(keys: string[]): string | null {
    const cfg = o.nuxt?.exports.get('default');
    const root = cfg ? settle(resolve(cfg, o.nuxt!)) : null;
    if (!keys.length || root?.node.type !== 'object') return null;
    let r: Ref | null = null;
    for (const group of ['runtimeConfig', 'publicRuntimeConfig', 'privateRuntimeConfig']) {
      let at: Ref | null = prop(root, group, 1);
      for (const k of keys) at = at ? prop(at, k, 1) : null;
      if ((r = at)) break;
    }
    const v = r ? ev(r.node, r.mod, r.env ?? null) : '';
    if (v.startsWith('${env:')) return v;
    const name = `NUXT_${keys.map((k) => k.replace(/([a-z\d])([A-Z])/g, '$1_$2').toUpperCase()).join('_')}`;
    return `\${env:${name}${v && !/[{}]/.test(v) ? `:${v}` : ''}}`;
  }
  /** SvelteKit's kit.paths.base, in front of every route: "/shop". A choice such as `dev ? '' : '/shop'` counts as the path it can give. */
  const base = (() => {
    const cfg = o.kit?.exports.get('default');
    const paths = ['kit', 'paths', 'base'].reduce<Ref | null>((at, k) => { const x = at && settle(at); return x ? prop(x, k, 1) : null; }, cfg ? resolve(cfg, o.kit!) : null);
    if (!paths) return '';
    const pick = (n: Node): string => { const e = unwrap(n); return e.type === 'ternary_expression' ? pick(e.childForFieldName('consequence')!) || pick(e.childForFieldName('alternative')!) : (/^\$\{env:\w+:(.*)\}$/.exec(ev(e, paths.mod, paths.env ?? null))?.[1] ?? ev(e, paths.mod, paths.env ?? null)); };
    const v = pick(paths.node);
    return /^\/[\w./-]*$/.test(v) ? v.replace(/\/$/, '') : '';
  })();
  /** Names SvelteKit supplies: environment variables, and the base path. */
  function kit(from: string, name: string): string | null {
    if (/^pkg:\$env\/static\/(public|private)$/.test(from)) return `\${env:${name}}`;
    return from === 'pkg:$app/paths' && /^(base|assets)$/.test(name) ? base : null;
  }

  function ev(n: Node | null | undefined, m: Mod, env: Env, depth = 0): string {
    if (!n || depth > 12) return '{expr}';
    n = unwrap(n);
    /** What a reference amounts to; its own name when nothing better comes out. */
    const value = (r: Ref | null, name: string): string => {
      if (!r || (r.node.id === n!.id && r.mod === m) || special(r)) return `{${name}}`;
      const v = ev(r.node, r.mod, r.env ?? null, depth + 1);
      return v === '{expr}' ? `{${name}}` : v;
    };
    switch (n.type) {
      case 'string':
        return strVal(n) ?? '';
      case 'template_string': {
        let s = '';
        let pos = n.startIndex + 1;
        for (const sub of n.namedChildren.filter((c) => c.type === 'template_substitution')) {
          s += n.text.slice(pos - n.startIndex, sub.startIndex - n.startIndex) + ev(sub.namedChildren[0], m, env, depth + 1);
          pos = sub.endIndex;
        }
        return s + n.text.slice(pos - n.startIndex, -1);
      }
      case 'binary_expression': {
        const op = n.childForFieldName('operator')?.text;
        const l = ev(n.childForFieldName('left'), m, env, depth + 1);
        if (op === '+') return l + ev(n.childForFieldName('right'), m, env, depth + 1);
        if (op === '||' || op === '??') {
          const r = ev(n.childForFieldName('right'), m, env, depth + 1);
          const e = /^\$\{env:([^}:]+)\}$/.exec(l);
          if (e) return /[{}]/.test(r) ? l : `\${env:${e[1]}:${r}}`;
          return !l || /^\{[^@][^}]*\}$/.test(l) ? r : l;
        }
        return '{expr}';
      }
      case 'ternary_expression': {
        const a = ev(n.childForFieldName('consequence'), m, env, depth + 1);
        const b = ev(n.childForFieldName('alternative'), m, env, depth + 1);
        return /^\{[^}]*\}$/.test(a) && !/^\{[^}]*\}$/.test(b) ? b : a;
      }
      case 'identifier':
      case 'shorthand_property_identifier': {
        const name = n.text;
        const bound = env?.get(name);
        if (bound && isParam(n, m)) return bound;
        if (name === 'undefined') return '';
        const part = isParam(n, m) ? undefined : m.parts.get(name);
        if (part && !m.imports.has(name) && /^(process\.env|import\.meta\.env)$/.test(part.value.text)) return `\${env:${part.key}}`;
        const keys = o.framework === 'Nuxt' ? configKeys(n, m) : null;
        const cfg = keys?.length ? runtimeConfig(keys) : null;
        if (cfg != null) return cfg;
        const r = resolve(n, m, depth, env);
        return (r?.pkg ? kit(r.pkg, r.name!) : null) ?? value(r, name);
      }
      case 'subscript_expression': {
        const e = /^(?:process\.env|import\.meta\.env)\[['"](\w+)['"]\]$/.exec(n.text);
        return e ? `\${env:${e[1]}}` : '{expr}';
      }
      case 'member_expression': {
        const t = n.text.replace(/\s+|\?/g, '');
        const p = n.childForFieldName('property')!.text;
        const obj = unwrap(n.childForFieldName('object')!);
        const e = /^(?:process\.env|import\.meta\.env)\.(\w+)$/.exec(t);
        if (e) return e[1] === 'BASE_URL' || e[1] === 'PUBLIC_URL' ? '' : `\${env:${e[1]}}`;
        // The page's own origin: what is left is a same-origin path.
        if (/^((window|document|self|globalThis)\.)?(location\.)?origin$|^((event|ctx)\.)?url\.origin$/.test(t)) return '';
        if (/^((window|document)\.)?location\.protocol$/.test(t)) return 'http:';
        if (/^((window|document)\.)?location\.host(name)?$/.test(t)) return 'localhost';
        // A property of a wrapper's options parameter.
        const mark = obj.type === 'identifier' && isParam(obj, m) ? /^\{@(\d+)\}$/.exec(env?.get(obj.text) ?? '') : null;
        if (mark) return `{@${mark[1]}.${p}}`;
        if (obj.type === 'identifier' && /^pkg:\$env\/dynamic\//.test(m.imports.get(obj.text)?.from ?? '')) return `\${env:${p}}`;
        const keys = o.framework === 'Nuxt' ? configKeys(n, m) : null;
        const cfg = keys?.length ? runtimeConfig(keys) : null;
        return cfg ?? value(settle(resolve(n, m, depth, env)), p);
      }
      case 'call_expression': {
        const f = unwrap(n.childForFieldName('function')!);
        const args = argsOf(n);
        if (/^(String|encodeURI|encodeURIComponent|unref|toValue)$/.test(f.text) && args[0]) return ev(args[0], m, env, depth + 1);
        if (f.type === 'member_expression' && f.childForFieldName('property')!.text === 'join' && f.childForFieldName('object')!.type === 'array') return f.childForFieldName('object')!.namedChildren.map((a) => ev(a, m, env, depth + 1)).join(strVal(args[0]) ?? '{expr}');
        if (f.type === 'member_expression' && /^(toString|trim|replace|replaceAll|toLowerCase|concat)$/.test(f.childForFieldName('property')!.text)) {
          const base = ev(f.childForFieldName('object'), m, env, depth + 1);
          return f.childForFieldName('property')!.text === 'concat' ? base + args.map((a) => ev(a, m, env, depth + 1)).join('') : base;
        }
        // resolve('/api/x') of $app/paths puts the base path in front.
        if (f.type === 'identifier' && args[0] && m.imports.get(f.text)?.from === 'pkg:$app/paths' && /^(resolve|asset)$/.test(m.imports.get(f.text)!.name)) return base + ev(args[0], m, env, depth + 1);
        const name = (f.type === 'member_expression' ? f.childForFieldName('property')!.text : f.text).replace(/\W/g, '').slice(0, 30) || 'expr';
        const seen = COMPUTED.test(name) || SEE_THROUGH.test(name) || name === 'inject' ? settle({ node: n, mod: m, env }, depth) : null;
        if (seen && seen.node.id !== n.id) return value(seen, name);
        // A local helper that returns the value, e.g. getBaseUrl(), or url('/users').
        const r = f.type === 'identifier' || f.type === 'member_expression' ? resolve(f, m, depth, env) : null;
        const ret = r && FN.has(r.node.type) ? returned(r.node) : null;
        if (!ret) return `{${name}}`;
        // Arguments are read here first: the helper's own names mean nothing in this function.
        const marks = paramsOf(r!.node, r!.mod).marks;
        const s = ev(ret, r!.mod, envOf(marks, r!.env?.nodes, r!.env?.self), depth + 1).replace(/\{@(\d+)(?:\.(\w+))?\}/g, (_a, i, k) => {
          const a = args[+i] ? { node: args[+i], mod: m, env } : null;
          const at: Ref | null = a && k ? (() => { const x = settle(resolve(a.node, m, depth + 1, env)); return x?.node.type === 'object' && member(x.node, k) ? { node: member(x.node, k)!, mod: x.mod, env: x.env ?? null } : null; })() : a;
          const def = paramNodes(r!.node)[+i] ? paramParts(paramNodes(r!.node)[+i]).def : null;
          return at ? ev(at.node, at.mod, at.env ?? null, depth + 1) : !k && def ? ev(def, r!.mod, null, depth + 1) : `{${k ?? paramsOf(r!.node, r!.mod).names[+i] ?? 'arg'}}`;
        });
        return s === '{expr}' ? `{${name}}` : s;
      }
      case 'new_expression': {
        const args = argsOf(n);
        const ctor = n.childForFieldName('constructor')?.text;
        if (ctor === 'Request' && args[0]) return ev(args[0], m, env, depth + 1);
        if (ctor === 'URL' && args[0]) return args[1] ? join(ev(args[1], m, env, depth + 1), ev(args[0], m, env, depth + 1)) : ev(args[0], m, env, depth + 1);
        return '{expr}';
      }
      case 'arrow_function':
      case 'function_expression': {
        // useFetch(() => `/api/users/${id}`)
        const v = returned(n);
        return v ? ev(v, m, env, depth + 1) : '{expr}';
      }
      default:
        return '{expr}';
    }
  }

  return { base, id, paramsOf, isParam, resolve, resolveOrTyped, settle, prop, instance, candidates, ownerOf, exported, token, ev, globals, tokens, bindArgs, bindOne: injected };
}
export type Values = ReturnType<typeof createValues>;
