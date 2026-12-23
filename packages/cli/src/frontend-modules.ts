/** Modules of a browser app: what each file declares, imports and exports, and small helpers for reading JavaScript syntax. */
import type { Node } from './common.ts';
import { descend, argsOf, strVal } from './node.ts';

export const FN = new Set(['arrow_function', 'function_expression', 'function', 'function_declaration', 'generator_function_declaration', 'method_definition']);
export const CLASS = new Set(['class_declaration', 'abstract_class_declaration', 'class']);

/** Where an imported name comes from: "pkg:x" or a file, and its name there. "*" is the namespace, "=" is what require() returns. */
export interface Source { from: string; name: string }
export interface Mod {
  file: string;
  root: Node;
  imports: Map<string, Source>;
  decls: Map<string, Node[]>;
  /** let api; ... api = new Api(): the first value given to a name after its declaration. */
  assigned: Map<string, Node>;
  /** const { a, b: c } = value: local name -> the value and the key it has in it. */
  parts: Map<string, { value: Node; key: string }>;
  functions: Map<string, Node>;
  classes: Map<string, Node>;
  exports: Map<string, Node>;
  reexports: Map<string, Source>;
  stars: string[];
}

export function indexModule(file: string, root: Node, resolveImport: (from: string, src: string) => string): Mod {
  const m: Mod = { file, root, imports: new Map(), decls: new Map(), assigned: new Map(), parts: new Map(), functions: new Map(), classes: new Map(), exports: new Map(), reexports: new Map(), stars: [] };
  const source = (n: Node) => {
    const src = strVal(n.childForFieldName('source'));
    return src == null ? null : resolveImport(file, src);
  };
  /** require('./x'), and import('./x') awaited. */
  const required = (n: Node) => {
    const c = unwrap(n);
    const src = c.type === 'call_expression' && /^(require|import)$/.test(c.childForFieldName('function')!.text) ? strVal(argsOf(c)[0]) : null;
    return src == null ? null : resolveImport(file, src);
  };
  for (const d of descend(root, 'variable_declarator')) {
    const name = d.childForFieldName('name');
    const val = d.childForFieldName('value');
    if (!val || !name) continue;
    const from = required(val);
    if (name.type === 'identifier') {
      if (from) m.imports.set(name.text, { from, name: '=' });
      else m.decls.set(name.text, [...(m.decls.get(name.text) ?? []), val]);
    } else if (name.type === 'object_pattern')
      for (const p of patternParts(name)) {
        if (from) m.imports.set(p.local, { from, name: p.key });
        else if (!m.parts.has(p.local)) m.parts.set(p.local, { value: val, key: p.key });
      }
  }
  for (const t of ['function_declaration', 'generator_function_declaration'])
    for (const f of descend(root, t)) {
      const n = f.childForFieldName('name')?.text;
      if (n) m.functions.set(n, f);
    }
  for (const t of CLASS) for (const c of descend(root, t)) { const n = c.childForFieldName('name')?.text; if (n) m.classes.set(n, c); }
  for (const i of descend(root, 'import_statement')) {
    const from = source(i);
    const clause = i.namedChildren.find((c) => c.type === 'import_clause');
    if (!from || !clause) continue;
    for (const c of clause.namedChildren) {
      if (c.type === 'identifier') m.imports.set(c.text, { from, name: 'default' });
      else if (c.type === 'namespace_import') { const n = descend(c, 'identifier')[0]; if (n) m.imports.set(n.text, { from, name: '*' }); }
      else if (c.type === 'named_imports')
        for (const s of c.namedChildren) {
          const name = s.childForFieldName('name')?.text;
          if (s.type === 'import_specifier' && name) m.imports.set(s.childForFieldName('alias')?.text ?? name, { from, name });
        }
    }
  }
  for (const e of root.namedChildren) {
    if (e.type !== 'export_statement') continue;
    const from = e.childForFieldName('source') ? source(e) : null;
    const clause = e.namedChildren.find((c) => c.type === 'export_clause');
    const decl = e.childForFieldName('declaration');
    const isDefault = e.children.some((c) => c.type === 'default');
    if (clause) {
      for (const s of clause.namedChildren) {
        const name = s.childForFieldName('name');
        if (s.type !== 'export_specifier' || !name) continue;
        const as = s.childForFieldName('alias')?.text ?? name.text;
        if (from) m.reexports.set(as, { from, name: name.text });
        else m.exports.set(as, name);
      }
    } else if (from) m.stars.push(from);
    else if (decl) {
      if (isDefault) m.exports.set('default', decl);
      const fnName = decl.childForFieldName('name');
      if (fnName && !isDefault) m.exports.set(fnName.text, decl);
      for (const d of descend(decl, 'variable_declarator')) {
        const name = d.childForFieldName('name');
        const val = d.childForFieldName('value');
        if (!name || !val || d.parent?.parent?.id !== e.id) continue;
        if (name.type === 'identifier') m.exports.set(name.text, val);
        // export const { api } = createApi(): the name leads back to the pattern
        else if (name.type === 'object_pattern') for (const x of [...descend(name, 'shorthand_property_identifier_pattern'), ...descend(name, 'identifier')]) m.exports.set(x.text, x);
      }
    } else if (e.childForFieldName('value')) m.exports.set('default', e.childForFieldName('value')!);
  }
  // module.exports = x; module.exports.y = z; exports.y = z
  for (const a of descend(root, 'assignment_expression')) {
    const left = a.childForFieldName('left')!.text;
    const right = a.childForFieldName('right')!;
    if (/^\w+$/.test(left) && !m.assigned.has(left) && !/^(null|undefined)$/.test(right.text)) m.assigned.set(left, right);
    const x = /^(?:module\.)?exports(?:\.(\w+))?$/.exec(left);
    if (!x || (!x[1] && left !== 'module.exports')) continue;
    const from = required(a.childForFieldName('right')!);
    if (from) m.reexports.set(x[1] ?? 'default', { from, name: '=' });
    else m.exports.set(x[1] ?? 'default', a.childForFieldName('right')!);
  }
  return m;
}

// ---------------- syntax helpers ----------------

/** Names an object pattern binds at its top level: { a, b: c, d = 1 }, with the default of each. */
export function patternParts(p: Node): { local: string; key: string; def: Node | null }[] {
  const out: { local: string; key: string; def: Node | null }[] = [];
  for (const c of p.namedChildren) {
    if (c.type === 'shorthand_property_identifier_pattern') out.push({ local: c.text, key: c.text, def: null });
    else if (c.type === 'object_assignment_pattern') out.push({ local: c.childForFieldName('left')!.text, key: c.childForFieldName('left')!.text, def: c.childForFieldName('right') });
    else if (c.type === 'pair_pattern') {
      const v = c.childForFieldName('value')!;
      const key = c.childForFieldName('key')!.text.replace(/['"]/g, '');
      if (v.type === 'identifier') out.push({ local: v.text, key, def: null });
      else if (v.type === 'assignment_pattern' && v.childForFieldName('left')!.type === 'identifier') out.push({ local: v.childForFieldName('left')!.text, key, def: v.childForFieldName('right') });
      else if (v.type === 'object_pattern') for (const x of patternParts(v)) out.push({ ...x, key: `${key}.${x.key}` });
    }
  }
  return out;
}
/** Drops parentheses, `await` and TypeScript wrappers (x as T, x!, x satisfies T). */
export function unwrap(n: Node): Node {
  while (/^(parenthesized_expression|as_expression|satisfies_expression|non_null_expression|await_expression|type_assertion)$/.test(n.type) && n.namedChildren.length) {
    n = n.type === 'type_assertion' ? n.namedChildren[n.namedChildren.length - 1] : n.namedChildren[0];
  }
  return n;
}
/** Value of a property of an object literal: a pair's value, a shorthand name, or a method. */
export function member(obj: Node, key: string): Node | null {
  for (const p of obj.namedChildren) {
    if (p.type === 'pair' && p.childForFieldName('key')!.text.replace(/['"]/g, '') === key) return p.childForFieldName('value');
    if (p.type === 'shorthand_property_identifier' && p.text === key) return p;
    if (p.type === 'method_definition' && p.childForFieldName('name')?.text === key) return p;
  }
  return null;
}
/** Every call under a node, the node itself included (an arrow whose body is one call). */
export function callsIn(n: Node): Node[] {
  const own = unwrap(n);
  return own.type === 'call_expression' ? [own, ...descend(own, 'call_expression')] : descend(n, 'call_expression');
}
/** What a function returns: an arrow's expression body, or the first value it returns itself (not a function inside it). */
export function returned(fn: Node): Node | null {
  const body = fn.childForFieldName('body');
  if (!body) return null;
  if (body.type !== 'statement_block') return body;
  const own = descend(body, 'return_statement').filter((r) => { for (let p = r.parent; p; p = p.parent) if (FN.has(p.type)) return p.id === fn.id; return false; }).map((r) => r.namedChildren[0]).filter(Boolean);
  return own.find((r) => !/^(null|undefined|false|true|''|"")$/.test(r.text)) ?? own[0] ?? null;
}
export function lastDecl(m: Mod, name: string, before: Node): Node | null {
  const cands = m.decls.get(name) ?? [];
  let best: Node | null = null;
  for (const c of cands) if (c.startIndex < before.startIndex) best = c;
  return best ?? cands[0] ?? null;
}
/** Parameters of a function, comments left out. */
export function paramNodes(fn: Node): Node[] {
  const one = fn.childForFieldName('parameter');
  return one ? [one] : (fn.childForFieldName('parameters')?.namedChildren ?? []).filter((c) => c.type !== 'comment');
}
/** The name or pattern of a parameter, its default and its type annotation. */
export function paramParts(p: Node): { pattern: Node | null; def: Node | null; type: Node | null } {
  let pattern: Node | null = p;
  let def: Node | null = null;
  let type: Node | null = null;
  if (p.type === 'required_parameter' || p.type === 'optional_parameter') { pattern = p.childForFieldName('pattern'); def = p.childForFieldName('value'); type = p.childForFieldName('type'); }
  if (pattern?.type === 'assignment_pattern') { def = pattern.childForFieldName('right'); pattern = pattern.childForFieldName('left'); }
  return { pattern, def, type };
}
/** The name in a type annotation: `: HttpClient`, `: ApiService<User>`. */
export function typeName(t: Node | null): string | null {
  const x = t?.type === 'type_annotation' ? t.namedChildren[0] : t;
  if (x?.type === 'type_identifier') return x.text;
  return x?.type === 'generic_type' ? x.childForFieldName('name')?.text ?? null : null;
}
/** Base URL + path, unless the path is already a full URL. */
export function join(base: string, url: string): string {
  if (!base || /^([a-z][a-z0-9+.-]*:\/\/|\$\{env:)/i.test(url)) return url;
  return `${base.replace(/\/+$/, '')}/${url.replace(/^\/+/, '')}`;
}
/** Placeholders reduced to {name}, query string and fragment dropped, doubled slashes merged. */
export function clean(url: string): string {
  return url
    .replace(/(?<!\$)\{([^{}]*)\}/g, (_a, x: string) => `{${x.replace(/\W+/g, '_').replace(/^_+|_+$/g, '').slice(0, 30) || 'expr'}}`)
    .replace(/[?#].*$/s, '')
    .replace(/([^:/])\/{2,}/g, '$1/')
    .trim();
}
