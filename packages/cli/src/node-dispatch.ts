/**
 * Routes that decide what to run while the request is being handled: registry[service][method](req, res). The walk cannot
 * follow those, so a route like that without any call is reported, instead of looking like one that calls nothing.
 */
import type { Citation, Node } from './common.ts';
import { argsOf, lastDecl, type Mod } from './node.ts';

/** `picked`: the handler runs a function chosen by a value; `handed`: it passes the request on to code that was not found; `missing`: no handler was found. */
export interface OpenRoute { endpoint: any; why: 'picked' | 'handed' | 'missing'; at: Citation }

/** A path that stands for many operations: a wildcard, or a parameter that names what to run. */
export const isCatchAll = (path: string) => /[*+]/.test(path) || /\{(service(_?name)?|method(_?name)?|operation(_?name)?|op|action|command|cmd|function|fn|handler|procedure|controller)\}/i.test(path);
export const takesParams = (path: string) => /[*+{]/.test(path);

/** Objects whose methods get picked by name without hiding any call. */
const PLAIN = /^(console|res|response|reply|log|logger|Math|JSON|Object|String|Array|Number|Date)$/;
const fixed = (n: Node | null, m: Mod, at: Node, depth = 0): boolean => {
  if (!n || /^(string|number|true|false|null)$/.test(n.type)) return true;
  if (n.type === 'template_string') return !n.namedChildren.some((c) => c.type === 'template_substitution');
  if (n.type === 'unary_expression' || n.type === 'binary_expression') return n.namedChildren.every((c) => fixed(c, m, at, depth));
  if (n.type !== 'identifier' || depth > 3) return false;
  const d = lastDecl(m, n.text, at);
  return !!d && fixed(d, m, at, depth + 1);
};

/** The expression takes an entry out of a table (or loads a module) by a value that is only known at run time. */
function chosen(n: Node | null, m: Mod, at: Node, depth = 0): boolean {
  if (!n || depth > 8) return false;
  const on = (x: Node | null) => chosen(x, m, at, depth + 1);
  switch (n.type) {
    case 'subscript_expression': {
      const o = n.childForFieldName('object')!;
      if (PLAIN.test(o.text)) return false;
      return !fixed(n.childForFieldName('index'), m, at) || on(o);
    }
    case 'call_expression': {
      const f = n.childForFieldName('function')!, args = argsOf(n);
      if (f.type === 'identifier' && f.text === 'require') return !fixed(args[0] ?? null, m, at);
      if (f.type !== 'member_expression') return false;
      if (f.childForFieldName('property')!.text === 'get' && args.length === 1 && !fixed(args[0], m, at)) return true;
      return f.childForFieldName('property')!.text === 'bind' && on(f.childForFieldName('object'));
    }
    case 'new_expression': return on(n.childForFieldName('constructor'));
    case 'member_expression': return on(n.childForFieldName('object'));
    case 'identifier': { const d = lastDecl(m, n.text, at); return !!d && d.id !== n.id && on(d); }
    case 'parenthesized_expression': case 'await_expression': case 'non_null_expression': case 'as_expression': case 'binary_expression': case 'ternary_expression':
      return n.namedChildren.some((c) => on(c));
    default: return false;
  }
}

/** What a call the walk could not follow does with the request, if it can hide the route's work. */
export function openCall(call: Node, m: Mod, req: string): 'picked' | 'handed' | null {
  let fn = call.childForFieldName('function')!;
  while (['parenthesized_expression', 'non_null_expression'].includes(fn.type) && fn.namedChildren.length === 1) fn = fn.namedChildren[0];
  const names = argsOf(call).map((a) => (a.type === 'identifier' ? a.text : ''));
  const whole = names.some((a) => a === req || /^(req|request|ctx|context)$/.test(a));
  const member = fn.type === 'member_expression' ? fn.childForFieldName('property')!.text : null;
  // rows[i].toString() is no dispatch; handlers[name].run(req) is.
  if ((member === null || whole || member === 'call' || member === 'apply') && chosen(fn, m, call)) return 'picked';
  if (PLAIN.test(fn.text.split(/[.(]/)[0]) || fn.text === 'next') return null;
  return whole && names.some((a) => /^(res|response|reply|ctx|context)$/.test(a)) ? 'handed' : null;
}

/** One report line per service. */
export function openRouteLines(open: OpenRoute[]): string[] {
  const by = new Map<string, OpenRoute[]>();
  for (const o of open) by.set(o.endpoint.service, [...(by.get(o.endpoint.service) ?? []), o]);
  const WHY = { picked: 'runs a function picked at run time', handed: 'passes the request to code the scan could not follow', missing: 'its handler was not found' };
  return [...by].map(([s, os]) => {
    const list = os.slice(0, 3).map((o) => `${o.endpoint.method} ${o.endpoint.path} (${WHY[o.why]}, ${o.at.file_path}:${o.at.line_start})`).join('; ');
    return `service "${s}": no calls found for ${os.length} catch-all route${os.length === 1 ? '' : 's'}: ${list}${os.length > 3 ? `; and ${os.length - 3} more` : ''}. Read what ${os.length === 1 ? 'it' : 'they'} can run and add the missing endpoints and calls`;
  });
}
