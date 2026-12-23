import Parser from 'web-tree-sitter';
import { AsyncLocalStorage } from 'node:async_hooks';
import { createRequire } from 'node:module';
import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import path from 'node:path';

export type Node = Parser.SyntaxNode;
const require = createRequire(import.meta.url);
let inited = false;
const langs = new Map<string, Parser.Language>();

export async function parserFor(lang: 'java' | 'javascript' | 'typescript' | 'tsx' | 'python' | 'go' | 'c_sharp'): Promise<Parser> {
  if (!inited) {
    await Parser.init();
    inited = true;
  }
  if (!langs.has(lang)) {
    const wasm = require.resolve(`tree-sitter-wasms/out/tree-sitter-${lang}.wasm`);
    langs.set(lang, await Parser.Language.load(wasm));
  }
  const p = new Parser();
  p.setLanguage(langs.get(lang)!);
  return p;
}

const SKIP_DIRS = new Set(['node_modules', '.git', 'target', 'build', 'dist', 'out', '.idea', '.gradle', 'coverage', 'vendor', '.next', 'bower_components']);
/** Folders the running scan leaves out (`ignore` in .strataview.yml). Per async call chain, so two scans in one process do not mix. */
const leftOut = new AsyncLocalStorage<string[]>();
/** Runs `f` with these absolute folders invisible to walkFiles, exists and read, and so to every pack: they are never listed, read or parsed. */
export const withoutFolders = <T>(dirs: string[], f: () => T): T => leftOut.run(dirs.map((d) => path.resolve(d)), f);
const isLeftOut = (d: string) => leftOut.getStore()?.some((x) => d === x || d.startsWith(x + path.sep)) ?? false;

export function walkFiles(root: string, pred: (f: string) => boolean, skip: (d: string) => boolean = () => false): string[] {
  const out: string[] = [];
  // A pack may start inside an ignored folder, following an import or a project reference.
  if (isLeftOut(path.resolve(root))) return out;
  const rec = (d: string) => {
    let entries: string[];
    try {
      entries = readdirSync(d);
    } catch {
      return;
    }
    for (const e of entries) {
      const p = path.join(d, e);
      let st;
      try {
        st = statSync(p);
      } catch {
        continue;
      }
      if (st.isDirectory()) {
        if (!SKIP_DIRS.has(e) && !e.startsWith('.') && !skip(p) && !isLeftOut(path.resolve(p))) rec(p);
      } else if (pred(p)) out.push(p);
    }
  };
  rec(root);
  return out;
}

// Live code may point into an ignored folder (an import, a project reference): what is there does not exist for the scan.
export const read = (f: string) => (isLeftOut(path.resolve(f)) ? '' : readFileSync(f, 'utf8'));
export const exists = (f: string) => !isLeftOut(path.resolve(f)) && existsSync(f);

/**
 * Keys for the outbound calls of one caller. Two different calls can start on one line (or in one helper, called with
 * two paths): the second gets "#2". Null for a call that was there already.
 */
export function callKeys(): (base: string, call: { protocol?: string | null; method?: string | null; url?: string | null; topic?: string | null }) => string | null {
  const seen = new Map<string, Set<string>>();
  return (base, c) => {
    const at = seen.get(base) ?? seen.set(base, new Set()).get(base)!;
    const id = JSON.stringify([c.protocol ?? null, c.method ?? null, c.url ?? null, c.topic ?? null]);
    if (at.has(id)) return null;
    at.add(id);
    return at.size > 1 ? `${base}#${at.size}` : base;
  };
}

export interface Citation {
  repo?: string | null;
  commit_sha?: string | null;
  file_path: string;
  line_start: number;
  line_end?: number;
  snippet?: string | null;
}
/** A service a person declared in .strataview.yml: language packs treat its folder as a service root with that name. */
export interface Declared { name: string; dir: string; framework?: string; tier?: string; language?: string }
export class Ctx {
  declared: Declared[] = [];
  constructor(public root: string, public repo: string | null, public sha: string | null) {}
  rel(f: string) {
    return path.relative(this.root, f).split(path.sep).join('/');
  }
  cite(file: string, node: Node | { startPosition: { row: number }; endPosition: { row: number }; text?: string }, withSnippet = true): Citation {
    const n = node as Node;
    const text = (n as any).text as string | undefined;
    const c: Citation = {
      repo: this.repo,
      commit_sha: this.sha,
      file_path: this.rel(file),
      line_start: n.startPosition.row + 1,
      line_end: n.endPosition.row + 1,
      snippet: withSnippet && text ? text.split('\n').slice(0, 6).join('\n').slice(0, 400) : null,
    };
    if ((n as any).parent !== undefined) citedAt.set(c, { node: n, inherited: condStack.flat() });
    return c;
  }
  citeLine(file: string, line: number, snippet?: string): Citation {
    return { repo: this.repo, commit_sha: this.sha, file_path: this.rel(file), line_start: line, line_end: line, snippet: snippet ?? null };
  }
}

/** Removes generics/package and common wrappers: ResponseEntity<Response<List<User>>> -> { name: 'User', array: true } */
const WRAPPERS = new Set(['ResponseEntity', 'HttpEntity', 'Response', 'Optional', 'Mono', 'Flux', 'CompletableFuture', 'Future', 'DeferredResult', 'Callable', 'ParameterizedTypeReference', 'Promise', 'Page', 'Slice']);
const ARRAYS = new Set(['List', 'ArrayList', 'Set', 'HashSet', 'Collection', 'Iterable', 'LinkedList', 'Flux', 'Page', 'Slice']);
export function unwrapType(t: string | null | undefined): { name: string | null; array: boolean } {
  if (!t) return { name: null, array: false };
  let s = t.replace(/\s+/g, '').replace(/^final/, '');
  let array = false;
  for (let i = 0; i < 6; i++) {
    const m = /^([\w.]+)<(.+)>$/.exec(s);
    if (!m) break;
    const outer = m[1].split('.').pop()!;
    if (ARRAYS.has(outer)) array = true;
    if (outer === 'Map' || outer === 'HashMap') return { name: 'Map', array };
    if (!WRAPPERS.has(outer) && !ARRAYS.has(outer)) {
      s = outer;
      break;
    }
    s = splitTopGeneric(m[2])[0];
  }
  if (s.endsWith('[]')) {
    array = true;
    s = s.slice(0, -2);
  }
  s = s.replace(/<.*$/, '').split('.').pop()!;
  if (WRAPPERS.has(s)) return { name: null, array };
  return { name: s, array };
}
function splitTopGeneric(s: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let cur = '';
  for (const ch of s) {
    if (ch === '<') depth++;
    if (ch === '>') depth--;
    if (ch === ',' && depth === 0) {
      out.push(cur);
      cur = '';
    } else cur += ch;
  }
  out.push(cur);
  return out;
}
export function genericArgs(t: string): string[] {
  const m = /<(.+)>$/.exec(t.replace(/\s+/g, ''));
  return m ? splitTopGeneric(m[1]) : [];
}

/** Flattens YAML/properties into dotted keys. */
export function flatten(obj: any, prefix = '', out: Record<string, any> = {}): Record<string, any> {
  if (obj && typeof obj === 'object') {
    for (const [k, v] of Object.entries(obj)) flatten(v, prefix ? `${prefix}.${k}` : k, out);
  } else out[prefix] = obj;
  return out;
}
export function parseProperties(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*([^#!=:\s][^=:]*?)\s*[=:]\s*(.*)$/.exec(line);
    if (m) out[m[1].trim()] = m[2].trim();
  }
  return out;
}
/** Spring "${X:default}" placeholders -> StrataView "${env:X:default}" (Spring resolves env vars and other keys the same way). */
export function springPlaceholders(v: string): string {
  return String(v).replace(/\$\{([^}:]+)(?::([^}]*))?\}/g, (_a, name, def) => (/^[A-Z0-9_]+$/.test(name) ? `\${env:${name}${def != null ? ':' + def : ''}}` : `\${cfg:${name}${def != null ? ':' + def : ''}}`));
}
/** Default value of a placeholder string, or the string itself when it is a literal. */
export function literalOrDefault(v: string | null | undefined): { literal: boolean; value: string | null } {
  if (v == null || v === '') return { literal: false, value: null };
  const s = String(v);
  const m = /^\$\{[^}:]+(?::([^}]*))?\}$/.exec(s);
  if (m) return { literal: m[1] != null && m[1] !== '', value: m[1] ?? null };
  return { literal: true, value: s };
}

export const HTTP_VERBS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];
export function joinPath(a: string, b: string): string {
  const p = `/${a ?? ''}/${b ?? ''}`.replace(/\/+/g, '/');
  return p.length > 1 ? p.replace(/\/$/, '') : p;
}
/** Normalizes path params: ":id" -> "{id}", "{id:\\d+}" -> "{id}". */
export function normPath(p: string): string {
  return p.replace(/:([A-Za-z_]\w*)/g, '{$1}').replace(/\{(\w+):[^}]*\}/g, '{$1}');
}

// ---------------------------------------------------------------- conditions on steps
/**
 * A step that runs only when a request header, feature flag, configuration value or request field says so.
 * `negated`: the step runs when the condition is false (an else branch, or after `if (cond) return`).
 */
export interface StepCondition { kind: 'header' | 'flag' | 'config' | 'request' | 'unknown'; name: string | null; text: string; negated: boolean; label: string }

/** Syntax node (and conditions inherited from callers) of every citation made with Ctx.cite, for conditionsOf. */
const citedAt = new WeakMap<object, { node: Node; inherited: StepCondition[] }>();
/** Conditions of the call sites a walk is inside: pushed by underCall while a callee is walked. */
const condStack: StepCondition[][] = [];

const FN_TYPES = /^(method_declaration|constructor_declaration|function_declaration|function_definition|function_expression|arrow_function|method_definition|generator_function_declaration|lambda_expression|lambda|func_literal|local_function_statement|anonymous_method_expression)$/;
const IF_TYPES = /^(if_statement|elif_clause|if_expression)$/;
const EXIT_TYPES = /^(return_statement|throw_statement|raise_statement|continue_statement|break_statement|throw_expression)$/;
const ENV = /process\.env|os\.environ|getenv|Getenv|LookupEnv|Environment\.GetEnvironmentVariable|System\.getenv/;
const HEADER = /header|get_header|Header\.Get|GetHeader|\bMETA\b|Request\.Headers|req\.get\(|request\.get_header|\.header\(/i;
const FLAG = /enabled|disabled|feature|flag|toggle|unleash|launchdarkly|ldclient|variation|featuremanager|optimizely|growthbook|flipper|splitio|getTreatment/i;
const CONFIG = /process\.env|os\.environ|getenv|Getenv|Environment\.|\bconfig\b|Config\.|settings\.|\bsettings\b|properties|viper\.|IConfiguration|Options\.Value|@Value/i;
const REQUEST = /\b(req|request|ctx|c|r)\.(body|query|params|form|args|json|data|Query|FormValue|PostForm|URL\.Query)\b|\b(dto|payload|body|input|command|cmd)\.\w+/;

/** `(a && b(c))`: the first parenthesis closes at the very end. */
function wrapped(t: string) {
  if (!t.startsWith('(') || !t.endsWith(')')) return false;
  let d = 0;
  for (let i = 0; i < t.length; i++) {
    if (t[i] === '(') d++;
    else if (t[i] === ')' && --d === 0) return i === t.length - 1;
  }
  return false;
}

function classify(cond: Node, negated: boolean): StepCondition | null {
  let inner = cond;
  while (inner.type === 'parenthesized_expression' && inner.namedChildren.length === 1) inner = inner.namedChildren[0];
  let text = inner.text.replace(/\s+/g, ' ').trim();
  while (wrapped(text)) text = text.slice(1, -1).trim();
  if (!text || text.length > 300) return null;
  const lit = /["'`]([\w.:\-/]+)["'`]/.exec(text)?.[1] ?? null;
  const ident = (/([A-Za-z_][\w]*)\s*(?:\(\s*\))?\s*$/.exec(text.replace(/[!=<>]=?\s*(true|false|null|nil|None|undefined|"[^"]*"|'[^']*'|\d+)\s*$/, '').trim())?.[1]) ?? null;
  let kind: StepCondition['kind'] = 'unknown';
  if (ENV.test(text)) kind = 'config';
  else if (HEADER.test(text)) kind = 'header';
  else if (FLAG.test(text)) kind = 'flag';
  else if (CONFIG.test(text)) kind = 'config';
  else if (REQUEST.test(text)) kind = 'request';
  // Unknown: kept only until headerParams can tie a plain parameter to a request header.
  if (kind === 'unknown' && !/^!?\s*(not\s+)?[A-Za-z_]\w*(\s*(!=|is not|!==)\s*(null|nil|None|undefined))?$/.test(text)) return null;
  const name = lit ?? ident;
  const neg = negated !== /^!|^not\s/.test(text);
  return { kind, name, text: text.slice(0, 160), negated: neg, label: `${neg ? 'unless' : 'only if'} ${kind} ${name ?? text.slice(0, 60)}` };
}

const within = (n: Node, outer: Node | null) => !!outer && n.startIndex >= outer.startIndex && n.endIndex <= outer.endIndex;

/** A Java class annotation (@ConditionalOnProperty, @Profile) or a .NET [FeatureGate] that gates the whole method. */
function annotationCondition(n: Node): StepCondition | null {
  const head = (n.type === 'class_declaration' || FN_TYPES.test(n.type)) ? n.text.slice(0, Math.max(0, (n.childForFieldName('body')?.startIndex ?? n.startIndex) - n.startIndex)) : '';
  let m = /@ConditionalOnProperty\s*\(([^)]*)\)/.exec(head);
  if (m) {
    const prefix = /prefix\s*=\s*"([^"]+)"/.exec(m[1])?.[1];
    const nm = /(?:name|value)\s*=\s*\{?\s*"([^"]+)"/.exec(m[1])?.[1] ?? /^\s*"([^"]+)"/.exec(m[1])?.[1] ?? null;
    const key = [prefix, nm].filter(Boolean).join('.') || null;
    return { kind: 'config', name: key, text: m[0], negated: false, label: `only if config ${key ?? m[1].trim()}` };
  }
  if ((m = /@Profile\s*\(\s*\{?\s*"([^"]+)"/.exec(head))) return { kind: 'config', name: `profile ${m[1]}`, text: m[0], negated: m[1].startsWith('!'), label: `${m[1].startsWith('!') ? 'unless' : 'only if'} config profile ${m[1].replace(/^!/, '')}` };
  if ((m = /\[\s*FeatureGate\s*\(\s*"([^"]+)"/.exec(head))) return { kind: 'flag', name: m[1], text: m[0], negated: false, label: `only if flag ${m[1]}` };
  return null;
}

/** A condition on a parameter bound to a request header (@RequestHeader, [FromHeader], FastAPI Header) names that header. */
function headerParams(fn: Node, conds: StepCondition[]) {
  const params = (fn.childForFieldName('parameters') ?? fn.childForFieldName('parameter_list'))?.text ?? '';
  if (!params) return;
  for (const c of conds) {
    if (!c.name || /^[\w-]*-/.test(c.name)) continue;
    const n = c.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const m =
      new RegExp(`@RequestHeader\\s*\\(([^)]*)\\)\\s*(?:final\\s+)?[\\w<>?,.\\s]+?\\b${n}\\b`).exec(params) ??
      new RegExp(`\\[FromHeader\\s*\\(([^)]*)\\)\\]\\s*[\\w<>?]+\\s+${n}\\b`).exec(params) ??
      new RegExp(`\\b${n}\\s*(?::[^=,]+)?=\\s*Header\\s*\\(([^)]*)\\)`).exec(params);
    if (!m) continue;
    const header = /"([^"]+)"/.exec(m[1])?.[1] ?? null;
    c.kind = 'header';
    if (header) {
      c.name = header;
      c.label = `${c.negated ? 'unless' : 'only if'} header ${header}`;
    }
  }
}

/** Conditions a node runs under inside its own function: enclosing if / else / ternary / &&, early-return guards before it, gating annotations. */
export function localConditions(node: Node): StepCondition[] {
  const out: StepCondition[] = [];
  const add = (c: StepCondition | null) => c && !out.some((o) => o.label === c.label) && out.push(c);
  let c: Node = node;
  for (let p = node.parent; p; c = p, p = p.parent) {
    if (FN_TYPES.test(p.type)) {
      headerParams(p, out);
      add(annotationCondition(p));
      for (let q = p.parent; q; q = q.parent) if (q.type === 'class_declaration') { add(annotationCondition(q)); break; }
      break;
    }
    if (IF_TYPES.test(p.type)) {
      const cond = p.childForFieldName('condition');
      if (cond && !within(c, cond)) add(classify(cond, !within(c, p.childForFieldName('consequence'))));
    } else if (/^(ternary_expression|conditional_expression)$/.test(p.type)) {
      const cond = p.childForFieldName('condition') ?? p.namedChildren[1];
      const yes = p.childForFieldName('consequence') ?? p.namedChildren[0];
      if (cond && !within(c, cond)) add(classify(cond, !within(c, yes)));
    } else if (/^(binary_expression|boolean_operator)$/.test(p.type) && /^(&&|and)$/.test(p.childForFieldName('operator')?.text ?? p.children[1]?.text ?? '')) {
      const left = p.childForFieldName('left') ?? p.namedChildren[0];
      if (left && !within(c, left)) add(classify(left, false));
    }
    // Guard clauses: `if (!flag) return;` earlier in the same block.
    for (const s of p.namedChildren) {
      if (s.startIndex >= c.startIndex) break;
      if (!IF_TYPES.test(s.type) || s.childForFieldName('alternative')) continue;
      const body = s.childForFieldName('consequence');
      const last = body ? (body.namedChildren.length ? body.namedChildren[body.namedChildren.length - 1] : body) : null;
      const exits = last && (EXIT_TYPES.test(last.type) || (last.type === 'expression_statement' && EXIT_TYPES.test(last.namedChildren[0]?.type ?? '')));
      const cond = s.childForFieldName('condition');
      if (exits && cond) add(classify(cond, true));
    }
  }
  return out.filter((x) => x.kind !== 'unknown');
}

/** Conditions of a step from its citation: inherited from the call sites that led to its function, then its own. */
export function conditionsOf(c: Citation | null | undefined): StepCondition[] {
  const at = c ? citedAt.get(c) : undefined;
  if (!at) return [];
  const all = [...at.inherited, ...localConditions(at.node)];
  return all.filter((x, i) => all.findIndex((y) => y.label === x.label) === i);
}
/** `{ condition }` for an execution step or outbound call, or nothing when the step always runs. */
export const conditionField = (c: Citation | null | undefined): { condition?: StepCondition[] } => {
  const cs = conditionsOf(c);
  return cs.length ? { condition: cs } : {};
};
/** Walks a callee with the call site's conditions in force, so steps inside it inherit them. */
export function underCall<T>(call: Node, f: () => T): T {
  condStack.push(localConditions(call));
  try {
    return f();
  } finally {
    condStack.pop();
  }
}
