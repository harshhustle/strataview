import Parser from 'web-tree-sitter';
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
export function walkFiles(root: string, pred: (f: string) => boolean, skip: (d: string) => boolean = () => false): string[] {
  const out: string[] = [];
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
        if (!SKIP_DIRS.has(e) && !e.startsWith('.') && !skip(p)) rec(p);
      } else if (pred(p)) out.push(p);
    }
  };
  rec(root);
  return out;
}

export const read = (f: string) => readFileSync(f, 'utf8');
export const exists = existsSync;

export interface Citation {
  repo?: string | null;
  commit_sha?: string | null;
  file_path: string;
  line_start: number;
  line_end?: number;
  snippet?: string | null;
}
export class Ctx {
  constructor(public root: string, public repo: string | null, public sha: string | null) {}
  rel(f: string) {
    return path.relative(this.root, f).split(path.sep).join('/');
  }
  cite(file: string, node: Node | { startPosition: { row: number }; endPosition: { row: number }; text?: string }, withSnippet = true): Citation {
    const n = node as Node;
    const text = (n as any).text as string | undefined;
    return {
      repo: this.repo,
      commit_sha: this.sha,
      file_path: this.rel(file),
      line_start: n.startPosition.row + 1,
      line_end: n.endPosition.row + 1,
      snippet: withSnippet && text ? text.split('\n').slice(0, 6).join('\n').slice(0, 400) : null,
    };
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
