/**
 * Stale facts. When a scan carries `changes` (committed diff since base_commit), every citation in the repo that was
 * made at base_commit is mapped through the diff:
 *  - cited lines untouched: line numbers shift by the hunks above them and the citation moves to head_commit;
 *  - cited lines edited, file deleted, or a binary/unknown change: the citation stays as it was and, when it backs a
 *    judged fact (source llm/human, or a human-locked field), that fact is recorded as stale for re-judgment.
 * An endpoint, call or data store that a person or an agent added is judged as a whole (pointer "/").
 * Parser facts are not recorded: the rescan in the same bundle replaces them.
 */
import type { EntityRow } from './store.ts';

export type Hunk = [number, number, number, number];
export interface FileChange { path: string; status: string; old_path?: string | null; hunks: Hunk[] | null }
export interface Changes { base_commit: string; head_commit: string; files: FileChange[] }

export interface StaleFact {
  kind: string;
  key: string;
  service: string | null;
  pointer: string; // JSON pointer of the judged fact inside the entity, e.g. /authz or /execution_steps/2
  source: string; // llm | human
  reason: 'lines_changed' | 'file_deleted' | 'file_changed';
  file: string;
  line_start: number;
  line_end: number;
  snippet: string | null;
}

/**
 * Maps cited lines [s, e] (at the old commit) through -U0 hunks. Returns the new range, or null when a hunk edits
 * the range or inserts lines inside it.
 */
export function mapRange(hunks: Hunk[], s: number, e: number): [number, number] | null {
  let offset = 0;
  for (const [os, ol, ns, nl] of hunks) {
    if (ol === 0) {
      // pure insertion after old line `os`
      if (os >= s && os < e) return null;
      if (os < s) offset += nl;
      continue;
    }
    const oe = os + ol - 1;
    if (oe < s) offset += nl - ol;
    else if (os <= e) return null;
    void ns;
  }
  return [s + offset, e + offset];
}

const sameCommit = (a: string | null | undefined, b: string) => !!a && (a === b || b.startsWith(a) || a.startsWith(b));

/**
 * Applies a diff to the stored entities of one repo. Returns the entities whose citations changed (new data) and the
 * judged facts that went stale.
 */
export function applyChanges(rows: EntityRow[], changes: Changes, repo: string, serviceRepo: Map<string, string | undefined>, added: (r: EntityRow) => boolean = () => false) {
  const byPath = new Map<string, FileChange>();
  for (const f of changes.files) byPath.set(f.status === 'renamed' && f.old_path ? f.old_path : f.path, f);
  const updated = new Map<string, any>(); // `${kind}\0${key}` -> new data
  const stale: StaleFact[] = [];

  for (const r of rows) {
    if (r.status !== 'active') continue;
    const entityRepo = (r.service ? serviceRepo.get(r.service) : undefined) ?? (r.kind === 'service' ? r.data?.repo : undefined);
    let data: any = null; // cloned lazily on first change
    const seenStale = new Set<string>();

    const visit = (node: any, ptr: string[], judged: { ptr: string; source: string } | null) => {
      if (Array.isArray(node)) return node.forEach((x, i) => visit(x, [...ptr, String(i)], judged));
      if (!node || typeof node !== 'object') return;
      const here = '/' + ptr.join('/');
      if (node.source === 'llm' || node.source === 'human') judged = { ptr: here, source: node.source };
      else if (!judged && (r.locked_fields ?? []).some((l) => l === here)) judged = { ptr: here, source: 'human' };
      if (typeof node.file_path === 'string' && typeof node.line_start === 'number') {
        const citeRepo = node.repo ?? entityRepo;
        if (citeRepo === repo && (node.commit_sha == null || sameCommit(node.commit_sha, changes.base_commit))) {
          const f = byPath.get(node.file_path);
          const e = node.line_end ?? node.line_start;
          let reason: StaleFact['reason'] | null = null;
          let next: [number, number] | null = [node.line_start, e];
          if (f?.status === 'deleted') reason = 'file_deleted';
          else if (f && f.hunks == null) reason = 'file_changed';
          else if (f) {
            next = mapRange(f.hunks!, node.line_start, e);
            if (!next) reason = 'lines_changed';
          }
          if (reason) {
            const fact = judged ?? ([...(r.locked_fields ?? [])].find((l) => here.startsWith(l + '/')) ? { ptr: here, source: 'human' } : null);
            if (fact && !seenStale.has(fact.ptr)) {
              seenStale.add(fact.ptr);
              stale.push({
                kind: r.kind, key: r.key, service: r.service, pointer: fact.ptr, source: fact.source, reason,
                file: node.file_path, line_start: node.line_start, line_end: e, snippet: node.snippet ?? null,
              });
            }
          } else {
            // Still valid at head: move it there.
            if (!data) data = structuredClone(r.data);
            const target = ptr.reduce((a: any, k) => a[k], data);
            if (f?.status === 'renamed') target.file_path = f.path;
            target.line_start = next![0];
            if (target.line_end != null) target.line_end = next![1];
            if (target.commit_sha != null || node.repo) target.commit_sha = changes.head_commit;
          }
        }
      }
      for (const [k, v] of Object.entries(node)) if (v && typeof v === 'object') visit(v, [...ptr, k], judged);
    };
    visit(r.data, [], added(r) ? { ptr: '/', source: 'llm' } : null);
    if (data && JSON.stringify(data) !== JSON.stringify(r.data)) updated.set(`${r.kind}\u0000${r.key}`, data);
  }
  return { updated, stale };
}
