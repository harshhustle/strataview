/**
 * Changes between two commits, as the server's stale-facts engine needs them: per file its status, old path when
 * renamed, and -U0 hunk ranges. Paths are relative to the scan root, like citation file paths. No file content
 * leaves this module: only names and line numbers go into the bundle.
 */
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { existsSync } from 'node:fs';

/** [old_start, old_lines, new_start, new_lines] from a "@@ -a,b +c,d @@" header. */
export type Hunk = [number, number, number, number];
export interface FileChange {
  path: string; // path at the new commit (old path for deleted files)
  status: 'added' | 'modified' | 'deleted' | 'renamed';
  old_path?: string;
  /** null = no line information (binary file): treat the whole file as changed. */
  hunks: Hunk[] | null;
}
export interface Changes {
  base_commit: string;
  head_commit: string;
  files: FileChange[];
  /** Topmost folders (relative to the scan root) that held deleted files and no longer exist: removed services live here. */
  deleted_dirs: string[];
}

function gitRaw(cwd: string, args: string[]): string {
  return execFileSync('git', args, { cwd, maxBuffer: 512 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] }).toString();
}

/** Parses `git diff -U0 -M --relative` output. Exported for tests. */
export function parseUnifiedDiff(out: string): FileChange[] {
  const files: FileChange[] = [];
  let cur: (FileChange & { _old?: string; _new?: string }) | null = null;
  const unq = (p: string) => (p.startsWith('"') ? JSON.parse(p) : p);
  const flush = () => {
    if (!cur) return;
    const oldP = cur._old ?? cur.old_path;
    const newP = cur._new;
    if (cur.status === 'deleted') cur.path = oldP ?? cur.path;
    else cur.path = newP ?? cur.path;
    if (cur.status === 'renamed' && oldP) cur.old_path = oldP;
    else delete cur.old_path;
    delete cur._old;
    delete cur._new;
    files.push(cur);
    cur = null;
  };
  for (const line of out.split('\n')) {
    if (line.startsWith('diff --git ')) {
      flush();
      const m = /^diff --git a\/(.+) b\/(.+)$/.exec(line);
      cur = { path: m ? unq(m[2]) : '', status: 'modified', hunks: [], _old: m ? unq(m[1]) : undefined, _new: m ? unq(m[2]) : undefined };
      continue;
    }
    if (!cur) continue;
    if (line.startsWith('new file mode')) cur.status = 'added';
    else if (line.startsWith('deleted file mode')) cur.status = 'deleted';
    else if (line.startsWith('rename from ')) { cur.status = 'renamed'; cur._old = unq(line.slice(12)); }
    else if (line.startsWith('rename to ')) cur._new = unq(line.slice(10));
    else if (line.startsWith('Binary files ') || line.startsWith('GIT binary patch')) cur.hunks = null;
    else if (line.startsWith('@@')) {
      const m = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(line);
      if (m && cur.hunks) cur.hunks.push([+m[1], m[2] == null ? 1 : +m[2], +m[3], m[4] == null ? 1 : +m[4]]);
    }
  }
  flush();
  return files;
}

/** Committed changes from base to HEAD under the scan root. Uncommitted edits are not included (the scan warns about them). */
export function gitChanges(root: string, base: string): Changes {
  const head = gitRaw(root, ['rev-parse', 'HEAD']).trim();
  const baseFull = gitRaw(root, ['rev-parse', '--verify', `${base}^{commit}`]).trim();
  const out = gitRaw(root, ['-c', 'core.quotepath=false', 'diff', '-U0', '-M', '--no-color', '--no-ext-diff', '--relative', baseFull, head, '--', '.']);
  const files = parseUnifiedDiff(out);
  const gone = new Set<string>();
  for (const f of files) {
    const p = f.status === 'deleted' ? f.path : f.status === 'renamed' ? f.old_path : null;
    if (!p) continue;
    const parts = p.split('/').slice(0, -1);
    for (let i = 1; i <= parts.length; i++) {
      const d = parts.slice(0, i).join('/');
      if (!existsSync(path.join(root, d))) { gone.add(d); break; }
    }
  }
  return { base_commit: baseFull, head_commit: head, files, deleted_dirs: [...gone].sort() };
}

/** Services whose folder (repo_path, relative to the scan root) contains a changed file. */
export function changedServices(services: { name: string; repo_path?: string }[], changes: Changes): Set<string> {
  const touched = new Set<string>();
  const paths = changes.files.flatMap((f) => [f.path, f.old_path].filter(Boolean) as string[]);
  for (const s of services) {
    const dir = (s.repo_path ?? '.').split(path.sep).join('/').replace(/\/$/, '');
    if (paths.some((p) => dir === '.' || dir === '' || p === dir || p.startsWith(`${dir}/`))) touched.add(s.name);
  }
  return touched;
}
