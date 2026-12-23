/** Where a citation points. `file_path` starts at the scanned folder; `path_prefix` says where that folder is in its repo. */
export interface Cited { repo?: string | null; commit_sha?: string | null; file_path: string; path_prefix?: string | null; line_start?: number | null; line_end?: number | null }

/** The file's path from the root of its git repo. */
export const citePath = (c: Cited) => [c.path_prefix, c.file_path].filter((p) => p && p !== '.').join('/').replace(/\\/g, '/');

/** The cited lines on GitHub, for a repo that was scanned as "owner/name". null when that cannot be told. */
export function citeUrl(c: Cited): string | null {
  if (!c.repo || !/^[\w.-]+\/[\w.-]+$/.test(c.repo) || !c.commit_sha || !c.file_path) return null;
  const lines = c.line_start ? `#L${c.line_start}${c.line_end && c.line_end !== c.line_start ? `-L${c.line_end}` : ''}` : '';
  return `https://github.com/${c.repo}/blob/${c.commit_sha}/${citePath(c).split('/').map(encodeURIComponent).join('/')}${lines}`;
}
