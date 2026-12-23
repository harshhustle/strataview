/** Source links and printed citations name a file from the root of its git repo. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { citePath, citeUrl } from '../../web/src/cite.ts';

test('a link holds the scan folder, the lines and an escaped path', () => {
  const c = { repo: 'acme/mono', commit_sha: 'abc', file_path: 'src/a b#.ts', path_prefix: 'teams/shop', line_start: 3, line_end: 5 };
  assert.equal(citeUrl(c), 'https://github.com/acme/mono/blob/abc/teams/shop/src/a%20b%23.ts#L3-L5');
  assert.equal(citeUrl({ ...c, path_prefix: null, line_end: 3, file_path: 'x.ts' }), 'https://github.com/acme/mono/blob/abc/x.ts#L3');
  assert.equal(citePath(c), 'teams/shop/src/a b#.ts');
  for (const x of [{ repo: 'mono' }, { repo: null }, { commit_sha: null }]) assert.equal(citeUrl({ ...c, ...x }), null);
});

test('no page builds a source link of its own', () => {
  const dir = path.join(path.dirname(fileURLToPath(import.meta.url)), '../../web/src');
  assert.deepEqual(readdirSync(dir).filter((f) => /\.tsx?$/.test(f) && /\/blob\//.test(readFileSync(path.join(dir, f), 'utf8'))), ['cite.ts']);
});
