/**
 * The scripts inside .vue and .svelte files. There is no grammar for either, so everything outside the <script> blocks
 * is blanked with spaces and line breaks are kept: a node parsed from the result sits on its original line and column,
 * and citations need no mapping. Calls written in the markup itself are not read.
 */
export function scriptsOf(text: string): { code: string; ts: boolean } {
  const blank = (s: string) => s.replace(/[^\r\n]/g, ' ');
  let code = '';
  let at = 0;
  let ts = false;
  // A commented-out <script> is not code. Whichever opens first wins: "<!--" in a string of a script is no comment.
  for (const m of text.matchAll(/<!--[\s\S]*?-->|(<script\b(?:"[^"]*"|'[^']*'|[^>"'])*>)([\s\S]*?)<\/script\s*>/gi)) {
    if (!m[1] || /\/\s*>$/.test(m[1])) continue;
    const start = m.index! + m[1].length;
    code += blank(text.slice(at, start)) + m[2];
    at = start + m[2].length;
    ts ||= /\blang\s*=\s*["']?ts\b/i.test(m[1]);
  }
  return { code: code + blank(text.slice(at)), ts };
}
