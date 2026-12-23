/**
 * Which folders hold a browser or mobile app, what it is built with, and which files of it run in the browser when a
 * server lives in the same folder. Used by the browser app pack (react.ts); imports nothing from the other packs, so
 * the Node pack can use browserPart to leave browser code alone.
 */
import path from 'node:path';
import { readdirSync } from 'node:fs';
import { Ctx, exists, read, walkFiles } from './common.ts';

export interface AppKind { framework: string; platform: 'Browser' | 'Mobile'; because: string; /** Routes and folders follow a convention that starts at package.json, so the app cannot move into a subfolder. */ meta?: boolean }

/** Source files of a browser app: scripts and single-file components. */
export const APP_FILE = /\.((m|c)?[jt]sx?|vue|svelte)$/;
export const SKIP_FILE = /\.min\.js$|\.d\.ts$|\.(spec|test|stories|story)\.[jt]sx?$|[\\/](test|tests|__tests__|__mocks__|mocks|spec|e2e|cypress|playwright|stories)[\\/]/;
const TEST_DIR = /[\\/](test|tests|__tests__|__mocks__|e2e|cypress|playwright)$/;
const ASIDE = /[\\/](public|static|android|ios|docs|scripts)$/;
/** Folders with an app's own code: below them, "public" or "docs" is a feature or a page. */
const SOURCES = /(^|\/)(src|pages|routes|components|features|modules|views|lib|server|composables|stores)\//;
/** Folders of SvelteKit and Nuxt whose names are the URL: src/routes/api/test/+server.ts answers /api/test. */
const ROUTES = /^(src\/routes|(src\/|app\/)?server\/(api|routes))(\/|$)/;
const relTo = (dir: string, f: string) => path.relative(dir, f).split(path.sep).join('/');
/** Source files of the app in `dir`: no tests, static files or native projects. `skip`: folders to leave out. */
export function sourceFiles(dir: string, framework: string, skip: (d: string) => boolean = () => false): string[] {
  const byFolder = framework === 'SvelteKit' || framework === 'Nuxt';
  const out = walkFiles(dir, (f) => APP_FILE.test(f) && !SKIP_FILE.test(`/${relTo(dir, f)}`), (d) => skip(d) || TEST_DIR.test(d) || (ASIDE.test(d) && (!SOURCES.test(relTo(dir, d)) || exists(path.join(d, 'index.html')))) || (byFolder && ROUTES.test(relTo(dir, d))));
  if (!byFolder) return out;
  // Routes are read by themselves: walkFiles passes over build/, vendor/ and .well-known/, which are paths like any other here.
  const rec = (d: string) => {
    for (const e of exists(d) ? readdirSync(d, { withFileTypes: true }) : []) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) { if (e.name !== 'node_modules' && !skip(p)) rec(p); }
      else if (APP_FILE.test(p) && !/\.min\.js$|\.d\.ts$|\.(spec|test|stories|story)\.[jt]sx?$/.test(p) && exists(p)) out.push(p);
    }
  };
  for (const r of ['src/routes', ...['', 'src/', 'app/'].flatMap((x) => [`${x}server/api`, `${x}server/routes`])]) if (!skip(path.join(dir, r))) rec(path.join(dir, r));
  return out;
}

const BUNDLERS: [RegExp, string][] = [[/^vite$/, 'Vite'], [/^webpack(-cli|-dev-server)?$/, 'webpack'], [/^parcel(-bundler)?$/, 'Parcel'], [/^@rsbuild\/core$/, 'Rsbuild'], [/^esbuild$/, 'esbuild'], [/^rollup$/, 'Rollup']];
const PAGES = ['index.html', 'public/index.html', 'src/index.html', 'client/index.html', 'app/index.html', 'frontend/index.html', 'web/index.html'];
const MOUNTS = /\b(createRoot|hydrateRoot|bootstrapApplication|bootstrapModule|createApp|createSSRApp)\s*\(|ReactDOM\.(render|hydrate)\(|\bnew\s+Vue\s*\(|\bmount\(\s*\w+\s*,\s*\{\s*target|\bnew\s+\w+\(\s*\{\s*target\s*:|\brender\(\s*(\(\)\s*=>\s*)?</;

const depsOf = (pkg: any): Record<string, string> => ({ ...pkg?.devDependencies, ...pkg?.dependencies });
const page = (dir: string) => PAGES.map((p) => path.join(dir, p)).find(exists) ?? null;
/** Local scripts a page loads. */
function pageScripts(html: string): string[] {
  return [...read(html).matchAll(/<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi)].map((x) => x[1]).filter((s) => !/^(https?:)?\/\//.test(s) && !/^%|\.min\.js$/.test(s));
}
/** Does the code start an app (createApp, bootstrapApplication, ...)? A component library does not. */
const mounts = (dir: string) => sourceFiles(dir, '').some((f) => MOUNTS.test(read(f)));

/** The script a bundler puts into a page that names none: the entry in its config, or where it looks without one. */
function bundled(dir: string, bundler: string): string[] {
  if (!['webpack', 'Rollup', 'esbuild'].includes(bundler)) return [];
  const cfg = ['webpack.config.js', 'webpack.config.ts', 'webpack.common.js', 'rollup.config.js', 'rollup.config.mjs'].map((f) => path.join(dir, f)).find(exists);
  // entry: './web/main.js', entry: { app: './web/main.js' }, input: 'web/main.js'
  const own = cfg ? /\b(?:entry|input)\s*:\s*(?:\{\s*['"]?[\w-]+['"]?\s*:\s*|\[\s*)?(?:[\w.]+\(\s*__dirname\s*,\s*)?['"]([^'"]+)['"]/.exec(read(cfg))?.[1] : null;
  return [own, 'src/index.js', 'src/index.ts', 'src/main.js', 'src/main.ts'].flatMap((f) => (f ? [f, `${f}.js`, `${f}.ts`] : [])).filter((f) => APP_FILE.test(f) && exists(path.join(dir, f))).slice(0, 1);
}

/** What kind of app a package.json is, or null for a server, a CLI or a component library. */
export function appKind(pkg: any, dir: string): AppKind | null {
  const all = depsOf(pkg);
  const has = (d: string) => d in all;
  const dep = (d: string) => `package.json depends on ${d}`;
  if (has('react-native') || has('expo')) return { framework: 'React Native', platform: 'Mobile', because: dep(has('expo') ? 'expo' : 'react-native') };
  if (has('next')) return { framework: 'Next.js', platform: 'Browser', because: dep('next'), meta: true };
  const nuxt = ['nuxt', 'nuxt3', 'nuxt-edge', 'nuxt-nightly'].find(has);
  // Nuxt modules and SvelteKit libraries have the dependency too, but no pages.
  if (nuxt && (['nuxt.config.ts', 'nuxt.config.js', 'nuxt.config.mjs'].some((f) => exists(path.join(dir, f))) || ['pages', 'app', 'app.vue'].some((f) => exists(path.join(dir, f))))) return { framework: 'Nuxt', platform: 'Browser', because: dep(nuxt), meta: true };
  if (has('@sveltejs/kit') && exists(path.join(dir, 'src', 'routes'))) return { framework: 'SvelteKit', platform: 'Browser', because: dep('@sveltejs/kit'), meta: true };
  if (has('@angular/core')) {
    const ws = angularProjects(dir);
    if (ws.some((p) => p.app) || (!ws.length && (page(dir) || mounts(dir)))) return { framework: 'Angular', platform: 'Browser', because: `${dep('@angular/core')}${ws.length ? `, and ${angularJson(dir) ? 'angular.json' : 'an Nx project.json'} has an application` : ''}`, meta: true };
    return null;
  }
  const others: [string, string][] = [['vue', 'Vue'], ['svelte', 'Svelte'], ['solid-js', 'Solid'], ['preact', 'Preact']];
  // react-dom only as a dev dependency next to another framework is Storybook or a test tool, not the app.
  const other = others.find(([d]) => has(d));
  if (has('react-dom') && ('react-dom' in (pkg.dependencies ?? {}) || !other)) {
    // react-dom only as a dev or peer dependency, with no page to mount on: a component library.
    return 'react-dom' in (pkg.dependencies ?? {}) || has('react-scripts') || exists(path.join(dir, 'index.html')) || exists(path.join(dir, 'public', 'index.html')) ? { framework: 'React', platform: 'Browser', because: dep('react-dom') } : null;
  }
  if (other) return page(dir) || has('@vue/cli-service') || has('@solidjs/start') || has('solid-start') || mounts(dir) ? { framework: other[1], platform: 'Browser', because: dep(other[0]) } : null;
  // No framework: a page that loads a script of this package, and something that bundles it.
  const bundler = BUNDLERS.find(([re]) => Object.keys(all).some((d) => re.test(d)))?.[1];
  const html = bundler ? page(dir) : null;
  if (!html) return null;
  const entry = pageScripts(html)[0] ?? bundled(dir, bundler!)[0];
  return entry ? { framework: bundler!, platform: 'Browser', because: `${path.relative(dir, html).split(path.sep).join('/')} loads ${entry.replace(/^\.?\//, '')}, bundled by ${bundler}` } : null;
}

/** JSON as tsconfig.json and angular.json have it: comments and trailing commas allowed. */
function jsonc(f: string): any {
  try {
    const text = read(f).replace(/^\uFEFF/, '');
    // Comments, but not the "/*" inside a string such as "@app/*".
    const bare = text.replace(/("(?:\\.|[^"\\])*")|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, (_a, s) => s ?? '');
    return JSON.parse(bare.replace(/("(?:\\.|[^"\\])*")|,(\s*[}\]])/g, (_a, s, end) => s ?? end));
  } catch {
    return null;
  }
}
const angularJson = (dir: string) => ['angular.json', '.angular.json'].map((f) => path.join(dir, f)).find(exists);
/** Projects of an Angular workspace: listed in angular.json, or with Nx one project.json in the folder of each. */
export function angularProjects(dir: string): { name: string; dir: string; app: boolean }[] {
  const ws = angularJson(dir);
  if (!ws) return walkFiles(dir, (f) => path.basename(f) === 'project.json').flatMap((f) => {
    const p = jsonc(f), at = path.dirname(f);
    // Nx holds servers and apps of other frameworks too.
    const main = ['src/main.ts', 'main.ts'].map((x) => path.join(at, x)).find(exists);
    const angular = /angular/.test(JSON.stringify(p?.targets ?? p?.architect ?? {})) || (!!main && /@angular\//.test(read(main)));
    return p?.projectType && angular ? [{ name: p.name ?? path.basename(at), dir: at, app: p.projectType === 'application' }] : [];
  });
  return Object.entries<any>(ws ? jsonc(ws)?.projects ?? {} : {}).map(([name, p]) => ({ name, dir: path.resolve(dir, typeof p === 'string' ? p : p.root ?? ''), app: typeof p === 'object' && p.projectType !== 'library' }));
}

/** An import prefix and the places it stands for: "@app/" -> <dir>/src/app/. `exact` when the whole import is the alias. */
export interface Alias { from: string; exact: boolean; to: string[] }
/** Import aliases of an app: tsconfig / jsconfig paths, aliases in the Vite, webpack or Vue config, and packages of the same repo. */
export function aliasesOf(ctx: Ctx, dir: string, framework: string): Alias[] {
  const out: Alias[] = [];
  const add = (key: string, to: string[]) => out.push({ from: key.replace(/\*$/, ''), exact: !key.endsWith('*'), to: to.map((t) => t.replace(/\*$/, '')) });
  for (let d = dir; ; d = path.dirname(d)) {
    for (const f of ['tsconfig.json', 'tsconfig.app.json', 'tsconfig.base.json', 'jsconfig.json']) {
      const c = exists(path.join(d, f)) ? jsonc(path.join(d, f))?.compilerOptions : null;
      for (const [k, v] of Object.entries<any>(c?.paths ?? {})) if (Array.isArray(v)) add(k, v.map((t: string) => path.resolve(d, c.baseUrl ?? '.', t.replace(/\*$/, '')) + (t.endsWith('/*') ? path.sep : '')));
    }
    if (d === ctx.root || d === path.dirname(d)) break;
  }
  for (const f of ['vite.config.ts', 'vite.config.js', 'vite.config.mjs', 'vue.config.js', 'webpack.config.js', 'svelte.config.js', 'craco.config.js']) {
    if (!exists(path.join(dir, f))) continue;
    const text = read(path.join(dir, f));
    for (const x of text.matchAll(/['"]?([@~#$\w/-]+)['"]?\s*[:,]\s*(?:(?:path\.)?(?:resolve|join)\(\s*(?:__dirname\s*,\s*)?|fileURLToPath\(\s*new URL\(\s*)['"]([^'"]+)['"]/g)) if (!/^(find|replacement|root|entry|outDir|path|context)$/.test(x[1])) { add(x[1], [path.resolve(dir, x[2])]); add(`${x[1]}/*`, [path.resolve(dir, x[2]) + path.sep]); }
  }
  if (framework === 'SvelteKit') { add('$lib', [path.join(dir, 'src', 'lib')]); add('$lib/*', [path.join(dir, 'src', 'lib') + path.sep]); }
  if (framework === 'Nuxt') for (const p of ['~~/*', '@@/*']) add(p, [dir + path.sep]);
  if (framework === 'Nuxt') for (const p of ['~/*', '@/*']) add(p, [path.join(dir, 'app') + path.sep, dir + path.sep, path.join(dir, 'src') + path.sep, path.join(dir, 'client') + path.sep]);
  // The longest prefix wins, as it does in TypeScript.
  return out.sort((a, b) => b.from.length - a.from.length);
}
/** Packages of this repo by name, so an app can be followed into a workspace library it imports. */
export function workspacePackages(ctx: Ctx): Map<string, string> {
  const out = new Map<string, string>();
  for (const f of walkFiles(ctx.root, (f) => path.basename(f) === 'package.json')) {
    try {
      const name = JSON.parse(read(f)).name;
      if (name && !out.has(name)) out.set(name, path.dirname(f));
    } catch {
      /* unreadable package.json */
    }
  }
  return out;
}

// ---------------------------------------------------------------- a server and a browser app in one folder

const SERVER_IMPORT = /(?:require\(\s*|from\s+)['"](express|koa|fastify|restify|@hapi\/hapi|hapi|socket\.io|ws|@nestjs\/[\w-]+|@angular\/ssr\/node|node:https?|https?|kafkajs|amqplib|bullmq|bull|node-cron)['"]/;
/** Registers routes on an app or router it may have been handed: app.get('/orders', ...). */
const ROUTE_CODE = /\b(app|server|\w*[rR]outer)\.(get|post|put|patch|delete|all|use)\(\s*['"`]\/[^'"`]*['"`]\s*,/;
const UI_IMPORT = /(?:require\(\s*|from\s+)['"](react|react-dom|vue|svelte|solid-js|preact|@angular\/(?:core|platform-browser))(\/[\w-]+)*['"]/;
const BROWSER_CODE = /\b(createRoot|hydrateRoot|hydrate|createApp|bootstrapApplication|bootstrapModule)\(|ReactDOM\.render\(|\bnew\s+Vue\(|\buse(State|Effect|Reducer|Ref|Context|LayoutEffect)\b|\bon(Click|Submit|Change|Input|KeyDown)=|\b(document|window|localStorage)\./;
const IMPORTS = /(?:require\(\s*|from\s+|import\s*\(?\s*)['"]([^'"]+)['"]/g;

export interface BrowserPart {
  dir: string;
  /** Files that run in the browser, the shared ones included. */
  files: Set<string>;
  /** Files the server loads as well. */
  shared: Set<string>;
  /** Files reached from components and entry scripts by their imports: surely the browser's. */
  reached: Set<string>;
}
/**
 * The browser app inside a package whose folder also holds a server. Starts at what only a browser runs (components, the
 * scripts index.html loads, code that mounts an app) and follows imports; what the server loads stays with the server.
 * Null when nothing there is an app: JSX that a server renders to an e-mail mounts nowhere.
 */
export function browserPart(dir: string, kind: AppKind, nested: string[] = [], aliases: Alias[] = []): BrowserPart | null {
  const files = sourceFiles(dir, kind.framework, (d) => nested.includes(d)).filter((f) => !/\.config\.[cm]?[jt]s$/.test(f));
  const text = new Map(files.map((f) => [f, read(f)]));
  const known = new Set(files);
  const ui = (f: string) => /\.([jt]sx|vue|svelte)$/.test(f);
  const servers = files.filter((f) => !ui(f) && (SERVER_IMPORT.test(text.get(f)!) || ROUTE_CODE.test(text.get(f)!)));
  const html = page(dir);
  const scripts = html ? pageScripts(html) : [];
  const entries = html ? (scripts.length ? scripts : bundled(dir, kind.framework)).flatMap((s) => [path.join(path.dirname(html), s), path.join(dir, s), path.join(dir, 'src', s)].map(path.normalize).filter((f) => known.has(f))) : [];
  /** Next.js finds its pages by their folder; one in plain JavaScript need not import React. */
  const page_ = (f: string) => kind.framework === 'Next.js' && /^(src\/)?(pages\/(?!api\/)|app\/(.*\/)?(page|layout|template|loading|error|not-found)\.)/.test(relTo(dir, f));
  const starts = files.filter((f) => !servers.includes(f) && (ui(f) || (UI_IMPORT.test(text.get(f)!) && BROWSER_CODE.test(text.get(f)!)) || MOUNTS.test(text.get(f)!) || entries.includes(f) || (kind.framework === 'Angular' && /@angular\//.test(text.get(f)!)) || page_(f)));
  if (!starts.length || !(kind.meta || html || starts.some((f) => BROWSER_CODE.test(text.get(f)!) || MOUNTS.test(text.get(f)!)))) return null;
  const closure = (from: string[], stop: (f: string) => boolean) => {
    const seen = new Set(from);
    for (const f of seen) for (const x of (text.get(f) ?? '').matchAll(IMPORTS)) { const to = resolveFile(f, x[1], dir, known, aliases); if (to && !stop(to)) seen.add(to); }
    return seen;
  };
  // A server that renders the app imports its components: those stay browser code.
  const server = closure(servers, (f) => ui(f) || starts.includes(f));
  const browser = closure(starts, (f) => servers.includes(f));
  const reached = new Set(browser);
  // Next.js, Nuxt and the like load pages by their folder, so what no server file loads belongs to the app.
  if (kind.meta) for (const f of files) if (!server.has(f)) browser.add(f);
  let root = dir;
  if (!kind.meta) {
    root = path.dirname(starts[0]);
    while (root !== dir && !starts.every((f) => f.startsWith(root + path.sep))) root = path.dirname(root);
    if (servers.some((f) => f.startsWith(root + path.sep))) root = dir;
    for (let up = path.dirname(root); root !== dir && up !== dir && ![...server].some((f) => f.startsWith(up + path.sep)); up = path.dirname(up)) root = up;
  }
  return { dir: root, files: browser, shared: new Set([...browser].filter((f) => server.has(f))), reached };
}
/** Files of a package with a server that only its browser app runs, for the server's pack to leave alone: `api.get('/x', opts)` there is a call, not a route. */
export function browserFiles(ctx: Ctx, dir: string, pkg: any, nested: string[] = []): Set<string> {
  const kind = appKind(pkg, dir);
  const part = kind?.platform === 'Browser' ? browserPart(dir, kind, nested, aliasesOf(ctx, dir, kind.framework)) : null;
  return new Set([...(part?.reached ?? [])].filter((f) => !part!.shared.has(f)));
}
/** A folder with browser code and no server: a declared folder like this is an app, whatever its package.json holds. */
export function holdsBrowserCode(dir: string): boolean {
  const text = walkFiles(dir, (f) => APP_FILE.test(f)).map((f) => ({ f, t: read(f) }));
  return text.some(({ f, t }) => /\.(vue|svelte)$/.test(f) || UI_IMPORT.test(t)) && !text.some(({ t }) => SERVER_IMPORT.test(t));
}

// ---------------------------------------------------------------- import resolution

const EXT = ['', '.ts', '.tsx', '.js', '.jsx', '.mjs', '.vue', '.svelte', '/index.ts', '/index.tsx', '/index.js', '/index.jsx', '/index.vue'];
/** A file for an import, or null for a package. `outside`: also accept files that exist but are not in `files`. */
export function resolveFile(from: string, src: string, dir: string, files: Set<string>, aliases: Alias[], outside: (f: string) => boolean = () => false): string | null {
  src = src.replace(/\?.*$/, '');
  const bases: string[] = [];
  if (src.startsWith('.')) bases.push(path.resolve(path.dirname(from), src));
  else {
    for (const a of aliases) if (a.exact ? src === a.from : src.startsWith(a.from)) bases.push(...a.to.map((t) => (a.exact ? t : path.join(t, src.slice(a.from.length)))));
    const rel = src.replace(/^[@~]?\//, '');
    bases.push(path.join(dir, 'src', rel), path.join(dir, rel));
  }
  for (const b of bases)
    for (const base of [b, b.replace(/\.(m|c)?js$/, '')])
      for (const x of EXT) {
        const c = path.normalize(base + x);
        if (files.has(c) || (APP_FILE.test(c) && outside(c))) return c;
      }
  return null;
}
