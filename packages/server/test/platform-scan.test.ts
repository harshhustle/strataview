/** Ignored folders cost nothing and leave no trace; unsupported frameworks are found in code, not in comments or strings. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { withTree, express } from './scan-tree.ts';

const { scan, scanFolder } = await import('../../cli/src/scan.ts');
const { codeOf } = await import('../../cli/src/unsupported.ts');
const { walkFiles, withoutFolders } = await import('../../cli/src/common.ts');

/** Every path the scan lists or reads while `f` runs. */
async function touched<T>(f: () => Promise<T>): Promise<{ result: T; paths: string[] }> {
  const saved = { readdirSync: fs.readdirSync, readFileSync: fs.readFileSync };
  const paths: string[] = [];
  for (const k of ['readdirSync', 'readFileSync'] as const) (fs as any)[k] = (p: any, ...a: any[]) => { paths.push(String(p)); return (saved[k] as any)(p, ...a); };
  syncBuiltinESMExports();
  try {
    return { result: await f(), paths };
  } finally {
    Object.assign(fs, saved);
    syncBuiltinESMExports();
  }
}

/** One service per language, a broken file, crypto, facts and an unsupported framework: all of it under old/. */
const OLD = {
  ...express('old/api', 'old-api', '/old', "require('crypto').createHash('md5').update('x');"),
  'old/api/.env': 'OLD=1\n', 'old/docker-compose.yml': 'services:\n  olddb:\n    image: mysql\n    environment:\n      A: b\n', 'old/nginx.conf': 'server { location / { proxy_pass http://old-api; } }\n',
  'old/py/requirements.txt': 'flask\n', 'old/py/app.py': "from flask import Flask\napp = Flask(__name__)\n@app.get('/p')\ndef p(): return 'x'\n",
  'old/go/go.mod': 'module x/oldgo\nrequire github.com/gin-gonic/gin v1\n', 'old/go/main.go': 'package main\nimport "github.com/gin-gonic/gin"\nfunc main() { r := gin.Default(); r.GET("/g", nil) }\n',
  'old/java/pom.xml': '<project><artifactId>oldj</artifactId><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>',
  'old/java/src/main/java/A.java': 'import io.vertx.core.X;\n@RestController class A { @GetMapping("/j") String j() { return ""; } ((((( \n',
  'old/net/Old.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"/>', 'old/net/Program.cs': 'var app = WebApplication.Create(); app.MapGet("/n", () => 1);\n',
  'old/ui/package.json': { name: 'old-ui', dependencies: { react: '18' } }, 'old/ui/src/App.jsx': "export default () => <a onClick={() => fetch('/api/x')}/>;\n",
  'old/m/Main.kt': 'import io.ktor.server.engine.*\n',
};

test('an ignored folder is never listed or read, and leaves no trace', () =>
  withTree({ '.strataview.yml': 'ignore: [old]\n', ...express('orders', 'orders', '/o'), ...OLD }, async (root) => {
    const { result, paths } = await touched(() => scan(root, 'r'));
    const inOld = (p: string) => { const r = path.relative(root, path.resolve(p)).replace(/\\/g, '/'); return r === 'old' || r.startsWith('old/'); };
    assert.ok(paths.some((p) => p.replace(/\\/g, '/').endsWith('orders/index.js')), 'the spy sees reads');
    assert.deepEqual(paths.filter(inOld), []);
    const { bundle, report } = result;
    assert.deepEqual(bundle.services.map((s: any) => s.name), ['orders']);
    assert.deepEqual(bundle.crypto_assets, []);
    assert.deepEqual(bundle.routing_facts, []);
    assert.deepEqual([report.lines, report.unsupported, report.outside.files], [[], [], 0]);
    assert.doesNotMatch(JSON.stringify(bundle), /\bold\b|old-/);
  }));

test('the same tree without ignore does hold all that', () =>
  withTree({ ...express('orders', 'orders', '/o'), ...OLD }, async (root) => {
    const { bundle, report } = await scan(root, 'r');
    assert.ok(bundle.services.length >= 5, bundle.services.map((s: any) => s.name).join());
    assert.ok(bundle.crypto_assets.length && report.unsupported.length);
  }));

test('ignored folders hold for the walk of their own scan only', () =>
  withTree({ 'a/x.js': '', 'ab/y.js': '', 'a/b/z.js': '' }, async (root) => {
    const all = () => walkFiles(root, () => true).map((f) => path.relative(root, f).replace(/\\/g, '/')).sort();
    const [inA, inAb] = await Promise.all([withoutFolders([path.join(root, 'a')], async () => { await null; return all(); }), withoutFolders([path.join(root, 'ab')], async () => { await null; return all(); })]);
    assert.deepEqual([inA, inAb, all().length], [['ab/y.js'], ['a/b/z.js', 'a/x.js'], 3]);
    assert.deepEqual(withoutFolders([path.join(root, 'a')], () => walkFiles(path.join(root, 'a/b'), () => true)), []);
  }));

test('a marker in a comment, a string, a test or a vendored folder is not a framework; the import is', async () => {
  const real: Record<string, [string, string]> = {
    'j/A.java': ['vertx', 'import io.vertx.core.X;\nclass A {}\n'], 'n/a.ts': ['hono', "import { Hono } from 'hono';\n"], 'n/b.js': ['trpc', "const t = require('@trpc/server');\n"],
    'p/a.py': ['py-other', 'import falcon\n'], 'g/a.go': ['go-other', 'package a\nimport "github.com/valyala/fasthttp"\n'], 'c/A.cs': ['aspnet-classic', 'using System.Web.Http;\nclass A {}\n'],
    'r/a.rb': ['sinatra', "require 'sinatra'\n"], 'h/a.php': ['laravel', '<?php\nuse Illuminate\\Http\\Request;\n'], 'k/a.kt': ['ktor', 'import io.ktor.server.engine.*\n'],
    's/a.scala': ['play', 'import play.api.mvc._\n'], 'x/a.rs': ['rust-web', "use axum::Router;\nfn f<'a>(x: &'a str) {}\n"],
  };
  const ids = (tree: any) => withTree(tree, async (root) => (await scan(root, 'r')).report.unsupported.map((u) => u.id).sort());
  assert.deepEqual(await ids(Object.fromEntries(Object.entries(real).map(([f, [, t]]) => [f, t]))), Object.values(real).map(([id]) => id).sort());
  for (const dir of ['test', 'vendor', 'third_party', 'node_modules']) assert.deepEqual(await ids(Object.fromEntries(Object.entries(real).map(([f, [, t]]) => [`${dir}/${f}`, t]))), [], dir);
  assert.deepEqual(await ids({
    'j/A.java': '// import io.vertx.core.X;\n/* import io.javalin.J; */\nclass A { String s = "import io.helidon.H;"; String t = """\n  import io.micronaut.http.X;\n  """; }\n',
    'n/a.ts': "// import { Hono } from 'hono';\nconst s = \"import x from 'hono'\";\nconst t = `require('@trpc/server')`;\nexport {};\n",
    'n/b.jsx': "export default () => <pre>import x from 'hono'</pre>;\n",
    'p/a.py': '"""\nimport falcon\n"""\n# import sanic\nx = """\nimport bottle\n"""\n', 'g/a.go': 'package a\n// "github.com/valyala/fasthttp"\nvar s = `"github.com/kataras/iris"`\n',
    'c/A.cs': '// using System.Web.Http;\nclass A { string s = @"using ServiceStack;"; string r = """\nusing Nancy;\n"""; }\n',
    'r/a.rb': "# require 'sinatra'\n=begin\nrequire 'grape'\n=end\nS = <<~X\n  require 'sinatra'\nX\n", 'h/a.php': "<?php\n// use Illuminate\\X;\n# use Symfony\\Y;\n$a = 'Illuminate\\Z';\n",
    'k/a.kt': '// import io.ktor.server.X\nval s = """\nimport io.vertx.X\n"""\n', 's/a.scala': '/* import play.api.mvc._ */\n', 'x/a.rs': '// use axum::Router;\nlet s = "warp::x";\n',
  }), []);
});

test('code keeps its length and its import names', async () => {
  for (const [f, t] of [['a.ts', "import a from 'hono'; // é\nf('x', `a${b('c')}`);"], ['a.cs', 'var s = """\nq\n""";\n'], ['a.rb', "require 'sinatra' # x"]]) {
    const c = await codeOf(t, f);
    assert.equal(c.length, t.length);
    assert.equal(c.split('\n').length, t.split('\n').length);
  }
  assert.match(await codeOf("export * from 'hono'; app.get('/x')", 'a.ts'), /from 'hono'; app\.get\('\/ '\)/);
});

test('code between C# raw strings counts, the text in them does not', async () => {
  const q = '"""';
  const ids = (cs: string) => withTree({ 'g/G.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"/>', 'g/Program.cs': cs }, async (root) => (await scan(root, 'r')).report.unsupported.map((u) => u.id));
  const map = 'app.MapGrpcService<OrdersGrpc>();\n';
  const between = (s: string) => `var app = WebApplication.Create();\nvar a = ${s};\n${map}var b = ${s};\napp.Run();\n`;
  for (const s of [`${q}select 1${q}`, `@"say ""hi"""`, `@"x${q}`, `${q}\n  x\n  ${q}`, `$${q}a{1}b${q}`, `"${q}say ${q} it"${q}`, `"${q}a "b" c${q}"`, "'\"'", '"a\\"b"']) assert.deepEqual(await ids(between(s)), ['grpc'], s);
  assert.deepEqual(await ids(`var app = WebApplication.Create();\n// ${q}\n${map}// ${q}\napp.Run();\n`), ['grpc'], 'quotes in comments');
  assert.deepEqual(await ids(`var app = WebApplication.Create();\nvar a = ${q}select 1${q};\nvar b = ${q}\n${map}${q};\napp.Run();\n`), [], 'only in strings');
  const text = `var s = $$${q}a "b" c${q};\nvar t = 1;\n`;
  const c = await codeOf(text, 'a.cs');
  assert.deepEqual([c.length, c.split('\n')[1]], [text.length, 'var t = 1;']);
});

test('live code that points into an ignored folder does not open it', () =>
  withTree({
    '.strataview.yml': 'ignore: [legacy]\n',
    'net/N.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"><ItemGroup><ProjectReference Include="..\\legacy\\Lib\\Lib.csproj"/></ItemGroup></Project>', 'net/Program.cs': 'var app = WebApplication.Create(); app.MapGet("/n", () => 1);\n',
    'legacy/Lib/Lib.csproj': '<Project Sdk="Microsoft.NET.Sdk"/>', 'legacy/Lib/A.cs': 'class A {}\n', 'legacy/ui/api.js': "export const api = () => fetch('/old');\n",
    'ui/package.json': { name: 'ui', dependencies: { react: '18', 'react-dom': '18' } }, 'ui/src/main.jsx': "import {api} from '../../legacy/ui/api';\nexport default () => <a onClick={() => { api(); fetch('/n'); }}/>;\n",
    'web/package.json': { name: 'web', dependencies: { express: '4' } }, 'web/index.js': "const app = require('express')();\nconst old = require('../legacy/ui/api');\napp.use(old.api);\napp.get('/w', (q, s) => s.json({}));\napp.listen(1);\n",
  }, async (root) => {
    const { result, paths } = await touched(() => scan(root, 'r'));
    assert.deepEqual(paths.map((p) => path.relative(root, path.resolve(p)).replace(/\\/g, '/')).filter((p) => /^legacy(\/|$)/.test(p)), []);
    assert.deepEqual(result.bundle.services.map((s: any) => s.name).sort(), ['N', 'ui', 'web']);
  }));

test('the scan folder: option, then .strataview.yml, then git; nonsense is refused', () =>
  withTree({ 'a/.strataview.yml': 'path_prefix: ./teams\\shop/\n', 'b/x': '', 'c/.strataview.yml': 'path_prefix: ../up\n' }, (root) => {
    const at = (d: string, o?: string) => scanFolder(path.join(root, d), o);
    assert.deepEqual(at('a'), { path_prefix: 'teams/shop', source: 'manifest' });
    assert.deepEqual(at('a', 'x/y/'), { path_prefix: 'x/y', source: 'option' });
    assert.deepEqual(at('a', '.'), { path_prefix: null, source: 'option' });
    assert.deepEqual(at('b'), { path_prefix: null, source: null });
    for (const bad of ['../x', '/abs', 'C:\\x']) assert.throws(() => at('b', bad), /inside the repo/);
    assert.throws(() => at('c'), /inside the repo/);
  }));

test('the CLI takes --path-prefix and points it out when nothing names the folder', () =>
  withTree(express('orders', 'orders', '/o'), (root) => {
    const cli = path.join(path.dirname(fileURLToPath(import.meta.url)), '../../cli/src/index.ts');
    const run = (...a: string[]) => {
      const r = spawnSync(process.execPath, ['--import', 'tsx', cli, 'scan', path.join(root, 'orders'), '--out', path.join(root, 'out.json'), ...a], { encoding: 'utf8' });
      return { ...r, bundle: r.status === 0 ? JSON.parse(fs.readFileSync(path.join(root, 'out.json'), 'utf8')) : null };
    };
    const named = run('--path-prefix', './shop/orders/');
    assert.deepEqual([named.bundle.source.path_prefix, named.bundle.source.path_prefix_source, named.bundle.services[0].path_prefix], ['shop/orders', 'option', 'shop/orders'], named.stderr);
    assert.doesNotMatch(named.stderr, /no git information/);
    assert.match(run().stderr, /no git information.*--path-prefix/);
    assert.notEqual(run('--path-prefix').status, 0);
  }));
