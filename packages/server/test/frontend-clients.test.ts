/** API clients written as classes and objects, apps without a framework, and browser code that shares a folder with a server. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { withTree, modelOf, type Tree } from './scan-tree.ts';
const { scan } = await import('../../cli/src/scan.ts');

const run = (tree: Tree) => withTree(tree, async (root) => (await scan(root, 'r')).bundle);
const list = (b: any, svc: string) => b.outbound_calls.filter((c: any) => c.service === svc && !c.source_endpoint).map((c: any) => `${c.key.replace(/@.*?(?=#|$)/, '')} ${c.method} ${c.url_template}`).sort();
const react = (files: Tree): Tree => ({ 'package.json': { name: 'web', dependencies: { react: '18', 'react-dom': '18', axios: '1' } }, ...files });

test('class clients: constructor arguments, options objects, inheritance, statics, singletons', async () => {
  const b = await run(react({
    'src/client.ts': `export class Api {
  static root = '/static';
  private headers = { 'X-Api-Key': 'k' };
  private url: string;
  constructor(private base: string, options: { version: string } = { version: 'v1' }) { this.url = \`\${base}/\${options.version}\`; }
  get = (path: string) => fetch(this.url + path);
  send(path: string, body: object) { return this.call(path, { method: 'PUT', body: JSON.stringify(body) }); }
  private call(path: string, init: RequestInit) { return fetch(\`\${this.base}\${path}\`, { ...init, headers: this.headers }); }
  static ping(path: string) { return fetch(Api.root + path); }
  get health() { return this.base + '/health'; }
  check() { return fetch(this.health); }
}
let one: Api;
export function getApi() { return one ?? (one = new Api('/one')); }
export const api = new Api('/api', { version: 'v2' });
`,
    'src/resources.ts': `import axios, { AxiosInstance } from 'axios';
abstract class Resource {
  constructor(protected http: AxiosInstance, protected name: string) {}
  all() { return this.http.get('/' + this.name); }
  one(id: string) { return this.http.get(\`/\${this.name}/\${id}\`); }
}
class Users extends Resource {
  constructor(http: AxiosInstance) { super(http, 'users'); }
  ban(id: string) { return this.http.post(\`/users/\${id}/ban\`); }
}
class Teams extends Resource {}
const http = axios.create({ baseURL: '/rest', withCredentials: true });
export const users = new Users(http);
export const teams = new Teams(http, 'teams');
`,
    'src/App.jsx': `import { api, Api, getApi } from './client';
import { users } from './resources';
const local = { base: '/local', get(path) { return fetch(this.base + path) } };
export default function App({ id }) {
  api.get('/items');
  api.send('/items/' + id, { qty: 1 });
  new Api('/other').get('/x');
  Api.ping('/up');
  getApi().get('/y');
  local.get('/z');
  users.all();
  return <p/>;
}
`,
  }));
  assert.deepEqual(list(b, 'web'), [
    'src/App.jsx:10 GET /local/z', 'src/App.jsx:5 GET /api/v2/items', 'src/App.jsx:6 PUT /api/items/{id}', 'src/App.jsx:7 GET /other/v1/x', 'src/App.jsx:8 GET /static/up', 'src/App.jsx:9 GET /one/v1/y',
    'src/client.ts:11 GET /other/health', 'src/client.ts:11#2 GET /one/health', 'src/client.ts:11#3 GET /api/health',
    'src/resources.ts:4 GET /rest/users', 'src/resources.ts:4#2 GET /rest/teams', 'src/resources.ts:5 GET /rest/users/{id}', 'src/resources.ts:5#2 GET /rest/teams/{id}', 'src/resources.ts:9 POST /rest/users/{id}/ban',
  ].sort());
  const auth = (at: string) => b.outbound_calls.find((c: any) => c.key.startsWith(at)).auth.identity_propagation;
  assert.deepEqual([auth('src/App.jsx:5@'), auth('src/App.jsx:6@'), auth('src/resources.ts:4@')], ['Unknown', 'forwarded_user_token', 'forwarded_user_token']);
  assert.deepEqual(b.outbound_calls.find((c: any) => c.key.startsWith('src/App.jsx:6@')).request_fields.map((f: any) => f.name), ['qty']);
});

test('singletons: getInstance(), and a variable filled later', async () => {
  const b = await run(react({
    'src/a.ts': "export class Api {\n  private static instance: Api;\n  private constructor(private base: string) {}\n  static getInstance() {\n    if (!Api.instance) Api.instance = new Api('/v3');\n    return Api.instance;\n  }\n  get(path: string) { return fetch(this.base + path); }\n}\nlet later: Api | null = null;\nexport function setup() { later = Api.getInstance(); }\nexport const load = () => later!.get('/late');\n",
    'src/b.tsx': "import { Api } from './a';\nApi.getInstance().get('/now');\n",
  }));
  assert.deepEqual(list(b, 'web'), ['src/a.ts:12 GET /v3/late', 'src/b.tsx:2 GET /v3/now']);
});

test('request(options) wrappers, CommonJS modules, a wrapper nobody calls, a shared package of the repo', async () => {
  const b = await run({
    'web/package.json': { name: 'web', dependencies: { 'react-dom': '18', axios: '1', '@acme/client': '*' } },
    'web/src/request.js': "const axios = require('axios');\nmodule.exports = function request({ url, method = 'get', data }) {\n  return axios({ url: '/gw' + url, method, data });\n};\n",
    'web/src/api.js': "const request = require('./request');\nexports.save = (data) => request({ url: '/save', method: 'post', data });\nexports.load = () => request({ url: '/load' });\n",
    'web/src/lonely.js': "export const byPath = (path) => fetch(`/files/${path}`);\n",
    'web/src/App.jsx': "import { getUser } from '@acme/client';\nexport default () => { getUser('7'); return <p/> };\n",
    'packages/client/package.json': { name: '@acme/client' },
    'packages/client/src/index.ts': "const call = (path: string) => fetch('/shared' + path);\nexport const getUser = (id: string) => call(`/users/${id}`);\n",
  });
  assert.deepEqual(list(b, 'web'), ['packages/client/src/index.ts:2 GET /shared/users/{id}', 'web/src/api.js:2 POST /gw/save', 'web/src/api.js:3 GET /gw/load', 'web/src/lonely.js:1 GET /files/{path}']);
});

test('apps without React: Solid, Preact, Svelte, and a page with a bundler; a library or a script is none', async () => {
  const page = '<div id="app"></div><script type="module" src="/src/main.ts"></script>';
  const b = await run({
    'solid/package.json': { name: 'solid', dependencies: { 'solid-js': '1' } }, 'solid/index.html': page, 'solid/src/main.tsx': "const [d] = createResource(() => fetch('/api/s'));\n",
    'preact/package.json': { name: 'preact', dependencies: { preact: '10' } }, 'preact/index.html': page, 'preact/src/main.jsx': "fetch('/api/p');\n",
    'svelte/package.json': { name: 'svelte', devDependencies: { svelte: '4', vite: '5' } }, 'svelte/index.html': page, 'svelte/src/main.ts': "import App from './App.svelte';\nnew App({ target: document.body });\n", 'svelte/src/App.svelte': "<script>\n  import { load } from './api';\n  load('/api/v');\n</script>\n<h1>x</h1>\n", 'svelte/src/api.ts': "import { root } from './Root.svelte';\nexport const load = (path: string) => fetch(root + path);\n", 'svelte/src/Root.svelte': '<script context="module" lang="ts">\n  export const root: string = \'/m\';\n</script>\n',
    'plain/package.json': { name: 'plain', devDependencies: { vite: '5' } }, 'plain/index.html': page, 'plain/src/main.ts': "const x = new XMLHttpRequest();\nx.open('POST', '/api/xhr');\n$.ajax({ url: '/api/jq', type: 'PUT', data: { a: 1 } });\n$.getJSON('/api/json');\nfetch('api/relative');\n",
    'tool/package.json': { name: 'tool', devDependencies: { vite: '5' } }, 'tool/src/index.ts': "fetch('/never');\n",
    'lib/package.json': { name: 'lib', devDependencies: { svelte: '4', vite: '5' } }, 'lib/src/Button.svelte': '<script>\n  export let x;\n</script>\n',
  });
  assert.deepEqual(b.services.map((s: any) => [s.name, s.framework]), [['plain', 'Vite'], ['preact', 'Preact'], ['solid', 'Solid'], ['svelte', 'Svelte']]);
  assert.equal(b.services[0].detected_by, 'index.html loads src/main.ts, bundled by Vite');
  assert.deepEqual(list(b, 'plain'), ['plain/src/main.ts:2 POST /api/xhr', 'plain/src/main.ts:3 PUT /api/jq', 'plain/src/main.ts:4 GET /api/json', 'plain/src/main.ts:5 GET /api/relative']);
  assert.deepEqual([...list(b, 'solid'), ...list(b, 'preact'), ...list(b, 'svelte')], ['solid/src/main.tsx:1 GET /api/s', 'preact/src/main.jsx:1 GET /api/p', 'svelte/src/App.svelte:3 GET /m/api/v']);
});

const SERVER = "const express = require('express');\nconst axios = require('axios');\nconst { base } = require('./shared');\nconst app = express();\napp.get('/api/items', async (req, res) => { await axios.get('http://stock/items'); res.json([base]); });\napp.listen(3000);\n";

test('React next to an Express server in one folder: two services, each with its own code', async () => {
  const b = await run({
    'package.json': { name: 'board', dependencies: { express: '4', axios: '1', react: '18', 'react-dom': '18' }, devDependencies: { vite: '5' } },
    'index.html': '<div id="root"></div><script type="module" src="/main.jsx"></script>',
    'server.js': SERVER, 'shared.js': "exports.base = '/api';\nexports.audit = () => fetch('http://audit/log');\n",
    'main.jsx': "import { createRoot } from 'react-dom/client';\nimport App from './App.jsx';\ncreateRoot(document.getElementById('root')).render(<App />);\n",
    'App.jsx': "import { base } from './shared';\nimport { load } from './client-api';\nexport default function App() {\n  fetch(base + '/items');\n  load();\n  return <button onClick={() => load()}>x</button>;\n}\n",
    'client-api.js': "export const load = () => fetch('/api/items');\n",
  });
  assert.deepEqual(b.services.map((s: any) => [s.name, s.repo_path, s.framework, s.runtime.platform]), [['board', '.', 'express', null], ['board-web', '.', 'React', 'Browser']]);
  assert.deepEqual(b.outbound_calls.map((c: any) => `${c.service} ${c.key.split('@')[0]} ${c.url_template}`).sort(), ['board server.js:5 http://stock/items', 'board-web App.jsx:4 /api/items', 'board-web client-api.js:1 /api/items']);
  const m = modelOf(b);
  assert.deepEqual([...new Set(m.edges.filter((e) => e.from_service === 'board-web').map((e) => e.to_endpoint))], ['board|GET|/api/items']);
});

test('Vue in src/ next to server.js, and an e-mail template that is no app', async () => {
  const b = await run({
    'a/package.json': { name: 'a', dependencies: { express: '4', vue: '3' } }, 'a/server.js': "const app = require('express')();\napp.get('/api/a', (q, s) => s.json({}));\napp.listen(1);\n", 'a/index.html': '<script type="module" src="/src/main.js"></script>', 'a/src/main.js': "import { createApp } from 'vue';\nimport App from './App.vue';\ncreateApp(App).mount('#app');\n", 'a/src/App.vue': "<script setup>\nawait fetch('/api/a');\n</script>\n",
    'b/package.json': { name: 'b', dependencies: { express: '4', 'react-dom': '18' } }, 'b/server.js': "const app = require('express')();\nconst Mail = require('./Mail');\napp.get('/api/b', (q, s) => s.json({}));\napp.listen(1);\n", 'b/Mail.jsx': 'export default ({ name }) => <p>Hi {name}</p>;\n',
  });
  assert.deepEqual(b.services.map((s: any) => [s.name, s.repo_path]), [['a', 'a'], ['b', 'b'], ['a-web', 'a/src']]);
  assert.deepEqual(list(b, 'a-web'), ['a/src/App.vue:2 GET /api/a']);
});

test('Next.js behind its own Express server', async () => {
  const b = await run({
    'package.json': { name: 'store', dependencies: { next: '14', express: '4', 'react-dom': '18', react: '18' } },
    'server.js': "const express = require('express');\nconst next = require('next');\nconst app = next({});\nconst server = express();\nserver.get('/legacy/price', (req, res) => res.json({}));\nserver.all('*', (req, res) => app.getRequestHandler()(req, res));\nserver.listen(3000);\nsetInterval(function refresh() { fetch('http://prices/all'); }, 1000);\n",
    'pages/index.jsx': "export default function Home() {\n  fetch('/legacy/price');\n  fetch('/api/cart');\n  return <p/>;\n}\n",
    'pages/api/cart.js': 'export default function handler(req, res) { res.json({}); }\n',
  });
  assert.deepEqual(b.services.map((s: any) => [s.name, s.framework]), [['store', 'express'], ['store-web', 'Next.js']]);
  assert.deepEqual(b.endpoints.filter((e: any) => e.service === 'store-web').map((e: any) => e.key), ['store-web|ANY|/api/cart']);
  assert.deepEqual(list(b, 'store-web'), ['pages/index.jsx:2 GET /legacy/price', 'pages/index.jsx:3 GET /api/cart']);
  const m = modelOf(b);
  assert.deepEqual(m.edges.filter((e) => e.from_service === 'store-web').map((e) => e.to_endpoint), ['store|GET|/legacy/price', 'store-web|ANY|/api/cart']);
});

test('Next.js behind Express with pages in plain .js', async () => {
  const b = await run({
    'package.json': { name: 'nx', dependencies: { next: '9', express: '4', 'react-dom': '16', react: '16' } },
    'server.js': "const express = require('express');\nconst next = require('next');\nconst server = express();\nserver.get('/custom/:id', (req, res) => res.json({}));\nserver.listen(3000);\n",
    'pages/index.js': "export default function Home() {\n  fetch('/api/hello');\n  fetch('/custom/1');\n  return <p/>;\n}\n",
    'pages/api/hello.js': 'export default function handler(req, res) { res.json({}); }\n',
  });
  assert.deepEqual(b.services.map((s: any) => [s.name, s.framework]), [['nx', 'express'], ['nx-web', 'Next.js']]);
  assert.deepEqual(list(b, 'nx-web'), ['pages/index.js:2 GET /api/hello', 'pages/index.js:3 GET /custom/1']);
  assert.deepEqual(modelOf(b).edges.filter((e) => e.from_service === 'nx-web').map((e) => e.to_endpoint), ['nx-web|ANY|/api/hello', 'nx|GET|/custom/{id}']);
});

test('a bundled page without a script tag, next to a server: the entry is the bundler\'s', async () => {
  const server = "const app = require('express')();\napp.get('/api/things', (q, s) => s.json({}));\napp.listen(1);\n";
  const page = "document.querySelector('#x').onclick = () => fetch('/api/things');\n";
  const pkg = (name: string) => ({ name, dependencies: { express: '4' }, devDependencies: { webpack: '5' } });
  const b = await run({
    'a/package.json': pkg('a'), 'a/server.js': server, 'a/src/index.html': '<p id="x"></p>', 'a/src/index.js': page,
    'b/package.json': pkg('b'), 'b/server.js': server, 'b/public/index.html': '<p id="x"></p>', 'b/web/start.js': page, 'b/webpack.config.js': "module.exports = { entry: { app: './web/start.js' } };\n",
    'c/package.json': pkg('c'), 'c/server.js': server,
  });
  assert.deepEqual(b.services.map((s: any) => s.name).sort(), ['a', 'a-web', 'b', 'b-web', 'c']);
  assert.deepEqual([...list(b, 'a-web'), ...list(b, 'b-web')], ['a/src/index.js:1 GET /api/things', 'b/web/start.js:1 GET /api/things']);
});

test('a feature folder called public or docs is code; the public folder of the app is not', async () => {
  const b = await run(react({ 'src/features/public/api.js': "fetch('/api/plans');\n", 'src/docs/api.js': "fetch('/api/docs');\n", 'public/legacy.js': "fetch('/never');\n", 'docs/x.js': "fetch('/never');\n", 'src/main.jsx': "import { createRoot } from 'react-dom/client';\ncreateRoot(x).render(<p/>);\n" }));
  assert.deepEqual(list(b, 'web'), ['src/docs/api.js:1 GET /api/docs', 'src/features/public/api.js:1 GET /api/plans']);
});
