/** The scan note for Node.js routes that run something it could not follow, and show no call. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { withTree, type Tree } from './scan-tree.ts';
const { scan } = await import('../../cli/src/scan.ts');

const run = (files: Tree) => withTree({ 'package.json': { name: 'edge', dependencies: { express: '4', axios: '1' } }, ...files }, async (root) => (await scan(root, 'r')).report);
const app = (routes: string, head = '') => `const app = require('express')();\n${head}\n${routes}\napp.listen(1);\n`;
const found = (r: any) => r.open_routes.map((x: any) => `${x.endpoint.split('|').slice(1).join(' ')} ${x.why}`).sort();
const REG = { 'registry.js': "const axios = require('axios');\nmodule.exports = { orders: { create: (req, res) => axios.post('http://orders/create') } };\n" };

test('a catch-all route that dispatches through a registry gets a note naming the route and the line', async () => {
  const r = await run({ ...REG, 'index.js': app("app.post('/services/:tenant/:service/:method', (req, res) => registry[req.params.service][req.params.method](req, res));", "const registry = require('./registry');") });
  assert.deepEqual(r.lines, ['service "edge": no calls found for 1 catch-all route: POST /services/{tenant}/{service}/{method} (runs a function picked at run time, index.js:3). Read what it can run and add the missing endpoints and calls']);
  assert.deepEqual([r.open_routes[0].service, r.open_routes[0].endpoint, r.open_routes[0].example.line_start], ['edge', 'edge|POST|/services/{tenant}/{service}/{method}', 3]);
});

test('the ways to pick a function: variables, maps, modules, classes, helpers, call and apply', async () => {
  const r = await run({ ...REG, 'index.js': app(`app.get('/a/:s/:m', (req, res) => { const { s, m } = req.params; const group = registry[s]; const h = group && group[m]; if (!h) return res.sendStatus(404); h(req, res); });
app.get('/b/:s', (req, res) => { const h = table.get(req.params.s); return h(req.query); });
app.get('/c/:s', (req, res) => require('./handlers/' + req.params.s)(req, res));
app.get('/d/:s', (req, res) => { const C = registry[req.params.s]; new C().run(req, res); });
app.get('/e/:s', (req, res) => dispatch(req, res));
app.get('/f/:s', (req, res) => registry[req.params.s].call(null, req.body));
app.post('/g', (req, res) => registry[req.body.op]?.(req, res));`, "const registry = require('./registry'), table = new Map();\nfunction dispatch(rq, rs) { return registry[rq.params.s](rq, rs); }") });
  assert.deepEqual(found(r), ['GET /a/{s}/{m} picked', 'GET /b/{s} picked', 'GET /c/{s} picked', 'GET /d/{s} picked', 'GET /e/{s} picked', 'GET /f/{s} picked', 'POST /g picked']);
  assert.match(r.lines[0], /for 7 catch-all routes: .*; and 4 more\. Read what they can run/);
});

test('a catch-all whose handler is missing or passes the request on to unknown code', async () => {
  const r = await run({ 'index.js': app("app.all('/x/*', require('some-lib').handler);\napp.post('/y/:service/:method', (req, res) => gateway.dispatch(req, res));\napp.get('/z/:id', (req, res) => gateway.dispatch(req, res));", "const gateway = require('some-gateway');") });
  assert.ok(found(r).some((x: string) => /\/x\/\* missing$/.test(x)), found(r).join());
  assert.ok(found(r).includes('POST /y/{service}/{method} handed'));
  assert.ok(!found(r).some((x: string) => x.includes('/z/')));
});

test('no note when calls are found, for pages and 404s, and for ordinary indexing', async () => {
  const r = await run({ 'index.js': app(`app.post('/s/:service/:method', (req, res) => axios[req.params.method]('http://up/' + req.params.service));
app.post('/t/:service', (req, res) => { if (req.params.service === 'orders') return axios.post('http://orders/x'); });
app.get('/u/:id', (req, res) => { const row = rows[req.params.id]; res.json(row.name.toUpperCase()); });
app.get('/v/:id', (req, res) => { const i = 0; res[req.query.kind]('x'); steps[i](req.params.id); steps[0](1); console[req.query.level]('x'); });
app.get('/w/:action', (req, res) => { validate(req); res.send(req.params.action); });
app.get('/list', (req, res) => { fns[Math.random()](); });
app.get('*', (req, res) => res.sendFile('/index.html'));`, "const axios = require('axios'), { validate } = require('lib'), rows = [], steps = [], fns = [];") });
  assert.deepEqual([found(r), r.lines], [[], []]);
});

test('Koa, Fastify and NestJS routes, and the note follows a renamed service and an ignored folder', async () => {
  const koa = await run({ 'package.json': { name: 'edge', dependencies: { koa: '2', '@koa/router': '12' } }, 'index.js': "const Koa = require('koa'), Router = require('@koa/router');\nconst app = new Koa(), router = new Router(), ops = require('./ops');\nrouter.post('/:service/:method', async (ctx) => { await ops[ctx.params.service][ctx.params.method](ctx); });\napp.use(router.routes());\napp.listen(1);\n" });
  assert.deepEqual(found(koa), ['POST /{service}/{method} picked']);
  const fastify = await run({ 'package.json': { name: 'edge', dependencies: { fastify: '4' } }, 'index.js': "const app = require('fastify')();\nconst ops = require('./ops');\napp.post('/:service/:method', async (request, reply) => ops[request.params.service][request.params.method](request.body));\napp.listen({ port: 1 });\n" });
  assert.deepEqual(found(fastify), ['POST /{service}/{method} picked']);
  const nest = await run({ 'package.json': { name: 'edge', dependencies: { '@nestjs/core': '10' } }, 'src/a.controller.ts': "import { Controller, Post, Param, Body } from '@nestjs/common';\n@Controller('s')\nexport class A {\n  private ops: any;\n  @Post(':service/:method') run(@Param('service') s: string, @Param('method') m: string, @Body() b: any) { return this.ops[s][m](b); }\n}\n" });
  assert.deepEqual(found(nest), ['POST /s/{service}/{method} picked']);
  const src = app("app.post('/:service/:method', (req, res) => reg[req.params.service](req, res));", "const reg = require('./reg');");
  const pkg = { name: 'x', dependencies: { express: '4' } };
  const named = await run({ 'package.json': {}, 'a/package.json': { ...pkg, name: 'a' }, 'a/index.js': src, 'b/package.json': { ...pkg, name: 'b' }, 'b/index.js': src, '.strataview.yml': 'services:\n  - name: gateway\n    path: a\nignore:\n  - b\n' });
  assert.deepEqual(named.open_routes.map((x) => [x.service, x.endpoint]), [['gateway', 'gateway|POST|/{service}/{method}']]);
});
