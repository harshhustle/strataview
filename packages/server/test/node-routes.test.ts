/** Paths of Node.js routes: where routers are mounted, how they are handed around, and what kind of path they carry. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { withTree, type Tree } from './scan-tree.ts';

const { scan } = await import('../../cli/src/scan.ts');
const routes = (files: Tree, deps: Record<string, string> = { express: '4' }) => withTree({ 'package.json': { name: 'svc', dependencies: deps }, ...files }, async (root) => {
  const { bundle } = await scan(root, 'svc');
  const c = bundle.services[0].coverage;
  assert.equal(c.extracted_endpoints, bundle.endpoints.length);
  return bundle.endpoints.map((e: any) => `${e.method} ${e.path}`).sort();
});
const E = `const express = require('express');\nconst ok = (req, res) => res.json({});\n`;

test('routers mounted in the file that makes them, nested, and mounted twice', async () => {
  assert.deepEqual(await routes({ 'index.js': `${E}const app = express(), r = express.Router(), v1 = express.Router({ mergeParams: true }), users = express.Router();
r.get('/x', ok);
app.use('/api', r);
users.get('/:id', ok).delete('/:id', ok);
v1.use('/users', users);
app.use('/v1', v1);
app.use(['/v2', '/latest'], v1);
const t = express.Router(); t.get('/g', ok); app.use('/:tenant', t);
app.listen(3000);` }), ['DELETE /latest/users/{id}', 'DELETE /v1/users/{id}', 'DELETE /v2/users/{id}', 'GET /api/x', 'GET /latest/users/{id}', 'GET /v1/users/{id}', 'GET /v2/users/{id}', 'GET /{tenant}/g'].sort());
});

test('factories, functions that take the app, tables of routes and classes', async () => {
  assert.deepEqual(await routes({
    'routes/orders.js': `module.exports = ({ db }) => { const r = require('express').Router(); r.get('/:id', async (req, res) => res.json(await db.get(req.params.id))); return r; };`,
    'routes/legacy.js': `module.exports = function (app, base) { app.get(base + '/legacy', (req, res) => res.end()); };`,
    'routes/index.js': `const express = require('express');\nconst router = express.Router();\nconst list = [{ path: '/auth', route: require('./auth') }, { path: '/docs', route: require('./docs') }];\nlist.forEach((x) => { router.use(x.path, x.route); });\nmodule.exports = router;`,
    'routes/auth.js': `const router = require('express').Router();\nrouter.route('/login').post((req, res) => res.end());\nmodule.exports = router;`,
    'routes/docs.js': `const router = require('express').Router();\nrouter.get('/', (req, res) => res.end());\nmodule.exports = router;`,
    'server.js': `${E}const PREFIX = '/api';
class Server {
  constructor() { this.app = express(); this.routes(); }
  routes() {
    this.app.use(\`\${PREFIX}/orders\`, require('./routes/orders')({ db: {} }));
    require('./routes/legacy')(this.app, '/old');
    this.app.use('/v1', require('./routes'));
  }
}
connect().then(() => { const s = new Server(); s.app.get('/ready', ok); s.app.listen(3000); });`,
  }), ['GET /api/orders/{id}', 'GET /old/legacy', 'GET /ready', 'GET /v1/docs', 'POST /v1/auth/login']);
});

test('ES modules: default and named exports, re-exports, TypeScript path aliases', async () => {
  assert.deepEqual(await routes({
    'tsconfig.json': '{ "compilerOptions": { "baseUrl": ".", "paths": { "@routes/*": ["src/routes/*"] } } }',
    'src/routes/a.ts': `import { Router } from 'express';\nconst router: Router = Router();\nrouter.get('/a', (req, res) => { res.end(); });\nexport default router;`,
    'src/routes/b.ts': `import express from 'express';\nexport const bRouter = express.Router();\nbRouter.get('/b', (req, res) => { res.end(); });\nexport function cRouter(): express.Router { const r = express.Router(); r.get('/c', (req, res) => { res.end(); }); return r; }`,
    'src/routes/index.ts': `export { default as aRouter } from './a';\nexport * from './b';`,
    'src/routes/d.ts': `import express = require('express');\nconst r = express.Router();\nr.get('/d', (req, res) => { res.end(); });\nexport = r;`,
    'src/main.ts': `import express, { type Express } from 'express';\nimport { aRouter, bRouter, cRouter } from './routes';\nimport d from '@routes/d';\nexport const app: Express = express();\napp.use('/one', aRouter);\napp.use('/two', bRouter);\napp.use('/three', cRouter());\napp.use('/four', d);\napp.listen(3000);`,
  }), ['GET /four/d', 'GET /one/a', 'GET /three/c', 'GET /two/b']);
});

test('path arrays, optional and constrained parameters, wildcards and regular expressions', async () => {
  assert.deepEqual(await routes({ 'index.js': `${E}const app = express();
app.get(['/a', '/b'], ok);
app.get('/users/:id(\\\\d+)', ok);
app.get('/posts/:slug?', ok);
app.get(/^\\/files\\/(.+)$/, ok);
app.get(/^\\/exact$/, ok);
app.get('/x/*', ok);
app.get('view engine');
app.set('trust proxy', 1);
app.listen(3000);` }), ['GET /a', 'GET /b', 'GET /exact', 'GET /files/*', 'GET /posts', 'GET /posts/{slug}', 'GET /users/{id}', 'GET /x/*']);
});

test('an HTTP client is not a router; routes on an object that cannot be traced are kept', async () => {
  assert.deepEqual(await routes({
    'index.js': `${E}const axios = require('axios');\nconst http = axios.create({ baseURL: 'http://x' });\nconst app = express();\napp.get('/go', async (req, res) => { await http.post('/orders', req.body); res.end(); });\napp.listen(3000);`,
    'plugin.js': `module.exports.register = (router) => { router.get('/plugged', (req, res) => res.end()); };\nglobalThing.server.get('/global', (req, res) => res.end());`,
  }, { express: '4', axios: '1' }), ['GET /global', 'GET /go', 'GET /plugged']);
});

test('every module of a folder mounted in a loop', async () => {
  const r = (p: string) => `const r = require('express').Router();\nr.get('/${p}', (req, res) => res.end());\nmodule.exports = r;`;
  assert.deepEqual(await routes({ 'routes/a.js': r('a'), 'routes/b.js': r('b'), 'index.js': `${E}const fs = require('fs'), path = require('path');\nconst app = express();\nfs.readdirSync(path.join(__dirname, 'routes')).forEach((file) => { app.use('/api', require('./routes/' + file)); });\napp.listen(3000);` }), ['GET /api/a', 'GET /api/b']);
});

test('NestJS RouterModule prefixes', async () => {
  assert.deepEqual(await routes({
    'src/admin.ts': `import { Controller, Get, Module } from '@nestjs/common';\n@Controller('stats')\nexport class StatsController { @Get(['', 'all']) a() {} }\n@Module({ controllers: [StatsController] })\nexport class AdminModule {}\n`,
    'src/main.ts': `import { Module } from '@nestjs/common';\nimport { NestFactory, RouterModule } from '@nestjs/core';\nimport { AdminModule } from './admin';\n@Module({ imports: [AdminModule, RouterModule.register([{ path: 'admin', module: AdminModule }])] })\nclass AppModule {}\nNestFactory.create(AppModule).then((a) => a.listen(1));\n`,
  }, { '@nestjs/core': '10', '@nestjs/common': '10' }), ['GET /admin/stats', 'GET /admin/stats/all']);
});
