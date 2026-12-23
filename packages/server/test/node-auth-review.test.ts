/**
 * Ways a login check looks like it covers a route and does not: switched off by configuration, skipped by an early
 * return, added for a path nobody can read, checking a token that anybody can make up. None of these may read as
 * protected. Next to each group stands the correct form, which must stay protected.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { withTree, type Tree } from './scan-tree.ts';

const { scan } = await import('../../cli/src/scan.ts');

async function auth(files: Tree, dependencies: Record<string, string>) {
  return withTree({ 'package.json': { name: 'svc', dependencies: { jsonwebtoken: '9', ...dependencies } }, ...files }, async (root) => {
    const { bundle } = await scan(root, 'svc');
    const eps = new Map<string, any>(bundle.endpoints.map((e: any) => [`${e.method} ${e.path}`, e]));
    return { all: Object.fromEntries([...eps].map(([k, e]) => [k, e.authn.mechanism])) as Record<string, string>, notes: (k: string): string => eps.get(k)?.authn.notes ?? '', ep: (k: string) => eps.get(k) };
  });
}
const AUTH = `const jwt = require('jsonwebtoken');
exports.requireAuth = (req, res, next) => {
  const token = (req.headers.authorization || '').split(' ')[1];
  if (!token) return res.status(401).end();
  try { req.user = jwt.verify(token, process.env.KEY); next(); } catch (e) { res.status(401).end(); }
};
exports.noop = (req, res, next) => next();
`;
const app = (code: string, files: Tree = {}, deps: Record<string, string> = {}) => auth({
  'auth.js': AUTH,
  'index.js': `const express = require('express'), jwt = require('jsonwebtoken');\nconst { requireAuth, noop } = require('./auth');\nconst app = express();\nconst ok = (req, res) => res.json({});\n${code}\napp.listen(3000);\n`,
  ...files,
}, { express: '4', ...deps });
/** Each case: code, then what every endpoint of it must read as. All cases of a group are reported together. */
type Case = [code: string, want: Record<string, string>, files?: Tree, deps?: Record<string, string>];
async function group(cases: Case[], run = app) {
  const got = [], want = [];
  for (const [code, w, files, deps] of cases) { got.push([code, (await run(code, files, deps)).all]); want.push([code, w]); }
  assert.deepEqual(got, want);
}
const X = (m: string) => ({ 'GET /x': m });
const GETX = `app.get('/x', ok);`;

test('start-up code that can return before it adds the check', async () => {
  await group([
    [`function setup(a) { if (process.env.DISABLE_AUTH === 'true') return; a.use(requireAuth); }\nsetup(app);\n${GETX}`, X('Unknown')],
    [`require('./setup')(app);\n${GETX}`, X('Unknown'), { 'setup.js': `const { requireAuth } = require('./auth');\nmodule.exports = (a) => { if (process.env.OFF) { console.log('off'); return; } a.use(requireAuth); };` }],
    [`function setup(a) { switch (process.env.MODE) { case 'dev': return; case 'ci': console.log(1); break; } a.use(requireAuth); }\nsetup(app);\n${GETX}`, X('Unknown')],
    [`function setup(a) { if (process.env.A) { if (process.env.B) return; } a.use(requireAuth); }\nsetup(app);\n${GETX}`, X('Unknown')],
    [`for (const p of ['/x', '/y']) { if (process.env.OPEN === p) continue; app.use(p, requireAuth); }\n${GETX}`, X('Unknown')],
    [`try { if (!process.env.KEY) throw new Error('no key'); app.use(requireAuth); } catch (e) { console.log(e); }\n${GETX}`, X('Unknown')],
    [`let on = true;\nif (process.env.OFF) on = false;\nif (on) app.use(requireAuth);\n${GETX}`, X('Unknown')],
    [`function setup(a, { auth }) { if (!auth) return; a.use(requireAuth); }\nsetup(app, { auth: true });\n${GETX}`, X('JWT_Custom')],
    // The route is skipped along with the check; a start-up that fails serves nothing.
    [`function setup(a) { if (process.env.OFF) return; a.use(requireAuth); a.get('/x', ok); }\nsetup(app);`, X('JWT_Custom')],
    [`if (!process.env.KEY) throw new Error('KEY is not set');\napp.use(requireAuth);\n${GETX}`, X('JWT_Custom')],
    [`if (cluster.isMaster) { cluster.fork(); } else { app.use(requireAuth); ${GETX} }`, X('JWT_Custom')],
  ]);
});

test('checks added under a condition, in every form', async () => {
  await group([
    [`if (process.env.AUTH) app.all('*', requireAuth);\n${GETX}`, X('Unknown')],
    [`process.env.NO_AUTH || app.use(requireAuth);\n${GETX}`, X('Unknown')],
    [`module.exports = app;\nif (process.env.AUTH) require('./sec');\n${GETX}`, X('Unknown'), { 'sec.js': `require('./index').use(require('./auth').requireAuth);` }],
    [`let mw = noop;\nif (process.env.AUTH_ENABLED === 'true') { mw = requireAuth; }\napp.use(mw);\n${GETX}`, X('Unknown')],
    [`let mw;\nif (process.env.AUTH) mw = requireAuth; else mw = noop;\napp.use(mw);\n${GETX}`, X('Unknown')],
    [`function pick() { if (process.env.AUTH === 'on') return requireAuth; return noop; }\napp.use(pick());\n${GETX}`, X('Unknown')],
    [`function pick() { if (process.env.AUTH === 'off') return []; return [requireAuth]; }\napp.get('/x', pick(), ok);`, X('Unknown')],
    [`const chain = [];\nif (process.env.AUTH) chain.push(requireAuth);\napp.get('/x', chain, ok);`, X('Unknown')],
    [`const mw = app.locals.check || requireAuth;\napp.use(mw);\n${GETX}`, X('Unknown')],
    [`const setup = process.env.AUTH ? (a) => a.use(requireAuth) : () => {};\nsetup(app);\n${GETX}`, X('Unknown')],
    [`function pick(n) { if (n > 1) return requireAuth; return requireAuth; }\napp.use(pick(1));\n${GETX}`, X('JWT_Custom')],
    [`const chain = [];\nchain.push(requireAuth);\napp.get('/x', chain, ok);`, X('JWT_Custom')],
    [`let mw;\nmw = requireAuth;\napp.use(mw);\n${GETX}`, X('JWT_Custom')],
  ]);
});

test('a check for a path that cannot be read, or that is narrower than it looks', async () => {
  await group([
    [`app.use(process.env.ADMIN_PATH, requireAuth);\napp.get('/public', ok);`, { 'GET /public': 'Unknown' }],
    [`const config = require('config');\napp.use(config.adminPath, requireAuth);\napp.get('/public', ok);`, { 'GET /public': 'Unknown' }, {}, { config: '3' }],
    [`const config = require('config');\napp.use(\`\${config.get('base')}/admin\`, requireAuth);\napp.get('/shop/admin', ok);\napp.get('/shop/list', ok);`, { 'GET /shop/admin': 'Unknown', 'GET /shop/list': 'None' }, {}, { config: '3' }],
    [`app.use(process.env.OPEN ? '/a' : '/b', requireAuth);\n${GETX}`, X('Unknown')],
    [`app.all('/admin/*', requireAuth);\napp.get('/admin', ok);\napp.get('/admin/users', ok);`, { 'GET /admin': 'None', 'GET /admin/users': 'JWT_Custom' }],
    [`app.use('/admin/*', requireAuth);\napp.get('/admin', ok);\napp.get('/admin/users', ok);`, { 'GET /admin': 'None', 'GET /admin/users': 'JWT_Custom' }],
    [`app.use('/users/:id(\\\\d+)', requireAuth);\napp.get('/users/export', ok);\napp.get('/users/12', ok);\napp.get('/users/:id(\\\\d+)', ok);\napp.get('/users/:name/x', ok);`, { 'GET /users/export': 'None', 'GET /users/12': 'JWT_Custom', 'GET /users/{id}': 'JWT_Custom', 'GET /users/{name}/x': 'Unknown' }],
    [`app.use(/^\\/(?!login|public).*/, requireAuth);\napp.get('/:slug', ok);\napp.get('/me', ok);\napp.get('/public', ok);`, { 'GET /{slug}': 'Unknown', 'GET /me': 'JWT_Custom', 'GET /public': 'None' }],
    // The same unread prefix on both sides is one prefix; '/*' covers the root.
    [`const BASE = process.env.BASE;\napp.use(\`\${BASE}/admin\`, requireAuth);\napp.get(\`\${BASE}/admin/users\`, ok);`, { 'GET /{BASE}/admin/users': 'JWT_Custom' }],
    [`app.all('/*', requireAuth);\napp.get('/', ok);`, { 'GET /': 'JWT_Custom' }],
    [`const r = express.Router();\nr.all('*', requireAuth);\nr.get('/', ok);\napp.use('/api', r);`, { 'GET /api': 'JWT_Custom' }],
  ]);
  assert.match((await app(`app.use(process.env.ADMIN_PATH, requireAuth);\n${GETX}`)).notes('GET /x'), /requireAuth applies to this path could not be read/);
});

test('allow-lists against the values a path parameter can take', async () => {
  const unless = (o: string) => `const { expressjwt } = require('express-jwt');\napp.use('/api', expressjwt({ secret: 's', algorithms: ['HS256'] }).unless(${o}));\n`;
  const dep = { 'express-jwt': '8' };
  const skip = (cond: string) => `app.use((req, res, next) => { if (${cond}) return next(); requireAuth(req, res, next); });\n`;
  await group([
    [`${unless(`{ path: ['/api/login'], useOriginalUrl: true }`)}app.post('/api/login', ok);\napp.get('/api/me', ok);`, { 'POST /api/login': 'None', 'GET /api/me': 'JWT_Custom' }, {}, dep],
    [`${unless(`{ path: ['/login'], useOriginalUrl: false }`)}app.post('/api/login', ok);`, { 'POST /api/login': 'None' }, {}, dep],
    [`${unless(`{ path: [/^\\/api\\/blog\\/[a-z-]+$/] }`)}app.get('/api/blog/:slug', ok);\napp.get('/api/me/:id', ok);`, { 'GET /api/blog/{slug}': 'Unknown', 'GET /api/me/{id}': 'JWT_Custom' }, {}, dep],
    [`${unless(`{ path: ['/api/users/signup'] }`)}app.post('/api/users/:action', ok);`, { 'POST /api/users/{action}': 'Unknown' }, {}, dep],
    [`${skip(`/^\\/blog\\/[a-z-]+$/.test(req.path)`)}app.get('/blog/:slug', ok);`, { 'GET /blog/{slug}': 'Unknown' }],
    [`${skip(`req.path === '/users/signup'`)}app.post('/users/:action', ok);`, { 'POST /users/{action}': 'Unknown' }],
    [`${skip(`['/users/signup'].includes(req.path)`)}app.post('/users/:action', ok);`, { 'POST /users/{action}': 'Unknown' }],
    [`${skip(`req.path.startsWith('/public')`)}app.get('/:page', ok);\napp.get('/users/:id', ok);`, { 'GET /{page}': 'Unknown', 'GET /users/{id}': 'JWT_Custom' }],
    // The listed path is a route of its own: the parameter never holds that value.
    [`${skip(`req.path === '/users/signup'`)}app.post('/users/signup', ok);\napp.get('/users/:id', ok);\napp.post('/users/:id', ok);`, { 'POST /users/signup': 'None', 'GET /users/{id}': 'JWT_Custom', 'POST /users/{id}': 'JWT_Custom' }],
    // Allow-lists that are filled in after they are made.
    [`const open = [];\nopen.push('/login');\n${skip(`open.includes(req.path)`)}app.post('/login', ok);\n${GETX}`, { 'POST /login': 'None', ...X('JWT_Custom') }],
    [`const open = new Set(['/a']);\nopen.add('/login');\n${skip(`open.has(req.path)`)}app.post('/login', ok);\n${GETX}`, { 'POST /login': 'None', ...X('JWT_Custom') }],
    [`const open = [];\nif (process.env.DEV) open.push('/login');\n${skip(`open.includes(req.path)`)}app.post('/login', ok);`, { 'POST /login': 'Unknown' }],
    [`const open = [];\nopen.splice(0, 0, ...load());\n${skip(`open.includes(req.path)`)}app.post('/login', ok);`, { 'POST /login': 'Unknown' }],
  ]);
  const { notes } = await app(`${skip(`req.path === '/users/signup'`)}app.post('/users/signup', ok);\napp.get('/users/:id', ok);`);
  assert.match(notes('GET /users/{id}'), /\/users\/signup/, 'GET /users/signup still gets through, and the note says so');
});

test('start-up work nobody waits for runs after the routes', async () => {
  const init = `async function init(a) { await connect(); a.use(requireAuth); }\n`;
  await group([
    [`${init}init(app).then(() => app.listen(3000));\n${GETX}`, X('None')],
    [`${init}const ready = init(app);\n${GETX}`, X('None')],
    [`${init}Promise.all([init(app)]).then(() => 1);\n${GETX}`, X('None')],
    [`${init}(async () => { await init(app); ${GETX} })();`, X('JWT_Custom')],
    [`${init}(async () => { await Promise.all([init(app)]); ${GETX} })();`, X('JWT_Custom')],
  ]);
});

test('a token that is only looked at is not checked', async () => {
  const has = (code: string) => `app.use((req, res, next) => { const token = req.headers.authorization; if (!token) return res.status(401).end(); ${code} });\n${GETX}`;
  for (const code of [`audit(token); next();`, `req.api = createClient(token); next();`, `if (!validator.isJWT(token)) return res.status(401).end(); next();`, `if (!TOKEN_RE.exec(token)) return res.status(401).end(); next();`,
    `if (revoked.has(token)) return res.status(401).end(); next();`, `if (revoked.includes(token)) return res.status(401).end(); next();`, `const p = parseJwt(token); if (p.exp < Date.now()) return res.status(401).end(); next();`,
    `if (!token.startsWith('Bearer ')) return res.status(401).end(); next();`, `req.user = jwt.decode(token); if (req.user.role !== 'admin') return res.status(403).end(); next();`])
    assert.match((await app(has(code))).all['GET /x'], /^(None|Unknown)$/, code);
  const captcha = await app(`app.use(async (req, res, next) => { const good = await verifyRecaptcha(req.body.captchaToken); if (!good) return res.sendStatus(403); next(); });\n${GETX}`);
  assert.match(captcha.all['GET /x'], /^(None|Unknown)$/);
  await group([
    [`const { isStrongPassword } = require('validator');\nconst checkPassword = (req, res, next) => { if (!isStrongPassword(req.body.password)) { return res.status(400).json({ error: 'weak' }); } next(); };\napp.post('/register', checkPassword, ok);`, { 'POST /register': 'None' }, {}, { validator: '13' }],
    [`app.post('/register', (req, res, next) => { if (req.body.password !== req.body.confirmPassword) return res.status(401).end(); next(); }, ok);`, { 'POST /register': 'None' }],
  ]);
  for (const code of [`if (token !== process.env.API_TOKEN) return res.status(401).end(); next();`, `jwt.verify(token.replace('Bearer ', ''), 'k'); next();`, `const user = users.findByToken(token); if (!user) return res.status(401).end(); next();`, `if (!token.startsWith('Bearer ')) return res.status(401).end(); try { jwt.verify(token.slice(7), 'k'); } catch (e) { return res.status(401).end(); } next();`])
    assert.match((await app(has(code))).all['GET /x'], /^(JWT_Custom|Custom_Middleware)$/, code);
  const basic = await app(`app.use((req, res, next) => { const [user, pass] = Buffer.from((req.headers.authorization || '').split(' ')[1] || '', 'base64').toString().split(':'); if (user === process.env.U && pass === process.env.P) return next(); res.status(401).end(); });\n${GETX}`);
  assert.equal(basic.all['GET /x'], 'Custom_Middleware');
});

test('a guest that an earlier step makes up passes a check of req.user or the session', async () => {
  const guest = `app.use((req, res, next) => { try { req.user = jwt.verify(req.headers.authorization, 'k'); } catch (e) { req.user = { role: 'guest' }; } next(); });\n`;
  const need = (x: string) => `app.get('/x', (req, res, next) => { if (!${x}) return res.status(401).end(); next(); }, ok);`;
  await group([
    [guest + need('req.user'), X('None')],
    [`app.use((req, res, next) => { if (!req.session.userId) req.session.userId = 'anon'; next(); });\n${need('req.session.userId')}`, X('None')],
    [`app.use((req, res, next) => { req.session.userId ||= 'anon'; next(); });\n${need('req.session.userId')}`, X('None')],
    [`app.get('/x', (req, res, next) => { try { req.user = jwt.verify(req.headers.authorization, 'k'); } catch (e) { req.user = { role: 'guest' }; } if (!req.user) return res.status(401).end(); next(); }, ok);`, X('None')],
    [`if (process.env.GUESTS) ${guest}${need('req.user')}`, X('Unknown')],
    [`app.use('/other', (req, res, next) => { req.user = { role: 'guest' }; next(); });\n${need('req.session.userId')}`, X('Session_Cookie')],
  ]);
});

test('packages that never refuse', async () => {
  await group([[`const b = require('express-bearer-token');\napp.use(b());\n${GETX}`, X('None'), {}, { 'express-bearer-token': '3' }]]);
  const koa = (o: string) => auth({ 'index.js': `const Koa = require('koa'), Router = require('@koa/router'), jwt = require('koa-jwt');\nconst app = new Koa(), r = new Router();\napp.use(jwt({ secret: 'x'${o} }));\nr.get('/x', async (ctx) => { ctx.body = 1; });\napp.use(r.routes());\napp.listen(1);` }, { koa: '2', '@koa/router': '12', 'koa-jwt': '4' });
  assert.deepEqual([(await koa(', passthrough: true')).all, (await koa(', passthrough: process.env.P')).all, (await koa('')).all], [X('None'), X('Unknown'), X('JWT_Custom')]);
});

test('a check inside the handler counts only when every anonymous caller meets it', async () => {
  await group([
    [`app.get('/x', (req, res) => { let u = null; if (req.headers.authorization) { try { u = jwt.verify(req.headers.authorization, 'k'); } catch (e) { return res.status(401).end(); } } res.json({ u }); });`, X('Unknown')],
    [`app.get('/x', (req, res) => { if (req.query.private) { if (!req.session.userId) return res.status(401).end(); } res.json({}); });`, X('Unknown')],
    [`app.get('/x', (req, res) => { try { jwt.verify(req.headers.authorization, 'k'); } catch (e) { return res.status(401).end(); } res.json({}); });`, X('JWT_Custom')],
    [`app.get('/x', async (req, res) => { if (!req.session.userId) { res.status(401); return res.end(); } res.json(await load(req.query.id)); });`, X('Session_Cookie')],
  ]);
});

test('a route that an earlier open route answers for', async () => {
  await group([
    [`app.get('/u/:id', ok);\napp.use(requireAuth);\napp.get('/u/:userId', ok);`, { 'GET /u/{id}': 'None', 'GET /u/{userId}': 'Unknown' }],
    [`app.all('/x', ok);\napp.use(requireAuth);\n${GETX}`, { 'ANY /x': 'None', ...X('Unknown') }],
    [`app.get('/x', requireAuth, ok);\napp.all('/x', ok);`, { ...X('JWT_Custom'), 'ANY /x': 'None' }],
    [`app.post('/x', ok);\napp.use(requireAuth);\n${GETX}`, { 'POST /x': 'None', ...X('JWT_Custom') }],
  ]);
});

test('spread middleware, next("router"), and a router mounted before another at the same path', async () => {
  await group([
    [`const secured = [requireAuth];\napp.get('/a', ...secured, ok);\napp.use('/b', ...secured);\napp.get('/b/x', ok);`, { 'GET /a': 'JWT_Custom', 'GET /b/x': 'JWT_Custom' }],
    [`const { secured } = require('missing');\napp.get('/a', ...secured, ok);`, { 'GET /a': 'Unknown' }],
    [`const a = express.Router();\na.use((req, res, next) => { if (!req.session.userId) return next('router'); next(); });\na.get('/a', ok);\napp.use('/api', a);`, { 'GET /api/a': 'Session_Cookie' }],
    [`app.get('/x', (req, res, next) => { if (!req.session.userId) return next('route'); next(); }, ok);`, X('Session_Cookie')],
    [`app.use((req, res, next) => { if (!req.session.userId) return next('route'); next(); });\n${GETX}`, X('None')],
  ]);
  const both = await app(`const a = express.Router(), b = express.Router();\na.use(requireAuth);\na.get('/a', ok);\nb.get('/b', ok);\napp.use('/api', a);\napp.use('/api', b);\napp.use('/other', b);`);
  assert.deepEqual(both.all, { 'GET /api/a': 'JWT_Custom', 'GET /api/b': 'Unknown', 'GET /other/b': 'None' });
  assert.match(both.notes('GET /api/b'), /another router/);
});

test('HEAD and OPTIONS routes, and koa-router register()', async () => {
  await group([[`app.head('/x', ok);\napp.options('/x', ok);\napp.options('*', require('cors')());`, { 'HEAD /x': 'None', 'OPTIONS /x': 'None' }, {}, { cors: '2' }]]);
  const koa = await auth({ 'index.js': `const Koa = require('koa'), Router = require('@koa/router');\nconst app = new Koa(), r = new Router();\nconst h = async (ctx) => { ctx.body = 1; };\nr.register('/x', ['GET', 'POST'], h);\napp.use(r.routes());\napp.listen(1);` }, { koa: '2', '@koa/router': '12' });
  assert.deepEqual(koa.all, { 'GET /x': 'None', 'POST /x': 'None' });
});

test('Koa: an app under koa-mount sees the path without its prefix; one under a router does not', async () => {
  const { all } = await auth({ 'index.js': `const Koa = require('koa'), Router = require('@koa/router'), mount = require('koa-mount');
const app = new Koa(), sub = new Koa(), r = new Router();
const h = async (ctx) => { ctx.body = 1; };
sub.use(async (ctx, next) => { if (ctx.path === '/login') return next(); if (!ctx.state.user) ctx.throw(401); await next(); });
r.post('/login', h).get('/me', h);
sub.use(r.routes());
app.use(mount('/api', sub));
app.listen(1);` }, { koa: '2', '@koa/router': '12', 'koa-mount': '4' });
  assert.deepEqual(all, { 'POST /api/login': 'None', 'GET /api/me': 'Custom_Middleware' });
});

test('Fastify: a hook that can return early, and plugins that can', async () => {
  const f = (code: string) => auth({ 'index.js': `const fastify = require('fastify')(), fp = require('fastify-plugin');\nconst h = async () => ({});\nfastify.register(require('@fastify/jwt'), { secret: 'x' });\n${code}\nfastify.listen({ port: 1 });` }, { fastify: '4', '@fastify/jwt': '8', 'fastify-plugin': '4' });
  await group([
    [`fastify.decorate('authenticate', async (req) => { await req.jwtVerify(); });\nfastify.register(fp(async (f) => { if (!process.env.AUTH) return; f.addHook('onRequest', f.authenticate); }));\nfastify.get('/x', h);`, X('Unknown')],
    [`fastify.addHook('onRequest', async (req, reply) => { if (process.env.AUTH_DISABLED === 'true') return; await req.jwtVerify(); });\nfastify.get('/x', h);`, X('Unknown')],
    [`fastify.addHook('onRequest', async (req, reply) => { if (process.env.OFF) return; if (!req.headers.authorization || req.headers.authorization !== process.env.T) return reply.code(401).send(); });\nfastify.get('/x', h);`, X('Unknown')],
    [`const { isPublic } = require('lib');\nfastify.addHook('onRequest', async (req, reply) => { if (isPublic(req)) return; await req.jwtVerify(); });\nfastify.get('/x', h);`, X('Unknown')],
    [`fastify.addHook('onRequest', async (req, reply) => { if (req.routeOptions.config.public) return; await req.jwtVerify(); });\nfastify.get('/open', { config: { public: true } }, h);\nfastify.get('/x', h);\nfastify.get('/y', { config: { public: false } }, h);`, { 'GET /open': 'None', 'GET /x': 'JWT_Custom', 'GET /y': 'JWT_Custom' }],
    [`fastify.addHook('onRequest', async (req, reply) => { if (req.routeOptions.url === '/u/:id') return; await req.jwtVerify(); });\nfastify.get('/u/:id', h);\nfastify.get('/x', h);`, { 'GET /u/{id}': 'None', ...X('JWT_Custom') }],
  ], f);
});

const NEST = { '@nestjs/core': '10', '@nestjs/common': '10', '@nestjs/passport': '10', '@nestjs/platform-express': '10' };
const GUARD = `import { AuthGuard } from '@nestjs/passport';\nexport class JwtAuthGuard extends AuthGuard('jwt') {}\n`;
const MAIN = (body: string, mod = './app.module') => `import { NestFactory } from '@nestjs/core';\nimport { AppModule } from '${mod}';\nimport { JwtAuthGuard } from './guard';\nasync function bootstrap() { const app = await NestFactory.create(AppModule); ${body} await app.listen(3000); }\nbootstrap();\n`;
const CTL = `import { Controller, Get } from '@nestjs/common';\n@Controller('c')\nexport class C { @Get('x') x() {} }\n`;
const nest = (files: Tree) => auth({ 'src/guard.ts': GUARD, 'src/main.ts': MAIN(''), 'src/c.controller.ts': CTL, 'src/app.module.ts': `import { Module } from '@nestjs/common';\nimport { C } from './c.controller';\n@Module({ controllers: [C] })\nexport class AppModule {}\n`, ...files }, NEST);
const CX = (m: string) => ({ 'GET /c/x': m });

test('NestJS: guards that configuration, an early return or a missing import can leave out', async () => {
  const mod = (deco: string, body = '', more = '') => ({ 'src/app.module.ts': `import { Module } from '@nestjs/common';\nimport { APP_GUARD } from '@nestjs/core';\nimport { C } from './c.controller';\nimport { JwtAuthGuard } from './guard';\nimport { AuthMiddleware } from './mw';\n${more}@Module({ controllers: [C], ${deco} })\nexport class AppModule { ${body} }\n`, 'src/mw.ts': `import * as jwt from 'jsonwebtoken';\nexport class AuthMiddleware { use(req, res, next) { req.user = jwt.verify(req.headers.authorization, 'k'); next(); } }\n` });
  const P = `{ provide: APP_GUARD, useClass: JwtAuthGuard }`;
  const legacy = { 'src/legacy.module.ts': `import { Module } from '@nestjs/common';\nimport { APP_GUARD } from '@nestjs/core';\nimport { JwtAuthGuard } from './guard';\n@Module({ providers: [${P}] })\nexport class LegacyModule {}\n` };
  const got = [], want: string[] = [];
  for (const [files, w] of [
    [{ 'src/main.ts': MAIN(`if (process.env.AUTH_ENABLED === 'true') { app.useGlobalGuards(new JwtAuthGuard()); }`) }, 'Unknown'],
    [{ 'src/main.ts': MAIN(`app.useGlobalGuards(new JwtAuthGuard());`) }, 'JWT_Custom'],
    [mod(`providers: [...(process.env.AUTH === 'on' ? [${P}] : [])]`), 'Unknown'],
    [mod(`providers: [${P}]`), 'JWT_Custom'],
    [mod('', `configure(consumer) { if (process.env.AUTH) consumer.apply(AuthMiddleware).forRoutes('*'); }`), 'Unknown'],
    [mod('', `configure(consumer) { if (!process.env.AUTH) return; consumer.apply(AuthMiddleware).forRoutes('*'); }`), 'Unknown'],
    [mod('', `configure(consumer) { consumer.apply(AuthMiddleware).forRoutes('*'); }`), 'JWT_Custom'],
    [{ ...mod(''), ...legacy }, 'None'],
    [{ ...mod('imports: [LegacyModule]', '', `import { LegacyModule } from './legacy.module';\n`), ...legacy }, 'JWT_Custom'],
    [{ ...mod('imports: [...(process.env.L ? [LegacyModule] : [])]', '', `import { LegacyModule } from './legacy.module';\n`), ...legacy }, 'Unknown'],
    [{ 'src/main.ts': MAIN(''), 'src/setup.ts': `import { JwtAuthGuard } from './guard';\nexport function configure(app) { app.useGlobalGuards(new JwtAuthGuard()); }\n` }, 'Unknown'],
    [{ 'src/guard.ts': `import { AuthGuard } from '@nestjs/passport';\nexport class JwtAuthGuard extends AuthGuard('jwt') { canActivate(c) { if (this.config.get('AUTH_DISABLED')) return true; return super.canActivate(c); } }\n`, 'src/main.ts': MAIN(`app.useGlobalGuards(new JwtAuthGuard());`) }, 'Unknown'],
    [{ 'src/guard.ts': `export class JwtAuthGuard { canActivate(c) { if (process.env.OFF) return true; const req = c.switchToHttp().getRequest(); if (!req.user) throw new UnauthorizedException(); return true; } }\n`, 'src/main.ts': MAIN(`app.useGlobalGuards(new JwtAuthGuard());`) }, 'Unknown'],
  ] as [Tree, string][]) { got.push((await nest(files)).all['GET /c/x']); want.push(w); }
  assert.deepEqual(got, want);
});

test('NestJS: several applications in one package keep their own guards, prefixes and controllers', async () => {
  const one = (name: string, prefix: string, providers: string) => ({
    [`apps/${name}/src/main.ts`]: `import { NestFactory } from '@nestjs/core';\nimport { AppModule } from './app.module';\nasync function bootstrap() { const app = await NestFactory.create(AppModule); app.setGlobalPrefix('${prefix}'); await app.listen(1); }\nbootstrap();\n`,
    [`apps/${name}/src/app.module.ts`]: `import { Module } from '@nestjs/common';\nimport { APP_GUARD } from '@nestjs/core';\nimport { JwtAuthGuard } from '../../../src/guard';\nimport { Ctl } from './ctl';\n@Module({ controllers: [Ctl], providers: [${providers}] })\nexport class AppModule {}\n`,
    [`apps/${name}/src/ctl.ts`]: `import { Controller, Get } from '@nestjs/common';\n@Controller('${name}')\nexport class Ctl { @Get('x') x() {} }\n`,
  });
  const { all } = await auth({ 'src/guard.ts': GUARD, ...one('admin', 'adm', '{ provide: APP_GUARD, useClass: JwtAuthGuard }'), ...one('shop', 'shp', '') }, NEST);
  assert.deepEqual(all, { 'GET /adm/admin/x': 'JWT_Custom', 'GET /shp/shop/x': 'None' });
});

test('NestJS: routes of a base controller, enum paths, @Head', async () => {
  const { all, ep } = await nest({
    'src/base.ts': `import { Get, Post, Head } from '@nestjs/common';\nexport abstract class CrudController<T> { @Get() list() {} @Post() create() {} @Head('h') h() {} @Get('gone') gone() {} }\n`,
    'src/c.controller.ts': `import { Controller, Get, UseGuards } from '@nestjs/common';\nimport { AuthGuard } from '@nestjs/passport';\nimport { CrudController } from './base';\nexport enum R { Users = 'users' }\n@Controller(R.Users)\nexport class C extends CrudController<any> { @UseGuards(AuthGuard('jwt')) @Get(':id/posts/:postId') async x() {} gone() {} }\n`,
  });
  assert.deepEqual(all, { 'GET /users/{id}/posts/{postId}': 'JWT_Custom', 'GET /users': 'None', 'POST /users': 'None', 'HEAD /users/h': 'None' });
  assert.equal(ep('GET /users').handler.symbol, 'C.list');
  assert.equal(ep('GET /users').citations[0].file_path, 'src/base.ts');
});
