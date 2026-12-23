/**
 * What a login check covers in Express and Koa: the routes registered after it, on its own router and on those mounted
 * later, under the path it was added for, and only when it turns strangers away. Each service is one way to get it wrong.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { org } from './org.ts';
import { withTree, type Tree } from './scan-tree.ts';

const { scan } = await import('../../cli/src/scan.ts');

/** "GET /path" -> mechanism, and the notes and checks behind it, for one service made of these files. */
async function auth(files: Tree, deps: Record<string, string> = {}) {
  return withTree({ 'package.json': { name: 'svc', dependencies: { express: '4', jsonwebtoken: '9', ...deps } }, ...files }, async (root) => {
    const { bundle } = await scan(root, 'svc');
    const eps = new Map<string, any>(bundle.endpoints.map((e: any) => [`${e.method} ${e.path}`, e]));
    const one = (k: string) => { assert.ok(eps.has(k), `${k}; have ${[...eps.keys()].join(', ')}`); return eps.get(k); };
    return { all: Object.fromEntries([...eps].map(([k, e]) => [k, e.authn.mechanism])), mech: (k: string) => one(k).authn.mechanism, notes: (k: string) => one(k).authn.notes ?? '', by: (k: string) => one(k).authn.issuer_or_verifier, ep: one };
  });
}
const AUTH = `const jwt = require('jsonwebtoken');
exports.requireAuth = (req, res, next) => {
  const token = (req.headers.authorization || '').split(' ')[1];
  if (!token) return res.status(401).end();
  try { req.user = jwt.verify(token, process.env.KEY); next(); } catch (e) { res.status(401).end(); }
};
exports.optionalAuth = (req, res, next) => {
  try { req.user = jwt.verify(req.headers.authorization, process.env.KEY); } catch (e) { /* anonymous */ }
  next();
};
exports.attachUser = (req, res, next) => { req.user = jwt.decode(req.headers.authorization); next(); };
exports.maybeAuth = (req, res, next) => {
  const token = req.headers.authorization;
  if (token) req.user = jwt.verify(token, process.env.KEY);
  next();
};
exports.requireAuthCb = (req, res, next) => {
  jwt.verify(req.headers.authorization, process.env.KEY, (err, user) => { if (err) return res.sendStatus(403); req.user = user; next(); });
};
exports.leakyCb = (req, res, next) => {
  jwt.verify(req.headers.authorization, process.env.KEY, (err, user) => { req.user = user; next(); });
};
exports.requireLogin = (req, res, next) => (req.session && req.session.userId ? next() : res.redirect('/login'));
exports.requireRole = (role) => (req, res, next) => { if (!req.user || req.user.role !== role) return res.status(403).end(); next(); };
`;
const APP = `const express = require('express');\nconst { requireAuth, optionalAuth, attachUser, maybeAuth, requireAuthCb, leakyCb, requireLogin, requireRole } = require('./auth');\nconst app = express();\nconst ok = (req, res) => res.json({});\n`;
const app = (code: string, files: Tree = {}, deps = {}) => auth({ 'auth.js': AUTH, 'index.js': `${APP}${code}\napp.listen(3000);\n`, ...files }, deps);

test('a check on one router does not cover its siblings or the app', async () => {
  const router = (use: string) => `const router = require('express').Router();\nconst { requireAuth } = require('../auth');\n${use}\nrouter.get('/list', (req, res) => res.json([]));\nmodule.exports = router;\n`;
  const { all, by, ep } = await app(`app.use('/admin', require('./routes/admin'));\napp.use('/shop', require('./routes/shop'));\napp.get('/health', ok);`, { 'routes/admin.js': router('router.use(requireAuth);'), 'routes/shop.js': router('') });
  assert.deepEqual(all, { 'GET /admin/list': 'JWT_Custom', 'GET /shop/list': 'None', 'GET /health': 'None' });
  assert.equal(by('GET /admin/list'), 'requireAuth');
  assert.deepEqual(ep('GET /admin/list').authn.citations.map((c: any) => `${c.file_path}:${c.line_start}`), ['routes/admin.js:4', 'routes/admin.js:3'], 'the route and the line that protects it');
});

test('order and path: only routes registered after the check, under its path', async () => {
  const { all } = await app(`
app.get('/before', ok);
app.use('/admin', requireAuth);
app.get('/admin/users', ok);
app.get('/administrators', ok);
app.get('/open', ok);
app.use(requireAuth);
app.get('/after', ok);`);
  assert.deepEqual(all, { 'GET /before': 'None', 'GET /admin/users': 'JWT_Custom', 'GET /administrators': 'None', 'GET /open': 'None', 'GET /after': 'JWT_Custom' });
});

test('a router mounted before the check stays open; mounted after it, or under its path, it is covered', async () => {
  const r = (n: string) => `const ${n} = express.Router(); ${n}.get('/x', ok);\n`;
  const { all } = await app(`${r('a')}${r('b')}${r('c')}
app.use('/a', a);
app.use('/c', requireAuth, c);
app.use(requireAuth);
app.use('/b', b);
b.get('/late', ok);`);
  assert.deepEqual(all, { 'GET /a/x': 'None', 'GET /b/x': 'JWT_Custom', 'GET /c/x': 'JWT_Custom', 'GET /b/late': 'JWT_Custom' });
});

test('route-level checks, arrays, route() chains and app.all', async () => {
  const { all } = await app(`
const chain = [express.json(), requireAuth];
app.get('/one', requireAuth, ok);
app.get('/two', ok);
app.get('/three', chain, ok);
app.get('/four', [requireAuth, ok]);
app.route('/items').get(ok).post(requireAuth, ok);
app.route('/things').all(requireAuth).get(ok).put(ok);
app.get('/api/early', ok);
app.all('/api/*', requireAuth);
app.get('/api/late', ok);
app.post('/twice', requireAuth);
app.post('/twice', ok);
app.all('/any', requireAuth, ok);`);
  assert.deepEqual(all, {
    'GET /one': 'JWT_Custom', 'GET /two': 'None', 'GET /three': 'JWT_Custom', 'GET /four': 'JWT_Custom', 'GET /items': 'None', 'POST /items': 'JWT_Custom',
    'GET /things': 'JWT_Custom', 'PUT /things': 'JWT_Custom', 'GET /api/early': 'None', 'GET /api/late': 'JWT_Custom', 'POST /twice': 'JWT_Custom', 'ANY /any': 'JWT_Custom',
  });
});

test('a middleware that decodes, attaches or tries is not a login check', async () => {
  for (const mw of ['optionalAuth', 'attachUser', 'maybeAuth', 'leakyCb']) {
    const { mech, notes } = await app(`app.use(${mw});\napp.get('/x', ok);`);
    assert.equal(mech('GET /x'), 'None', mw);
    assert.match(notes('GET /x'), new RegExp(mw), 'the note says why it does not count');
  }
  for (const mw of ['requireAuth', 'requireAuthCb', 'requireLogin', `requireRole('admin')`]) {
    const { mech } = await app(`app.use(${mw});\napp.get('/x', ok);`);
    assert.notEqual(mech('GET /x'), 'None', mw);
    assert.notEqual(mech('GET /x'), 'Unknown', mw);
  }
});

test('allow-lists: unless(), req.path, method and pattern checks leave those paths open', async () => {
  const jwt = await app(`
const { expressjwt } = require('express-jwt');
app.use(expressjwt({ secret: 's', algorithms: ['HS256'] }).unless({ path: ['/login', /^\\/public\\//, { url: '/orders', methods: ['GET'] }] }));
app.post('/login', ok);
app.get('/public/news', ok);
app.get('/orders', ok);
app.post('/orders', ok);
app.get('/me', ok);`, {}, { 'express-jwt': '8' });
  assert.deepEqual(jwt.all, { 'POST /login': 'None', 'GET /public/news': 'None', 'GET /orders': 'None', 'POST /orders': 'JWT_Custom', 'GET /me': 'JWT_Custom' });
  assert.match(jwt.notes('POST /login'), /unless/);

  const own = await app(`
const OPEN = ['/login', '/health'];
app.use('/api', (req, res, next) => {
  if (OPEN.includes(req.path) || req.path.startsWith('/public')) return next();
  if (req.originalUrl === '/api/ping') return next();
  if (req.method === 'OPTIONS') return next();
  requireAuth(req, res, next);
});
app.post('/api/login', ok);
app.get('/api/public/a', ok);
app.get('/api/ping', ok);
app.get('/api/users/:id', ok);
app.get('/login', ok);`);
  assert.deepEqual(own.all, { 'POST /api/login': 'None', 'GET /api/public/a': 'None', 'GET /api/ping': 'None', 'GET /api/users/{id}': 'JWT_Custom', 'GET /login': 'None' });
  assert.match(own.notes('POST /api/login'), /lets this route through/);

  const methods = await app(`
app.use((req, res, next) => { if (req.method === 'GET') return next(); if (!req.session.userId) return res.status(401).end(); next(); });
app.get('/x', ok);
app.post('/x', ok);`);
  assert.deepEqual(methods.all, { 'GET /x': 'None', 'POST /x': 'Session_Cookie' });
});

test('what cannot be followed is Unknown, with a note, never protected', async () => {
  const cases: [string, RegExp][] = [
    [`if (process.env.AUTH === 'on') app.use(requireAuth);`, /only added when process\.env\.AUTH/],
    [`app.use(process.env.AUTH ? requireAuth : (req, res, next) => next());`, /depends on process\.env\.AUTH/],
    [`app.use((req, res, next) => { if (config.isOpen(req)) return next(); requireAuth(req, res, next); });`, /could not be read/],
    [`const authGuard = require('./missing/auth-guard');\napp.use(authGuard);`, /authGuard checks could not be read/],
    [`const { expressjwt } = require('express-jwt');\napp.use(expressjwt({ secret: 's' }).unless({ path: settings.open }));`, /unless/],
    [`const axios = require('axios');\nconst authCheck = async (req, res, next) => { try { await axios.get('http://auth/check', { headers: { authorization: req.headers.authorization } }); next(); } catch (e) { res.status(401).end(); } };\napp.use(authCheck);`, /authCheck/],
  ];
  for (const [code, why] of cases) {
    const { mech, notes } = await app(`${code}\napp.get('/x', ok);`, {}, { 'express-jwt': '8', axios: '1' });
    assert.equal(mech('GET /x'), 'Unknown', code);
    assert.match(notes('GET /x'), why);
  }
});

test('a router nothing mounts is Unknown when the service has a check it may be behind, else open', async () => {
  const lost = `const router = require('express').Router();\nrouter.get('/lost', (req, res) => res.json({}));\nmodule.exports = router;\n`;
  assert.equal((await app(`app.use(requireAuth);\nloadRoutes(app, 'routes');\napp.get('/x', ok);`, { 'routes/lost.js': lost })).mech('GET /lost'), 'Unknown');
  assert.equal((await app(`app.get('/x', ok);`, { 'routes/lost.js': lost })).mech('GET /lost'), 'None');
});

test('session, cookie, CSRF, rate-limit and error middleware are not login checks', async () => {
  const { all } = await app(`
const session = require('express-session'), passport = require('passport'), rateLimit = require('express-rate-limit');
const loginLimiter = rateLimit({ max: 5 });
app.use(session({ secret: 'x' }));
app.use(require('cookie-parser')());
app.use(passport.initialize());
app.use(passport.session());
app.use(loginLimiter);
app.use((err, req, res, next) => { if (!req.user) return res.status(401).end(); next(); });
app.get('/x', ok);
app.get('/anon', passport.authenticate(['jwt', 'anonymous']), ok);
app.get('/jwt', passport.authenticate('jwt', { session: false }), ok);
app.get('/cb', (req, res, next) => passport.authenticate('jwt', (err, user) => { if (err) return next(err); if (!user) return res.status(401).end(); req.user = user; next(); })(req, res, next), ok);`, {}, { 'express-session': '1', passport: '0.7', 'express-rate-limit': '7', 'cookie-parser': '1' });
  assert.deepEqual(all, { 'GET /x': 'None', 'GET /anon': 'None', 'GET /jwt': 'JWT_Custom', 'GET /cb': 'JWT_Custom' });
});

test('wrappers: asyncHandler around a check, and a check around the handler', async () => {
  const { all, ep } = await app(`
const asyncHandler = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const withUser = (handler) => (req, res) => { if (!req.session.userId) return res.status(401).end(); return handler(req, res); };
app.get('/a', asyncHandler(requireAuth), ok);
app.get('/b', asyncHandler(async (req, res) => res.json(req.query.page)));
app.get('/c', withUser((req, res) => res.json(req.query.size)));`);
  assert.deepEqual(all, { 'GET /a': 'JWT_Custom', 'GET /b': 'None', 'GET /c': 'Session_Cookie' });
  assert.deepEqual(['GET /b', 'GET /c'].map((k) => ep(k).request_schema.map((f: any) => f.name)), [['page'], ['size']], 'the wrapped handler is still read');
});

test('reading a session or cookie in the handler counts only when strangers are refused', async () => {
  const { all } = await app(`
app.get('/a', (req, res) => { if (!req.session.userId) return res.status(401).end(); res.json({}); });
app.get('/b', (req, res) => res.json({ cart: req.session.cart }));
app.get('/c', (req, res) => res.json({ lang: req.cookies.lang }));
app.post('/login', (req, res) => { req.session.userId = 1; res.json({}); });`);
  assert.deepEqual(all, { 'GET /a': 'Session_Cookie', 'GET /b': 'Unknown', 'GET /c': 'None', 'POST /login': 'None' });
});

test('two apps serving one path, only one of them behind the check', async () => {
  const { mech, notes } = await app(`app.use(requireAuth);\napp.get('/stats', ok);\nconst internal = express();\ninternal.get('/stats', ok);\ninternal.listen(9000);`);
  assert.equal(mech('GET /stats'), 'Unknown');
  assert.match(notes('GET /stats'), /more than once/);
});

test('Koa: router and app middleware, prefixes and order', async () => {
  const { all } = await auth({
    'auth.js': `const jwt = require('jsonwebtoken');\nmodule.exports = async (ctx, next) => {\n  try { ctx.state.user = jwt.verify(ctx.get('Authorization'), process.env.KEY); } catch (e) { ctx.throw(401); }\n  await next();\n};\n`,
    'index.js': `const Koa = require('koa'), Router = require('@koa/router'), mount = require('koa-mount'), auth = require('./auth');
const app = new Koa();
const open = new Router({ prefix: '/open' });
open.get('/a', async (ctx) => { ctx.body = 1; });
const v1 = new Router({ prefix: '/v1' }), users = new Router();
users.get('/', async (ctx) => { ctx.body = 1; });
users.get('user', '/:id', async (ctx) => { ctx.body = 1; });
v1.get('/early', async (ctx) => { ctx.body = 1; });
v1.use(auth);
v1.use('/users', users.routes(), users.allowedMethods());
app.use(open.routes()).use(v1.routes());
const soft = new Router();
soft.use(async (ctx, next) => { if (ctx.path === '/soft/login') return next(); if (!ctx.state.user) { ctx.status = 401; return; } await next(); });
soft.get('/soft/login', async (ctx) => { ctx.body = 1; });
soft.get('/soft/me', async (ctx) => { ctx.body = 1; });
app.use(soft.routes());
const sub = new Koa(); const inner = new Router(); inner.get('/z', async (ctx) => { ctx.body = 1; }); sub.use(inner.routes());
app.use(mount('/sub', sub));
app.use(auth);
const late = new Router(); late.get('/late', async (ctx) => { ctx.body = 1; }); app.use(late.routes());
app.listen(3000);
`,
  }, { koa: '2', '@koa/router': '12', 'koa-mount': '4' });
  assert.deepEqual(all, { 'GET /open/a': 'None', 'GET /v1/users': 'JWT_Custom', 'GET /v1/users/{id}': 'JWT_Custom', 'GET /v1/early': 'None', 'GET /soft/login': 'None', 'GET /soft/me': 'Custom_Middleware', 'GET /sub/z': 'None', 'GET /late': 'JWT_Custom' });
});

test("a whole application: promise-wrapped passport, a table of routers, controllers behind catchAsync, class middleware", async () => {
  const { ep } = await org("node-auth");
  const mech = (k: string) => ep(`boiler|${k}`).data.authn.mechanism;
  assert.deepEqual(["POST|/v1/users", "GET|/v1/users/{userId}", "DELETE|/v1/users/{userId}", "GET|/k", "GET|/s", "GET|/s2"].map(mech), ["JWT_Custom", "None", "JWT_Custom", "Custom_Middleware", "Session_Cookie", "Session_Cookie"]);
  assert.deepEqual(ep("boiler|POST|/v1/users").data.request_schema.map((f: any) => f.name), ["email", "name"]);
});

test('start-up order: what waits for something runs after the rest of the program', async () => {
  const cb = await app(`connect().then(() => { app.use(requireAuth); app.get('/in', ok); });\napp.get('/x', ok);`);
  assert.deepEqual(cb.all, { 'GET /x': 'None', 'GET /in': 'JWT_Custom' });
  const main = await app(`async function main() { app.get('/first', ok); await connect(); app.use(requireAuth); app.get('/in', ok); }\nmain().catch(console.error);\napp.get('/x', ok);`);
  assert.deepEqual(main.all, { 'GET /first': 'None', 'GET /x': 'None', 'GET /in': 'JWT_Custom' });
});

test('checks that look right and are not', async () => {
  const open = [
    // A token that only has to be there, one that is decoded but not verified, a check that can be switched off by its caller.
    `(req, res, next) => { if (!req.headers.authorization) return res.status(401).end(); next(); }`,
    `(req, res, next) => { req.user = jwtDecode(req.headers.authorization); if (!req.user) return res.status(401).end(); next(); }`,
    `(req, res, next) => { req.user = JSON.parse(atob(req.headers.authorization.split('.')[1])); if (!req.user) return res.status(401).end(); next(); }`,
    `((required) => (req, res, next) => { try { req.user = require('jsonwebtoken').verify(req.headers.authorization, 'k'); } catch (e) { if (required) return res.status(401).end(); } next(); })(false)`,
    `(req, res, next) => { try { if (!req.session.userId) throw new Error('no'); } catch (e) { console.log(e); } finally { next(); } }`,
    `require('passport').authenticate('session')`,
    `auth(config)`,
  ];
  for (const mw of open) assert.equal((await app(`const { jwtDecode } = require('jwt-decode'), { auth } = require('express-openid-connect');\nconst config = { authRequired: false, secret: 'x' };\napp.use(${mw});\napp.get('/x', ok);`, {}, { 'jwt-decode': '4', passport: '0.7', 'express-openid-connect': '2' })).mech('GET /x'), 'None', mw);
  const unsure = [
    `(req, res, next) => { if (req.headers['x-internal'] === 'yes') return next(); requireAuth(req, res, next); }`,
    `(req, res, next) => { if (!API_KEY) return next(); if (req.headers['x-api-key'] !== API_KEY) return res.status(401).end(); next(); }`,
    `(req, res, next) => { if (!req.session.userId) res.status(401).end(); next(); }`,
    `auth({ authRequired: process.env.NODE_ENV === 'production' })`,
  ];
  for (const mw of unsure) assert.equal((await app(`const { auth } = require('express-openid-connect');\nconst API_KEY = process.env.API_KEY;\napp.use(${mw});\napp.get('/x', ok);`, {}, { 'express-openid-connect': '2' })).mech('GET /x'), 'Unknown', mw);
});

test('a check of req.user is worth no more than what set req.user', async () => {
  const admin = `const adminOnly = (req, res, next) => { if (req.user && req.user.isAdmin) return next(); res.status(403).end(); };\n`;
  const forged = await app(`const { jwtDecode } = require('jwt-decode');\n${admin}const parse = (req, res, next) => { req.user = jwtDecode(req.headers.authorization); next(); };\napp.use(parse);\napp.get('/admin', adminOnly, ok);\napp.get('/inside', (req, res) => { if (!req.user) return res.status(401).end(); res.json({}); });`, {}, { 'jwt-decode': '4' });
  assert.deepEqual(forged.all, { 'GET /admin': 'Unknown', 'GET /inside': 'Unknown' });
  assert.match(forged.notes('GET /admin'), /adminOnly trusts the user that parse sets/);
  // A verified token that is optional for the app, then required by the route.
  const real = await app(`${admin}app.use((req, res, next) => { try { req.user = require('jsonwebtoken').verify(req.headers.authorization, KEY); } catch (e) { req.user = null; } next(); });\napp.get('/open', ok);\napp.get('/admin', adminOnly, ok);`);
  assert.deepEqual(real.all, { 'GET /open': 'None', 'GET /admin': 'Custom_Middleware' });
});
