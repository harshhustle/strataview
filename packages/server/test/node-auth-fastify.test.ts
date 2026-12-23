/** Login checks in Fastify (hooks, plugin scopes, decorators), hapi strategies and NestJS guards. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { withTree, type Tree } from './scan-tree.ts';

const { scan } = await import('../../cli/src/scan.ts');
async function auth(files: Tree, dependencies: Record<string, string>) {
  return withTree({ 'package.json': { name: 'svc', dependencies: { jsonwebtoken: '9', ...dependencies } }, ...files }, async (root) => {
    const { bundle } = await scan(root, 'svc');
    const eps = new Map<string, any>(bundle.endpoints.map((e: any) => [`${e.method} ${e.path}`, e]));
    const one = (k: string) => { assert.ok(eps.has(k), `${k}; have ${[...eps.keys()].join(', ')}`); return eps.get(k); };
    return { all: Object.fromEntries([...eps].map(([k, e]) => [k, e.authn.mechanism])), notes: (k: string) => one(k).authn.notes ?? '', ep: one };
  });
}
const FAST = { fastify: '4', '@fastify/jwt': '8', '@fastify/auth': '4', 'fastify-plugin': '4', '@fastify/autoload': '5' };
const AUTH_PLUGIN = `const fp = require('fastify-plugin');
module.exports = fp(async (fastify) => {
  fastify.register(require('@fastify/jwt'), { secret: process.env.KEY });
  fastify.decorate('authenticate', async (request, reply) => { try { await request.jwtVerify(); } catch (err) { reply.send(err); } });
  fastify.decorate('whoami', async (request) => { try { await request.jwtVerify(); } catch (err) { request.log.info(err); } });
  fastify.decorate('apiKey', (request, reply, done) => { if (request.headers['x-api-key'] !== process.env.API_KEY) return reply.code(401).send(); done(); });
});
`;

test('Fastify: hooks stay in the plugin that adds them, with nested prefixes and route options', async () => {
  const { all, notes } = await auth({
    'auth.js': AUTH_PLUGIN,
    'index.js': `const fastify = require('fastify')({ logger: true });
const h = async () => ({});
fastify.register(require('./auth'));
fastify.get('/health', h);
fastify.register(async (api) => {
  api.addHook('onRequest', api.authenticate);
  api.get('/me', h);
  api.register(async (v) => { v.get('/deep', h); }, { prefix: '/v' });
}, { prefix: '/api' });
fastify.register(async (open) => { open.get('/news', h); }, { prefix: '/open' });
fastify.register(async (s) => { s.addHook('preHandler', s.whoami); s.get('/x', h); }, { prefix: '/soft' });
fastify.get('/a', { onRequest: [fastify.authenticate] }, h);
fastify.get('/b', { preHandler: fastify.auth([fastify.authenticate, fastify.apiKey]) }, h);
fastify.get('/b2', { preHandler: fastify.auth([fastify.authenticate, fastify.whoami]) }, h);
fastify.get('/c', { schema: { querystring: {} } }, h);
fastify.route({ method: ['PUT', 'POST'], url: '/d', preValidation: fastify.authenticate, handler: h });
fastify.route({ method: 'GET', url: '/e', handler: h });
fastify.post('/f', { preHandler: (req, reply) => fastify.authenticate(req, reply), schema: { body: { type: 'object' } } }, async (req) => req.body.name);
fastify.listen({ port: 3000 });
`,
  }, FAST);
  assert.deepEqual(all, {
    'GET /health': 'None', 'GET /api/me': 'JWT_Custom', 'GET /api/v/deep': 'JWT_Custom', 'GET /open/news': 'None', 'GET /soft/x': 'None', 'GET /a': 'JWT_Custom', 'GET /b': 'JWT_Custom', 'GET /b2': 'None',
    'GET /c': 'None', 'PUT /d': 'JWT_Custom', 'POST /d': 'JWT_Custom', 'GET /e': 'None', 'POST /f': 'JWT_Custom',
  });
  assert.match(notes('GET /soft/x'), /whoami/);
});

test('Fastify: a hook covers its instance whatever the order, but not plugins already loaded', async () => {
  const check = `async (req, reply) => { if (!req.headers.authorization || req.headers.authorization !== process.env.TOKEN) return reply.code(401).send(); }`;
  const sync = await auth({ 'index.js': `const fastify = require('fastify')();\nconst h = async () => ({});\nfastify.get('/x', h);\nfastify.register(async (c) => { c.get('/child', h); });\nfastify.addHook('onRequest', ${check});\nfastify.listen();` }, FAST);
  assert.deepEqual(sync.all, { 'GET /x': 'Custom_Middleware', 'GET /child': 'Custom_Middleware' });
  const awaited = await auth({ 'index.js': `import Fastify from 'fastify';\nconst fastify = Fastify();\nconst h = async () => ({});\nawait fastify.register(async (c) => { c.get('/child', h); });\nfastify.addHook('onRequest', ${check});\nfastify.get('/x', h);\nfastify.addHook('onSend', async () => {});\nawait fastify.listen();` }, FAST);
  assert.deepEqual(awaited.all, { 'GET /child': 'None', 'GET /x': 'Custom_Middleware' });
  // An allow-list inside the hook.
  const list = await auth({ 'index.js': `const fastify = require('fastify')();\nconst h = async () => ({});\nfastify.addHook('onRequest', async (req, reply) => { if (req.url === '/login' || req.routeOptions.url === '/ping') return; await req.jwtVerify(); });\nfastify.post('/login', h);\nfastify.get('/ping', h);\nfastify.get('/me', h);\nfastify.listen();` }, FAST);
  assert.deepEqual(list.all, { 'POST /login': 'None', 'GET /ping': 'None', 'GET /me': 'JWT_Custom' });
});

test('Fastify: files loaded by autoload take their folder as prefix and the checks of what loads them', async () => {
  const { all } = await auth({
    'plugins/auth.js': AUTH_PLUGIN,
    'routes/root.js': `module.exports = async function (fastify) { fastify.get('/', async () => ({})); };`,
    'routes/orders/index.js': `module.exports = async function (fastify) { fastify.addHook('onRequest', fastify.authenticate); fastify.get('/:id', async () => ({})); };`,
    'app.js': `const path = require('path'), AutoLoad = require('@fastify/autoload');\nmodule.exports = async function (fastify, opts) {\n  fastify.register(AutoLoad, { dir: path.join(__dirname, 'plugins'), options: opts });\n  fastify.register(AutoLoad, { dir: path.join(__dirname, 'routes'), options: opts });\n};`,
    'server.js': `const fastify = require('fastify')();\nfastify.register(require('./app'));\nfastify.listen();`,
  }, FAST);
  assert.deepEqual(all, { 'GET /': 'None', 'GET /orders/{id}': 'JWT_Custom' });
});

test('hapi: the default strategy, routes that opt out, and optional modes', async () => {
  const { all } = await auth({ 'index.js': `const Hapi = require('@hapi/hapi');
const init = async () => {
  const server = Hapi.server({ port: 3000 });
  server.route({ method: 'GET', path: '/early/{id?}', handler: () => 1 });
  server.auth.strategy('jwt', 'jwt', {});
  server.auth.default('jwt');
  server.route([{ method: 'GET', path: '/open', options: { auth: false }, handler: () => 1 }, { method: ['POST'], path: '/try', options: { auth: { strategy: 'jwt', mode: 'try' } }, handler: () => 1 }]);
  await server.start();
};
init();` }, { '@hapi/hapi': '21' });
  assert.deepEqual(all, { 'GET /early': 'JWT_Custom', 'GET /early/{id}': 'JWT_Custom', 'GET /open': 'None', 'POST /try': 'None' });
});

const NEST = { '@nestjs/core': '10', '@nestjs/common': '10', '@nestjs/passport': '10', '@nestjs/platform-express': '10' };
const nestAuth = {
  'src/auth/public.decorator.ts': `import { SetMetadata } from '@nestjs/common';\nexport const IS_PUBLIC_KEY = 'isPublic';\nexport const Public = () => SetMetadata(IS_PUBLIC_KEY, true);\nexport const Roles = (...roles: string[]) => SetMetadata('roles', roles);\n`,
  'src/auth/jwt-auth.guard.ts': `import { ExecutionContext, Injectable } from '@nestjs/common';\nimport { Reflector } from '@nestjs/core';\nimport { AuthGuard } from '@nestjs/passport';\nimport { IS_PUBLIC_KEY } from './public.decorator';\n@Injectable()\nexport class JwtAuthGuard extends AuthGuard('jwt') {\n  constructor(private reflector: Reflector) { super(); }\n  canActivate(context: ExecutionContext) {\n    const isPublic = this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, [context.getHandler(), context.getClass()]);\n    if (isPublic) { return true; }\n    return super.canActivate(context);\n  }\n}\n`,
};

test('NestJS: a global guard, @Public() routes, prefixes and versions', async () => {
  const { all, ep, notes } = await auth({
    ...nestAuth,
    'src/app.module.ts': `import { Module } from '@nestjs/common';\nimport { APP_GUARD } from '@nestjs/core';\nimport { JwtAuthGuard } from './auth/jwt-auth.guard';\n@Module({ providers: [{ provide: APP_GUARD, useClass: JwtAuthGuard }] })\nexport class AppModule {}\n`,
    'src/main.ts': `import { NestFactory } from '@nestjs/core';\nimport { ValidationPipe, VersioningType } from '@nestjs/common';\nimport { AppModule } from './app.module';\nasync function bootstrap() {\n  const app = await NestFactory.create(AppModule);\n  app.setGlobalPrefix('api', { exclude: ['health'] });\n  app.enableVersioning({ type: VersioningType.URI });\n  app.useGlobalPipes(new ValidationPipe());\n  await app.listen(3000);\n}\nbootstrap();\n`,
    'src/orders.controller.ts': `import { Body, Controller, Get, Param, Post, Query, Version } from '@nestjs/common';
import { Public } from './auth/public.decorator';
import { OrdersService } from './orders.service';
import { CreateOrder } from './create-order.dto';
@Controller({ path: 'orders', version: '1' })
export class OrdersController {
  constructor(private readonly orders: OrdersService) {}
  @Public()
  @Get()
  list(@Query('page') page: number) { return []; }
  @Get(':id')
  one(@Param('id') id: string) { return this.orders.find(id); }
  @Version('2')
  @Post()
  create(@Body() dto: CreateOrder) { return dto; }
}
@Public()
@Controller('health')
export class HealthController { @Get() check() { return 'ok'; } }
`,
    'src/create-order.dto.ts': `import { IsString } from 'class-validator';\nexport class CreateOrder { @IsString() sku: string; }\n`,
    'src/orders.service.ts': `import { Injectable } from '@nestjs/common';\nimport axios from 'axios';\n@Injectable()\nexport class OrdersService { find(id: string) { return axios.get(\`http://stock/items/\${id}\`); } }\n`,
  }, { ...NEST, axios: '1' });
  assert.deepEqual(all, { 'GET /api/v1/orders': 'None', 'GET /api/v1/orders/{id}': 'JWT_Custom', 'POST /api/v2/orders': 'JWT_Custom', 'GET /health': 'None' });
  assert.match(notes('GET /health'), /JwtAuthGuard lets this route through/);
  assert.equal(ep('POST /api/v2/orders').input_validation.library, 'class-validator');
  assert.deepEqual(ep('POST /api/v2/orders').request_schema.map((f: any) => `${f.location}.${f.name}`), ['body.sku']);
  assert.equal(ep('GET /api/v1/orders/{id}').execution_steps.length, 1, 'followed into the injected service');
  assert.equal(ep('GET /api/v1/orders/{id}').handler.symbol, 'OrdersController.one');
});

test('NestJS: guards on a method or a class cover just that; soft and unread guards do not protect', async () => {
  const { all } = await auth({
    ...nestAuth,
    'src/main.ts': `import { NestFactory } from '@nestjs/core';\nNestFactory.create(AppModule).then((app) => app.listen(3000));\n`,
    'src/soft.guard.ts': `import { AuthGuard } from '@nestjs/passport';\nexport class OptionalJwtGuard extends AuthGuard('jwt') { handleRequest(err, user) { return user; } }\nexport class StrictGuard extends AuthGuard('jwt') { handleRequest(err, user) { if (err || !user) throw new UnauthorizedException(); return user; } }\n`,
    'src/roles.guard.ts': `import { CanActivate, ExecutionContext } from '@nestjs/common';\nexport class RolesGuard implements CanActivate {\n  constructor(private reflector: Reflector) {}\n  canActivate(context: ExecutionContext): boolean {\n    const roles = this.reflector.get<string[]>('roles', context.getHandler());\n    if (!roles) return true;\n    const { user } = context.switchToHttp().getRequest();\n    return roles.some((r) => user.roles.includes(r));\n  }\n}\n`,
    'src/combo.ts': `import { applyDecorators, UseGuards } from '@nestjs/common';\nimport { JwtAuthGuard } from './auth/jwt-auth.guard';\nexport const Auth = () => applyDecorators(UseGuards(JwtAuthGuard));\n`,
    'src/x.controller.ts': `import { Controller, Get, UseGuards } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';
import { ThrottlerGuard } from '@nestjs/throttler';
import { Public, Roles } from './auth/public.decorator';
import { JwtAuthGuard } from './auth/jwt-auth.guard';
import { OptionalJwtGuard, StrictGuard } from './soft.guard';
import { RolesGuard } from './roles.guard';
import { Auth } from './combo';
import { TenantAuthGuard } from './lost/guard';
@Controller('m')
export class MethodController {
  @Get('none') none() {}
  @UseGuards(AuthGuard('jwt')) @Get('jwt') jwt() {}
  @UseGuards(OptionalJwtGuard) @Get('soft') soft() {}
  @UseGuards(StrictGuard) @Get('strict') strict() {}
  @UseGuards(ThrottlerGuard) @Get('slow') slow() {}
  @UseGuards(RolesGuard) @Get('noroles') noroles() {}
  @Roles('admin') @UseGuards(RolesGuard) @Get('roles') roles() {}
  @Auth() @Get('combo') combo() {}
  @UseGuards(TenantAuthGuard) @Get('lost') lost() {}
}
@UseGuards(JwtAuthGuard)
@Controller(['c', 'cc'])
export class ClassController {
  @Get('in') a() {}
  @Public() @Get('out') b() {}
}
`,
  }, { ...NEST, '@nestjs/throttler': '5' });
  assert.deepEqual(all, {
    'GET /m/none': 'None', 'GET /m/jwt': 'JWT_Custom', 'GET /m/soft': 'None', 'GET /m/strict': 'JWT_Custom', 'GET /m/slow': 'None', 'GET /m/noroles': 'None', 'GET /m/roles': 'Custom_Middleware', 'GET /m/combo': 'JWT_Custom', 'GET /m/lost': 'Unknown',
    'GET /c/in': 'JWT_Custom', 'GET /cc/in': 'JWT_Custom', 'GET /c/out': 'None', 'GET /cc/out': 'None',
  });
});

test('NestJS: middleware bound with forRoutes and exclude, and guards added in main.ts', async () => {
  const mw = (main: string) => ({
    'src/auth.middleware.ts': `import { NestMiddleware } from '@nestjs/common';\nimport * as jwt from 'jsonwebtoken';\nexport class AuthMiddleware implements NestMiddleware {\n  use(req: any, res: any, next: () => void) { const t = req.headers.authorization; if (!t) throw new UnauthorizedException(); req.user = jwt.verify(t, process.env.KEY); next(); }\n}\nexport class KeyGuard { canActivate(ctx) { const req = ctx.switchToHttp().getRequest(); return req.headers['x-api-key'] === process.env.API_KEY; } }\n`,
    'src/a.controller.ts': `import { Controller, Get } from '@nestjs/common';\n@Controller('a')\nexport class AController { @Get() a() {} @Get('free') b() {} }\n@Controller('b')\nexport class BController { @Get() a() {} }\n`,
    'src/app.module.ts': `import { AuthMiddleware } from './auth.middleware';\nimport { AController } from './a.controller';\nexport class AppModule { configure(consumer) { consumer.apply(AuthMiddleware).exclude('a/free').forRoutes(AController); } }\n`,
    'src/main.ts': `import { NestFactory } from '@nestjs/core';\nimport { KeyGuard } from './auth.middleware';\nasync function main() { const app = await NestFactory.create(AppModule); ${main} await app.listen(1); }\nmain();\n`,
  });
  assert.deepEqual((await auth(mw(''), NEST)).all, { 'GET /a': 'JWT_Custom', 'GET /a/free': 'None', 'GET /b': 'None' });
  const { all } = await auth(mw('app.useGlobalGuards(new KeyGuard());'), NEST);
  assert.equal(all['GET /b'], 'Custom_Middleware');
});
