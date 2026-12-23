/**
 * Angular (fixtures/frontend-angular): a workspace with environments, tsconfig paths, an auth interceptor, injection
 * tokens and feature services, next to the Express API it calls.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { org } from './org.ts';
import { withTree } from './scan-tree.ts';
const { scan } = await import('../../cli/src/scan.ts');

const { m, bundles } = await org('frontend-angular');
const calls: any[] = bundles[0].outbound_calls.filter((c: any) => c.service === 'shop-web');
const short = (k: string) => k.replace(/^shop-web\/src\/app\/|@shop-web/g, '');
const at = (where: string) => calls.find((c) => short(c.key) === where) ?? assert.fail(`no call at ${where}`);

test('an Angular workspace is one Frontend service', () => {
  assert.deepEqual(bundles[0].services.map((s: any) => [s.name, s.framework, s.tier ?? null, s.runtime.platform]), [['shop-api', 'express', null, null], ['shop-web', 'Angular', 'Frontend', 'Browser']]);
  assert.match(bundles[0].services[1].detected_by, /@angular\/core, and angular\.json has an application/);
});

test('calls through HttpClient, services, base classes, tokens and environments', () => {
  assert.deepEqual(Object.fromEntries(calls.map((c) => [short(c.key), `${c.method} ${c.url_template}`])), {
    'core/auth.service.ts:11': 'POST http://localhost:3000/api/auth/login',
    'core/crud.service.ts:8': 'GET /api/customers',
    'core/crud.service.ts:12': 'GET /api/customers/{id}',
    'orders/order.service.ts:10': 'GET http://localhost:3000/api/orders',
    'orders/order.service.ts:14': 'POST http://localhost:3000/api/orders',
    'orders/order.service.ts:18': 'DELETE http://localhost:3000/api/orders/{id}',
    'catalog/product.component.ts:14': 'GET /api/products/{id}',
    'catalog/product.component.ts:15': 'WS ws://localhost:3000/live',
    'catalog/product.component.ts:18': 'GET http://localhost:3000/api/products',
    'catalog/product.component.ts:22': 'POST http://localhost:3000/api/products/{id}/reviews',
    'catalog/product.component.ts:26': 'GET /api/stock/{sku}',
    'catalog/product.component.ts:30': 'GET /api/reports/daily',
    'catalog/product.component.ts:38': 'POST https://api.stripe.com/v1/tokens',
  });
  assert.deepEqual(at('orders/order.service.ts:14').request_fields.map((f: any) => f.name), ['sku', 'qty']);
});

test('the interceptor forwards the token, except where it lets the request through first', () => {
  const who = (w: string) => at(w).auth.identity_propagation;
  assert.equal(who('orders/order.service.ts:10'), 'forwarded_user_token');
  assert.equal(who('core/crud.service.ts:8'), 'forwarded_user_token');
  assert.equal(who('core/auth.service.ts:11'), 'Unknown');
  assert.equal(who('catalog/product.component.ts:38'), 'Unknown', 'the token does not go to Stripe');
});

test('the calls link to the API', () => {
  const to = Object.fromEntries(m.edges.filter((e) => e.from_service === 'shop-web').map((e) => [short(e.call_key), e.to_endpoint ?? `${e.status} ${e.external_name ?? ''}`.trim()]));
  assert.deepEqual(to, {
    'core/auth.service.ts:11': 'shop-api|POST|/api/auth/login',
    'core/crud.service.ts:8': 'shop-api|GET|/api/customers',
    'core/crud.service.ts:12': 'shop-api|GET|/api/customers/{id}',
    'orders/order.service.ts:10': 'shop-api|GET|/api/orders',
    'orders/order.service.ts:14': 'shop-api|POST|/api/orders',
    'orders/order.service.ts:18': 'shop-api|DELETE|/api/orders/{id}',
    'catalog/product.component.ts:14': 'shop-api|GET|/api/products/{id}',
    'catalog/product.component.ts:15': 'unresolved',
    'catalog/product.component.ts:18': 'shop-api|GET|/api/products',
    'catalog/product.component.ts:22': 'shop-api|POST|/api/products/{id}/reviews',
    'catalog/product.component.ts:26': 'shop-api|GET|/api/stock/{sku}',
    'catalog/product.component.ts:30': 'shop-api|GET|/api/reports/daily',
    'catalog/product.component.ts:38': 'external api.stripe.com',
  });
});

test('class interceptors put a base before relative URLs; each application of a workspace is a service; a library is none', async () => {
  const pkg = { name: 'ws', dependencies: { '@angular/core': '19', '@angular/common': '19' } };
  await withTree({
    'package.json': pkg,
    'angular.json': { projects: { admin: { projectType: 'application', root: 'projects/admin' }, store: { projectType: 'application', root: 'projects/store' }, ui: { projectType: 'library', root: 'projects/ui' } } },
    'tsconfig.json': { compilerOptions: { paths: { 'ui': ['./projects/ui/src/index.ts'] } } },
    'projects/ui/src/index.ts': "export * from './lib/users';\n",
    'projects/ui/src/lib/users.ts': "import { HttpClient } from '@angular/common/http';\nexport class Users {\n  constructor(private http: HttpClient) {}\n  all() { return this.http.get('/users'); }\n}\n",
    'projects/admin/src/app.module.ts': "import { HTTP_INTERCEPTORS } from '@angular/common/http';\nimport { Users } from 'ui';\nimport { Base } from './base';\nexport const providers = [Users, { provide: HTTP_INTERCEPTORS, useClass: Base, multi: true }];\n",
    'projects/admin/src/base.ts': "import { HttpInterceptor, HttpRequest, HttpHandler } from '@angular/common/http';\nexport class Base implements HttpInterceptor {\n  private root = 'http://localhost:9000/v2';\n  intercept(req: HttpRequest<unknown>, next: HttpHandler) {\n    if (/^https?:/.test(req.url)) return next.handle(req);\n    return next.handle(req.clone({ url: `${this.root}${req.url}`, withCredentials: true }));\n  }\n}\n",
    'projects/store/src/cart.ts': "import { HttpClient } from '@angular/common/http';\nexport class Cart {\n  constructor(private http: HttpClient) {}\n  load() { return this.http.get('/cart'); }\n}\n",
    'lib/package.json': { name: 'ng-lib', peerDependencies: { '@angular/core': '19' }, devDependencies: { '@angular/core': '19' } },
    'lib/src/x.ts': "import { Component } from '@angular/core';\n",
  }, async (root) => {
    const { bundle } = await scan(root, 'ws');
    assert.deepEqual(bundle.services.map((s: any) => [s.name, s.repo_path]), [['admin', 'projects/admin'], ['store', 'projects/store']]);
    assert.deepEqual(bundle.outbound_calls.map((c: any) => `${c.service} ${c.method} ${c.url_template} ${c.auth.identity_propagation}`), ['admin GET http://localhost:9000/v2/users Unknown', 'store GET /cart Unknown']);
  });
});

/** Who gets the token: an interceptor with this body, and requests to the app's API, its login and somebody else. */
const forwarded = (body: string) => withTree({
  'package.json': { name: 'ng', dependencies: { '@angular/core': '19', '@angular/common': '19' } }, 'src/index.html': '<app-root></app-root>',
  'src/env.ts': "export const environment = { apiUrl: 'https://api.example.com' };\n",
  'src/main.ts': "import { provideHttpClient, withInterceptors } from '@angular/common/http';\nimport { auth } from './auth';\nbootstrapApplication(App, { providers: [provideHttpClient(withInterceptors([auth]))] });\n",
  'src/auth.ts': `import { inject } from '@angular/core';\nimport { environment } from './env';\nexport const auth = (request, next) => {\n${body}\n};\n`,
  'src/calls.ts': "import { HttpClient } from '@angular/common/http';\nimport { environment } from './env';\nexport class Calls {\n  constructor(private http: HttpClient) {}\n  a() { return this.http.get(environment.apiUrl + '/a'); }\n  b() { return this.http.get(environment.apiUrl + '/login'); }\n  c() { return this.http.get('https://thirdparty.example.com/geo'); }\n}\n",
}, async (root) => (await scan(root, 'r')).bundle.outbound_calls.map((c: any) => `${c.url_template.replace(/^.*\//, '')}${c.auth.identity_propagation === 'forwarded_user_token' ? ' +token' : ''}`));

test('interceptor conditions: through variables, and mixed with other checks', async () => {
  const add = "request.clone({ setHeaders: { Authorization: `Bearer ${user.token}` } })";
  assert.deepEqual(await forwarded(`  const user = inject(Auth).user;\n  const isLoggedIn = user && user.token;\n  const isApiUrl = request.url.startsWith(environment.apiUrl);\n  if (isLoggedIn && isApiUrl) {\n    request = ${add};\n  }\n  return next(request);`), ['a +token', 'login +token', 'geo']);
  assert.deepEqual(await forwarded(`  const token = inject(Auth).token;\n  if (!token || request.url.includes('/login')) return next(request);\n  return next(${add});`), ['a +token', 'login', 'geo +token']);
  assert.deepEqual(await forwarded(`  if (inject(Auth).always || request.url.startsWith(environment.apiUrl)) return next(${add});\n  return next(request);`), ['a +token', 'login +token', 'geo +token'], 'either is enough');
  assert.deepEqual(await forwarded(`  const ours = isOurs(request);\n  if (!ours) return next(request);\n  return next(${add});`), ['a', 'login', 'geo'], 'a check that cannot be read is not claimed');
});

test('Nx: one project.json per app, no angular.json', async () => {
  const main = "import { bootstrapApplication } from '@angular/platform-browser';\nbootstrapApplication(App);\n";
  await withTree({
    'package.json': { name: 'ng-app', dependencies: { '@angular/core': '19', '@angular/common': '19' } }, 'nx.json': {}, 'tsconfig.base.json': { compilerOptions: { paths: { '@acme/data': ['libs/data/src/index.ts'] } } },
    'apps/admin/project.json': { name: 'admin', projectType: 'application' }, 'apps/admin/src/index.html': '<app-root></app-root>', 'apps/admin/src/main.ts': `import { Users } from '@acme/data';\n${main}`,
    'apps/store/project.json': { name: 'store', projectType: 'application' }, 'apps/store/src/index.html': '<app-root></app-root>', 'apps/store/src/main.ts': main,
    'libs/data/project.json': { name: 'data', projectType: 'library' }, 'libs/data/src/index.ts': "import { HttpClient } from '@angular/common/http';\nexport class Users {\n  constructor(private http: HttpClient) {}\n  all() { return this.http.get('/api/users'); }\n}\n",
  }, async (root) => {
    const { bundle } = await scan(root, 'r');
    assert.deepEqual(bundle.services.map((s: any) => [s.name, s.repo_path]), [['admin', 'apps/admin'], ['store', 'apps/store']]);
    assert.deepEqual(bundle.outbound_calls.map((c: any) => `${c.service} ${c.url_template}`), ['admin /api/users']);
  });
});
