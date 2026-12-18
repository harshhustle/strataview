/**
 * Python, Go and C# language packs: routes with their prefixes, auth guards (route, group and service-wide), the
 * auth scheme, authorization rules, request fields, validation and outbound calls, across FastAPI, Django REST
 * framework, chi, echo and ASP.NET Core minimal APIs (fixtures/lang-packs). Flask, gin and MVC controllers are
 * covered by the crypto-binding fixtures.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { mkdtempSync, cpSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';

const here = path.dirname(fileURLToPath(import.meta.url));
const { scan } = await import('../../cli/src/scan.ts');

// Fixtures live under test/, which the scanners skip; scan a copy.
const tmp = mkdtempSync(path.join(tmpdir(), 'sv-lang-'));
const root = path.join(tmp, 'lang-packs');
cpSync(path.join(here, 'fixtures', 'lang-packs'), root, { recursive: true });
const { bundle } = await scan(root, 'lang-packs');
rmSync(tmp, { recursive: true, force: true });
const ep = (key: string) => {
  const e = bundle.endpoints.find((x: any) => x.key === key);
  assert.ok(e, `endpoint ${key}; have ${bundle.endpoints.map((x: any) => x.key).join(', ')}`);
  return e;
};
const fields = (e: any) => e.request_schema.map((f: any) => `${f.location}.${f.name}`).sort();

test('services: one per project, with language and framework', () => {
  const s = Object.fromEntries(bundle.services.map((x: any) => [x.name, `${x.language} ${x.framework}`]));
  assert.deepEqual(s, { 'catalog-django': 'Python django-rest-framework', 'orders-fastapi': 'Python fastapi', 'billing-chi': 'Go chi', 'inventory-echo': 'Go echo', 'Notify.Api': 'C# ASP.NET Core' });
  for (const x of bundle.services) assert.equal(x.coverage.extracted_endpoints, x.coverage.expected_endpoints, x.name);
});

test('FastAPI: router prefixes and dependencies, Pydantic bodies, httpx calls', () => {
  const get = ep('orders-fastapi|GET|/api/orders/{order_id}');
  assert.notEqual(get.authn.mechanism, 'None', 'router-level Depends(get_current_user)');
  assert.deepEqual(fields(get), ['path.order_id']);
  const post = ep('orders-fastapi|POST|/api/orders');
  assert.deepEqual(fields(post), ['body.qty', 'body.sku']);
  assert.equal(post.input_validation.library, 'pydantic');
  assert.ok(bundle.outbound_calls.some((c: any) => c.source_endpoint === post.key && c.url_template === 'http://inventory:8080/api/reserve'));
  assert.notEqual(ep('orders-fastapi|DELETE|/admin/orders/{order_id}').authn.mechanism, 'None', 'route-level dependency');
  assert.equal(ep('orders-fastapi|GET|/public/status').authn.mechanism, 'None');
});

test('Django REST framework: router.urls, ModelViewSet actions, global defaults and AllowAny', () => {
  for (const [m, p] of [['GET', '/api/products'], ['POST', '/api/products'], ['GET', '/api/products/{pk}'], ['PUT', '/api/products/{pk}'], ['PATCH', '/api/products/{pk}'], ['DELETE', '/api/products/{pk}']]) {
    const e = ep(`catalog-django|${m}|${p}`);
    assert.equal(e.authn.mechanism, 'JWT_Custom', `${m} ${p}: DEFAULT_AUTHENTICATION_CLASSES`);
    assert.equal(e.authz.model, 'RBAC', `${m} ${p}: IsAdminUser`);
  }
  assert.equal(ep('catalog-django|GET|/api/health').authn.mechanism, 'None', '@permission_classes([AllowAny])');
});

test('chi: Route prefixes, Use and With middleware, URLParam', () => {
  assert.equal(ep('billing-chi|GET|/healthz').authn.mechanism, 'None');
  const get = ep('billing-chi|GET|/api/invoices/{id}');
  assert.equal(get.authn.mechanism, 'JWT_Custom');
  assert.equal(get.authz.model, 'Authenticated_Only');
  assert.deepEqual(fields(get), ['path.id']);
  assert.equal(ep('billing-chi|DELETE|/api/invoices/{id}').authz.model, 'RBAC', 'With(RequireRole("admin"))');
  assert.ok(!bundle.endpoints.some((e: any) => e.key === 'billing-chi|GET|/{id}'), 'routes inside Route() are not registered at the root too');
});

test('echo: group middleware, Bind targets with validate tags', () => {
  const post = ep('inventory-echo|POST|/api/reserve');
  assert.equal(post.authn.mechanism, 'API_Key');
  assert.deepEqual(fields(post), ['body.sku']);
  assert.equal(post.input_validation.library, 'go-playground/validator');
  assert.equal(ep('inventory-echo|GET|/ping').authn.mechanism, 'None');
});

test('ASP.NET Core minimal APIs: MapGroup prefixes, RequireAuthorization, AllowAnonymous, JWT authority', () => {
  const get = ep('Notify.Api|GET|/api/messages/{id}');
  assert.equal(get.authn.mechanism, 'OAuth2_Bearer_JWT');
  assert.equal(get.authz.model, 'Authenticated_Only');
  const post = ep('Notify.Api|POST|/api/messages');
  assert.deepEqual(post.authz.rules, ['policy:Admin']);
  assert.deepEqual(fields(post), ['body.Body', 'body.To']);
  assert.equal(ep('Notify.Api|GET|/api/public/info').authn.mechanism, 'None');
  assert.equal(ep('Notify.Api|GET|/healthz').authn.mechanism, 'None');
});
