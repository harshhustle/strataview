/** Struts 1 and Struts 2 actions as endpoints (fixtures/java-gaps-struts). */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { org } from './org.ts';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scan } from '../../cli/src/scan.ts';

const { bundles } = await org('java-gaps-struts');
const all = bundles.flatMap((b) => b.endpoints);
const ep = (key: string, es: any[] = all) => {
  const e = es.find((x: any) => x.key === key);
  assert.ok(e, `endpoint ${key}; have ${es.map((x: any) => x.key).join(', ')}`);
  return e;
};
const auth = (key: string, es?: any[]) => [ep(key, es).authn.mechanism, ep(key, es).authz.model];
const fields = (key: string) => ep(key).request_schema.map((f: any) => f.name);

test('Struts 1: actions of every module, behind the servlet mapping', () => {
  assert.deepEqual(all.filter((e: any) => e.service === 'legacy').map((e: any) => e.key).sort(), ['legacy|ANY|/account/manage.do', 'legacy|ANY|/account/transfer.do', 'legacy|ANY|/help.do', 'legacy|ANY|/ops/cache.do', 'legacy|ANY|/search.do']);
  assert.equal(ep('legacy|ANY|/search.do').handler.symbol, 'SearchAction.execute');
  assert.deepEqual(ep('legacy|ANY|/search.do').citations.map((c: any) => c.file_path.split('/').pop()), ['struts-config.xml', 'SearchAction.java']);
});

test('Struts 1: form beans are request fields; a DispatchAction is one endpoint', () => {
  assert.deepEqual(fields('legacy|ANY|/search.do'), ['query', 'sort']);
  assert.deepEqual(fields('legacy|ANY|/account/transfer.do'), ['target', 'amount']);
  assert.deepEqual(fields('legacy|ANY|/account/manage.do'), ['op', 'owner', 'reason']);
  assert.equal(ep('legacy|ANY|/account/manage.do').handler.symbol, 'ManageAction.{open, close}');
});

test('Struts 1: filters and roles', () => {
  assert.deepEqual(auth('legacy|ANY|/search.do'), ['None', 'None']);
  assert.deepEqual(auth('legacy|ANY|/account/transfer.do'), ['Session_Cookie', 'Authenticated_Only']);
  assert.deepEqual(auth('legacy|ANY|/account/manage.do'), ['Session_Cookie', 'RBAC']);
});

test('Struts 2: packages, includes, wildcards and the convention plugin', () => {
  assert.deepEqual(all.filter((e: any) => e.service === 'shop').map((e: any) => e.path).sort(), [
    '/admin/audit.action', '/admin/prices.action', '/catalog.action', '/orders/list.action', '/orders/order_cancel.action', '/orders/order_list.action',
    '/orders/order_track.action', '/orders/track.action', '/returns/open.action', '/returns/policy.action', '/signin.action', '/store-finder.action',
  ]);
  assert.deepEqual(fields('shop|ANY|/orders/list.action'), ['id']);
});

test('Struts 2: a sign-in interceptor of the package stack protects its actions', () => {
  for (const p of ['/orders/list', '/orders/order_cancel', '/returns/open']) assert.deepEqual(auth(`shop|ANY|${p}.action`), ['Session_Cookie', 'Authenticated_Only'], p);
  assert.deepEqual(auth('shop|ANY|/admin/prices.action'), ['Session_Cookie', 'RBAC']);
  assert.deepEqual(ep('shop|ANY|/orders/list.action').authn.citations.map((c: any) => c.file_path.split('/').pop()), ['LoginInterceptor.java', 'struts.xml']);
});

test('Struts 2: an action with interceptors of its own loses the package stack', () => {
  assert.deepEqual(auth('shop|ANY|/orders/track.action'), ['None', 'None']);
  assert.deepEqual(auth('shop|ANY|/returns/policy.action'), ['None', 'None']);
  assert.deepEqual(auth('shop|ANY|/catalog.action'), ['None', 'None']);
});

test('Struts 2: an interceptor outside the source is Unknown', () => assert.deepEqual(auth('shop|ANY|/admin/audit.action'), ['Unknown', 'Unknown']));

/** The shop with files changed. */
async function changed(edits: Record<string, (s: string) => string>) {
  const tmp = mkdtempSync(path.join(tmpdir(), 'sv-struts-'));
  try {
    cpSync(path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures/java-gaps-struts/shop'), tmp, { recursive: true });
    for (const [file, edit] of Object.entries(edits)) {
      const f = path.join(tmp, file), before = readFileSync(f, 'utf8'), after = edit(before);
      assert.notEqual(after, before);
      writeFileSync(f, after);
    }
    return (await scan(tmp, 'shop')).bundle.endpoints;
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}
const LOGIN = 'src/main/java/com/acme/shop/LoginInterceptor.java', STRUTS = 'src/main/resources/struts.xml';

test('Struts 2: actions the interceptor lets through by name are open', async () => {
  const es = await changed({ [LOGIN]: (s) => s.replace('    Map<', '    if ("list".equals(invocation.getProxy().getActionName())) return invocation.invoke();\n    Map<') });
  assert.deepEqual(auth('shop|ANY|/orders/list.action', es), ['None', 'None']);
  assert.deepEqual(auth('shop|ANY|/orders/order_cancel.action', es), ['Session_Cookie', 'Authenticated_Only']);
});

test('Struts 2: an interceptor that only looks at the session protects nothing', async () => {
  const es = await changed({ [LOGIN]: (s) => s.replace('return "login";', 'System.out.println("guest");') });
  assert.deepEqual(auth('shop|ANY|/orders/list.action', es), ['None', 'None']);
});

test('Struts 2: excludeMethods of a method filter, set on the stack', async () => {
  const es = await changed({
    [LOGIN]: (s) => s.replaceAll('AbstractInterceptor', 'MethodFilterInterceptor').replace('String intercept(', 'String doIntercept('),
    [STRUTS]: (s) => s.replace('<default-interceptor-ref name="securedStack"/>', '<default-interceptor-ref name="opened"/>').replace('</interceptors>', '<interceptor-stack name="opened"><interceptor-ref name="securedStack"><param name="login.excludeMethods">list</param></interceptor-ref></interceptor-stack></interceptors>'),
  });
  assert.deepEqual(auth('shop|ANY|/orders/list.action', es), ['None', 'None']);
  assert.deepEqual(auth('shop|ANY|/orders/order_cancel.action', es), ['Session_Cookie', 'Authenticated_Only']);
});

test('Struts 2: without a filter mapping no action is served; a narrower one serves its own', async () => {
  const web = 'src/main/webapp/WEB-INF/web.xml';
  assert.deepEqual(await changed({ [web]: (s) => s.replace(/<filter-mapping>.*<\/filter-mapping>/, '') }), []);
  const es = await changed({ [web]: (s) => s.replace('<url-pattern>/*<', '<url-pattern>/admin/*<') });
  assert.deepEqual(es.map((e: any) => e.path).sort(), ['/admin/audit.action', '/admin/prices.action']);
});
