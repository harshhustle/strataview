/** Apache CXF REST servers and SOAP services (fixtures/java-gaps-cxf). */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { org } from './org.ts';

const { bundles } = await org('java-gaps-cxf');
const all = bundles.flatMap((b) => b.endpoints);
const ep = (key: string) => {
  const e = all.find((x: any) => x.key === key);
  assert.ok(e, `endpoint ${key}; have ${all.map((x: any) => x.key).join(', ')}`);
  return e;
};
const auth = (key: string) => [ep(key).authn.mechanism, ep(key).authz.model];

test('every endpoint of the war, under the servlet mapping and the address', () => {
  assert.deepEqual(all.filter((e: any) => e.service === 'partner').map((e: any) => e.key).sort(), [
    'partner|GET|/services/open/status', 'partner|GET|/services/rest/shipments/{id}', 'partner|POST|/services/legacy',
    'partner|POST|/services/orders cancel', 'partner|POST|/services/orders getOrder', 'partner|POST|/services/rates rate',
  ]);
  assert.match(bundles.flatMap((b) => b.services).find((s: any) => s.name === 'partner')!.coverage.notes, /ForgottenResource/);
});

test('a provider of one jaxrs:server does not protect another', () => {
  assert.deepEqual(auth('partner|GET|/services/rest/shipments/{id}'), ['API_Key', 'Authenticated_Only']);
  assert.deepEqual(auth('partner|GET|/services/open/status'), ['None', 'None']);
});

test('SOAP operations: names and parameters of the interface, protocol SOAP', () => {
  const e = ep('partner|POST|/services/orders getOrder');
  assert.equal(e.protocol, 'SOAP');
  assert.equal(e.handler.symbol, 'OrderServiceImpl.find');
  assert.deepEqual(e.request_schema.map((f: any) => f.name), ['orderId']);
});

test('WS-Security on the way in counts, @RolesAllowed nobody enforces does not', () => {
  assert.deepEqual(auth('partner|POST|/services/orders getOrder'), ['Custom_Filter', 'Authenticated_Only']);
  assert.match(ep('partner|POST|/services/orders getOrder').authn.notes, /UsernameToken/);
  assert.deepEqual(auth('partner|POST|/services/rates rate'), ['None', 'None']);
  assert.match(ep('partner|POST|/services/rates rate').authn.notes, /not enforced/);
});

test('an implementation outside the source is still an endpoint', () => assert.match(ep('partner|POST|/services/legacy').authn.notes, /com\.vendor\.LegacyPort/));

test('Spring Boot: cxf.path and EndpointImpl.publish', () => assert.equal(ep('quotes|POST|/soap/quotes quote').protocol, 'SOAP'));

test('an EJB web service answers under its service name, its roles enforced and its sign-in unknown', () => {
  assert.deepEqual(auth('tariffs|POST|/Tariffs tariff'), ['Unknown', 'RBAC']);
  assert.match(bundles.flatMap((b) => b.services).find((s: any) => s.name === 'tariffs')!.coverage.notes, /service name is used/);
});
