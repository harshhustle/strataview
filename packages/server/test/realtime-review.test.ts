/**
 * What looks like a socket login check and is not, and entry points that used to be dropped or mislabelled
 * (fixtures/realtime-review): each service is one input that once gave a wrong result.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { org } from './org.ts';

const { m, ep, out, bundles } = await org('realtime-review');
const keys = (svc: string) => [...m.endpoints.values()].filter((e) => e.service === svc).map((e) => e.key.slice(svc.length + 1)).sort();
const authn = (key: string) => ep(key).data.authn;
const auth = (key: string) => authn(key).mechanism;
const fields = (key: string) => ep(key).data.request_schema.map((f: any) => `${f.location}.${f.name}`);
const steps = (key: string) => ep(key).data.execution_steps.map((s: any) => s.summary);
const coverage = (svc: string) => { const c = bundles.flatMap((b) => b.services).find((s: any) => s.name === svc).coverage; return `${c.extracted_endpoints}/${c.expected_endpoints}`; };
const r01 = (key: string) => m.findings.find((f) => f.rule === 'R01' && f.target_key === key)?.severity;

test('a session loader is not a login check; one that rejects is', () => {
  assert.equal(auth('sess|WS|/'), 'None');
  assert.equal(auth('sess|WS|/ order:cancel'), 'None');
  assert.match(authn('sess|WS|/').notes, /only loads a session/);
  assert.equal(auth('sess|WS|/staff refund'), 'Session_Cookie');
  assert.equal(auth('docs|WS|/'), 'Custom_Middleware', 'io.engine.use with a 401 for anonymous requests');
  assert.equal(auth('docs|WS|/ (port 3001)'), 'None', 'the other server only loads the session');
});

test('io.use: what the middleware does counts, not the words in it', () => {
  for (const ns of ['names', 'limited']) for (const e of ['', ' hello']) assert.equal(auth(`softauth|WS|/${ns}${e}`), 'None', ns);
  for (const ns of ['shared', 'lookup', 'helper', 'packaged']) assert.equal(auth(`softauth|WS|/${ns} hello`), 'JWT_Custom', ns);
  // A token that is only required to be present, a verification whose failure is ignored, a rate limiter.
  for (const ns of ['present', 'soft', 'lim', 'late']) assert.equal(auth(`docs|WS|/${ns} x`), 'None', ns);
  for (const ns of ['cb', 'pp']) assert.equal(auth(`docs|WS|/${ns} x`), 'JWT_Custom', ns);
  assert.equal(auth('docs|WS|/gate x'), 'Custom_Middleware', 'the key is compared two files away');
});

test('an Origin check does not identify the caller', () => {
  for (const p of ['a', 'b']) {
    assert.equal(auth(`origin|WS|/${p}`), 'None');
    assert.match(authn(`origin|WS|/${p}`).notes, /Origin header/);
  }
  assert.equal(auth('origin|WS|/c'), 'JWT_Custom');
});

test('two ws servers on one path stay two endpoints, and a client is matched on the port', () => {
  assert.deepEqual(keys('two'), ['WS|/', 'WS|/ (port 8082)']);
  assert.equal(auth('two|WS|/'), 'JWT_Custom');
  assert.equal(auth('two|WS|/ (port 8082)'), 'None');
  assert.deepEqual([fields('two|WS|/'), fields('two|WS|/ (port 8082)')], [['message.text'], ['message.cmd']]);
  assert.deepEqual(m.edges.filter((e) => e.from_service === 'two-web').map((e) => e.to_endpoint), ['two|WS|/ (port 8082)']);
  assert.deepEqual([ep('two|WS|/').visibility === 'Public_Internet', ep('two|WS|/ (port 8082)').visibility], [false, 'Public_Internet']);
  assert.equal(r01('two|WS|/ (port 8082)'), 'High');
  assert.deepEqual([auth('up|WS|/'), auth('up|WS|/ (port 9)')], ['JWT_Custom', 'Bearer_Header_Custom'], 'upgrade handler; connection handler');
});

test('NestJS guards cover the messages, not the connection', () => {
  assert.equal(auth('nest|WS|/feed'), 'None');
  assert.equal(auth('nest|WS|/feed ping'), 'JWT_Custom');
  assert.equal(authn('nest|WS|/feed ping').issuer_or_verifier, 'WsJwtGuard');
});

test('reading a nickname, a room or a language from the handshake proves nothing', () => {
  for (const k of ['nick|WS|/', 'nick|WS|/ msg', 'nick-py|WS|/chat', 'nick-py|WS|/chat say', 'mount|WS|/other', 'wsauth-py|WS|/b']) assert.equal(auth(k), 'None', k);
  for (const k of ['nick|WS|/tok msg', 'nick-py|WS|/key say', 'wsauth-py|WS|/a', 'wsauth-py|WS|/c']) assert.equal(auth(k), 'Bearer_Header_Custom', k);
});

test('express-ws and Fastify: only middleware that runs before the route', () => {
  assert.equal(auth('ew|WS|/public'), 'None');
  assert.equal(auth('ew|WS|/admin/tail'), 'Custom_Middleware', 'the path is the one the router is mounted at');
  assert.deepEqual(['/early', '/open/pub', '/live/feed', '/api/x'].map((p) => auth(`mount|WS|${p}`)), ['None', 'None', 'Custom_Middleware', 'Custom_Middleware']);
  assert.equal(auth('fast|WS|/feed'), 'None');
  assert.equal(authn('fast|WS|/private').issuer_or_verifier, 'verifyToken');
});

test('an e-mail template does not turn server routes into a browser app', () => {
  assert.deepEqual(keys('mails'), ['DELETE|/api/orders/{id}', 'GET|/api/orders', 'GET|/health']);
  assert.ok(!m.services.has('mails-web'));
});

test('Go: only a WebSocket upgrader upgrades', () => {
  assert.deepEqual(keys('gosvc'), ['ANY|/legacy/upgrade', 'GET|/plans/upgrade']);
  assert.deepEqual(keys('gows'), ['GET|/plans/upgrade', 'WS|/live', 'WS|/old']);
});

test('a sign-in path is lowered only when it is about the caller\'s own account', () => {
  assert.equal(r01('shop|PUT|/api/users/{id}/reset-password'), 'High');
  assert.equal(r01('shop|POST|/api/devices/register'), 'High');
  assert.equal(r01('shop|POST|/api/reset-password'), 'High', 'no one-time code in the request');
  for (const p of ['auth/register', 'register', 'login']) assert.equal(r01(`shop|POST|/api/${p}`), 'Low', p);
});

test('servers kept on a class field', () => {
  assert.deepEqual(keys('cls'), ['GET|/health', 'WS|/', 'WS|/ order:cancel', 'WS|/bound', 'WS|/bound order:hold', 'WS|/feed']);
  assert.deepEqual(steps('cls|WS|/feed'), ['DELETE FROM jobs WHERE id=$1']);
  assert.equal(auth('cls|WS|/ order:cancel'), 'None');
  assert.deepEqual(out('cls|WS|/ order:cancel'), ['WebSocket_Publish / order:cancelled -> external']);
  assert.deepEqual(steps('cls|WS|/bound order:hold'), ['UPDATE orders SET held = true WHERE id=$1']);
});

test('SignalR: a constant path is read, and one from configuration shows in the coverage', () => {
  assert.deepEqual(keys('Hubs'), ['GET|/rt/status', 'WS|/b', 'WS|/b B', 'WS|/ops', 'WS|/ops A']);
  assert.deepEqual(out('Hubs|WS|/ops A'), ['WebSocket_Publish /ops did -> external']);
  assert.equal(coverage('Hubs'), '5/6');
});

test('Next.js middleware: its matcher and its path conditions decide which routes it covers', () => {
  assert.equal(auth('nx2|POST|/api/pay'), 'Session_Cookie');
  assert.equal(r01('nx2|POST|/api/pay'), undefined);
  assert.equal(ep('nx2|POST|/api/pay').data.authn.citations[0].file_path, 'middleware.ts');
  assert.deepEqual(['orders', 'health', 'public/news'].map((p) => auth(`nx3|GET|/api/${p}`)), ['JWT_Custom', 'None', 'None']);
  assert.deepEqual([auth('n5|POST|/api/pay'), auth('n5|GET|/api/public/x')], ['Custom_Middleware', 'None'], 'Auth.js wrapper');
  assert.equal(auth('n6|POST|/api/pay'), 'Unknown', 'a re-export whose rules are not in the code');
  assert.equal(auth('nx4|POST|/api/pay'), 'None', 'sets a cookie, turns nobody away');
  assert.equal(auth('n8|POST|/api/pay'), 'None', 'only looks whether a cookie is there');
  assert.equal(auth('n9|POST|/api/pay'), 'None', 'checks /admin only');
});
