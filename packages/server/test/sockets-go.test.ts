/**
 * WebSocket endpoints of the Go libraries and gRPC services (fixtures/sockets-go): coder/websocket, gobwas/ws, fiber,
 * golang.org/x/net/websocket and gin, with middleware that turns strangers away next to middleware that only looks so.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { org } from './org.ts';

const { m, ep, out } = await org('sockets-go');
const auth = (svc: string, protocol = 'WebSocket') => Object.fromEntries([...m.endpoints.values()].filter((e) => e.service === svc && e.data.protocol === protocol).map((e) => [e.data.path, e.data.authn.mechanism]).sort());
const notes = (key: string) => ep(key).data.authn.notes;
const fields = (key: string) => ep(key).data.request_schema.map((f: any) => `${f.location}.${f.name}`);
const steps = (key: string) => ep(key).data.execution_steps.map((s: any) => s.summary);

test('coder/websocket: middleware around the handler, lookups, and answers that do not stop the request', () => {
  assert.deepEqual(auth('coder'), { '/ws/logged': 'None', '/ws/mine': 'Bearer_Header_Custom', '/ws/orders': 'JWT_Custom', '/ws/relay': 'None', '/ws/session': 'None' });
  assert.equal(ep('coder|WS|/ws/orders').data.authn.issuer_or_verifier, 'requireToken');
  assert.deepEqual(fields('coder|WS|/ws/orders'), ['message.action', 'message.order']);
  assert.deepEqual(steps('coder|WS|/ws/orders'), ['UPDATE orders SET state = $1 WHERE id = $2', 'Push /ws/orders to connected clients']);
  assert.deepEqual(steps('coder|WS|/ws/relay'), ['Connect wss://prices.internal/stream', 'Push /ws/relay to connected clients'], 'what goes upstream is no push to clients');
});

test('gobwas/ws: UpgradeHTTP and HTTPUpgrader, middleware around the whole server', () => {
  assert.deepEqual(auth('gobwas'), { '/live': 'Custom_Middleware', '/open': 'None' });
  assert.match(notes('gobwas|WS|/open'), /does not run for this path/);
  assert.deepEqual(fields('gobwas|WS|/live'), ['message.seq']);
  assert.deepEqual(out('gobwas|WS|/live'), ['REST /api/time -> unmapped', 'WebSocket_Publish /live -> external']);
});

test('fiber: websocket.New, and app.Use(path, ...) covers that path only', () => {
  assert.deepEqual(auth('fibersvc'), { '/private/echo': 'JWT_Custom', '/privateer': 'None', '/ws/{room}': 'None' });
  assert.deepEqual(fields('fibersvc|WS|/private/echo'), ['message.text']);
  assert.deepEqual(steps('fibersvc|WS|/ws/{room}'), ['Push /ws/{room} to connected clients']);
  assert.equal(ep('fibersvc|GET|/health').data.protocol, 'REST');
});

test('golang.org/x/net/websocket: Handler, Server with a Handshake, and a handler served by hand', () => {
  assert.deepEqual(auth('xnet'), { '/echo': 'None', '/inner': 'HTTP_Basic', '/key': 'Custom_Middleware', '/origin': 'None' });
  assert.match(notes('xnet|WS|/origin'), /Origin header/);
  for (const p of ['echo', 'inner', 'key', 'origin']) {
    assert.deepEqual(fields(`xnet|WS|/${p}`), ['message.item'], p);
    assert.deepEqual(steps(`xnet|WS|/${p}`), [`Push /${p} to connected clients`], p);
  }
});

test('gin: no abort, no signature check and a check after the handler protect nothing', () => {
  assert.deepEqual(auth('ginsvc'), { '/late': 'None', '/loaded': 'None', '/noabort': 'None', '/sent': 'Unknown', '/session': 'Session_Cookie', '/unverified': 'None' });
  assert.match(notes('ginsvc|WS|/late'), /runs after the handler/);
});

test('gRPC: one endpoint per method, and a unary interceptor does not cover streams', () => {
  assert.deepEqual(auth('quotes-grpc', 'gRPC'), { '/quotes.v1.Quotes/Get': 'Custom_Middleware', '/quotes.v1.Quotes/Watch': 'None' });
  assert.deepEqual(fields('quotes-grpc|POST|/quotes.v1.Quotes/Get'), ['body.symbol', 'body.depth']);
  assert.deepEqual(out('quotes-grpc|POST|/quotes.v1.Quotes/Get'), ['REST /api/prices -> unmapped']);
  assert.equal(m.services.get('quotes-grpc')!.data.framework, 'gRPC');
});
