/**
 * WebSocket endpoints of the Python frameworks (fixtures/sockets-py): Django Channels, aiohttp, Starlette, Tornado, Sanic,
 * Flask-Sock and FastAPI dependencies. What looks like a login check and is not has a route of its own in each.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { org } from './org.ts';

const { m, ep, out, bundles } = await org('sockets-py');
const auth = (svc: string) => Object.fromEntries([...m.endpoints.values()].filter((e) => e.service === svc && e.data.protocol === 'WebSocket').map((e) => [e.data.path, e.data.authn.mechanism]).sort());
const notes = (key: string) => ep(key).data.authn.notes;
const fields = (key: string) => ep(key).data.request_schema.map((f: any) => `${f.location}.${f.name}`);
const steps = (key: string) => ep(key).data.execution_steps.map((s: any) => s.summary);
const service = (name: string) => bundles.flatMap((b) => b.services).find((s: any) => s.name === name);

test('Django Channels: nested routers, and middleware counts only when somebody refuses strangers', () => {
  assert.deepEqual(auth('chat'), {
    '/ws/audit': 'JWT_Custom', '/ws/chat/{room}': 'Session_Cookie', '/ws/feed': 'None', '/ws/half': 'Session_Cookie',
    '/ws/lobby/{name}': 'None', '/ws/staff': 'JWT_Custom', '/ws/truthy': 'None',
  });
  assert.equal(ep('chat|WS|/ws/audit').data.authn.issuer_or_verifier, 'RejectStrangers');
  assert.match(notes('chat|WS|/ws/lobby/{name}'), /AuthMiddlewareStack: it only loads the session/);
  assert.equal(ep('chat|WS|/ws/chat/{room}').data.method, 'WS');
  assert.equal(ep('chat|WS|/ws/chat/{room}').data.handler.symbol, 'ChatConsumer.connect');
});

test('Django Channels: messages, database_sync_to_async, group_send and self.send', () => {
  assert.deepEqual(fields('chat|WS|/ws/chat/{room}'), ['message.text', 'path.room']);
  assert.deepEqual(steps('chat|WS|/ws/chat/{room}'), ['Message.objects.create', 'POST http://moderation/api/check', 'Push /ws/chat/{room} chat.message to connected clients', 'Push /ws/chat/{room} to connected clients']);
  assert.deepEqual(fields('chat|WS|/ws/lobby/{name}'), ['message.room', 'path.name']);
  assert.deepEqual(steps('chat|WS|/ws/lobby/{name}'), ['Message.objects.filter', 'Push /ws/lobby/{name} to connected clients']);
  assert.deepEqual(out('chat|ANY|/announce'), ['WebSocket_Publish /ws/chat/{room} chat.message -> external']);
});

test('aiohttp: route tables, sub-functions that add routes, and the application middlewares with their exemptions', () => {
  assert.deepEqual(auth('live-aio'), { '/feed/{symbol}': 'JWT_Custom', '/loose': 'Unknown', '/open': 'None', '/tail': 'Bearer_Header_Custom' });
  assert.match(notes('live-aio|WS|/loose'), /only when all of this holds/);
  assert.match(notes('live-aio|WS|/open'), /does not run for this path/);
  assert.deepEqual(fields('live-aio|WS|/feed/{symbol}'), ['message.side', 'path.symbol']);
  assert.deepEqual(steps('live-aio|WS|/feed/{symbol}'), ['Connect wss://prices.internal/stream', 'Push /feed/{symbol} to connected clients'], 'what goes upstream is no push to clients');
  assert.ok(!m.endpoints.has('live-aio|WS|/health'));
  assert.equal(service('live-aio').framework, 'aiohttp');
});

test('Starlette: WebSocketRoute under Mount, WebSocketEndpoint, @requires', () => {
  assert.deepEqual(auth('star'), { '/chat/echo': 'Bearer_Header_Custom', '/chat/open': 'None', '/late': 'None', '/v1/private': 'Custom_Middleware' });
  assert.deepEqual(fields('star|WS|/chat/echo'), ['message.text']);
  assert.deepEqual(steps('star|WS|/chat/open'), ['Push /chat/open to connected clients']);
});

test('Tornado: get_current_user has to rest on something signed', () => {
  assert.deepEqual(auth('torn'), { '/ws/named': 'None', '/ws/room/{room}': 'Session_Cookie', '/ws/wide': 'None' });
  assert.deepEqual(fields('torn|WS|/ws/room/{room}'), ['message.text', 'path.room']);
  assert.deepEqual(out('torn|WS|/ws/named'), ['WebSocket_Publish /ws/named -> external']);
});

test('Sanic: blueprint prefix and request middleware', () => {
  assert.deepEqual(auth('sanicsvc'), { '/added': 'None', '/feed': 'None', '/private/orders/{account}': 'Custom_Middleware' });
  assert.deepEqual(out('sanicsvc|WS|/feed'), ['WebSocket_Publish /feed -> external']);
});

test('Flask-Sock: decorators below the route, blueprint hooks, and checks that prove nothing', () => {
  assert.deepEqual(auth('socksvc'), {
    '/echo': 'None', '/kept': 'None', '/maybe': 'Unknown', '/mine': 'Session_Cookie', '/staff/tail': 'Session_Cookie', '/unwrapped': 'None', '/visited': 'None',
  });
  assert.deepEqual(fields('socksvc|WS|/echo'), ['message.text']);
  assert.deepEqual(out('socksvc|WS|/echo'), ['WebSocket_Publish /echo -> external']);
  assert.equal(ep('socksvc|WS|/staff/tail').data.authn.issuer_or_verifier, 'staff_only');
});

test('FastAPI: a dependency counts when it raises, or when the handler refuses on its result', () => {
  assert.deepEqual(auth('deps'), {
    '/bearer': 'None', '/blocked': 'None', '/chain': 'JWT_Custom', '/db': 'None', '/peek': 'None', '/r/inherited': 'JWT_Custom', '/soft': 'None', '/soft-checked': 'JWT_Custom',
  });
});
