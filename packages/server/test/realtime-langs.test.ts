/**
 * WebSocket endpoints in Python, Go and C# (fixtures/realtime-langs), and services declared in .strataview.yml
 * (fixtures/realtime-declared).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { org } from './org.ts';

const { m, ep, out, bundles } = await org('realtime-langs');
const sockets = (svc: string) => [...m.endpoints.values()].filter((e) => e.service === svc && e.data.protocol === 'WebSocket').map((e) => `${e.key} ${e.data.authn.mechanism}`).sort();
const fields = (key: string) => ep(key).data.request_schema.map((f: any) => `${f.location}.${f.name}`);

test('FastAPI: @app.websocket with Depends, message fields, calls and pushes', () => {
  assert.deepEqual(sockets('rooms-py'), ['rooms-py|WS|/ws/open None', 'rooms-py|WS|/ws/present None', 'rooms-py|WS|/ws/rooms/{room} JWT_Custom']);
  assert.deepEqual(fields('rooms-py|WS|/ws/rooms/{room}'), ['path.room', 'message.text', 'message.reply_to']);
  assert.deepEqual(fields('rooms-py|WS|/ws/open'), ['message.name']);
  assert.deepEqual(out('rooms-py|WS|/ws/rooms/{room}'), ['REST /api/check -> unmapped', 'WebSocket_Publish /ws/rooms/{room} -> external']);
});

test('Flask-SocketIO: namespaces, events, a Namespace class; auth comes from the connect handler', () => {
  assert.deepEqual(sockets('events-py'), ['events-py|WS|/admin None', 'events-py|WS|/admin kick None', 'events-py|WS|/chat Session_Cookie', 'events-py|WS|/chat send message Session_Cookie']);
  assert.deepEqual(fields('events-py|WS|/chat send message'), ['message.text', 'message.room']);
  assert.deepEqual(out('events-py|WS|/chat send message'), ['WebSocket_Publish /chat message -> external']);
  assert.deepEqual(out('events-py|WS|/admin kick'), ['WebSocket_Publish /admin kicked -> external']);
  assert.deepEqual(out('events-py|POST|/api/announce'), ['WebSocket_Publish /chat announcement -> external']);
});

test('websockets.serve: one handler for every path', () => {
  assert.deepEqual(sockets('feed-py'), ['feed-py|WS|/ None']);
  assert.equal(ep('feed-py|WS|/').data.any_path, true);
  assert.deepEqual(fields('feed-py|WS|/'), ['message.symbol']);
});

test('Go: a route whose handler upgrades the connection', () => {
  assert.deepEqual(sockets('quotes-go'), ['quotes-go|WS|/ws/accounts/{id} Custom_Middleware', 'quotes-go|WS|/ws/present None', 'quotes-go|WS|/ws/quotes None']);
  assert.equal(ep('quotes-go|GET|/symbols').data.protocol, 'REST');
  assert.deepEqual(fields('quotes-go|WS|/ws/quotes'), ['message.symbol', 'message.depth']);
  assert.deepEqual(out('quotes-go|WS|/ws/quotes'), ['REST /api/prices -> unmapped', 'WebSocket_Publish /ws/quotes -> external']);
});

test('SignalR: hubs, their public methods, [Authorize], and pushes from inside and outside the hub', () => {
  assert.deepEqual(sockets('HubService'), [
    'HubService|WS|/hubs/chat None', 'HubService|WS|/hubs/chat SendMessage None', 'HubService|WS|/hubs/chat remove JWT_Custom',
    'HubService|WS|/hubs/status JWT_Custom', 'HubService|WS|/hubs/status Report JWT_Custom',
  ]);
  assert.deepEqual(fields('HubService|WS|/hubs/chat SendMessage'), ['message.Room', 'message.Text']);
  assert.deepEqual(out('HubService|WS|/hubs/chat SendMessage'), ['REST /api/messages -> unmapped', 'WebSocket_Publish /hubs/chat ReceiveMessage -> external']);
  assert.deepEqual(out('HubService|WS|/hubs/status Report'), ['WebSocket_Publish /hubs/status Changed -> external']);
  assert.deepEqual(out('HubService|POST|/api/broadcast'), ['WebSocket_Publish /hubs/chat Announcement -> external']);
  assert.deepEqual(out('HubService|POST|/notify'), ['WebSocket_Publish /hubs/chat Notice -> external']);
  assert.equal(ep('HubService|POST|/notify').data.handler.file, 'Program.cs', 'a lambda handler is cited where it is written');
});

test('detected_by says why each folder is a service', () => {
  assert.deepEqual(Object.fromEntries(bundles.map((b) => [b.services[0].name, b.services[0].detected_by])), {
    'events-py': 'requirements.txt depends on flask', 'feed-py': 'requirements.txt depends on websockets', HubService: 'HubService.csproj uses Microsoft.NET.Sdk.Web',
    'quotes-go': 'go.mod requires gin', 'rooms-py': 'requirements.txt depends on fastapi',
  });
});

test('a declared folder is a service root with the declared name', async () => {
  const d = await org('realtime-declared');
  assert.deepEqual(d.bundles[0].services.map((s: any) => [s.name, s.repo_path, s.framework]).sort(), [
    ['gate', 'tools/gate', 'ws'], ['multi', '.', 'flask'], ['push-server', 'cmd/push', 'net/http'], ['relay-worker', 'jobs/relay', 'python'],
  ]);
  assert.deepEqual([...d.m.endpoints.keys()].sort(), ['gate|WS|/gate', 'multi|GET|/api/status', 'push-server|WS|/push', 'relay-worker|WS|/']);
});
