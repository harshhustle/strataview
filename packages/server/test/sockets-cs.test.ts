/**
 * Raw ASP.NET Core WebSockets, SignalR hubs and gRPC services (fixtures/sockets-cs), with checks that turn strangers
 * away next to code that only looks like a check.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { org } from './org.ts';

const { m, ep, out } = await org('sockets-cs');
const auth = (svc: string, protocol = 'WebSocket') => Object.fromEntries([...m.endpoints.values()].filter((e) => e.service === svc && e.data.protocol === protocol).map((e) => [e.data.path, e.data.authn.mechanism]).sort());
const fields = (key: string) => ep(key).data.request_schema.map((f: any) => `${f.location}.${f.name}`);
const steps = (key: string) => ep(key).data.execution_steps.map((s: any) => s.summary);

test('raw WebSockets in mapped handlers and controller actions', () => {
  assert.deepEqual(auth('rawsvc'), {
    '/admin/ws': 'Custom_Middleware', '/feed/private': 'JWT_Custom', '/feed/public': 'None', '/ws/fallthrough': 'None', '/ws/inverted': 'None',
    '/ws/open': 'None', '/ws/secure': 'JWT_Custom', '/ws/swallowed': 'None', '/ws/user': 'JWT_Custom',
  });
  assert.equal(ep('rawsvc|WS|/feed/private').data.authz.model, 'RBAC');
  assert.deepEqual(fields('rawsvc|WS|/ws/open'), ['message.Action', 'message.OrderId']);
  assert.deepEqual(steps('rawsvc|WS|/ws/open'), ['Push /ws/open to connected clients']);
  assert.deepEqual(steps('rawsvc|WS|/feed/private'), ['Connect wss://prices.internal/stream'], 'what goes upstream is no push to clients');
  assert.equal(ep('rawsvc|GET|/feed/list').data.protocol, 'REST');
  assert.equal(ep('rawsvc|GET|/health').data.protocol, 'REST');
});

test('raw WebSockets in middleware: an endpoint policy does not reach them, middleware before them does', () => {
  assert.deepEqual(auth('branchsvc'), { '/branch': 'None', '/classic': 'None', '/inline': 'None', '/keyed': 'API_Key' });
  assert.equal(ep('branchsvc|WS|/keyed').data.authn.issuer_or_verifier, 'ApiKeyMiddleware');
  assert.deepEqual(auth('fallsvc'), { '/': 'None' });
  assert.equal(ep('fallsvc|WS|/').data.any_path, true);
});

test('SignalR: RequireAuthorization, [Authorize] on hub and method, and connect handlers', () => {
  assert.deepEqual(auth('hubsvc'), {
    '/hubs/abort': 'JWT_Custom', '/hubs/abort Ping': 'JWT_Custom', '/hubs/header': 'None', '/hubs/header Ping': 'None',
    '/hubs/mapped': 'JWT_Custom', '/hubs/mapped Ping': 'JWT_Custom', '/hubs/marked': 'JWT_Custom', '/hubs/marked Subscribe': 'JWT_Custom',
    '/hubs/open': 'None', '/hubs/open Delete': 'JWT_Custom', '/hubs/open Say': 'None',
  });
});

test('SignalR pushes: a kept group, this.Clients, typed hubs and IHubContext of a namespaced hub', () => {
  assert.deepEqual(steps('hubsvc|WS|/hubs/open Say'), ['Push /hubs/open said to connected clients']);
  assert.deepEqual(steps('hubsvc|WS|/hubs/open Delete'), ['Push /hubs/open deleted to connected clients']);
  assert.deepEqual(steps('hubsvc|WS|/hubs/marked Subscribe'), ['Push /hubs/marked PriceChanged to connected clients']);
  assert.deepEqual(steps('hubsvc|POST|/notify'), ['Push /hubs/marked PriceChanged to connected clients']);
});

test('gRPC: one endpoint per method; interceptors by call kind, [AllowAnonymous] on a method', () => {
  assert.deepEqual(auth('grpcsvc', 'gRPC'), {
    '/quotes.v1.Admin/Reset': 'JWT_Custom', '/quotes.v1.Admin/Status': 'Custom_Middleware',
    '/quotes.v1.Quotes/Get': 'Custom_Middleware', '/quotes.v1.Quotes/Watch': 'None',
  });
  assert.deepEqual(fields('grpcsvc|POST|/quotes.v1.Quotes/Get'), ['body.symbol']);
  assert.deepEqual(out('grpcsvc|POST|/quotes.v1.Quotes/Get'), ['REST /api/prices -> unmapped']);
});
