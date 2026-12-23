/**
 * WebSocket endpoints in Node services (fixtures/realtime-node): socket.io namespaces and events, ws servers and
 * express-ws routes are entry points with their real paths, walked into their handlers like routes.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildFlow, flowDossier } from '../src/flows.ts';
import { flowThreats } from '../src/threats.ts';
import { org } from './org.ts';

const { m, ep, out, bundles } = await org('realtime-node');
const keys = (svc: string) => [...m.endpoints.values()].filter((e) => e.service === svc).map((e) => `${e.data.protocol} ${e.key}`).sort();
const auth = (key: string) => ep(key).data.authn.mechanism;
const fields = (key: string) => ep(key).data.request_schema.map((f: any) => `${f.location}.${f.name}`);

test('endpoints: one per connection path and event; a timer is a job only outside a connection', () => {
  assert.deepEqual(keys('chat'), [
    'REST chat|GET|/health', 'REST chat|POST|/broadcast', 'Scheduled chat|N/A|timer server.js:52',
    'WebSocket chat|WS|/', 'WebSocket chat|WS|/ ping:visitor',
    'WebSocket chat|WS|/chat', 'WebSocket chat|WS|/chat chat:send', 'WebSocket chat|WS|/chat room:join',
  ]);
  assert.deepEqual(keys('live'), ['Scheduled live|N/A|timer index.js:32', 'WebSocket live|WS|/', 'WebSocket live|WS|/console/{id}', 'WebSocket live|WS|/ticker']);
  assert.deepEqual(keys('redis-chat'), ['Redis_Consumer redis-chat|N/A|room-events', 'WebSocket redis-chat|WS|/fanout']);
  // The clock and heartbeat run once per connected client: part of the connection, not jobs of their own.
  assert.deepEqual(out('chat|WS|/chat'), ['WebSocket_Publish /chat clock -> external']);
  assert.deepEqual(out('chat|WS|/'), ['WebSocket_Publish / heartbeat -> external']);
});

test('auth: io.use, verifyClient and route middleware; messages inherit it from their connection', () => {
  assert.equal(auth('chat|WS|/chat'), 'JWT_Custom');
  assert.equal(auth('chat|WS|/chat chat:send'), 'JWT_Custom');
  assert.equal(auth('chat|WS|/'), 'None');
  assert.equal(auth('live|WS|/ticker'), 'JWT_Custom');
  assert.equal(auth('live|WS|/console/{id}'), 'Custom_Middleware');
  assert.equal(auth('chat|GET|/health'), 'None', 'a socket guard does not protect HTTP routes');
});

test('handlers are walked: fields, validation, calls, stores and pushes', () => {
  assert.deepEqual(fields('chat|WS|/chat chat:send'), ['message.room', 'message.text']);
  assert.equal(ep('chat|WS|/chat chat:send').data.input_validation.library, 'None');
  assert.equal(ep('chat|WS|/chat room:join').data.input_validation.library, 'joi');
  assert.deepEqual(out('chat|WS|/chat chat:send'), ['WebSocket_Publish /chat chat:message -> external']);
  assert.match(ep('chat|WS|/chat chat:send').data.execution_steps[0].summary, /INSERT INTO messages/);
  assert.deepEqual(out('chat|WS|/chat room:join'), ['REST /api/rooms/{room}/members -> unmapped', 'WebSocket_Publish /chat room:joined -> external']);
  assert.deepEqual(out('chat|POST|/broadcast'), ['WebSocket_Publish / notice -> external']);
  for (const b of bundles) for (const e of b.endpoints) assert.ok(e.citations[0].file_path && e.citations[0].line_start, `${e.key} is cited`);
});

test('Redis pub/sub joins the publisher to the subscriber', () => {
  assert.deepEqual(out('redis-chat|WS|/fanout'), ['Redis_Publish room-events -> redis-chat|N/A|room-events']);
  assert.deepEqual(out('redis-chat|N/A|room-events'), ['WebSocket_Publish /fanout -> external']);
});

test('findings, flow and threats read a message as a message', () => {
  const f = m.findings.find((x) => x.rule === 'R04' && x.target_key === 'chat|WS|/chat chat:send')!;
  assert.equal(f.title, 'Socket message without input validation');
  assert.match(f.explanation.fix.summary, /every message/);
  assert.deepEqual([f.explanation.fix.lang, /safeParse/.test(f.explanation.fix.snippet ?? '')], ['js', true], 'JavaScript, not Java');
  assert.ok(!m.findings.some((x) => x.rule === 'R01'), 'nothing here is reachable from the internet');
  const flow = buildFlow(m, 'chat|WS|/chat chat:send');
  assert.equal(flow.hops.find((h) => h.push)?.title.includes('chat:message'), true);
  assert.equal(flow.summary.unresolved, 0, 'a push to connected clients is not a missing target');
  assert.match(flowDossier(m, flow), /chat:send/);
  assert.ok(flowThreats(m, 'chat|WS|/chat chat:send')!.threats.length);
});

test('detected_by names the dependency', () => {
  assert.deepEqual(bundles.map((b) => b.services[0].detected_by), Array(3).fill('package.json depends on express'));
});
