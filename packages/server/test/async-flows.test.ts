/**
 * Flows that do not start with an HTTP request, and hops through queues: scheduled jobs as entry points, publishes
 * and consumers across Kafka, Spring Cloud Stream, SQS, SNS, JMS, RabbitMQ and Azure Service Bus, consumers that keep
 * walking into their own calls and data stores, and topic names that only resolve through a constant in another repo.
 * Each fixture directory under fixtures/async-* is a set of repos scanned one by one, then linked as one org.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { mkdtempSync, cpSync, rmSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { DEFAULT_TAXONOMY } from '@strataview/schema';
import { buildModel } from '../src/model.ts';
import { buildFlow } from '../src/flows.ts';

const here = path.dirname(fileURLToPath(import.meta.url));
const { scan } = await import('../../cli/src/scan.ts');

/** Scans every repo of a fixture on its own (as separate pushes would) and builds one model from all of them. */
async function org(fixture: string) {
  // Fixtures live under test/, which the scanners skip; scan a copy.
  const tmp = mkdtempSync(path.join(tmpdir(), 'sv-async-'));
  const rows: any[] = [];
  const bundles: any[] = [];
  try {
    for (const repo of readdirSync(path.join(here, 'fixtures', fixture))) {
      const root = path.join(tmp, repo);
      cpSync(path.join(here, 'fixtures', fixture, repo), root, { recursive: true });
      const { bundle } = await scan(root, repo);
      bundles.push(bundle);
      for (const s of bundle.services) rows.push({ kind: 'service', key: s.name, data: s, locked_fields: [] });
      for (const e of bundle.endpoints) rows.push({ kind: 'endpoint', key: e.key, data: e, locked_fields: [] });
      for (const c of bundle.outbound_calls) rows.push({ kind: 'outbound_call', key: c.key, data: c, locked_fields: [] });
      for (const d of bundle.datastores) rows.push({ kind: 'datastore', key: d.key, data: d, locked_fields: [] });
      for (const f of bundle.routing_facts) rows.push({ kind: 'routing_fact', key: f.key, data: f, locked_fields: [] });
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
  const m = buildModel('t', 1, DEFAULT_TAXONOMY, rows, new Map());
  const ep = (key: string) => {
    const e = m.endpoints.get(key);
    assert.ok(e, `endpoint ${key}; have ${[...m.endpoints.keys()].join(', ')}`);
    return e!;
  };
  /** Edges leaving an endpoint, as "protocol topic -> target endpoint (status)". */
  const out = (key: string) => (m.edgesByEndpoint.get(key) ?? []).map((e) => `${e.protocol} ${e.path || m.calls.get(e.call_key)?.url_template || ''} -> ${e.to_endpoint ?? e.status}`).sort();
  return { m, ep, out, bundles };
}

test('Java: a scheduled job is an entry point; its Kafka publish reaches a stream function through a shared constant', async () => {
  const { m, ep, out } = await org('async-java');
  const job = ep('messaging-service|N/A|ExtractJob.run');
  assert.equal(job.data.protocol, 'Scheduled');
  assert.equal(job.data.schedule, 'cron 0 */15 * * * *', 'cron placeholder resolved from application.yml');
  assert.equal(job.visibility, 'Internal_Mesh', 'a job is not exposed');
  assert.equal(ep('messaging-service|N/A|ExtractJob.ping').data.schedule, 'every 60000 ms');
  assert.deepEqual(out(job.key), [
    'Kafka_Produce dataextracts -> changeset-service|N/A|dataextracts',
    'REST /accounts -> ysl|GET|/accounts',
    'SQS_Publish audit-events -> ysl|N/A|{AUDIT_QUEUE}',
  ]);
  const kafka = m.edgesByEndpoint.get(job.key)!.find((e) => e.protocol === 'Kafka_Produce')!;
  assert.ok(kafka.resolution.includes('constant ACCOUNT_EXTRACTS = dataextracts'), kafka.resolution.join('; '));
  assert.deepEqual(out('messaging-service|N/A|ExtractJob.ping'), ['JMS_Publish notify.queue -> ysl|N/A|notify.queue', 'Redis_Publish cache.accounts -> ysl|N/A|cache.*']);
  // Redis pattern subscription through a MessageListenerAdapter: its delegate method is the handler.
  const sub = ep('ysl|N/A|cache.*');
  assert.equal(sub.data.protocol, 'Redis_Consumer');
  assert.equal(sub.data.handler.symbol, 'CacheEvictor.evict');
  assert.ok(sub.data.execution_steps.some((s: any) => s.step_type === 'DB_Query' && /Redis/.test(s.target_ref)), JSON.stringify(sub.data.execution_steps));

  // Spring Cloud Stream: the Function consumes its in-0 binding, writes Cassandra through a method reference, publishes out-0.
  const fn = ep('changeset-service|N/A|dataextracts');
  assert.equal(fn.data.protocol, 'Kafka_Consumer');
  const steps = fn.data.execution_steps.map((s: any) => `${s.step_type} ${s.target_ref ?? ''}`);
  assert.ok(steps.some((s: string) => /DB_Query .*Cassandra.*#change_set/.test(s)), steps.join('; '));
  assert.deepEqual(out(fn.key), ['Kafka_Produce changeset-audit -> unresolved']);
  const hb = ep('changeset-service|N/A|ChangeSetApplication.heartbeat');
  assert.equal(hb.data.protocol, 'Scheduled', 'a Supplier is polled');
  assert.deepEqual(out(hb.key), ['Kafka_Produce heartbeats -> unresolved']);

  // The whole flow from the job: YSL call, Kafka hop into the stream function, the Cassandra write, the SQS hop.
  const flow = buildFlow(m, job.key, 10, { upstream: true });
  const titles = flow.hops.map((h) => `${h.kind}:${h.service}`);
  assert.ok(titles.includes('origin:messaging-service'), `scheduler origin; ${titles.join(', ')}`);
  assert.ok(flow.hops.some((h) => h.kind === 'origin' && /Scheduler \(cron/.test(h.title)));
  for (const want of ['endpoint:ysl', 'endpoint:changeset-service', 'datastore:changeset-service']) assert.ok(titles.includes(want), `${want}; ${titles.join(', ')}`);
});

test('Node: workers without a web framework, schedules, kafkajs, SQS, SNS and Redis pub/sub with patterns', async () => {
  const { m, ep, out } = await org('async-node');
  assert.ok(m.services.has('orders-worker'), 'a worker package with no web framework is a service');
  const job = ep('orders-worker|N/A|syncOrders');
  assert.equal(job.data.protocol, 'Scheduled');
  assert.equal(job.data.schedule, 'cron */5 * * * *');
  assert.deepEqual(out(job.key), ['Kafka_Produce orders -> notifier|N/A|orders', 'SQS_Publish audit-events -> unresolved']);

  // The kafkajs consumer walks into eachMessage: a SQL write and a Redis publish reaching an exact and a pattern subscriber.
  const pay = ep('orders-worker|N/A|payments');
  assert.equal(pay.data.handler.symbol, 'handlePayment');
  assert.ok(pay.data.execution_steps.some((s: any) => s.step_type === 'DB_Query' && /#payments$/.test(s.target_ref)));
  assert.deepEqual(out(pay.key), ['Redis_Publish cache.orders -> notifier|N/A|cache.*', 'Redis_Publish cache.orders -> notifier|N/A|cache.orders']);
  const pat = m.edgesByEndpoint.get(pay.key)!.find((e) => e.to_endpoint === 'notifier|N/A|cache.*')!;
  assert.equal(pat.confidence, 'Medium');

  // node-redis v4: the listener passed to subscribe is the handler; it publishes to SNS (ARN cut to the topic name).
  assert.deepEqual(out('notifier|N/A|cache.orders'), ['SNS_Publish order-notifications -> unresolved']);
  assert.equal(ep('notifier|N/A|cache.*').data.topic_pattern, true);
  assert.deepEqual(out('notifier|POST|/notify'), ['SNS_Publish order-notifications -> unresolved']);

  // NestJS decorators.
  const cleanup = ep('notifier|N/A|JobsService.cleanup');
  assert.equal(cleanup.data.schedule, 'cron 0 0 * * *');
  assert.ok(cleanup.data.execution_steps.some((s: any) => s.operation === 'write' && /#notifications$/.test(s.target_ref)));
  assert.equal(ep('notifier|N/A|orders').data.protocol, 'Event_Consumer');
});

test('Python: Celery tasks and beat, kafka-python loops, Redis pattern subscriptions, APScheduler, boto3 SQS / SNS', async () => {
  const { m, ep, out } = await org('async-python');
  assert.ok(m.services.has('billing-worker'), 'a worker folder with no web framework is a service');

  // Celery beat publishes the task; the task is a consumer walked into its own calls.
  const beat = ep('billing-worker|N/A|beat:nightly-charge');
  assert.equal(beat.data.protocol, 'Scheduled');
  assert.equal(beat.data.schedule, 'crontab(hour=2, minute=0)');
  assert.deepEqual(out(beat.key), ['Celery_Publish tasks.charge -> billing-worker|N/A|tasks.charge']);
  const task = ep('billing-worker|N/A|tasks.charge');
  assert.equal(task.data.protocol, 'Celery_Consumer');
  assert.deepEqual(out(task.key), ['REST http://payments:8080/charge -> unresolved', 'Redis_Publish billing.charged -> billing-worker|N/A|billing.*']);
  assert.ok(m.edgesByEndpoint.get(task.key)!.some((e) => (e.resolution ?? []).includes('constant BILLING_CHARGED = billing.charged')), 'channel constant from the shared events-lib repo');

  // kafka-python: the function holding the loop is the handler; .delay() is a Celery publish.
  const orders = ep('billing-worker|N/A|orders');
  assert.equal(orders.data.handler.symbol, 'run');
  assert.deepEqual(out(orders.key), ['Celery_Publish tasks.charge -> billing-worker|N/A|tasks.charge', 'SQS_Publish audit-events -> unresolved']);

  // Redis psubscribe(**{pattern: handler}): the handler's SQL write is in the flow.
  const sub = ep('billing-worker|N/A|billing.*');
  assert.equal(sub.data.topic_pattern, true);
  assert.equal(sub.data.handler.symbol, 'on_billing');
  assert.ok(sub.data.execution_steps.some((s: any) => s.step_type === 'DB_Query' && /#ledger$/.test(s.target_ref)), JSON.stringify(sub.data.execution_steps));

  const rec = ep('billing-worker|N/A|reconcile');
  assert.equal(rec.data.schedule, "cron minute='*/10'");
  assert.deepEqual(out(rec.key), ['SNS_Publish reconciliations -> unresolved']);
});

test('Go: robfig/cron jobs, sarama consumer groups, go-redis pattern subscriptions, SQS / SNS', async () => {
  const { m, ep, out } = await org('async-go');
  assert.ok(m.services.has('ledger-worker') && m.services.has('alerts'), 'worker modules with no HTTP server are services');

  const job = ep('ledger-worker|N/A|settle');
  assert.equal(job.data.protocol, 'Scheduled');
  assert.equal(job.data.schedule, 'cron 0 3 * * *');
  assert.deepEqual(out(job.key), ['SQS_Publish audit-events -> unresolved']);

  // sarama: Consume(ctx, topics, handler) is walked through the handler type's ConsumeClaim.
  const pay = ep('ledger-worker|N/A|payments');
  assert.equal(pay.data.handler.symbol, 'ledgerHandler.ConsumeClaim');
  assert.ok(pay.data.execution_steps.some((s: any) => s.step_type === 'DB_Query' && /#ledger_entries$/.test(s.target_ref)), JSON.stringify(pay.data.execution_steps));
  assert.deepEqual(out(pay.key), ['Redis_Publish ledger.updated -> alerts|N/A|ledger.*']);
  assert.ok(m.edgesByEndpoint.get(pay.key)!.some((e) => (e.resolution ?? []).includes('constant LedgerUpdated = ledger.updated')), 'constant from the shared events module');

  const sub = ep('alerts|N/A|ledger.*');
  assert.equal(sub.data.topic_pattern, true);
  assert.equal(sub.data.handler.symbol, 'listen');
  assert.deepEqual(out(sub.key), ['SNS_Publish ledger-alerts -> unresolved']);
});

test('C#: worker projects, Confluent consumers, Service Bus processors and senders, MassTransit, Hangfire, Redis pub/sub', async () => {
  const { m, ep, out } = await org('async-csharp');
  assert.ok(m.services.has('Fulfilment') && m.services.has('Shipping'), 'Sdk.Worker projects are services');

  // Confluent Subscribe inside a BackgroundService: the loop is the handler; its Service Bus send reaches the processor.
  const orders = ep('Fulfilment|N/A|orders');
  assert.equal(orders.data.protocol, 'Kafka_Consumer');
  assert.equal(orders.data.handler.symbol, 'OrderConsumer.ExecuteAsync');
  assert.ok(orders.data.execution_steps.some((s: any) => s.step_type === 'DB_Query' && /#fulfilments$/.test(s.target_ref)));
  assert.deepEqual(out(orders.key), ['ServiceBus_Publish shipments -> Shipping|N/A|shipments']);
  assert.equal(m.endpoints.has('Fulfilment|N/A|OrderConsumer.ExecuteAsync'), false, 'a consumer loop is not also a scheduled job');

  // Service Bus processor -> ProcessMessageAsync handler -> MassTransit publish -> IConsumer<T>.
  const ship = ep('Shipping|N/A|shipments');
  assert.equal(ship.data.handler.symbol, 'ShipmentProcessor.OnShipment');
  assert.deepEqual(out(ship.key), ['RabbitMQ_Publish ShipmentBooked -> Shipping|N/A|ShipmentBooked']);
  assert.equal(ep('Shipping|N/A|ShipmentBooked').data.protocol, 'MassTransit_Consumer');

  // Hangfire recurring job -> Redis publish -> pattern subscriber in another project.
  const job = ep('Fulfilment|N/A|StockSync.Run');
  assert.equal(job.data.protocol, 'Scheduled');
  assert.equal(job.data.schedule, 'cron */30 * * * *');
  assert.deepEqual(out(job.key), ['Redis_Publish stock.changed -> Shipping|N/A|stock.*']);
  assert.ok(m.edgesByEndpoint.get(job.key)!.some((e) => (e.resolution ?? []).includes('constant StockChanged = stock.changed')), 'constant from the shared Contracts library');
  assert.equal(ep('Shipping|N/A|stock.*').data.topic_pattern, true);
});
