/**
 * Data along a flow: what kind of service each hop reaches (crypto, notification…), steps that run only when a header,
 * flag or config value says so, whether each sensitive field is cleartext or protected at every hop, and who writes and
 * who reads each table across services (data handed from a write path to a read path through a database).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildFlow, flowDossier } from '../src/flows.ts';
import { flowOutline } from '../src/nav.ts';
import { tableRows } from '../src/tables.ts';
import { org } from './org.ts';

const labels = (c?: any[]) => (c ?? []).map((x) => x.label);

test('Java: encryption that runs only when a header is set, a flag-gated call, and a table read by another service', async () => {
  const { m, ep } = await org('dataflow-java');
  const save = ep('profile-service|POST|/profiles');

  // Item 3: categories from service names, paths and URLs.
  assert.deepEqual(ep('key-service|POST|/v1/encrypt').categories, ['crypto']);
  const edges = m.edgesByEndpoint.get(save.key)!;
  const toKeys = edges.find((e) => e.to_endpoint === 'key-service|POST|/v1/encrypt')!;
  assert.deepEqual(toKeys.categories, ['crypto']);
  const notify = edges.find((e) => e.status === 'unmapped')!;
  assert.deepEqual(notify.categories, ['notification'], 'call to a service not in the map still categorized from its host');

  // Item 4: conditions, through a call into another class (KeyClient.encrypt) and from @RequestHeader.
  assert.deepEqual(labels(toKeys.condition), ['only if header X-Protect-PII']);
  assert.deepEqual(labels(notify.condition), ['only if flag notify-on-change']);
  const db = save.data.execution_steps.find((s: any) => s.step_type === 'DB_Query');
  assert.equal(db.condition, undefined, 'the write always runs');

  // Item 6: one table, written by profile-service and read by reporting-service.
  const t = m.tables.get('Cassandra|profile_changes')!;
  assert.deepEqual(t.writers.map((u) => u.endpoint), [save.key]);
  assert.deepEqual(t.readers.map((u) => u.endpoint), ['reporting-service|GET|/reports/changes']);
  assert.deepEqual(t.services, ['profile-service', 'reporting-service']);
  assert.equal(tableRows(m, { shared_only: true }).total, 1);

  const flow = buildFlow(m, save.key);
  const write = flow.hops.find((h) => h.kind === 'datastore')!;
  assert.deepEqual(write.handoff?.map((x) => `${x.direction} ${x.endpoint}`), ['read_by reporting-service|GET|/reports/changes']);
  assert.match(write.warnings[0], /protected only if header X-Protect-PII .*Otherwise it is stored in cleartext/);

  // Item 5: each sensitive field is cleartext on the way to the crypto service, conditional where it is stored.
  const email = flow.data_protection.find((x) => x.field === 'email')!;
  assert.equal(email.verdict, 'conditional');
  assert.deepEqual(email.steps.map((s) => `${s.carried} ${s.state}${s.to_crypto ? ' to-crypto' : ''}`), ['request cleartext', 'request cleartext to-crypto', 'stored conditional', 'request conditional']);

  // R22 on the endpoint that decides.
  const r22 = m.findings.filter((f) => f.rule === 'R22');
  assert.equal(r22.length, 1);
  assert.equal(r22[0].target_key, save.key);
  assert.equal(r22[0].severity, 'Medium');
  assert.match(r22[0].description, /email \(PII\), phone \(PII\) only if header X-Protect-PII; otherwise the data is stored in cleartext/);

  const md = flowDossier(m, flow);
  for (const h of ['## Data protection', '## Conditional steps', '## Data handed off through tables']) assert.ok(md.includes(h), h);
  const outline: any = flowOutline(m, save.key);
  assert.ok(outline.hops.some((r: any[]) => /\[crypto\]; only if header X-Protect-PII/.test(r.at(-1) ?? '')), JSON.stringify(outline.hops));
});

test('Python: a FastAPI Header parameter and an environment switch become step conditions', async () => {
  const { m, ep } = await org('dataflow-python');
  const steps = ep('contacts-api|POST|/contacts').data.execution_steps;
  assert.deepEqual(steps.map((s: any) => labels(s.condition)), [['only if header X-Protect'], ['only if config AUDIT_ENABLED']]);
  const cats = m.edgesByEndpoint.get('contacts-api|POST|/contacts')!.map((e) => e.categories);
  assert.deepEqual(cats, [['crypto'], ['audit']]);
});
