/** What a scan says it could not read, and which service each routing fact belongs to. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { withTree, express, modelOf } from './scan-tree.ts';

const { scan } = await import('../../cli/src/scan.ts');

test('unsupported frameworks, languages and files outside services are counted', () =>
  withTree(
    {
      ...express('orders', 'orders', '/x'),
      'orders/fn.js': "exports.handler = async (event) => ({ statusCode: 200 });\n",
      'legacy/src/A.java': 'package a;\nimport io.vertx.core.AbstractVerticle;\npublic class A extends AbstractVerticle {}\n',
      'legacy/src/B.java': 'package a;\nimport io.vertx.core.AbstractVerticle;\npublic class B extends AbstractVerticle {}\n',
      'legacy/src/C.java': 'package a;\npublic class C {}\n',
      'mobile/Main.kt': 'import io.ktor.server.engine.*\nfun main() {}\n',
      'orders/vendor/x.js': 'x',
    },
    async (root) => {
      const { bundle, report, stats } = await scan(root, 'r');
      assert.ok(report.lines.includes('2 files use Vert.x; no pack handles them (legacy 2)'), report.lines.join('\n'));
      assert.ok(report.lines.includes('1 file uses Ktor; no pack handles it (mobile 1)'));
      assert.ok(report.lines.includes('1 Kotlin file; no pack reads Kotlin'));
      assert.deepEqual(report.outside, { files: 4, by_language: { Java: 3, Kotlin: 1 }, by_folder: { legacy: { Java: 3 }, mobile: { Kotlin: 1 } } });
      const vertx = report.unsupported.find((r) => r.id === 'vertx')!;
      assert.deepEqual([vertx.example.file_path, vertx.example.line_start], ['legacy/src/A.java', 2]);
      assert.equal(stats.unsupported_files, 4);
      assert.deepEqual(bundle.source.scan_report, report);
      // The Lambda in the Express service: 1 of at least 2 endpoints.
      const cov = bundle.services[0].coverage;
      assert.deepEqual([cov.expected_endpoints, cov.extracted_endpoints, cov.estimated, cov.status], [2, 1, true, 'unknown']);
      assert.match(cov.notes, /AWS Lambda handlers/);
    },
  ));

test('a service with route-like code and no endpoints is not a clean 0 of 0', () =>
  withTree(
    { 'jobs/package.json': { name: 'jobs', dependencies: { express: '4' } }, 'jobs/wire.js': "module.exports = (deps) => {\n  deps.app.get('/hidden', deps.h);\n};\n" },
    async (root) => {
      const { bundle, report } = await scan(root, 'r');
      if (bundle.endpoints.length) return; // the Node pack learned this shape: nothing to report
      assert.deepEqual([report.silent_services[0].service, report.silent_services[0].example.line_start], ['jobs', 2]);
      assert.deepEqual([bundle.services[0].coverage.status, bundle.services[0].coverage.expected_endpoints], ['unknown', 1]);
      assert.ok(modelOf(bundle).findings.some((f) => f.rule === 'R13'));
    },
  ));

test('a supported service alone has nothing to report and keeps its coverage', () =>
  withTree(express('orders', 'orders', '/x'), async (root) => {
    const { bundle, report } = await scan(root, 'r');
    assert.deepEqual(report.lines, []);
    assert.deepEqual(bundle.services[0].coverage, { expected_endpoints: 1, extracted_endpoints: 1, estimated: false });
  }));

test('.env values go to the service that holds the file; another reader still resolves them', () =>
  withTree(
    {
      ...express('orders', 'orders', '/o', 'await axios.get(`${process.env.BILLING_URL}/b`);'),
      'orders/.env': 'BILLING_URL=http://billing\nONLY_MINE=1\nMODE=a\n',
      ...express('billing', 'billing', '/b'),
      'billing/.env': 'MODE=b\n',
      // Reads the value of the .env in orders/, as it could while .env facts were global.
      ...express('reports', 'reports', '/r', 'await axios.get(`${process.env.BILLING_URL}/b`);'),
      '.env': 'ROOT_ONLY=1\n',
    },
    async (root) => {
      const { bundle, stats } = await scan(root, 'r');
      const f = (name: string) => bundle.routing_facts.filter((x: any) => x.name === name);
      assert.deepEqual(f('ONLY_MINE').map((x: any) => [x.scope, x.key]), [['orders', 'env_var|orders|ONLY_MINE|orders/.env']]);
      assert.deepEqual(f('MODE').map((x: any) => `${x.scope}=${x.value}`).sort(), ['billing=b', 'orders=a']);
      assert.deepEqual(f('BILLING_URL').map((x: any) => [x.scope, x.shared_from ?? null]), [['orders', null], [null, 'orders']]);
      assert.deepEqual(f('ROOT_ONLY').map((x: any) => [x.scope, x.unattached]), [[null, true]]);
      assert.equal(stats.facts_unattached, 1);
      const edges = modelOf(bundle).edges;
      assert.deepEqual(edges.map((e) => `${e.from_service} -> ${e.to_endpoint}`).sort(), ['orders -> billing|GET|/b', 'reports -> billing|GET|/b']);
    },
  ));

test('compose values still win over .env', () =>
  withTree(
    {
      ...express('orders', 'orders', '/o', 'await axios.get(`${process.env.PAY_URL}/b`);'),
      'orders/.env': 'PAY_URL=http://localhost:1\n',
      ...express('billing', 'billing', '/b'),
      'docker-compose.yml': 'services:\n  orders:\n    environment:\n      PAY_URL: http://billing\n',
    },
    async (root) => {
      const { bundle } = await scan(root, 'r');
      assert.equal(modelOf(bundle).edges[0].to_endpoint, 'billing|GET|/b');
    },
  ));

test('constants of a library stay for the linker, across repos; .env values of nobody are dropped', () =>
  withTree(
    { 'shared/topics.py': 'class Topics:\n    ORDERS_TOPIC = "orders.v1"\n', '.env': 'A=1\nB=2\n' },
    async (root) => {
      const { bundle, report, stats } = await scan(root, 'lib');
      assert.deepEqual(bundle.services, []);
      assert.deepEqual(bundle.routing_facts.map((f: any) => [f.key, f.scope, f.unattached]), [['constant|Topics.ORDERS_TOPIC', null, true]]);
      assert.deepEqual([stats.facts_dropped, stats.facts_unattached], [2, 1]);
      assert.ok(report.lines.some((l) => /^2 environment or config values left out/.test(l)));
      const svc = (name: string) => ({ name, aliases: [name] });
      const m = modelOf(bundle, {
        services: [svc('p'), svc('c')],
        endpoints: [{ key: 'c|N/A|orders.v1', service: 'c', protocol: 'Kafka_Consumer', method: 'N/A', path: 'orders.v1' }],
        outbound_calls: [{ key: 'x', service: 'p', protocol: 'Kafka_Produce', topic: '{Topics.ORDERS_TOPIC}' }],
      });
      assert.equal(m.edges[0].to_endpoint, 'c|N/A|orders.v1');
    },
  ));

test('a value that differs between .env files of one service is still shared with other readers', () =>
  withTree(
    {
      ...express('a/orders', 'orders', '/o', 'await axios.get(`${process.env.BILL}/b`);'),
      ...express('a/billing', 'billing', '/b'),
      'a/billing/.env': 'BILL=http://billing\n',
      'a/billing/.env.production': 'BILL=http://billing.prod\n',
    },
    async (root) => {
      const { bundle } = await scan(root, 'r');
      assert.deepEqual(modelOf(bundle).edges.map((e) => e.to_endpoint), ['billing|GET|/b']);
    },
  ));

test('a yargs command and an HTML template are neither a Lambda nor a gap; real Lambdas still count, a Vue app is not unsupported', async () => {
  await withTree(
    { ...express('orders', 'orders', '/x'), 'orders/cmd.js': "export const command = 'x';\nexport const handler = async (argv) => {};\n", 'orders/view.js': "module.exports = '<template id=x></template>';\n" },
    async (root) => {
      const { bundle, report } = await scan(root, 'r');
      assert.deepEqual(report.lines, []);
      assert.deepEqual(bundle.services[0].coverage, { expected_endpoints: 1, extracted_endpoints: 1, estimated: false });
    },
  );
  const lambda = async (tree: any) => withTree(tree, async (root) => (await scan(root, 'r')).report.unsupported.map((u) => [u.id, u.files]));
  assert.deepEqual(await lambda({ 'f/a.ts': "import type { Handler } from 'aws-lambda';\nexport const handler: Handler = async (e) => {};\n" }), [['lambda', 1]]);
  assert.deepEqual(await lambda({ 'f/a.ts': 'export const handler = async (event: any, context: any) => {};\n' }), [['lambda', 1]]);
  assert.deepEqual(await lambda({ 'f/serverless.yml': 'service: x\n', 'f/src/a.js': 'exports.handler = run;\n', 'g/b.js': 'exports.handler = run;\n' }), [['lambda', 1]]);
  assert.deepEqual(await lambda({ 'f/A.vue': '<template><p/></template>\n', 'f/b.js': "import { ref } from 'vue';\n" }), []);
});
