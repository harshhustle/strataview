/** .strataview.yml, service names (generic folders, prefix, clashes), the rename routine and scan --explain. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { withTree, express, modelOf } from './scan-tree.ts';

const { scan } = await import('../../cli/src/scan.ts');
const { loadManifest } = await import('../../cli/src/manifest.ts');
const { renameServices, manifestName } = await import('../../cli/src/naming.ts');
const svc = (b: any, name: string) => {
  const s = b.services.find((x: any) => x.name === name);
  assert.ok(s, `service ${name}; have ${b.services.map((x: any) => x.name).join(', ')}`);
  return s;
};

test('a declaration renames and overrides a detected service, everywhere', () =>
  withTree(
    {
      '.strataview.yml': 'services:\n  - name: orders\n    path: svc/a\n    tier: Backend\n    domain: Order\n    trust_boundary: Restricted_PCI_Vault\n    framework: express-legacy\n',
      ...express('svc/a', 'a-pkg', '/orders', "await axios.get('http://billing/pay');"),
    },
    async (root) => {
      const { bundle } = await scan(root, 'shop');
      const s = svc(bundle, 'orders');
      assert.deepEqual([s.tier, s.domain_cluster, s.trust_boundary, s.framework], ['Backend', 'Order', 'Restricted_PCI_Vault', 'express-legacy']);
      assert.ok(s.aliases.includes('a') && s.aliases.includes('orders'));
      assert.equal(bundle.services.length, 1);
      assert.deepEqual(bundle.endpoints.map((e: any) => [e.key, e.service]), [['orders|GET|/orders', 'orders']]);
      const [c] = bundle.outbound_calls;
      assert.deepEqual([c.service, c.source_endpoint, c.key], ['orders', 'orders|GET|/orders', 'svc/a/index.js:5@orders|GET|/orders']);
      assert.equal(bundle.endpoints[0].execution_steps[0].target_ref, c.key);
    },
  ));

test('a declared folder no pack understands is a service with unknown coverage', () =>
  withTree(
    { '.strataview.yml': 'services:\n  - { name: pricing, path: legacy/pricing, framework: Rails }\n', 'legacy/pricing/app.rb': "class PricesController < ApplicationController\nend\n" },
    async (root) => {
      const { bundle, report } = await scan(root, 'shop');
      const s = svc(bundle, 'pricing');
      assert.deepEqual([s.framework, s.language, s.detected_by, s.repo_path, s.coverage.status], ['Rails', 'Ruby', '.strataview.yml', 'legacy/pricing', 'unknown']);
      assert.equal(s.citations[0].file_path, '.strataview.yml');
      assert.equal(s.citations[0].line_start, 2);
      assert.ok(s.coverage.expected_endpoints > s.coverage.extracted_endpoints, 'does not look complete');
      assert.deepEqual(report.declared_only, ['pricing']);
      // R13 shows it with no rule change, because a Rails controller is a known marker.
      assert.ok(modelOf(bundle).findings.some((f) => f.rule === 'R13' && f.service === 'pricing'));
    },
  ));

test('ignored folders are dropped: services, and code of a surrounding service', () =>
  withTree(
    {
      '.strataview.yml': 'ignore: [old/admin, main/legacy]\n',
      ...express('old/admin', 'admin', '/admin'),
      ...express('main', 'shop-main', '/ok'),
      'main/legacy/routes.js': "const express = require('express');\nconst router = express.Router();\nrouter.get('/dead', (req, res) => res.json({}));\nmodule.exports = router;\n",
    },
    async (root) => {
      const { bundle } = await scan(root, 'shop');
      assert.deepEqual(bundle.services.map((s: any) => s.name), ['shop-main']);
      assert.deepEqual(bundle.endpoints.map((e: any) => e.path), ['/ok']);
      const c = bundle.services[0].coverage;
      assert.deepEqual([c.expected_endpoints, c.extracted_endpoints], [1, 1]);
    },
  ));

test('mistakes in the file stop the scan with every problem named', () =>
  withTree(
    { '.strataview.yml': 'servces: []\nservices:\n  - { name: a, path: nope }\n  - { name: b, path: ., teir: Backend }\n  - { path: . }\n  - { name: c, path: ../x }\n' },
    async (root) => {
      await assert.rejects(scan(root, 'shop'), (e: Error) => {
        for (const re of [/unknown key "servces"/, /services\[0\] \(a\): path "nope" does not exist/, /services\[1\] \(b\): unknown key "teir"/, /services\[2\]: name missing/, /"\.\.\/x" is outside the scan root/]) assert.match(e.message, re);
        return true;
      });
    },
  ));
test('invalid YAML is reported as such; no file is no manifest', async () => {
  await withTree({ '.strataview.yml': 'services: [\n' }, (root) => assert.throws(() => loadManifest(root), /not valid YAML/));
  await withTree({}, (root) => assert.deepEqual(loadManifest(root).services, []));
});

test('generic folder names give way to the package name; two folders called "api" stay apart', () =>
  withTree(
    {
      ...express('orders/api', '@acme/orders-api', '/x', "await axios.get('http://a.example.com/1');"),
      ...express('billing/api', '@acme/billing-api', '/x', "await axios.get('http://b.example.com/2');"),
    },
    async (root) => {
      const { bundle } = await scan(root, 'shop');
      assert.deepEqual(bundle.services.map((s: any) => s.name).sort(), ['billing-api', 'orders-api']);
      assert.deepEqual(bundle.endpoints.map((e: any) => e.key).sort(), ['billing-api|GET|/x', 'orders-api|GET|/x']);
      for (const c of bundle.outbound_calls) {
        const want = c.citations[0].file_path.split('/')[0] + '-api';
        assert.deepEqual([c.service, c.source_endpoint], [want, `${want}|GET|/x`]);
      }
      // "api" now names neither, so it is no alias of either.
      for (const s of bundle.services) assert.ok(!s.aliases.includes('api'));
    },
  ));

test('names from each kind of manifest', () =>
  withTree(
    {
      'j/pom.xml': '<project><parent><artifactId>parent</artifactId></parent><dependencies><dependency><artifactId>dep</artifactId></dependency></dependencies><artifactId>pay-svc</artifactId></project>',
      'g/go.mod': 'module github.com/acme/ledger/v2\n',
      'g2/go.mod': 'module github.com/acme/ledger/api\n',
      'p/pyproject.toml': '[build-system]\nname = "no"\n[project]\nversion = "1"\nname = "risk-engine"\n[tool.x]\nname = "no"\n',
      'c/Acme.Users.csproj': '<Project></Project>',
      'n/package.json': { name: 'app' },
      'n2/package.json': { name: '@acme/api' },
    },
    (root) => {
      const n = (d: string) => manifestName(path.join(root, d));
      assert.deepEqual(['j', 'g', 'g2', 'p', 'c', 'n', 'n2'].map(n), ['pay-svc', 'ledger', 'ledger-api', 'risk-engine', 'Acme.Users', null, 'acme-api']);
    },
  ));

test('a prefix goes on every service once; the option wins over the file; compose still finds the service', () =>
  withTree(
    {
      '.strataview.yml': 'service_prefix: file-\nservices:\n  - { name: shop-extra, path: extra }\n',
      'extra/readme.txt': 'x',
      ...express('orders', 'orders', '/x'),
      'docker-compose.yml': 'services:\n  orders:\n    image: x/orders\n    environment:\n      PAY_URL: http://pay\n',
    },
    async (root) => {
      assert.deepEqual((await scan(root, 'r')).bundle.services.map((s: any) => s.name).sort(), ['file-orders', 'file-shop-extra']);
      const { bundle } = await scan(root, 'r', undefined, undefined, { servicePrefix: 'shop-' });
      assert.deepEqual(bundle.services.map((s: any) => s.name).sort(), ['shop-extra', 'shop-orders']);
      const f = (kind: string) => bundle.routing_facts.find((x: any) => x.kind === kind);
      assert.equal(f('compose_service').value, 'shop-orders');
      assert.deepEqual([f('env_var').scope, f('env_var').key], ['shop-orders', 'env_var|shop-orders|PAY_URL|docker-compose.yml']);
    },
  ));

test('two services with one name are an error naming both folders', () =>
  withTree({ ...express('a/orders', 'x', '/1'), ...express('b/orders', 'y', '/2') }, async (root) => {
    await assert.rejects(scan(root, 'r'), /2 services are named "orders": a\/orders, b\/orders/);
    const { report } = await scan(root, 'r', undefined, undefined, { explain: true });
    assert.ok(report.lines.some((l) => /2 services are named "orders"/.test(l)));
  }));

test('the rename routine carries a name through every entity kind and the reach data', () => {
  const cite = (f: string, line = 3) => ({ file_path: f, line_start: line });
  const make = (dir: string, extra = '') => ({
    endpoints: [{ key: 'api|GET|/x', service: 'api', method: 'GET', path: '/x', citations: [cite(`${dir}/A.java`)], execution_steps: [
      { step_order: 1, step_type: 'DB_Query', target_type: 'datastore', target_ref: 'api|MySQL|default#api' },
      { step_order: 2, step_type: 'Outbound_Call', target_type: 'outbound_call', target_ref: `${dir}/A.java:9#b@api|GET|/x` },
      { step_order: 3, step_type: 'Crypto_Vault', target_type: 'secret', target_ref: 'api-key' },
    ] }],
    outbound_calls: [
      { key: `${dir}/A.java:9#b@api|GET|/x`, service: 'api', source_endpoint: 'api|GET|/x', protocol: 'REST', url_template: 'http://api/x', citations: [cite(`${dir}/A.java`, 9)] },
      { key: `${dir}/B.java:4@api#topic`, service: 'api', source_endpoint: null, protocol: 'Kafka_Produce', citations: [cite(`${dir}/B.java`, 4)] },
      { key: `api|${dir}/B.java:7`, service: 'api', source_endpoint: null, protocol: 'REST', citations: [cite(`${dir}/B.java`, 7)] },
      { key: `${dir}/@web/c.ts:7@api`, service: 'api', source_endpoint: null, protocol: 'REST', citations: [cite(`${dir}/@web/c.ts`, 7)] },
    ],
    datastores: [{ key: 'api|MySQL|default', service: 'api', engine: 'MySQL', access: [{ endpoint: 'api|GET|/x', container: 'api', operation: 'read' }], containers: [], citations: [] }],
    routing_facts: [
      { key: 'config|api|server.port', kind: 'config', scope: 'api', name: 'server.port', value: dir, citations: [] },
      { key: `config|api|only.${dir}`, kind: 'config', scope: 'api', name: `only.${dir}`, value: dir, citations: [] },
      { key: 'gateway_route|api|/x/**', kind: 'gateway_route', scope: 'api', name: '/x/**', value: 'http://api:80', citations: [cite(`${dir}/app.yml`)] },
    ],
    crypto_assets: [{ key: `api|algorithm|AES|${dir}/A.java`, service: 'api', asset_type: 'algorithm', bound_to: { kind: 'endpoint', key: 'api|GET|/x' }, citations: [cite(`${dir}/A.java`)] }],
    extra,
  });
  const join = (...parts: any[]) => Object.fromEntries(['endpoints', 'outbound_calls', 'datastores', 'routing_facts', 'crypto_assets'].map((k) => [k, parts.flatMap((p) => p[k])]));
  const reach = () => ({ methods: ['a', 'b'].map((d) => ({ file: `${d}/A.java`, start: 1, end: 5, endpoints: ['api|GET|/x'] })), beans: [{ file: 'b/Conf.java', start: 1, end: 2, type: 'api|Cipher' }], type_uses: { 'api|Cipher': ['api|GET|/x'] } });

  // One service: everything moves; a datastore container and a secret that happen to match do not.
  const s1: any = { name: 'api', repo_path: 'a', aliases: ['api'] };
  const one: any = { services: [s1], ...join(make('a')) };
  one.routing_facts.push({ key: 'compose_service|c.yml|web', kind: 'compose_service', scope: null, name: 'web', value: 'api', citations: [] });
  const r1 = reach();
  const libs = [{ name: 'api', dir: '/lib' }];
  renameServices(one, new Map([[s1, 'orders']]), r1, libs);
  assert.deepEqual([s1.name, s1.aliases, s1.renamed_from], ['orders', ['orders', 'api'], 'api']);
  assert.deepEqual(one.endpoints[0].execution_steps.map((s: any) => s.target_ref), ['orders|MySQL|default#api', 'a/A.java:9#b@orders|GET|/x', 'api-key']);
  assert.deepEqual(one.outbound_calls.map((c: any) => c.key), ['a/A.java:9#b@orders|GET|/x', 'a/B.java:4@orders#topic', 'orders|a/B.java:7', 'a/@web/c.ts:7@orders']);
  assert.equal(one.outbound_calls[0].source_endpoint, 'orders|GET|/x');
  assert.deepEqual([one.datastores[0].key, one.datastores[0].service, one.datastores[0].access[0].endpoint, one.datastores[0].access[0].container], ['orders|MySQL|default', 'orders', 'orders|GET|/x', 'api']);
  assert.deepEqual(one.routing_facts.map((f: any) => f.key), ['config|orders|server.port', 'config|orders|only.a', 'gateway_route|orders|/x/**', 'compose_service|c.yml|web']);
  assert.deepEqual(one.routing_facts.map((f: any) => f.scope), ['orders', 'orders', 'orders', null]);
  assert.equal(one.routing_facts[3].value, 'orders');
  assert.deepEqual([one.crypto_assets[0].key, one.crypto_assets[0].bound_to.key], ['orders|algorithm|AES|a/A.java', 'orders|GET|/x']);
  assert.deepEqual([r1.methods[0].endpoints, r1.beans[0].type, r1.type_uses, libs[0].name], [['orders|GET|/x'], 'orders|Cipher', { 'orders|Cipher': ['orders|GET|/x'] }, 'orders']);
  const left = JSON.stringify(one).match(/"api\|[^"]*"|@api[|#"]/g);
  assert.equal(left, null);

  // Two services under one name: each entity goes to the folder of its code, uncited ones by emission order.
  const [a, b]: any[] = [{ name: 'api', repo_path: 'a', aliases: ['api'] }, { name: 'api', repo_path: 'b', aliases: ['api'] }];
  const two: any = { services: [a, b], ...join(make('a'), make('b')) };
  const r2 = reach();
  renameServices(two, new Map([[a, 'orders'], [b, 'billing']]), r2);
  assert.deepEqual(two.endpoints.map((e: any) => e.key), ['orders|GET|/x', 'billing|GET|/x']);
  assert.deepEqual(two.datastores.map((e: any) => e.key), ['orders|MySQL|default', 'billing|MySQL|default']);
  assert.deepEqual(two.routing_facts.filter((f: any) => f.kind === 'config').map((f: any) => `${f.scope}=${f.value}`), ['orders=a', 'orders=a', 'billing=b', 'billing=b']);
  assert.deepEqual(two.crypto_assets.map((x: any) => x.bound_to.key), ['orders|GET|/x', 'billing|GET|/x']);
  assert.deepEqual(r2.methods.map((m) => m.endpoints[0]), ['orders|GET|/x', 'billing|GET|/x']);
  assert.deepEqual([r2.beans[0].type, r2.type_uses], ['billing|Cipher', {}]);

  // Swapping two names does not run them together.
  const [x, y]: any[] = [{ name: 'x', repo_path: 'x' }, { name: 'y', repo_path: 'y' }];
  const sw: any = { services: [x, y], endpoints: [{ key: 'x|GET|/', service: 'x', citations: [] }, { key: 'y|GET|/', service: 'y', citations: [] }] };
  renameServices(sw, new Map([[x, 'y'], [y, 'x']]));
  assert.deepEqual(sw.endpoints.map((e: any) => e.key), ['y|GET|/', 'x|GET|/']);
});

test('scan --explain lists every folder with its reason and writes nothing', () =>
  withTree(
    { ...express('orders', 'orders', '/x'), 'tools/package.json': { name: 'tools' }, 'parent/pom.xml': '<project><packaging>pom</packaging></project>', 'ui/package.json': { name: 'ui', dependencies: { hono: '4' } }, 'lib/go.mod': 'module x/lib\n' },
    (root) => {
      const cli = path.join(path.dirname(fileURLToPath(import.meta.url)), '../../cli/src/index.ts');
      const r = spawnSync(process.execPath, ['--import', 'tsx', cli, 'scan', '--explain', root], { encoding: 'utf8' });
      assert.equal(r.status, 0, r.stderr);
      assert.match(r.stdout, /service +orders +orders \(express\)/);
      assert.match(r.stdout, /passed +tools +package\.json has no server framework, browser framework or worker dependency/);
      assert.match(r.stdout, /passed +parent +pom\.xml packaging=pom \(parent\)/);
      assert.match(r.stdout, /passed +ui +package\.json depends on hono, which no pack handles/);
      assert.match(r.stdout, /passed +lib +go\.mod names no HTTP router/);
      assert.ok(!existsSync(path.join(root, '.strataview')));
    },
  ));

test('a declared path in another letter case is the same folder', { skip: process.platform === 'linux' }, () =>
  withTree(
    { '.strataview.yml': 'ignore: [OLD]\nservices:\n  - { name: ord, path: Services/Orders }\n', ...express('services/orders', 'orders', '/o'), ...express('old/x', 'x', '/x') },
    async (root) => {
      const { bundle } = await scan(root, 'r');
      assert.deepEqual(bundle.services.map((s: any) => [s.name, s.repo_path]), [['ord', 'services/orders']]);
      assert.deepEqual(bundle.endpoints.map((e: any) => e.key), ['ord|GET|/o']);
    },
  ));

test('a service declared inside an ignored folder is a mistake in the file', () =>
  withTree({ '.strataview.yml': 'ignore: [legacy]\nservices:\n  - { name: keep, path: legacy/b }\n', ...express('legacy/b', 'b', '/b') }, (root) =>
    assert.rejects(scan(root, 'r'), /services\[0\] \(keep\): path "legacy\/b" is inside the ignored folder "legacy"/)));

test('declaring the parent folder names the one service in it; otherwise the note names what is inside', async () => {
  const yml = { '.strataview.yml': 'services:\n  - { name: orders, path: services/orders }\n' };
  await withTree({ ...yml, ...express('services/orders/server', 'orders-server', '/o') }, async (root) => {
    const { bundle, report } = await scan(root, 'r');
    assert.deepEqual(bundle.services.map((s: any) => [s.name, s.repo_path]), [['orders', 'services/orders/server']]);
    assert.deepEqual(bundle.endpoints.map((e: any) => e.key), ['orders|GET|/o']);
    assert.deepEqual(report.declared_only, []);
  });
  await withTree({ ...yml, ...express('services/orders/one', 'one', '/1'), ...express('services/orders/two', 'two', '/2') }, async (root) => {
    const { bundle, report } = await scan(root, 'r');
    assert.deepEqual(bundle.services.map((s: any) => s.name).sort(), ['one', 'orders', 'two']);
    assert.ok(report.lines.some((l) => /"orders" \(services\/orders\).*one \(services\/orders\/one\), two \(services\/orders\/two\)/.test(l)), report.lines.join('\n'));
  });
  // Code of its own next to the nested service: the declaration means that code, not the helper below it.
  await withTree({ ...yml, 'services/orders/app.rb': 'class A < ApplicationController\nend\n', ...express('services/orders/tool', 'tool', '/1') }, async (root) =>
    assert.deepEqual((await scan(root, 'r')).bundle.services.map((s: any) => s.name).sort(), ['orders', 'tool']));
});

const nginx = (loc: string, to: string) => `server { location ${loc} { proxy_pass http://${to}:80; } }\n`;
test('nginx folders: a shared name is an error, an ignored one hides nothing, a folder called nginx is named after its parent', async () => {
  await withTree({ 'a/web/nginx.conf': nginx('/x', 'one'), 'b/web/nginx.conf': nginx('/y', 'two') }, (root) =>
    assert.rejects(scan(root, 'r'), /2 services are named "web": a\/web, b\/web/));
  await withTree({ ...express('a/shop', 'shop', '/1'), 'b/shop/nginx.conf': nginx('/y', 'two') }, (root) =>
    assert.rejects(scan(root, 'r'), /2 services are named "shop": a\/shop, b\/shop/));
  await withTree({ '.strataview.yml': 'services:\n  - { name: edge, path: b/shop }\n', ...express('a/shop', 'shop', '/1'), 'b/shop/nginx.conf': nginx('/y', 'two') }, async (root) =>
    assert.deepEqual((await scan(root, 'r')).bundle.routing_facts.map((f: any) => f.key), ['gateway_route|edge|/y/**']));
  await withTree({ '.strataview.yml': 'ignore: [legacy]\n', 'legacy/web/nginx.conf': nginx('/x', 'one'), 'web/nginx.conf': nginx('/y', 'two') }, async (root) => {
    const { bundle } = await scan(root, 'r');
    assert.deepEqual(bundle.services.map((s: any) => [s.name, s.repo_path]), [['web', 'web']]);
    assert.deepEqual(bundle.routing_facts.map((f: any) => f.key), ['gateway_route|web|/y/**']);
  });
  await withTree({ 'a/nginx/nginx.conf': nginx('/x', 'one'), 'b/nginx/nginx.conf': nginx('/y', 'two') }, async (root) => {
    const { bundle } = await scan(root, 'r');
    assert.deepEqual(bundle.routing_facts.map((f: any) => f.key).sort(), ['gateway_route|a-nginx|/x/**', 'gateway_route|b-nginx|/y/**']);
  });
});

test('a generic old name is an alias only where the scan itself calls it', async () => {
  const bundleOf = (tree: any, name: string) => withTree(tree, async (root) => (await scan(root, name)).bundle);
  const real = await bundleOf(express('api', 'api', '/v'), 'r0');
  const renamed = await bundleOf(express('api', 'billing', '/b'), 'r1');
  const caller = await bundleOf(express('shop', 'x', '/', "await axios.get('http://api/v');"), 'r2');
  assert.deepEqual(modelOf(real, renamed, caller).edges.map((e) => e.to_endpoint), ['api|GET|/v']);
  // Inside one scan the old name is the only link there is.
  const both = await bundleOf({ ...express('api', 'billing', '/b'), ...express('shop', 'x', '/', "await axios.get('http://api/b');") }, 'r3');
  assert.deepEqual(modelOf(both).edges.map((e) => e.to_endpoint), ['billing|GET|/b']);
  const viaEnv = await bundleOf({ ...express('api', 'billing', '/b'), ...express('shop', 'x', '/', 'await axios.get(`http://${process.env.API_HOST}/b`);'), 'shop/.env': 'API_HOST=api:3000\n' }, 'r4');
  assert.deepEqual(modelOf(viaEnv).edges.map((e) => e.to_endpoint), ['billing|GET|/b']);
});

const boot = (dir: string, artifact: string, props: string) => ({
  [`${dir}/pom.xml`]: `<project><artifactId>${artifact}</artifactId><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>`,
  [`${dir}/src/main/resources/application.properties`]: props,
  [`${dir}/src/main/java/a/App.java`]: 'package a;\nimport org.springframework.boot.autoconfigure.SpringBootApplication;\n@SpringBootApplication\npublic class App { public static void main(String[] a) {} }\n',
});
test('Spring config of two services in folders of one name goes to the right one', () =>
  withTree({ ...boot('orders/api', 'orders-api', 'only.orders=1\nserver.port=1\n'), ...boot('users/api', 'users-api', 'peer.url=http://b\n') }, async (root) => {
    const { bundle } = await scan(root, 'r');
    assert.deepEqual(bundle.services.map((s: any) => s.name).sort(), ['orders-api', 'users-api']);
    assert.deepEqual(bundle.routing_facts.filter((f: any) => f.kind === 'config').map((f: any) => f.key).sort(), ['config|orders-api|only.orders', 'config|orders-api|server.port', 'config|users-api|peer.url']);
  }));

test('scan --explain also lists source folders without a build file, and ignored ones', () =>
  withTree(
    { '.strataview.yml': 'ignore: [old]\n', 'package.json': { name: 'root', workspaces: ['a/*'] }, ...express('a/orders', 'orders', '/x'), 'lib/pom.xml': '<project></project>', 'lib/src/A.java': 'class A {}', 'py/app.py': 'x = 1\n', 'py/sub/b.py': 'x = 1\n', 'rb/x/a.rb': 'x', 'old/a.py': 'x = 1\n' },
    async (root) => {
      const { folders } = await scan(root, 'r', undefined, undefined, { explain: true });
      const why = Object.fromEntries(folders.map((f) => [f.path, f.reason]));
      assert.deepEqual(Object.keys(why).sort(), ['.', 'a/orders', 'lib', 'old', 'py', 'rb/x']);
      assert.match(why.py, /^2 Python files without a build file/);
      assert.match(why['rb/x'], /no pack reads Ruby/);
      assert.equal(why.old, 'ignored in .strataview.yml');
    },
  ));
