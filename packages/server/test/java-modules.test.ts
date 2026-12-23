/**
 * Which Java modules are services when nothing says @SpringBootApplication: wars, web.xml projects, jars with web
 * resources, and folders declared in .strataview.yml; and how a war reaches the code of the library modules it
 * packages (fixtures/java-modules).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { mkdtempSync, cpSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { org } from './org.ts';
import { withTree } from './scan-tree.ts';
import { scan } from '../../cli/src/scan.ts';
import { Ctx } from '../../cli/src/common.ts';
import { scanJava } from '../../cli/src/java.ts';

const { bundles } = await org('java-modules');
const [shop, tools] = ['shop-platform', 'tools'].map((r) => bundles.find((b) => b.source.repo === r)!);
const keys = (b: any) => b.endpoints.map((e: any) => e.key).sort();
const fields = (e: any) => e.request_schema.map((f: any) => `${f.location}.${f.name}`).sort();

test('multi-module Maven build: only the war is a service, named after its artifactId', () => {
  assert.deepEqual(shop.services.map((s: any) => [s.name, s.repo_path, s.framework, s.detected_by]), [['shop-web', 'web', 'Jersey', 'pom.xml packaging=war']]);
  assert.equal(shop.services[0].citations[0].file_path, 'web/pom.xml');
});

test('resources in a library jar are served by the war; packages outside the scanned ones are not', () => {
  assert.deepEqual(keys(shop), ['shop-web|GET|/rest/v1/catalog/open', 'shop-web|GET|/rest/v1/orders/{id}', 'shop-web|POST|/rest/v1/orders']);
  const c = shop.services[0].coverage;
  assert.deepEqual([c.expected_endpoints, c.extracted_endpoints], [3, 3]);
  assert.match(c.notes, /not served\): DebugResource/);
});

test('handlers are walked into the DAO of another module: JPA entity and JDBC table', () => {
  const steps = (k: string) => shop.endpoints.find((e: any) => e.key === k).execution_steps.filter((s: any) => s.step_type === 'DB_Query').map((s: any) => `${s.operation} ${s.target_ref}`);
  assert.deepEqual(steps('shop-web|GET|/rest/v1/orders/{id}'), ['read shop-web|SQL|default#orders']);
  assert.deepEqual(steps('shop-web|POST|/rest/v1/orders'), ['write shop-web|SQL|default#orders']);
  assert.deepEqual(steps('shop-web|GET|/rest/v1/catalog/open'), ['read shop-web|SQL|default#open_orders']);
});

test('DTO of another module: body fields and Bean Validation, response through Response.ok(x).build()', () => {
  const post = shop.endpoints.find((e: any) => e.key === 'shop-web|POST|/rest/v1/orders');
  assert.deepEqual(fields(post), ['body.customer_email', 'body.id', 'body.quantity']);
  assert.equal(post.input_validation.library, 'Bean_Validation');
  assert.deepEqual(post.input_validation.validated_surfaces, ['body']);
  assert.equal(shop.endpoints.find((e: any) => e.key === 'shop-web|GET|/rest/v1/orders/{id}').response_type, 'Order');
});

test('other ways to be a service: a jar with resources nobody depends on, web.xml without a build file, the Gradle war plugin', () => {
  assert.deepEqual(tools.services.map((s: any) => [s.name, s.detected_by]).sort(), [
    ['admin-api', 'JAX-RS resource class PingResource'],
    ['gradle-console', 'build.gradle war plugin'],
    ['reports', 'WebContent/WEB-INF/web.xml'],
  ]);
  assert.deepEqual(keys(tools), ['admin-api|GET|/ping', 'gradle-console|POST|/console', 'reports|GET|/report']);
});

test('a servlet method inherited from a base class in another module runs the subclass override', () => {
  const e = tools.endpoints.find((x: any) => x.key === 'gradle-console|POST|/console');
  assert.equal(e.handler.symbol, 'BaseServlet.doPost');
  assert.equal(e.handler.file, 'console-core/src/main/java/com/acme/console/BaseServlet.java');
  assert.deepEqual(fields(e), ['body.cmd']);
});

test('declared folders are services under their declared name', async () => {
  const tmp = mkdtempSync(path.join(tmpdir(), 'sv-java-'));
  try {
    const src = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures', 'java-modules', 'shop-platform');
    cpSync(src, tmp, { recursive: true });
    const run = async (declared: any[]) => {
      const ctx = Object.assign(new Ctx(tmp, 'shop', null), { declared });
      return (await scanJava(ctx))!;
    };
    const batch = await run([{ name: 'purge-job', dir: path.join(tmp, 'shop-batch'), tier: 'Workers' }]);
    assert.deepEqual(batch.services.map((s) => [s.name, s.detected_by, s.tier]).sort(), [['purge-job', 'declared in .strataview.yml', 'Workers'], ['shop-web', 'pom.xml packaging=war', undefined]]);
    const renamed = await run([{ name: 'storefront', dir: path.join(tmp, 'web') }]);
    assert.deepEqual(renamed.services.map((s) => s.name), ['storefront']);
    assert.ok(renamed.endpoints.some((e) => e.key === 'storefront|GET|/rest/v1/catalog/open'));
    assert.deepEqual((await run([{ name: 'ui', dir: path.join(tmp, 'web'), language: 'typescript' }])).services.map((s) => s.name), ['shop-web']);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('an IDE project whose web root has an unusual name is one service, also next to others', async () => {
  const project = (dir: string, prefix: string) => ({
    [`${dir}/src/c/R.java`]: 'package c;\nimport javax.ws.rs.*;\n@Path("/r")\npublic class R {\n@GET\npublic String r() { return ""; }\n}',
    [`${dir}/src/c/A.java`]: 'package c;\nimport javax.servlet.annotation.*;\nimport javax.servlet.http.*;\n@WebServlet("/x")\npublic class A extends HttpServlet {\nprotected void doGet(HttpServletRequest q, HttpServletResponse p) { }\n}',
    [`${dir}/public_html/WEB-INF/web.xml`]: `<web-app><servlet><servlet-name>j</servlet-name><servlet-class>org.glassfish.jersey.servlet.ServletContainer</servlet-class></servlet><servlet-mapping><servlet-name>j</servlet-name><url-pattern>/${prefix}/*</url-pattern></servlet-mapping></web-app>`,
  });
  const { bundle } = await withTree({ ...project('store', 'rest'), ...project('billing', 'ws') }, (root) => scan(root, 'mono'));
  assert.deepEqual(bundle.services.map((s: any) => [s.name, s.repo_path]).sort(), [['billing', 'billing'], ['store', 'store']]);
  assert.deepEqual(keys(bundle), ['billing|GET|/ws/r', 'billing|GET|/x', 'store|GET|/rest/r', 'store|GET|/x']);
});
