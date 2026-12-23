/**
 * JAX-RS / Jersey: paths, registration, parameters, sub-resources, filters, roles and the client API, for Jersey 2+
 * (jakarta, ResourceConfig) and Jersey 1 (javax, web.xml, servlet filter) wars (fixtures/java-jaxrs).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { org } from './org.ts';
import { withTree } from './scan-tree.ts';
import { scan } from '../../cli/src/scan.ts';

const { bundles } = await org('java-jaxrs');
const all = (k: string) => bundles.flatMap((b) => b[k]);
const ep = (key: string) => {
  const e = all('endpoints').find((x: any) => x.key === key);
  assert.ok(e, `endpoint ${key}; have ${all('endpoints').map((x: any) => x.key).join(', ')}`);
  return e;
};
const fields = (e: any) => e.request_schema.map((f: any) => `${f.location}.${f.name}`);
const svc = (n: string) => all('services').find((s: any) => s.name === n);

test('every verb, sub-resource and inherited method, under the @ApplicationPath and servlet-mapping prefixes', () => {
  assert.deepEqual(all('endpoints').map((e: any) => e.key).sort(), [
    'accounts|DELETE|/api/accounts/{id}/cards/{cardId}',
    'accounts|GET|/api/accounts',
    'accounts|GET|/api/accounts/rates',
    'accounts|GET|/api/accounts/{id}',
    'accounts|GET|/api/users/{userId}',
    'accounts|PATCH|/api/accounts/{id}',
    'accounts|POST|/api/accounts',
    'accounts|POST|/api/accounts/{id}/cards',
    'accounts|POST|/api/partner/events',
    'accounts|POST|/api/users',
    'accounts|PUT|/api/accounts/{id}',
    'legacy-jersey|GET|/services/stock/status',
    'legacy-jersey|GET|/services/stock/{sku}',
    'legacy-jersey|POST|/services/stock',
  ]);
});

test('coverage: complete for accounts; a locator returning Object is an honest gap', () => {
  const c = svc('accounts').coverage, l = svc('legacy-jersey').coverage;
  assert.deepEqual([c.expected_endpoints, c.extracted_endpoints], [11, 11]);
  assert.deepEqual([l.expected_endpoints, l.extracted_endpoints], [4, 3]);
  assert.match(l.notes, /StockResource\.lookup/);
});

test('request fields: path, bean, header, cookie and form parameters, and the entity', () => {
  assert.deepEqual(fields(ep('accounts|GET|/api/accounts')), ['query.page', 'query.size', 'header.X-Trace']);
  assert.equal(ep('accounts|GET|/api/accounts').request_schema[1].constraints, '@Max(200)');
  assert.deepEqual(fields(ep('accounts|GET|/api/accounts/{id}')), ['path.id', 'header.Authorization', 'cookie.lang']);
  assert.deepEqual(fields(ep('accounts|POST|/api/accounts/{id}/cards')), ['path.id', 'body.kind'], "the locator's own parameter is included");
  const post = ep('accounts|POST|/api/accounts');
  assert.deepEqual(fields(post), ['body.owner', 'body.iban', 'body.address']);
  assert.deepEqual(post.request_schema[2].children.map((f: any) => f.name), ['city']);
  assert.equal(post.input_validation.library, 'Bean_Validation');
  assert.equal(ep('accounts|PUT|/api/accounts/{id}').input_validation.library, 'None');
});

test('annotations on an API interface, and a generic base class method with its type filled in', () => {
  const find = ep('accounts|GET|/api/users/{userId}');
  assert.equal(find.handler.symbol, 'UserResource.find');
  assert.deepEqual(find.citations.map((c: any) => c.file_path.split('/').pop()), ['UserResource.java', 'CrudApi.java']);
  const add = ep('accounts|POST|/api/users');
  assert.equal(add.handler.symbol, 'CrudResource.add');
  assert.deepEqual(fields(add), ['body.login']);
  assert.ok(add.execution_steps.some((s: any) => s.step_type === 'Outbound_Call'), 'store() runs the subclass override');
});

test('global filter: JWT check cited, skipped for @PermitAll; an unregistered filter protects nothing', () => {
  const e = ep('accounts|GET|/api/users/{userId}');
  assert.equal(e.authn.mechanism, 'JWT_Custom');
  assert.equal(e.authn.issuer_or_verifier, 'JwtFilter');
  assert.match(e.authn.notes, /reads the Authorization header, verifies a JWT, rejects with 401/);
  assert.match(e.authn.citations[0].file_path, /security\/JwtFilter\.java$/);
  assert.equal(e.authz.model, 'Authenticated_Only');
  assert.equal(ep('accounts|GET|/api/accounts/rates').authn.mechanism, 'None');
  assert.match(ep('accounts|GET|/api/accounts/rates').authn.notes, /JwtFilter skips @PermitAll/);
  assert.deepEqual(svc('accounts').security_summary.authn_filters, ['JwtFilter', 'SignatureFilter']);
});

test('name-bound filter applies only where its annotation is', () => {
  const e = ep('accounts|POST|/api/partner/events');
  assert.equal(e.authn.mechanism, 'API_Key');
  assert.equal(e.authn.issuer_or_verifier, 'SignatureFilter');
  assert.ok(!all('endpoints').some((x: any) => x.key !== e.key && /SignatureFilter/.test(x.authn.issuer_or_verifier ?? '')));
});

test('roles: class annotation, method override, @DenyAll, isUserInRole in the handler', () => {
  assert.deepEqual(ep('accounts|GET|/api/accounts').authz.rules, ['@RolesAllowed("teller")']);
  assert.equal(ep('accounts|GET|/api/accounts').authz.enforcement_point, '@RolesAllowed on AccountResource');
  assert.deepEqual(ep('accounts|POST|/api/accounts').authz.rules, ['@RolesAllowed({"admin", "manager"})']);
  assert.equal(ep('accounts|PATCH|/api/accounts/{id}').authz.model, 'Deny_All');
  assert.deepEqual(ep('accounts|DELETE|/api/accounts/{id}/cards/{cardId}').authz.rules, ['isUserInRole(fraud-desk)']);
  assert.equal(ep('accounts|GET|/api/accounts').authz.notes, undefined, 'RolesAllowedDynamicFeature is registered');
  assert.match(ep('legacy-jersey|POST|/services/stock').authz.notes, /RolesAllowedDynamicFeature/);
});

test('servlet filter mapped to the Jersey servlet by name, with a path it lets through', () => {
  const e = ep('legacy-jersey|GET|/services/stock/{sku}');
  assert.equal(e.authn.mechanism, 'Session_Cookie');
  assert.ok(e.authn.citations.some((c: any) => c.file_path.endsWith('LoginFilter.java')));
  assert.ok(e.authn.citations.some((c: any) => c.file_path.endsWith('web.xml')));
  assert.equal(ep('legacy-jersey|GET|/services/stock/status').authn.mechanism, 'None');
});

test('client calls: target kept in a field, forwarded token, entity types, buildGet().invoke(), Jersey 1 resource()', () => {
  const call = (k: string) => {
    const c = all('outbound_calls').filter((x: any) => x.source_endpoint === k);
    assert.equal(c.length, 1, k);
    return c[0];
  };
  const get = call('accounts|GET|/api/accounts/{id}');
  assert.deepEqual([get.method, get.url_template, get.auth.identity_propagation], ['GET', 'http://ledger:8080/ledger/accounts/{id}', 'forwarded_user_token']);
  assert.deepEqual(get.response_fields.map((f: any) => f.name), ['owner', 'iban', 'address']);
  const post = call('accounts|POST|/api/accounts');
  assert.deepEqual([post.method, post.url_template, post.request_fields.length], ['POST', 'http://ledger:8080/ledger/accounts', 3]);
  assert.deepEqual([call('accounts|GET|/api/users/{userId}').method, call('accounts|GET|/api/users/{userId}').url_template], ['GET', 'http://directory/users/{id}']);
  assert.equal(call('legacy-jersey|GET|/services/stock/{sku}').url_template, 'http://warehouse/stock/{sku}');
});

// ---- small projects, one behaviour each

const POM = '<project><artifactId>app</artifactId><packaging>war</packaging></project>';
const IMPORTS = 'import java.util.*;\nimport javax.ws.rs.*;\nimport javax.ws.rs.container.*;\nimport javax.ws.rs.core.*;\nimport javax.ws.rs.ext.*;\nimport javax.annotation.security.*;\n';
const APP = `package c;\n${IMPORTS}@ApplicationPath("/api")\npublic class App extends Application { }`;
const resource = (path: string, name: string, body = '@GET\npublic String g() { return ""; }', head = '') => `package c;\n${head}${IMPORTS}@Path(${path})\npublic class ${name} {\n${body}\n}`;
const filter = (at: string, body: string, head = '') => `package c;\n${head}${IMPORTS}${at}\npublic class AuthFilter implements ContainerRequestFilter {\npublic void filter(ContainerRequestContext ctx) {\n${body}\n}\n}`;
const CHECK = 'if (ctx.getHeaderString("Authorization") == null) ctx.abortWith(Response.status(401).build());';
const jersey = (body: string, imports = '') => `package c;\n${imports}import org.glassfish.jersey.server.ResourceConfig;\n@ApplicationPath("/api")\npublic class App extends ResourceConfig {\npublic App() { ${body} }\n}`;
async function scanTree(files: Record<string, string>) {
  const tree = Object.fromEntries(Object.entries({ 'pom.xml': POM, ...files }).map(([k, v]) => [/[./]/.test(k) ? k : `src/main/java/c/${k}.java`, v]));
  const { bundle } = await withTree(tree, (root) => scan(root, 'app'));
  const by = new Map<string, any>(bundle.endpoints.map((e: any) => [`${e.method} ${e.path}`, e]));
  return { keys: [...by.keys()].sort(), auth: (k: string) => `${by.get(k)?.authn.mechanism} / ${by.get(k)?.authz.model}`, by, coverage: bundle.services[0].coverage };
}
const OPEN = 'None / None', ON = 'Custom_Filter / Authenticated_Only';

test('a request filter that exempts paths or HTTP methods is judged per endpoint', async () => {
  const two = { App: APP, Admin: resource('"/admin"', 'Admin'), Public: resource('"/public"', 'Public', '@GET\npublic String g() { return ""; }\n@POST\npublic void p(String s) { }') };
  const path = await scanTree({ ...two, AuthFilter: filter('@Provider', `if (!ctx.getUriInfo().getPath().startsWith("admin")) return;\n${CHECK}`) });
  assert.deepEqual([path.auth('GET /api/admin'), path.auth('GET /api/public')], [ON, OPEN], JSON.stringify([...path.by.values()].map((e) => e.authn.notes)));
  const verb = await scanTree({ ...two, AuthFilter: filter('@Provider', `if ("GET".equals(ctx.getMethod())) return;\n${CHECK}`) });
  assert.deepEqual([verb.auth('GET /api/public'), verb.auth('POST /api/public')], [OPEN, ON]);
  assert.match(verb.by.get('GET /api/public').authn.notes, /AuthFilter lets GET through/);
});

test('name binding declared outside the source: bound where a resource carries it, a doubt when none does', async () => {
  const items = resource('"/items"', 'Items', '@GET\npublic String g() { return ""; }\n@POST\n@Protected\npublic void p(String s) { }', 'import com.corp.sec.Protected;\n');
  const r = await scanTree({ App: APP, Items: items, AuthFilter: filter('@Provider\n@Protected', CHECK, 'import com.corp.sec.Protected;\n') });
  assert.deepEqual([r.auth('GET /api/items'), r.auth('POST /api/items')], [OPEN, ON]);
  const unused = await scanTree({ App: APP, Items: resource('"/items"', 'Items'), AuthFilter: filter('@Provider\n@Protected', CHECK, 'import com.corp.sec.Protected;\n') });
  assert.match(unused.by.get('GET /api/items').authn.notes, /@Protected is not in this source/);
});

test('registration by qualified name keeps two classes of the same name apart', async () => {
  const users = (v: string) => `package c.${v};\n${IMPORTS}@Path("/${v}/users")\npublic class UserResource {\n@GET\npublic String g() { return ""; }\n}`;
  const files = { 'src/main/java/c/v1/UserResource.java': users('v1'), 'src/main/java/c/v2/UserResource.java': users('v2') };
  const both = await scanTree({ ...files, App: jersey('register(c.v1.UserResource.class); register(c.v2.UserResource.class);') });
  assert.deepEqual(both.keys, ['GET /api/v1/users', 'GET /api/v2/users']);
  assert.doesNotMatch(both.coverage.notes ?? '', /not served/);
  const imported = await scanTree({ ...files, App: jersey('register(UserResource.class);', 'import c.v2.UserResource;\n') });
  assert.deepEqual(imported.keys, ['GET /api/v2/users']);
});

test('inherited overloads with their own paths are both served', async () => {
  const r = await scanTree({
    App: APP, A: resource('"/a"', 'A', '').replace('class A', 'class A extends B'),
    B: `package c;\n${IMPORTS}public abstract class B {\n@GET @Path("n/{n}") public String find(@PathParam("n") String n) { return ""; }\n@GET @Path("i/{i}") public String find(@PathParam("i") int i) { return ""; }\n}`,
  });
  assert.deepEqual(r.keys, ['GET /api/a/i/{i}', 'GET /api/a/n/{n}']);
});

test('registration through a method of another class: followed, or every @Path class is extracted', async () => {
  const files = (all: string) => ({
    A: resource('"/a"', 'A'), B: resource('"/b"', 'B'), More: `package c;\nimport java.util.*;\npublic class More { public Set<Class<?>> all() { ${all} } }`,
    App: APP.replace('{ }', '{\npublic Set<Class<?>> getClasses() { Set<Class<?>> s = new HashSet<>(); s.add(A.class); s.addAll(new More().all()); return s; }\n}'),
  });
  for (const all of ['return Set.of(B.class);', 'return Scanner.scan("c");']) assert.deepEqual((await scanTree(files(all))).keys, ['GET /api/a', 'GET /api/b'], all);
});

test('@Path constants through a static import, an implemented interface, or neither', async () => {
  const P = 'package c;\npublic interface P { String USERS = "/users"; }';
  const by = async (a: string) => scanTree({ App: APP, P, A: a });
  assert.deepEqual((await by(resource('USERS', 'A', undefined, 'import static c.P.USERS;\n'))).keys, ['GET /api/users']);
  assert.deepEqual((await by(resource('A.USERS', 'A').replace('class A', 'class A implements P'))).keys, ['GET /api/users']);
  const lost = await by(resource('USERS', 'A', undefined, 'import static com.corp.Paths.USERS;\n'));
  assert.match(lost.coverage.notes, /@Path constant USERS/);
});

test('@RolesAllowed that Jersey does not enforce protects nothing; a commented-out registration does not count', async () => {
  const a = { A: resource('"/a"', 'A', '@GET\n@RolesAllowed("admin")\npublic String g() { return ""; }') };
  const off = await scanTree({ ...a, App: jersey('register(A.class); // register(RolesAllowedDynamicFeature.class);\n') });
  assert.equal(off.auth('GET /api/a'), OPEN);
  assert.match(off.by.get('GET /api/a').authz.notes, /RolesAllowedDynamicFeature/);
  assert.deepEqual(off.by.get('GET /api/a').authz.rules, ['@RolesAllowed("admin") (not enforced)']);
  assert.equal((await scanTree({ ...a, App: jersey('register(A.class); register(RolesAllowedDynamicFeature.class);') })).auth('GET /api/a'), 'Unknown / RBAC');
});
