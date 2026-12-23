/** Servlet filters registered in code, metadata-complete and absolute-ordering (fixtures/java-gaps-filters). */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { org } from './org.ts';
import { withTree, type Tree } from './scan-tree.ts';
import { scan } from '../../cli/src/scan.ts';

const { ep, bundles } = await org('java-gaps-filters');
const auth = (key: string) => [ep(key).data.authn.mechanism, ep(key).data.authz.model];
const files = (key: string) => ep(key).data.authn.citations.map((c: any) => c.file_path.split('/').pop());

test('FilterRegistrationBean: the filter covers its url patterns, cited where it is registered', () => {
  assert.deepEqual(auth('orders|GET|/orders/{id}'), ['JWT_Custom', 'Authenticated_Only']);
  assert.deepEqual(auth('orders|GET|/reports/daily'), ['JWT_Custom', 'Authenticated_Only']);
  assert.deepEqual(files('orders|GET|/orders/{id}'), ['TokenFilter.java', 'FilterConfig.java']);
  assert.deepEqual(auth('orders|GET|/desk/queue'), ['Session_Cookie', 'Authenticated_Only']);
});

test('shouldNotFilter takes its paths out of the filter', () => {
  assert.deepEqual(auth('orders|GET|/orders/public/catalog'), ['None', 'None']);
  assert.match(ep('orders|GET|/orders/public/catalog').data.authn.notes, /TokenFilter lets \/orders\/public through/);
});

test('a disabled registration, a filter that checks nobody and an unscanned @WebFilter protect nothing', () => {
  assert.deepEqual(auth('orders|GET|/ping'), ['None', 'None']);
});

test('a filter that depends on configuration is Unknown', () => {
  assert.deepEqual(auth('orders|GET|/partners/feed'), ['Unknown', 'Unknown']);
  assert.match(ep('orders|GET|/partners/feed').data.authn.notes, /partners\.auth\.enabled/);
});

test('metadata-complete: neither @WebServlet nor @WebFilter counts', () => {
  assert.deepEqual(bundles.flatMap((b) => b.endpoints).filter((e: any) => e.service === 'depot').map((e: any) => e.key), ['depot|GET|/stock']);
  assert.deepEqual(auth('depot|GET|/stock'), ['None', 'None']);
});

const pom = '<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>app</artifactId><version>1</version><packaging>war</packaging></project>';
const deny = (name: string, header: string, anns = '') => `package a;\nimport javax.servlet.*;\nimport javax.servlet.annotation.*;\nimport javax.servlet.http.*;\n${anns}\npublic class ${name} implements Filter {\n  public void doFilter(ServletRequest q, ServletResponse s, FilterChain c) throws java.io.IOException, ServletException {\n    if (((HttpServletRequest) q).getHeader("${header}") == null) { ((HttpServletResponse) s).sendError(401); return; }\n    c.doFilter(q, s);\n  }\n}\n`;
const servlet = 'package a;\nimport javax.servlet.annotation.WebServlet;\nimport javax.servlet.http.*;\n@WebServlet("/x")\npublic class S extends HttpServlet { protected void doGet(HttpServletRequest q, HttpServletResponse s) { } }\n';
const xAuth = (tree: Tree) => withTree(tree, async (root) => (await scan(root, 'app')).bundle.endpoints.find((e: any) => e.path === '/x')!.authn);

test('absolute-ordering leaves a fragment it does not name out, with the filters of its jar', async () => {
  const fragment = '<web-fragment><name>guard</name><filter><filter-name>g</filter-name><filter-class>a.Guard</filter-class></filter><filter-mapping><filter-name>g</filter-name><url-pattern>/*</url-pattern></filter-mapping></web-fragment>';
  const tree = (ordering: string): Tree => ({
    'pom.xml': '<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>all</artifactId><version>1</version><packaging>pom</packaging><modules><module>app</module><module>guard</module></modules></project>',
    'app/pom.xml': pom.replace('</project>', '<dependencies><dependency><groupId>g</groupId><artifactId>guard</artifactId><version>1</version></dependency></dependencies></project>'),
    'app/src/main/java/a/S.java': servlet,
    'app/src/main/webapp/WEB-INF/web.xml': `<web-app version="4.0">${ordering}</web-app>`,
    'guard/pom.xml': '<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>guard</artifactId><version>1</version></project>',
    'guard/src/main/java/a/Guard.java': deny('Guard', 'X-Api-Key'),
    'guard/src/main/resources/META-INF/web-fragment.xml': fragment,
  });
  assert.equal((await xAuth(tree(''))).mechanism, 'API_Key');
  assert.equal((await xAuth(tree('<absolute-ordering><name>guard</name></absolute-ordering>'))).mechanism, 'API_Key');
  assert.equal((await xAuth(tree('<absolute-ordering><others/></absolute-ordering>'))).mechanism, 'API_Key');
  assert.equal((await xAuth(tree('<absolute-ordering/>'))).mechanism, 'None');
});

test('filters added to the ServletContext in an initializer', async () => {
  const init = 'package a;\nimport javax.servlet.*;\nimport java.util.*;\npublic class Init implements ServletContextListener {\n  public void contextInitialized(ServletContextEvent e) {\n    FilterRegistration.Dynamic r = e.getServletContext().addFilter("guard", new Guard());\n    r.addMappingForUrlPatterns(EnumSet.of(DispatcherType.REQUEST), false, "PATTERN");\n  }\n}\n';
  const tree = (pattern: string): Tree => ({ 'pom.xml': pom, 'src/main/java/a/S.java': servlet, 'src/main/java/a/Guard.java': deny('Guard', 'X-Api-Key'), 'src/main/java/a/Init.java': init.replace('PATTERN', pattern), 'src/main/webapp/WEB-INF/web.xml': '<web-app version="4.0"><listener><listener-class>a.Init</listener-class></listener></web-app>' });
  assert.equal((await xAuth(tree('/*'))).mechanism, 'API_Key');
  assert.equal((await xAuth(tree('/other/*'))).mechanism, 'None');
});
