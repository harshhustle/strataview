/** Where a war is deployed: every place a repo can state the context root (fixtures/java-gaps-roots, and small trees). */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { org } from './org.ts';
import { withTree, type Tree } from './scan-tree.ts';
import { scan } from '../../cli/src/scan.ts';

const { bundles } = await org('java-gaps-roots');
const keys = bundles.flatMap((b) => b.endpoints.map((e: any) => e.key));
const notes = (name: string) => bundles.flatMap((b) => b.services).find((s: any) => s.name === name)!.coverage.notes ?? '';

test('an EAR names the root of each of its wars', () => {
  assert.ok(keys.includes('store-web|GET|/store/items'), keys.join(', '));
  assert.ok(keys.includes('back-web|GET|/office/back/staff'), keys.join(', '));
  assert.match(notes('store-web'), /Context root \/store is stated in suite-ear\/src\/main\/application\/META-INF\/application\.xml:4/);
});

test('a war copied into Tomcat as ROOT.war answers at "/", and the note says who says so', () => {
  assert.ok(keys.includes('kiosk|GET|/screen'));
  assert.match(notes('kiosk'), /Context root \/ is stated in Dockerfile/);
  assert.doesNotMatch(notes('kiosk'), /not in the source/);
});

const pom = (build = '', extra = '') => `<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>app</artifactId><version>1.0</version><packaging>war</packaging>${extra}<build>${build}</build></project>`;
const plugin = (id: string, conf: string) => `<plugins><plugin><artifactId>${id}</artifactId><configuration>${conf}</configuration></plugin></plugins>`;
const servlet = 'package a;\nimport javax.servlet.annotation.WebServlet;\nimport javax.servlet.http.*;\n@WebServlet("/x")\npublic class S extends HttpServlet { protected void doGet(HttpServletRequest q, HttpServletResponse s) { } }\n';
const rootOf = (tree: Tree) =>
  withTree({ 'pom.xml': pom(), 'src/main/java/a/S.java': servlet, ...tree }, async (root) => {
    const { bundle } = await scan(root, 'app');
    return [bundle.endpoints.map((e: any) => e.path).join(), bundle.services[0].coverage.notes ?? ''] as const;
  });

const cases: [string, Tree, string][] = [
  ['tomcat7 plugin', { 'pom.xml': pom(plugin('tomcat7-maven-plugin', '<path>/shop</path>')) }, '/shop/x'],
  ['tomcat7 plugin at the root', { 'pom.xml': pom(plugin('tomcat7-maven-plugin', '<path>/</path>')) }, '/x'],
  ['a property in the plugin', { 'pom.xml': pom(plugin('tomcat7-maven-plugin', '<path>/${ctx}</path>'), '<properties><ctx>deals</ctx></properties>') }, '/deals/x'],
  ['jetty plugin', { 'pom.xml': pom(plugin('jetty-maven-plugin', '<webApp><contextPath>/shop</contextPath></webApp>')) }, '/shop/x'],
  ['cargo context', { 'pom.xml': pom(plugin('cargo-maven3-plugin', '<deployables><deployable><properties><context>/shop</context></properties></deployable></deployables>')) }, '/shop/x'],
  ['wildfly plugin deploys the file name', { 'pom.xml': pom(`<finalName>shop</finalName>${plugin('wildfly-maven-plugin', '<hostname>localhost</hostname>')}`) }, '/shop/x'],
  ['Dockerfile, folder target', { Dockerfile: 'FROM tomcat:9\nCOPY target/app.war /usr/local/tomcat/webapps/\n' }, '/app/x'],
  ['Dockerfile, nested and versioned name', { Dockerfile: 'FROM tomcat:9\nCOPY target/app.war /usr/local/tomcat/webapps/a#b##7.war\n' }, '/a/b/x'],
  ['Dockerfile, relative to WORKDIR', { Dockerfile: 'FROM tomcat:9\nWORKDIR /usr/local/tomcat/webapps\nCOPY target/app.war shop.war\n' }, '/shop/x'],
  ['Liberty server.xml', { 'src/main/liberty/config/server.xml': '<server><webApplication location="app.war" contextRoot="/shop"/></server>' }, '/shop/x'],
  ['META-INF/context.xml', { 'src/main/webapp/META-INF/context.xml': '<Context path="/shop"/>' }, '/shop/x'],
];
for (const [name, tree, want] of cases) test(`context root: ${name}`, async () => assert.equal((await rootOf(tree))[0], want));

test('what does not decide the root leaves paths relative, and the note says so', async () => {
  for (const tree of [
    {}, // nothing at all
    { 'pom.xml': pom('<finalName>shop</finalName>') }, // a file name, but nothing that deploys it
    { 'pom.xml': pom(plugin('tomcat7-maven-plugin', '<path>/${from.the.command.line}</path>')) },
    { Dockerfile: 'FROM tomcat:9\nCOPY other/reports.war /usr/local/tomcat/webapps/reports.war\n' },
  ] as Tree[]) {
    const [path, note] = await rootOf(tree);
    if (path === '/reports/x') assert.fail('took the root of another war');
    assert.equal(path, '/x');
    assert.match(note, /not in the source; paths are relative/);
  }
});

test('two sources that disagree: the stronger one is used and the other is named', async () => {
  const [path, note] = await rootOf({ 'pom.xml': pom(plugin('jetty-maven-plugin', '<contextPath>/dev</contextPath>')), Dockerfile: 'FROM tomcat:9\nCOPY target/app.war /usr/local/tomcat/webapps/live.war\n' });
  assert.equal(path, '/live/x');
  assert.match(note, /not used: \/dev is stated in pom\.xml/);
});

test('Spring Boot context path, with and without a value in the environment', async () => {
  const boot = (props: string): Tree => ({
    'pom.xml': '<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>app</artifactId><version>1</version><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>',
    'src/main/resources/application.properties': props,
    'src/main/java/a/App.java': 'package a;\nimport org.springframework.boot.autoconfigure.SpringBootApplication;\nimport org.springframework.web.bind.annotation.*;\n@SpringBootApplication @RestController public class App { @GetMapping("/x") public String x() { return ""; } }\n',
    'src/main/java/a/S.java': 'package a;\n',
  });
  assert.equal((await rootOf(boot('server.servlet.context-path=/shop')))[0], '/shop/x');
  assert.equal((await rootOf(boot('server.context-path=/old')))[0], '/old/x');
});
