/** Cases a review of the Java pack found wrong: mostly requests the server lets through that were shown as signed in. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { withTree, type Tree } from './scan-tree.ts';
import { scan } from '../../cli/src/scan.ts';

const bundle = (tree: Tree) => withTree(tree, async (root) => (await scan(root, 'app')).bundle);
type Bundle = Awaited<ReturnType<typeof bundle>>;
const verdict = (b: Bundle, path: string) => {
  const e: any = b.endpoints.find((x: any) => x.path === path);
  assert.ok(e, `${path}; have ${b.endpoints.map((x: any) => x.key).join(', ')}`);
  return { is: `${e.authn.mechanism} ${e.authz.model}`, notes: e.authn.notes as string };
};
const calls = (b: Bundle) => b.outbound_calls.map((c: any) => `${c.method} ${c.url_template}`).sort();
const SIGNED = 'JWT_Custom Authenticated_Only', OPEN = 'None None', UNKNOWN = 'Unknown Unknown';

// ---- Spring Boot apps with a filter
const bootPom = (artifact = 'app') => `<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>${artifact}</artifactId><version>1</version><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>`;
const main = 'package a;\nimport org.springframework.boot.autoconfigure.SpringBootApplication;\n@SpringBootApplication\npublic class App { public static void main(String[] x) { org.springframework.boot.SpringApplication.run(App.class, x); } }\n';
const web = (name: string, body: string, fields = '', imports = '') => `package a;\nimport org.springframework.web.bind.annotation.*;\n${imports}\n@RestController\npublic class ${name} {\n${fields}\n${body}\n}\n`;
const get = (path: string, i: number) => `@GetMapping("${path}") public String m${i}() { return ""; }`;
const boot = (paths: string[], more: Tree, props = ''): Tree => ({ 'pom.xml': bootPom(), 'src/main/java/a/App.java': main, 'src/main/java/a/C.java': web('C', paths.map(get).join('\n')), 'src/main/resources/application.properties': props, ...more });
const REJECT = 'if (q.getHeader("Authorization") == null) { s.sendError(401); return; }';
const tokenFilter = (members: string, before = ''): Tree => ({
  'src/main/java/a/TokenFilter.java': `package a;
import javax.servlet.*;
import javax.servlet.http.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.web.util.matcher.*;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
@Component
public class TokenFilter extends OncePerRequestFilter {
  ${members}
  @Override protected void doFilterInternal(HttpServletRequest q, HttpServletResponse s, FilterChain c) throws java.io.IOException, ServletException {
    ${before}
    ${REJECT}
    c.doFilter(q, s);
  }
}
`,
});
const skips = (matcher: string) => tokenFilter(`private static final RequestMatcher M = ${matcher};\n  @Override protected boolean shouldNotFilter(HttpServletRequest request) { return M.matches(request); }`);
const ant = (...ps: string[]) => ps.map((p) => `new AntPathRequestMatcher("${p}")`).join(', ');

test('shouldNotFilter with OrRequestMatcher, NegatedRequestMatcher and AndRequestMatcher', async () => {
  const paths = ['/api/a', '/public/b', '/admin/c'];
  const of = async (m: string) => { const b = await bundle(boot(paths, skips(m))); return paths.map((p) => verdict(b, p).is); };
  assert.deepEqual(await of(`new OrRequestMatcher(${ant('/admin/**', '/public/**')})`), [SIGNED, OPEN, OPEN]);
  assert.deepEqual(await of(`new OrRequestMatcher(java.util.List.of(${ant('/admin/**', '/public/**')}))`), [SIGNED, OPEN, OPEN]);
  assert.deepEqual(await of(`new NegatedRequestMatcher(${ant('/api/**')})`), [SIGNED, OPEN, OPEN]);
  assert.deepEqual(await of(`new AndRequestMatcher(${ant('/public/**')}, new NegatedRequestMatcher(${ant('/public/b')}))`), [SIGNED, SIGNED, SIGNED]);
  assert.deepEqual(await of('new RegexRequestMatcher("/public/.*", null)'), [SIGNED, OPEN, SIGNED]);
  // One that nobody here can read decides nothing.
  assert.deepEqual(await of('new HeaderOnlyMatcher("X-Internal")'), [UNKNOWN, UNKNOWN, UNKNOWN]);
  assert.deepEqual(await of('new AntPathRequestMatcher("/api/**", "POST")'), [SIGNED, SIGNED, SIGNED]);
});

test('a filter switched off by a property protects nothing; by one nobody sets here, Unknown', async () => {
  const flag = (v: string) => `@Value("${v}") private boolean enabled;`;
  const should = '\n  @Override protected boolean shouldNotFilter(HttpServletRequest r) { return !enabled; }';
  const is = async (more: Tree, props = '') => { const v = verdict(await bundle(boot(['/api/a'], more, props)), '/api/a'); return v.is; };
  const inBody = 'if (!enabled) { c.doFilter(q, s); return; }';
  assert.equal(await is(tokenFilter(flag('${auth.enabled}') + should), 'auth.enabled=false'), OPEN);
  assert.equal(await is(tokenFilter(flag('${auth.enabled}'), inBody), 'auth.enabled=false'), OPEN);
  assert.equal(await is(tokenFilter(flag('${auth.enabled:false}') + should)), OPEN);
  assert.equal(await is(tokenFilter(flag('${auth.enabled}') + should), 'auth.enabled=true'), SIGNED);
  assert.equal(await is(tokenFilter(flag('${auth.enabled}') + should)), UNKNOWN);
  assert.equal(await is(tokenFilter(flag('${auth.enabled}'), inBody), 'auth.enabled=${AUTH_ON}'), UNKNOWN);
});

test('getRequestURI has the context path in it, getServletPath does not', async () => {
  const is = async (test: string, props = 'server.servlet.context-path=/shop') => verdict(await bundle(boot(['/api/a'], tokenFilter(`@Override protected boolean shouldNotFilter(HttpServletRequest request) { return ${test}; }`), props)), props ? '/shop/api/a' : '/api/a').is;
  assert.equal(await is('!request.getRequestURI().startsWith("/api")'), OPEN);
  assert.equal(await is('!request.getRequestURI().startsWith("/shop/api")'), SIGNED);
  assert.equal(await is('!request.getServletPath().startsWith("/api")'), SIGNED);
  assert.equal(await is('!request.getServletPath().startsWith("/shop")'), OPEN);
  assert.equal(await is('!request.getRequestURI().startsWith(request.getContextPath() + "/api")'), SIGNED);
  assert.equal(await is('!request.getRequestURI().substring(request.getContextPath().length()).startsWith("/api")'), SIGNED);
  assert.equal(await is('!request.getRequestURI().startsWith("/api")', ''), SIGNED);
});

test('a filter bean written as a lambda or an anonymous class', async () => {
  const cfg = (body: string): Tree => ({ 'src/main/java/a/Cfg.java': `package a;\nimport javax.servlet.*;\nimport javax.servlet.http.*;\nimport org.springframework.context.annotation.*;\n@Configuration\npublic class Cfg { @Bean public Filter authFilter() { ${body} } }\n` });
  const lambda = verdict(await bundle(boot(['/api/a'], cfg('return (req, res, chain) -> { if (((HttpServletRequest) req).getHeader("Authorization") == null) { ((HttpServletResponse) res).sendError(401); return; } chain.doFilter(req, res); };'))), '/api/a');
  assert.equal(lambda.is, 'Custom_Filter Authenticated_Only');
  assert.match(lambda.notes, /authFilter: reads the Authorization header/);
  const anon = verdict(await bundle(boot(['/api/a'], cfg('return new Filter() { public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain) { if (((HttpServletRequest) req).getHeader("Authorization") == null) { ((HttpServletResponse) res).sendError(401); return; } chain.doFilter(req, res); } };'))), '/api/a');
  assert.equal(anon.is, 'Custom_Filter Authenticated_Only');
  // A switch the lambda takes from the method around it, and a filter made in a library.
  const CHECK = '((HttpServletRequest) req).getHeader("Authorization") == null) { ((HttpServletResponse) res).sendError(401); return; } chain.doFilter(req, res); };';
  const made = (params: string, body: string): Tree => ({ 'src/main/java/a/Cfg.java': `package a;\nimport javax.servlet.*;\nimport javax.servlet.http.*;\nimport org.springframework.beans.factory.annotation.Value;\nimport org.springframework.context.annotation.*;\n@Configuration\npublic class Cfg { @Bean public Filter authFilter(${params}) { ${body} } }\n` });
  assert.equal(verdict(await bundle(boot(['/api/a'], made('@Value("${auth.on}") boolean on', `return (req, res, chain) -> { if (on && ${CHECK}`), 'auth.on=false')), '/api/a').is, OPEN);
  const lib = verdict(await bundle(boot(['/api/a'], made('', 'return com.acme.Filters.token();'))), '/api/a');
  assert.equal(lib.is, UNKNOWN);
  assert.match(lib.notes, /authFilter .*its code is not in this source/);
  // One that has nothing to do with callers adds nothing.
  assert.equal(verdict(await bundle(boot(['/api/a'], cfg('return (req, res, chain) -> { res.setCharacterEncoding("UTF-8"); chain.doFilter(req, res); };'))), '/api/a').is, OPEN);
});

test('matchers in the filter itself, in a list, and made by code that is not here', async () => {
  const pass = (cond: string) => `if (${cond}) { c.doFilter(q, s); return; }`, paths = ['/api/a', '/public/b'];
  const of = async (members: string, before = '') => { const b = await bundle(boot(paths, tokenFilter(members, before))); return paths.map((p) => verdict(b, p).is); };
  assert.deepEqual(await of(`private final RequestMatcher P = ${ant('/api/**')};`, pass('!P.matches(q)')), [SIGNED, OPEN]);
  assert.deepEqual(await of('private static final RequestMatcher P = Matchers.forThings();', pass('!P.matches(q)')), [UNKNOWN, UNKNOWN]);
  assert.deepEqual(await of(`private final java.util.List<RequestMatcher> ms = new java.util.ArrayList<>();\n  public TokenFilter() { ms.add(${ant('/public/**')}); }\n  @Override protected boolean shouldNotFilter(HttpServletRequest request) { return ms.stream().anyMatch(m -> m.matches(request)); }`), [SIGNED, OPEN]);
});

test('a pattern that takes some values of a path variable decides nothing in a filter', async () => {
  const b = await bundle(boot(['/public/{id}', '/v2/x', '/z'], tokenFilter('@Override protected boolean shouldNotFilter(HttpServletRequest r) { return r.getServletPath().matches("/public/\\\\d+") || r.getServletPath().matches("/v\\\\d/x"); }')));
  assert.deepEqual(['/public/{id}', '/v2/x', '/z'].map((p) => verdict(b, p).is), [UNKNOWN, OPEN, SIGNED]);
});

test('switches from @ConfigurationProperties, a constructor parameter and the Environment; secrets stay out of the notes', async () => {
  const props = (init: string): Tree => ({ 'src/main/java/a/AuthProps.java': `package a;\nimport org.springframework.boot.context.properties.ConfigurationProperties;\n@ConfigurationProperties(prefix = "auth")\npublic class AuthProps { private boolean checkOn${init}; public boolean isCheckOn() { return checkOn; } public void setCheckOn(boolean e) { this.checkOn = e; } }\n` });
  const uses = tokenFilter('private final AuthProps props;\n  public TokenFilter(AuthProps props) { this.props = props; }', 'if (!props.isCheckOn()) { c.doFilter(q, s); return; }');
  const run = async (more: Tree, conf = '') => verdict(await bundle(boot(['/api/a'], more, conf)), '/api/a');
  assert.equal((await run({ ...uses, ...props('') })).is, OPEN);
  assert.equal((await run({ ...uses, ...props('') }, 'auth.check-on=true')).is, SIGNED);
  assert.equal((await run({ ...uses, ...props(' = true') }, 'auth.checkOn=false')).is, OPEN);
  assert.equal((await run(tokenFilter('private final boolean on;\n  public TokenFilter(@Value("${auth.on}") boolean on) { this.on = on; }', 'if (!on) { c.doFilter(q, s); return; }'), 'auth.on=false')).is, OPEN);
  assert.equal((await run(tokenFilter('private org.springframework.core.env.Environment env;', 'if ("off".equals(env.getProperty("auth.mode"))) { c.doFilter(q, s); return; }'))).is, UNKNOWN);
  const secret = await run(tokenFilter('@Value("${api.secret}") private String secret;', 'if (!secret.equals(q.getHeader("X-Api-Key"))) { s.sendError(401); return; }'), 'api.secret=topsecretvalue');
  assert.equal(secret.is, SIGNED);
  assert.doesNotMatch(secret.notes, /topsecretvalue/);
});

test('JAX-RS: uriInfo.getPath() does not include @ApplicationPath, getRequestUri() does', async () => {
  const is = async (test: string) => verdict(await bundle({
    'pom.xml': '<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>app</artifactId><version>1</version><packaging>war</packaging></project>',
    'src/main/java/a/Api.java': 'package a;\nimport javax.ws.rs.*;\nimport javax.ws.rs.core.Application;\n@ApplicationPath("/api")\npublic class Api extends Application { }\n',
    'src/main/java/a/Items.java': 'package a;\nimport javax.ws.rs.*;\n@Path("/items")\npublic class Items { @GET public String list() { return ""; } }\n',
    'src/main/java/a/TokenFilter.java': `package a;\nimport javax.ws.rs.container.*;\nimport javax.ws.rs.core.*;\nimport javax.ws.rs.ext.Provider;\n@Provider\npublic class TokenFilter implements ContainerRequestFilter { public void filter(ContainerRequestContext ctx) { if (${test}) return; if (ctx.getHeaderString("Authorization") == null) ctx.abortWith(Response.status(401).build()); } }\n`,
  }), '/api/items').is;
  assert.equal(await is('!ctx.getUriInfo().getPath().startsWith("api")'), OPEN);
  assert.equal(await is('!ctx.getUriInfo().getPath().startsWith("items")'), SIGNED);
  assert.equal(await is('!ctx.getUriInfo().getRequestUri().getPath().startsWith("/api")'), SIGNED);
});

test('Spring Security in Java: open rules above the one that matches', async () => {
  const pom = bootPom().replace('</dependencies>', '<dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-security</artifactId></dependency></dependencies>');
  const sec = async (rules: string, fields = '') => {
    const b = await bundle(boot(['/x/{id}', '/open/y', '/z'], { 'pom.xml': pom, 'src/main/java/a/Sec.java': `package a;\nimport org.springframework.http.HttpMethod;\nimport org.springframework.context.annotation.*;\nimport org.springframework.security.config.annotation.web.builders.HttpSecurity;\nimport org.springframework.security.web.SecurityFilterChain;\n@Configuration\npublic class Sec {\n${fields}\n@Bean public SecurityFilterChain chain(HttpSecurity http) throws Exception { http.authorizeRequests()${rules}.anyRequest().authenticated().and().httpBasic(); return http.build(); } }\n` }));
    return ['/x/{id}', '/open/y', '/z'].map((p) => verdict(b, p).is);
  };
  const BASIC = 'HTTP_Basic Authenticated_Only';
  assert.deepEqual(await sec('.antMatchers("/x/1*").permitAll()'), [UNKNOWN, BASIC, BASIC]);
  assert.deepEqual(await sec('.regexMatchers("/x/\\\\d+").permitAll()'), [UNKNOWN, BASIC, BASIC]);
  assert.deepEqual(await sec('.antMatchers("/x/me", "/open/**").permitAll()'), [BASIC, OPEN, BASIC]);
  assert.deepEqual(await sec('.antMatchers(OPEN).permitAll()', 'private static final String[] OPEN = {"/open/**", "/z"};'), [BASIC, OPEN, OPEN]);
  assert.deepEqual(await sec('.antMatchers(HttpMethod.POST, Urls.OPEN).permitAll()'), [BASIC, BASIC, BASIC]);
  assert.deepEqual(await sec('.antMatchers(Urls.OPEN).permitAll()'), [UNKNOWN, UNKNOWN, UNKNOWN]);
  assert.deepEqual(await sec('.requestMatchers(PathRequest.toStaticResources().atCommonLocations()).permitAll()'), [BASIC, BASIC, BASIC]);
});

// ---- Spring Security XML in a war
const SEC = 'xmlns="http://www.springframework.org/schema/beans" xmlns:security="http://www.springframework.org/schema/security" xmlns:context="http://www.springframework.org/schema/context"';
const warPom = (more = '') => `<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>app</artifactId><version>1</version><packaging>war</packaging><dependencies><dependency><groupId>org.springframework</groupId><artifactId>spring-webmvc</artifactId></dependency></dependencies>${more}</project>`;
const war = (http: string, body: string, o: { mvc?: string; map?: string; servletXml?: string; files?: Tree } = {}): Tree => ({
  'pom.xml': warPom(),
  'src/main/webapp/WEB-INF/web.xml': `<web-app><context-param><param-name>contextConfigLocation</param-name><param-value>/WEB-INF/security.xml</param-value></context-param>
<filter><filter-name>springSecurityFilterChain</filter-name><filter-class>org.springframework.web.filter.DelegatingFilterProxy</filter-class></filter>
<filter-mapping><filter-name>springSecurityFilterChain</filter-name>${o.map ?? '<url-pattern>/*</url-pattern>'}</filter-mapping>
<listener><listener-class>org.springframework.web.context.ContextLoaderListener</listener-class></listener>
<servlet><servlet-name>mvc</servlet-name><servlet-class>org.springframework.web.servlet.DispatcherServlet</servlet-class></servlet>
<servlet-mapping><servlet-name>mvc</servlet-name><url-pattern>${o.mvc ?? '/'}</url-pattern></servlet-mapping></web-app>`,
  'src/main/webapp/WEB-INF/mvc-servlet.xml': `<beans ${SEC}>${o.servletXml ?? ''}</beans>`,
  'src/main/webapp/WEB-INF/security.xml': `<beans ${SEC}>${http}</beans>`,
  'src/main/java/a/C.java': web('C', body, '', 'import org.springframework.security.access.prepost.PreAuthorize;\nimport org.springframework.security.access.annotation.Secured;'),
  ...(o.files ?? {}),
});
const rule = (pattern: string, access: string) => `<security:intercept-url pattern="${pattern}" access="${access}"/>`;
const http = (attrs: string, ...rules: string[]) => `<security:http ${attrs}>${rules.join('')}<security:http-basic/></security:http>`;

test('request-matcher="regex": an earlier open rule for some values of a path variable', async () => {
  const body = '@GetMapping("/orders/{id}") public String o(@PathVariable String id) { return ""; }\n@GetMapping("/orders/{id}/lines/{n}") public String l(@PathVariable String id) { return ""; }\n' + get('/about', 1);
  const b = await bundle(war(http('request-matcher="regex"', rule('\\A/orders/\\d+\\Z', 'permitAll'), rule('.*', 'isAuthenticated()')), body));
  assert.equal(verdict(b, '/orders/{id}').is, UNKNOWN);
  assert.match(verdict(b, '/orders/{id}').notes, /lets some of these URLs through/);
  assert.equal(verdict(b, '/orders/{id}/lines/{n}').is, 'HTTP_Basic Authenticated_Only');
  assert.equal(verdict(b, '/about').is, 'HTTP_Basic Authenticated_Only');
  for (const p of ['/orders/[0-9]{1,9}', '/orders/1.*', '/(orders|items)/\\d+(\\?.*)?', '/orders/(?!0)\\d+'])
    assert.equal(verdict(await bundle(war(http('request-matcher="regex"', rule(p, 'permitAll'), rule('.*', 'isAuthenticated()')), body)), '/orders/{id}').is, UNKNOWN, p);
});

test('method annotations that let everybody through ask for no sign-in', async () => {
  const on = '<security:global-method-security pre-post-annotations="enabled" secured-annotations="enabled"/>';
  const b = await bundle(war(http('', rule('/**', 'permitAll')), [
    '@Secured("IS_AUTHENTICATED_ANONYMOUSLY") @GetMapping("/e") public String e() { return ""; }',
    '@PreAuthorize(Rules.R) @GetMapping("/h") public String h() { return ""; }',
    '@PreAuthorize(Rules.ADMIN) @GetMapping("/i") public String i() { return ""; }',
    '@PreAuthorize(Missing.R) @GetMapping("/j") public String j() { return ""; }',
    '@Secured({"ROLE_A", "ROLE_B"}) @GetMapping("/k") public String k() { return ""; }',
    '@Secured("IS_AUTHENTICATED_FULLY") @GetMapping("/l") public String l() { return ""; }',
  ].join('\n'), { servletXml: on, files: { 'src/main/java/a/Rules.java': 'package a;\npublic interface Rules { String R = "permitAll()"; String ADMIN = "hasRole(\'ADMIN\')"; }\n' } }));
  assert.equal(verdict(b, '/e').is, OPEN);
  assert.equal(verdict(b, '/h').is, OPEN);
  assert.equal(verdict(b, '/i').is, 'HTTP_Basic RBAC');
  assert.equal(verdict(b, '/j').is, UNKNOWN);
  assert.equal(verdict(b, '/k').is, 'HTTP_Basic RBAC');
  assert.equal(verdict(b, '/l').is, 'HTTP_Basic Authenticated_Only');
});

test('request-matcher="mvc" compares the path below the DispatcherServlet mapping', async () => {
  const body = get('/admin/x', 1) + '\n' + get('/pub', 2), o = { mvc: '/api/*' };
  const a = await bundle(war(http('request-matcher="mvc"', rule('/api/**', 'isAuthenticated()'), rule('/**', 'permitAll')), body, o));
  assert.equal(verdict(a, '/api/admin/x').is, OPEN);
  assert.equal(verdict(a, '/api/pub').is, OPEN);
  const b = await bundle(war(http('request-matcher="mvc"', rule('/admin/**', "hasRole('ADMIN')"), rule('/**', 'permitAll')), body, o));
  assert.equal(verdict(b, '/api/admin/x').is, 'HTTP_Basic RBAC');
  assert.equal(verdict(b, '/api/pub').is, OPEN);
  // servlet-path limits a rule to one servlet.
  const at = (p: string) => `<security:intercept-url pattern="/admin/**" servlet-path="${p}" access="hasRole('ADMIN')"/>`;
  assert.equal(verdict(await bundle(war(http('request-matcher="mvc"', at('/api'), rule('/**', 'permitAll')), body, o)), '/api/admin/x').is, 'HTTP_Basic RBAC');
  assert.equal(verdict(await bundle(war(http('request-matcher="mvc"', at('/other'), rule('/**', 'permitAll')), body, o)), '/api/admin/x').is, OPEN);
  // An ant matcher sees the whole path; an mvc pattern also takes a trailing slash or an extension, which changes nothing here.
  assert.equal(verdict(await bundle(war(http('', rule('/api/**', 'isAuthenticated()'), rule('/**', 'permitAll')), body, o)), '/api/pub').is, 'HTTP_Basic Authenticated_Only');
});

test('springSecurityFilterChain mapped to a servlet by name covers that servlet', async () => {
  const h = http('', rule('/**', 'isAuthenticated()'));
  assert.equal(verdict(await bundle(war(h, get('/a', 1), { map: '<servlet-name>mvc</servlet-name>' })), '/a').is, 'HTTP_Basic Authenticated_Only');
  assert.equal(verdict(await bundle(war(h, get('/a', 1), { map: '<servlet-name>*</servlet-name>' })), '/a').is, 'HTTP_Basic Authenticated_Only');
  assert.equal(verdict(await bundle(war(h, get('/a', 1), { map: '<servlet-name>other</servlet-name>' })), '/a').is, OPEN);
  // Another servlet of the same war is outside it.
  const b = await bundle(war(h, get('/a', 1), { map: '<servlet-name>mvc</servlet-name>', files: { 'src/main/java/a/S.java': 'package a;\nimport javax.servlet.annotation.WebServlet;\nimport javax.servlet.http.*;\n@WebServlet("/s")\npublic class S extends HttpServlet { protected void doGet(HttpServletRequest q, HttpServletResponse s) { } }\n' } }));
  assert.equal(verdict(b, '/a').is, 'HTTP_Basic Authenticated_Only');
  assert.equal(verdict(b, '/s').is, OPEN);
});

test('hexadecimal character references in XML', async () => {
  assert.equal(verdict(await bundle(war(http('', rule('/&#x62;', 'permitAll'), rule('/&#99;', 'permitAll'), rule('/**', 'isAuthenticated()')), get('/b', 1) + get('/c', 2))), '/b').is, OPEN);
});

// ---- outbound calls
const caller = (body: string, imports: string, files: Tree = {}): Tree => ({
  'pom.xml': bootPom(), 'src/main/java/a/App.java': main,
  'src/main/java/a/C.java': `package a;\nimport org.springframework.web.bind.annotation.*;\nimport org.springframework.beans.factory.annotation.*;\n${imports}\n@RestController\npublic class C {\n  @Value("\${pay.url}") private String pay;\n  @Value("\${stock.url}") private String stock;\n${body}\n}\n`, ...files,
});
const go = (body: string) => `  @GetMapping("/go") public String go(@RequestParam String id) throws Exception { ${body} return ""; }`;
const NET = 'import java.net.*;', APACHE = 'import org.apache.http.client.methods.*;\nimport org.apache.http.impl.client.*;';
const PAY = '${cfg:pay.url}', STOCK = '${cfg:stock.url}';

const API = 'package a;\nimport retrofit2.Call;\nimport retrofit2.http.*;\npublic interface Api { @GET("items/{id}") Call<String> get(@Path("id") String id); }\n';
test('Retrofit: several instances of one interface each keep their own base URL', async () => {
  const make = (v: string, url: string) => `Api ${v} = new Retrofit.Builder().baseUrl("${url}").build().create(Api.class);`;
  const locals = await bundle(caller(go(`${make('a', 'http://one/v1/')} ${make('b', 'http://two/')}\n a.get("1").execute();\n b.get("2").execute();`), 'import retrofit2.*;', { 'src/main/java/a/Api.java': API }));
  assert.deepEqual(calls(locals), ['GET http://one/v1/items/{id}', 'GET http://two/items/{id}']);
  const cfg = (names: string[]): Tree => ({
    'src/main/java/a/Api.java': API,
    'src/main/java/a/Cfg.java': `package a;\nimport retrofit2.*;\nimport org.springframework.context.annotation.*;\n@Configuration\npublic class Cfg {\n${names.map((n) => `  @Bean public Api ${n}() { return new Retrofit.Builder().baseUrl("http://${n}-svc/").build().create(Api.class); }`).join('\n')}\n}\n`,
  });
  const use = (field: string) => caller(`${field}\n${go('api.get("1").execute();')}`, 'import retrofit2.*;', cfg(['eu', 'us']));
  assert.deepEqual(calls(await bundle(use('  @Autowired @Qualifier("us") private Api api;'))), ['GET http://us-svc/items/{id}']);
  assert.deepEqual(calls(await bundle(use('  private final Api api;\n  public C(@Qualifier("us") Api api) { this.api = api; }'))), ['GET http://us-svc/items/{id}']);
  // Nothing says which one: the address stays open rather than naming a service that may be the wrong one.
  assert.deepEqual(calls(await bundle(use('  @Autowired private Api api;'))), ['GET {baseUrl}/items/{id}']);
  assert.deepEqual(calls(await bundle(caller(`  @Autowired private Api api;\n${go('api.get("1").execute();')}`, 'import retrofit2.*;', cfg(['eu'])))), ['GET http://eu-svc/items/{id}']);
});

test('a URL added to with +=', async () => {
  const b = await bundle(caller(go('String u = pay; u += "/plus"; u += "/more"; HttpURLConnection c = (HttpURLConnection) new URL(u).openConnection(); c.getInputStream();'), NET));
  assert.deepEqual(calls(b), [`GET ${PAY}/plus/more`]);
});

test('Apache HttpClient declared in a try-with-resources header', async () => {
  const one = 'try (CloseableHttpClient c = HttpClients.createDefault()) { HttpPost p = new HttpPost(pay + "/g"); try (CloseableHttpResponse r = c.execute(p)) { r.getEntity(); } }';
  const two = 'HttpGet p = new HttpGet(stock + "/h"); try (CloseableHttpClient c = HttpClients.createDefault(); CloseableHttpResponse r = c.execute(p)) { r.getEntity(); }';
  assert.deepEqual(calls(await bundle(caller(go(one), APACHE))), [`POST ${PAY}/g`]);
  assert.deepEqual(calls(await bundle(caller(go(two), APACHE))), [`GET ${STOCK}/h`]);
  assert.deepEqual(calls(await bundle(caller(go('try (var c = HttpClients.createDefault(); var r = c.execute(new HttpGet(pay + "/v"))) { r.getEntity(); }'), APACHE))), [`GET ${PAY}/v`]);
});

test('a request or URL chosen in an if/else: every branch is a call', async () => {
  const req = 'HttpUriRequest q; if (id.isEmpty()) { q = new HttpGet(pay + "/get"); } else { q = new HttpDelete(stock + "/del"); } httpClient.execute(q);';
  assert.deepEqual(calls(await bundle(caller(`  private CloseableHttpClient httpClient;\n${go(req)}`, APACHE))), [`DELETE ${STOCK}/del`, `GET ${PAY}/get`]);
  const url = 'String u; if (id.isEmpty()) { u = pay + "/a"; } else { u = stock + "/b"; } HttpURLConnection c = (HttpURLConnection) new URL(u).openConnection(); c.getInputStream();';
  assert.deepEqual(calls(await bundle(caller(go(url), NET))), [`GET ${PAY}/a`, `GET ${STOCK}/b`]);
  // A default that a branch replaces is still what the other way sends.
  const dflt = 'String u = pay + "/a"; if (id.isEmpty()) { u = stock + "/b"; } new URL(u).openStream();';
  assert.deepEqual(calls(await bundle(caller(go(dflt), NET))), [`GET ${PAY}/a`, `GET ${STOCK}/b`]);
  const both = 'String u = pay + "/dead"; if (id.isEmpty()) { u = pay + "/a"; } else if (id.length() > 9) { return "x"; } else { u = stock; u += "/b"; } new URL(u).openStream();';
  assert.deepEqual(calls(await bundle(caller(go(both), NET))), [`GET ${PAY}/a`, `GET ${STOCK}/b`]);
  assert.deepEqual(calls(await bundle(caller(go('new URL(id.isEmpty() ? pay + "/a" : stock + "/b").openStream();'), NET))), [`GET ${PAY}/a`, `GET ${STOCK}/b`]);
  // One that every way overwrites is not.
  const over = 'String u = pay + "/a"; u = stock + "/b"; new URL(u).openStream();';
  assert.deepEqual(calls(await bundle(caller(go(over), NET))), [`GET ${STOCK}/b`]);
});

test('a connection variable used twice: each connection has its own method', async () => {
  const b = await bundle(caller(go('HttpURLConnection c = (HttpURLConnection) new URL(pay + "/o1").openConnection(); c.setRequestMethod("GET"); c.getInputStream();\n c = (HttpURLConnection) new URL(stock + "/o2").openConnection(); c.setRequestMethod("DELETE"); c.getInputStream();'), NET));
  assert.deepEqual(calls(b), [`DELETE ${STOCK}/o2`, `GET ${PAY}/o1`]);
});

// ---- context roots
const S = 'package a;\nimport javax.servlet.annotation.WebServlet;\nimport javax.servlet.http.*;\n@WebServlet("/s")\npublic class S extends HttpServlet { protected void doGet(HttpServletRequest q, HttpServletResponse s) { } }\n';
const rooted = async (tree: Tree) => { const b = await bundle({ 'pom.xml': warPom(), 'src/main/java/a/S.java': S, ...tree }); return { path: b.endpoints.map((e: any) => e.path).join(), text: JSON.stringify((b as any).coverage ?? b) }; };

test('the Dockerfile at the root counts before others; others that disagree leave paths relative', async () => {
  const copy = (n: string) => `FROM tomcat:9\nCOPY target/app.war /usr/local/tomcat/webapps/${n}.war\n`;
  assert.equal((await rooted({ Dockerfile: copy('a#b'), 'docker/old.Dockerfile': copy('zzz') })).path, '/a/b/s');
  const two = await rooted({ 'docker/one.Dockerfile': copy('one'), 'docker/two.Dockerfile': copy('two') });
  assert.equal(two.path, '/s');
  assert.match(two.text, /docker\/one\.Dockerfile/);
  assert.equal((await rooted({ 'docker/one.Dockerfile': copy('one'), 'docker/two.Dockerfile': copy('one') })).path, '/one/s');
});

test('a deploy plugin that only a Maven profile sets up gives a note, not a prefix', async () => {
  const profile = (id: string, conf: string) => warPom(`<profiles><profile><id>dev</id><build><plugins><plugin><artifactId>${id}</artifactId><configuration>${conf}</configuration></plugin></plugins></build></profile></profiles>`);
  for (const [id, conf] of [['tomcat7-maven-plugin', '<path>/dev</path>'], ['jetty-maven-plugin', '<webApp><contextPath>/dev</contextPath></webApp>'], ['cargo-maven3-plugin', '<deployables><deployable><properties><context>dev</context></properties></deployable></deployables>']]) {
    const r = await rooted({ 'pom.xml': profile(id, conf) });
    assert.equal(r.path, '/s', id);
    assert.match(r.text, new RegExp(id), id);
  }
  assert.equal((await rooted({ 'pom.xml': warPom('<build><plugins><plugin><artifactId>tomcat7-maven-plugin</artifactId><configuration><path>/dev</path></configuration></plugin></plugins></build>') })).path, '/dev/s');
});

// ---- Struts
test('Struts 2 wildcard classes: only classes that can be actions', async () => {
  const cls = (name: string, decl: string, body: string) => ({ [`src/main/java/com/acme/${name}.java`]: `package com.acme;\nimport com.opensymphony.xwork2.*;\nimport com.opensymphony.xwork2.interceptor.*;\npublic class ${name} ${decl} { ${body} }\n` });
  const b = await bundle({
    'pom.xml': warPom(),
    'src/main/webapp/WEB-INF/web.xml': '<web-app><filter><filter-name>s</filter-name><filter-class>org.apache.struts2.dispatcher.filter.StrutsPrepareAndExecuteFilter</filter-class></filter><filter-mapping><filter-name>s</filter-name><url-pattern>/*</url-pattern></filter-mapping></web-app>',
    'src/main/resources/struts.xml': '<struts><package name="p" namespace="/a" extends="struts-default"><action name="*_*" class="com.acme.{1}" method="{2}"/></package></struts>',
    ...cls('X', 'extends ActionSupport', 'public String view() { return SUCCESS; } public String del() { return SUCCESS; }'),
    ...cls('Plain', '', 'public String list() { return "success"; }'),
    ...cls('LoginInterceptor', 'extends AbstractInterceptor', 'public String intercept(ActionInvocation i) throws Exception { return i.invoke(); }'),
    ...cls('OrderDao', '', 'public Object find(String id) { return null; }'),
  });
  assert.deepEqual(b.endpoints.map((e: any) => e.path).sort(), ['/a/Plain_list.action', '/a/X_del.action', '/a/X_view.action']);
});
