/**
 * Servlets, filter chains and web.xml security, a Spring MVC war without Spring Boot, and WebSocket entry points
 * (fixtures/java-servlet).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { org } from './org.ts';
import { withTree } from './scan-tree.ts';
import { scan } from '../../cli/src/scan.ts';

const { bundles } = await org('java-servlet');
const all = (k: string) => bundles.flatMap((b) => b[k]);
const ep = (key: string) => {
  const e = all('endpoints').find((x: any) => x.key === key);
  assert.ok(e, `endpoint ${key}; have ${all('endpoints').map((x: any) => x.key).join(', ')}`);
  return e;
};
const fields = (e: any) => e.request_schema.map((f: any) => `${f.location}.${f.name}`);
const svc = (n: string) => all('services').find((s: any) => s.name === n);

test('one endpoint per servlet method and mapping, under the context root', () => {
  assert.deepEqual(all('endpoints').filter((e: any) => e.service === 'portal').map((e: any) => e.key).sort(), [
    'portal|ANY|/portal/*.do',
    'portal|DELETE|/portal/admin/legacy',
    'portal|DELETE|/portal/admin/users',
    'portal|GET|/portal/admin/legacy',
    'portal|GET|/portal/admin/users',
    'portal|GET|/portal/files/**',
    'portal|GET|/portal/metrics',
    'portal|GET|/portal/profile',
    'portal|POST|/portal/files/**',
  ]);
  assert.equal(svc('portal').framework, 'Java Servlet');
});

test('coverage names a servlet outside the source, whose mapping is an endpoint', () => {
  const c = svc('portal').coverage;
  assert.deepEqual([c.expected_endpoints, c.extracted_endpoints], [9, 9]);
  assert.match(c.notes, /\/metrics \(io\.prometheus/);
});

test('request fields read from HttpServletRequest, also in helpers the request is passed to', () => {
  assert.deepEqual(fields(ep('portal|GET|/portal/files/**')), ['path.pathInfo', 'header.Range', 'query.version']);
  assert.deepEqual(fields(ep('portal|POST|/portal/files/**')), ['body.upload', 'body.folder']);
});

test('filters: the token filter covers its pattern only, the encoding filter is not auth', () => {
  const e = ep('portal|GET|/portal/files/**');
  assert.equal(e.authn.mechanism, 'JWT_Custom');
  assert.equal(e.authn.issuer_or_verifier, 'TokenFilter');
  assert.deepEqual(e.authn.citations.map((c: any) => c.file_path.split('/').pop()), ['TokenFilter.java', 'web.xml']);
  assert.equal(ep('portal|ANY|/portal/*.do').authn.mechanism, 'None');
  assert.deepEqual(svc('portal').security_summary.authn_filters, ['TokenFilter']);
});

test('web.xml constraints: roles and login, a method the constraint leaves out, the most specific pattern, nobody', () => {
  const get = ep('portal|GET|/portal/admin/users');
  assert.equal(get.authn.mechanism, 'HTTP_Basic');
  assert.equal(get.authz.model, 'RBAC');
  assert.deepEqual(get.authz.rules, ['security-constraint /admin/* -> admin']);
  assert.equal(get.authz.citations[0].file_path, 'src/main/webapp/WEB-INF/web.xml');
  assert.match(get.authz.citations[0].snippet, /security-constraint/);
  const del = ep('portal|DELETE|/portal/admin/users');
  assert.equal(del.authn.mechanism, 'None');
  assert.match(del.authn.notes, /does not list DELETE/);
  assert.equal(ep('portal|DELETE|/portal/admin/legacy').authz.model, 'Deny_All');
});

test('a servlet that checks the session itself, and JDBC reached from a handler', () => {
  assert.equal(ep('portal|GET|/portal/profile').authn.mechanism, 'Session_Cookie');
  assert.equal(ep('portal|GET|/portal/profile').authz.model, 'Authenticated_Only');
  assert.ok(ep('portal|GET|/portal/admin/users').execution_steps.some((s: any) => s.target_ref === 'portal|SQL|default#audit_log' && s.operation === 'write'));
});

test('Spring MVC war: DispatcherServlet prefix, and a @WebFilter over part of it', () => {
  assert.deepEqual([svc('backoffice').framework, svc('backoffice').detected_by], ['Spring MVC', 'pom.xml packaging=war']);
  assert.deepEqual(all('endpoints').filter((e: any) => e.service === 'backoffice').map((e: any) => e.key).sort(), ['backoffice|GET|/app/health', 'backoffice|GET|/app/invoices/{id}', 'backoffice|POST|/app/invoices']);
  assert.equal(ep('backoffice|GET|/app/invoices/{id}').authn.mechanism, 'Session_Cookie');
  assert.equal(ep('backoffice|GET|/app/health').authn.mechanism, 'None');
  assert.deepEqual(fields(ep('backoffice|POST|/app/invoices')), ['body.number', 'body.amount']);
  assert.deepEqual([svc('backoffice').coverage.expected_endpoints, svc('backoffice').coverage.extracted_endpoints], [3, 3]);
});

test('Spring Security configured outside Java is reported as unknown, not as open or protected', () => {
  const e = ep('ledger|GET|/entries/{year}');
  assert.deepEqual([e.authn.mechanism, e.authz.model], ['Unknown', 'Unknown']);
  assert.match(e.authn.notes, /not in Java configuration/);
});

test('WebSocket entry points: @ServerEndpoint and @MessageMapping by path, not by file and line', () => {
  assert.equal(svc('chat').detected_by, '@SpringBootApplication on ChatApplication');
  const say = ep('chat|N/A|/app/rooms/{room}/say');
  assert.deepEqual([say.protocol, say.method, fields(say).join()], ['WebSocket', 'N/A', 'path.room,body.text']);
  const presence = ep('chat|N/A|/presence/{user}');
  assert.deepEqual([presence.protocol, fields(presence).join()], ['WebSocket', 'body.text,path.user']);
});

// ---- filters are judged by what an anonymous request to the endpoint gets, not by what words they contain

const POM = '<project><artifactId>app</artifactId><packaging>war</packaging></project>';
const IMPORTS = 'package c;\nimport java.io.*;\nimport java.util.*;\nimport javax.servlet.*;\nimport javax.servlet.annotation.*;\nimport javax.servlet.http.*;\n';
const servlet = (at: string, name: string, body = 'protected void doGet(HttpServletRequest req, HttpServletResponse resp) { }', ext = 'HttpServlet') => `${IMPORTS}${at}\npublic class ${name} extends ${ext} {\n${body}\n}`;
const filter = (at: string, name: string, body: string, extra = '') => `${IMPORTS}${at}\npublic class ${name} implements Filter {\n${extra}\npublic void doFilter(ServletRequest rq, ServletResponse rs, FilterChain chain) throws IOException, ServletException {\nHttpServletRequest req = (HttpServletRequest) rq; HttpServletResponse resp = (HttpServletResponse) rs; String path = req.getServletPath();\n${body}\n}\n}`;
const CHECK = 'if (req.getHeader("Authorization") == null) { resp.sendError(401); return; }\nchain.doFilter(rq, rs);';
const PASS = '{ chain.doFilter(rq, rs); return; }';
/** Scans a small project (classes by name, other files by path) and returns "authn / authz" and the notes per "VERB path". */
async function auth(files: Record<string, string>): Promise<Record<string, string> & { notes: any; bundle: any }> {
  const tree = Object.fromEntries(Object.entries({ 'pom.xml': POM, ...files }).map(([k, v]) => [/[./]/.test(k) ? k : `src/main/java/c/${k}.java`, v]));
  const { bundle } = await withTree(tree, (root) => scan(root, 'app'));
  const out: any = { bundle, notes: {} };
  for (const e of bundle.endpoints) {
    const k = `${e.method} ${e.path}`;
    out[k] = `${e.authn.mechanism} / ${e.authz.model}`;
    out.notes[k] = [e.authn.notes, e.authz.notes].filter(Boolean).join('; ');
  }
  return out;
}
const webXml = (s: string) => ({ 'src/main/webapp/WEB-INF/web.xml': `<web-app>${s}</web-app>` });
const OPEN = 'None / None', ON = 'Custom_Filter / Authenticated_Only';
const two = { Admin: servlet('@WebServlet("/admin/x")', 'Admin'), Public: servlet('@WebServlet("/public/x")', 'Public') };

test('a filter that guards one prefix: negated early exit, and the path test in the same condition as the check', async () => {
  for (const body of [`if (!path.startsWith("/admin")) ${PASS}\n${CHECK}`, 'if (path.startsWith("/admin") && req.getHeader("Authorization") == null) { resp.sendError(401); return; }\nchain.doFilter(rq, rs);']) {
    const r = await auth({ ...two, AuthFilter: filter('@WebFilter("/*")', 'AuthFilter', body) });
    assert.deepEqual([r['GET /admin/x'], r['GET /public/x']], [ON, OPEN], body);
    assert.match(r.notes['GET /public/x'], /AuthFilter only checks \/admin/);
  }
});

test('open paths in a Set, a list built in code, an init-param, an else branch, a helper, a pattern and shouldNotFilter', async () => {
  const loop = `for (String e : excluded) if (path.startsWith(e)) ${PASS}\n${CHECK}`;
  const init = 'private String[] excluded;\npublic void init(FilterConfig cfg) { String p = cfg.getInitParameter("excluded"); excluded = p.split(","); }';
  const mapped = (params: string) => webXml(`<filter><filter-name>a</filter-name><filter-class>c.AuthFilter</filter-class>${params}</filter><filter-mapping><filter-name>a</filter-name><url-pattern>/*</url-pattern></filter-mapping>`);
  const cases: Record<string, Record<string, string>> = {
    set: { AuthFilter: filter('@WebFilter("/*")', 'AuthFilter', `if (OPEN.contains(path)) ${PASS}\n${CHECK}`, 'private static final Set<String> OPEN = Set.of("/public/x", "/health");') },
    'new HashSet': { AuthFilter: filter('@WebFilter("/*")', 'AuthFilter', `if (OPEN.stream().anyMatch(path::startsWith)) ${PASS}\n${CHECK}`, 'private static final Set<String> OPEN = new HashSet<>(Arrays.asList("/public", "/health"));') },
    'static block': { AuthFilter: filter('@WebFilter("/*")', 'AuthFilter', `if (OPEN.stream().anyMatch(p -> path.startsWith(p))) ${PASS}\n${CHECK}`, 'private static final List<String> OPEN = new ArrayList<>();\nstatic { OPEN.add("/public"); }') },
    'init-param': { AuthFilter: filter('', 'AuthFilter', loop, init), ...mapped('<init-param><param-name>excluded</param-name><param-value>/public,/health</param-value></init-param>') },
    'annotation init-param, index loop': { AuthFilter: filter('@WebFilter(urlPatterns = "/*", initParams = @WebInitParam(name = "excluded", value = "/public,/health"))', 'AuthFilter', `for (int i = 0; i < excluded.length; i++) { if (path.startsWith(excluded[i])) ${PASS} }\n${CHECK}`, init) },
    else: { AuthFilter: filter('@WebFilter("/*")', 'AuthFilter', 'if (path.startsWith("/public")) { chain.doFilter(rq, rs); } else if (req.getHeader("Authorization") == null) { resp.sendError(401); } else { chain.doFilter(rq, rs); }') },
    helper: { AuthFilter: filter('@WebFilter("/*")', 'AuthFilter', `boolean open = isOpen(req);\nif (open) ${PASS}\n${CHECK}`, 'private boolean isOpen(HttpServletRequest r) { String u = r.getRequestURI().substring(r.getContextPath().length()); return u.equals("/login") || u.matches("/public/.*"); }') },
    shouldNotFilter: { AuthFilter: `${IMPORTS}@WebFilter("/*")\npublic class AuthFilter extends OncePerRequestFilter {\nprotected boolean shouldNotFilter(HttpServletRequest r) { return r.getServletPath().startsWith("/public"); }\nprotected void doFilterInternal(HttpServletRequest rq, HttpServletResponse rs, FilterChain chain) throws IOException, ServletException {\nHttpServletRequest req = rq; HttpServletResponse resp = rs;\n${CHECK}\n}\n}` },
  };
  for (const [name, files] of Object.entries(cases)) {
    const r = await auth({ ...two, ...files });
    assert.deepEqual([r['GET /admin/x'], r['GET /public/x']], [ON, OPEN], name);
    assert.match(r.notes['GET /public/x'], /AuthFilter lets \/public/, name);
  }
});

test('an exemption that cannot be read makes the result unknown and says which condition', async () => {
  const r = await auth({ ...two, AuthFilter: filter('@WebFilter("/*")', 'AuthFilter', `if (excluded.contains(path)) ${PASS}\n${CHECK}`, '@Value("${open.paths}") private List<String> excluded;') });
  assert.equal(r['GET /admin/x'], 'Unknown / Unknown');
  assert.match(r.notes['GET /admin/x'], /excluded\.contains\(path\)/);
  const some = await auth({ F: servlet('@WebServlet("/files/*")', 'F'), AuthFilter: filter('@WebFilter("/*")', 'AuthFilter', `if (path.startsWith("/files/pub")) ${PASS}\n${CHECK}`) });
  assert.equal(some['GET /files/**'], ON);
  assert.match(some.notes['GET /files/**'], /lets some of these URLs through/);
  // A spoofable header that skips the check, and a switch in the configuration.
  const x = { X: servlet('@WebServlet("/x")', 'X') };
  assert.equal((await auth({ ...x, AuthFilter: filter('@WebFilter("/*")', 'AuthFilter', `if ("1".equals(req.getHeader("X-Internal"))) ${PASS}\n${CHECK}`) }))['GET /x'], 'Unknown / Unknown');
  const flag = await auth({ ...x, AuthFilter: filter('@WebFilter("/*")', 'AuthFilter', `if (!enabled) ${PASS}\n${CHECK}`, 'private boolean enabled;\npublic void init(FilterConfig c) { enabled = Settings.get("auth"); }') });
  assert.equal(flag['GET /x'], ON);
  assert.match(flag.notes['GET /x'], /also depends on enabled/);
});

test('a filter that never turns an anonymous request away is not authentication', async () => {
  const orders = { Orders: servlet('@WebServlet("/orders")', 'Orders') };
  const optional = await auth({ ...orders, JwtFilter: filter('@WebFilter("/*")', 'JwtFilter', 'String h = req.getHeader("Authorization"); if (h != null) { try { req.setAttribute("user", Jwts.parser().parseClaimsJws(h)); } catch (JwtException e) { log.warn("bad"); } } chain.doFilter(rq, rs);') });
  assert.equal(optional['GET /orders'], OPEN);
  assert.match(optional.notes['GET /orders'], /JwtFilter reads the Authorization header, verifies a JWT, but lets requests without credentials through/);
  const others = {
    AuditFilter: 'String u = req.getRemoteUser(); try { chain.doFilter(rq, rs); } catch (ServletException e) { throw e; } finally { if (resp.getStatus() == 403 || resp.getStatus() == 401) log.warn("denied " + u); }',
    XssSecurityFilter: 'String v = req.getParameter("q"); if (v.contains("<script")) { resp.sendError(403); return; } chain.doFilter(rq, rs);',
    // No return after the rejection: the chain still runs.
    LeakyAuthFilter: 'if (req.getHeader("Authorization") == null) { resp.sendError(401); } chain.doFilter(rq, rs);',
  };
  for (const [name, body] of Object.entries(others)) {
    const r = await auth({ ...orders, [name]: filter('@WebFilter("/*")', name, body) });
    assert.equal(r['GET /orders'], OPEN, name);
    if (name !== 'LeakyAuthFilter') assert.deepEqual(r.bundle.services[0].security_summary.authn_filters, [], name);
  }
});

test('filters that do reject stay protected: verification that throws, cookies, a library check, a login redirect', async () => {
  const bodies: Record<string, [string, string]> = {
    'try / catch': ['JWT_Custom', 'try { Jwts.parser().parseClaimsJws(req.getHeader("Authorization")); chain.doFilter(rq, rs); } catch (JwtException e) { resp.sendError(401); }'],
    cookie: ['Session_Cookie', 'String t = null; for (Cookie k : req.getCookies()) { if (k.getName().equals("SID")) t = k.getValue(); } if (t == null) { resp.sendRedirect("/login"); return; } chain.doFilter(rq, rs);'],
    'uncaught exception': ['JWT_Custom', 'jwtUtil.verify(req.getHeader("Authorization")); chain.doFilter(rq, rs);'],
    library: ['Custom_Filter', 'if (!authService.isSignedIn(req)) { resp.sendError(401); return; } chain.doFilter(rq, rs);'],
    redirect: ['Session_Cookie', 'HttpSession s = req.getSession(false); boolean in = s != null && s.getAttribute("user") != null; if (in) { chain.doFilter(rq, rs); } else { resp.sendRedirect(req.getContextPath() + "/login.jsp"); }'],
  };
  for (const [name, [mechanism, body]] of Object.entries(bodies)) {
    const r = await auth({ Orders: servlet('@WebServlet("/orders")', 'Orders'), AuthFilter: filter('@WebFilter("/*")', 'AuthFilter', body) });
    assert.equal(r['GET /orders'], `${mechanism} / Authenticated_Only`, name);
  }
});

test('session use in a servlet is a sign-in check only when it turns anonymous callers away', async () => {
  const post = (b: string) => `protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException { ${b} }`;
  const r = await auth({
    Cart: servlet('@WebServlet("/cart")', 'Cart', post('Cart cart = (Cart) req.getSession().getAttribute("cart"); if (cart == null) { cart = new Cart(); req.getSession().setAttribute("cart", cart); } cart.add(req.getParameter("sku")); resp.sendRedirect("cart.jsp");')),
    Login: servlet('@WebServlet("/login")', 'Login', post('String next = (String) req.getSession().getAttribute("next"); User u = users.find(req.getParameter("u"), req.getParameter("p")); if (u == null) { resp.sendError(401); return; } req.getSession().setAttribute("user", u); resp.sendRedirect(next);')),
    Logout: servlet('@WebServlet("/logout")', 'Logout', post('HttpSession s = req.getSession(false); if (s != null) { s.getAttribute("user"); s.invalidate(); } resp.sendRedirect("/login.jsp");')),
    Action: servlet('@WebServlet("/action")', 'Action', post('if ("login".equals(req.getParameter("do"))) { login(); return; } if (req.getSession().getAttribute("user") == null) { resp.sendRedirect("/login"); return; } go();')),
    Pay: servlet('@WebServlet("/pay")', 'Pay', post('if (req.getSession().getAttribute("user") == null) { resp.sendRedirect("/login.jsp"); return; } pay();')),
  });
  assert.deepEqual([r['POST /cart'], r['POST /login'], r['POST /logout'], r['POST /pay']], [OPEN, OPEN, OPEN, 'Session_Cookie / Authenticated_Only']);
  assert.equal(r['POST /action'], 'Unknown / Unknown', 'one branch checks, another does not');
});

test('url-patterns as the container reads them: "/" on a filter is one URL, "/x/**" is not a wildcard', async () => {
  const F = filter('', 'AuthFilter', CHECK);
  const map = (p: string) => webXml(`<filter><filter-name>f</filter-name><filter-class>c.AuthFilter</filter-class></filter><filter-mapping><filter-name>f</filter-name><url-pattern>${p}</url-pattern></filter-mapping>`);
  const O = { Orders: servlet('@WebServlet("/orders/*")', 'Orders'), AuthFilter: F };
  const slash = await auth({ ...O, ...map('/') });
  assert.equal(slash['GET /orders/**'], OPEN);
  assert.match(slash.notes['GET /orders/**'], /filter mapping "\/" .*only/);
  const ant = await auth({ ...O, ...map('/orders/**') });
  assert.equal(ant['GET /orders/**'], OPEN);
  assert.match(ant.notes['GET /orders/**'], /"\/orders\/\*\*" is not a wildcard/);
  assert.equal((await auth({ ...O, ...map('/orders/*') }))['GET /orders/**'], ON);
  const constraint = await auth({ ...O, ...webXml('<security-constraint><web-resource-collection><url-pattern>/orders/**</url-pattern></web-resource-collection><auth-constraint><role-name>admin</role-name></auth-constraint></security-constraint><login-config><auth-method>BASIC</auth-method></login-config>') });
  assert.equal(constraint['GET /orders/**'], OPEN);
  assert.match(constraint.notes['GET /orders/**'], /not a wildcard/);
});

test('Spring Boot runs a @WebFilter only with @ServletComponentScan; context path stripped before matching', async () => {
  const boot = (scan: string) => ({
    'pom.xml': '<project><artifactId>app</artifactId></project>',
    'src/main/resources/application.properties': 'server.servlet.context-path=/shop\n',
    Main: `package c;\n@SpringBootApplication\n${scan}\npublic class Main { }`,
    Orders: 'package c;\n@RestController\npublic class Orders {\n@GetMapping("/api/orders")\npublic String all() { return ""; }\n}',
    AuthFilter: filter('@WebFilter("/api/*")', 'AuthFilter', CHECK),
  });
  const without = await auth(boot(''));
  assert.equal(without['GET /shop/api/orders'], OPEN);
  assert.match(without.bundle.services[0].security_summary.notes, /@ServletComponentScan.*AuthFilter/);
  assert.equal((await auth(boot('@ServletComponentScan')))['GET /shop/api/orders'], ON);
});

test('only the Spring Security modules that build a filter chain count as Spring Boot default security', async () => {
  const boot = (artifact: string) => auth({
    'pom.xml': `<project><artifactId>app</artifactId><dependencies><dependency><artifactId>${artifact}</artifactId></dependency></dependencies></project>`,
    Main: 'package c;\n@SpringBootApplication\npublic class Main { }',
    Orders: 'package c;\n@RestController\npublic class Orders {\n@GetMapping("/orders")\npublic String all() { return ""; }\n}',
    R: 'package c;\nimport javax.ws.rs.*;\n@Path("/r")\npublic class R {\n@GET\npublic String r() { return ""; }\n}',
  });
  const crypto = await boot('spring-security-crypto');
  assert.deepEqual([crypto['GET /orders'], crypto['GET /r']], [OPEN, OPEN]);
  const starter = await boot('spring-boot-starter-security');
  assert.deepEqual([starter['GET /orders'], starter['GET /r']], ['HTTP_Basic / Authenticated_Only', 'HTTP_Basic / Authenticated_Only']);
});

test('a constraint on some HTTP methods does not protect a servlet that overrides service()', async () => {
  const r = await auth({
    A: servlet('@WebServlet("/admin")', 'A', 'protected void service(HttpServletRequest req, HttpServletResponse resp) { }'),
    ...webXml('<security-constraint><web-resource-collection><url-pattern>/admin</url-pattern><http-method>GET</http-method></web-resource-collection><auth-constraint><role-name>admin</role-name></auth-constraint></security-constraint><login-config><auth-method>BASIC</auth-method></login-config>'),
  });
  assert.equal(r['ANY /admin'], OPEN);
  assert.match(r.notes['ANY /admin'], /security-constraint \/admin covers only GET/);
});

test('@WebFilter: dispatcher types without REQUEST, and a mapping by filter name in web.xml', async () => {
  const O = { Orders: servlet('@WebServlet("/orders")', 'Orders') };
  assert.equal((await auth({ ...O, AuthFilter: filter('@WebFilter(urlPatterns = "/*", dispatcherTypes = DispatcherType.FORWARD)', 'AuthFilter', CHECK) }))['GET /orders'], OPEN);
  assert.equal((await auth({ ...O, AuthFilter: filter('@WebFilter(urlPatterns = "/*", dispatcherTypes = {DispatcherType.REQUEST, DispatcherType.FORWARD})', 'AuthFilter', CHECK) }))['GET /orders'], ON);
  const named = await auth({ ...O, AuthFilter: filter('@WebFilter(filterName = "AuthFilter")', 'AuthFilter', CHECK), ...webXml('<filter-mapping><filter-name>AuthFilter</filter-name><url-pattern>/*</url-pattern></filter-mapping>') });
  assert.equal(named['GET /orders'], ON);
});

test('one web root per environment: the default one counts, the other is named', async () => {
  const secured = '<web-app><security-constraint><web-resource-collection><url-pattern>/*</url-pattern></web-resource-collection><auth-constraint><role-name>admin</role-name></auth-constraint></security-constraint><login-config><auth-method>BASIC</auth-method></login-config></web-app>';
  const r = await auth({ Orders: servlet('@WebServlet("/orders")', 'Orders'), ...webXml(''), 'src/main/webapp-secure/WEB-INF/web.xml': secured });
  assert.equal(r['GET /orders'], OPEN);
  assert.match(r.bundle.services[0].security_summary.notes, /webapp-secure\/WEB-INF\/web\.xml/);
});

test('a session check in the service() of a base servlet covers its doGet', async () => {
  const base = `${IMPORTS}public abstract class Base extends HttpServlet {\nprotected void service(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException { if (req.getSession().getAttribute("user") == null) { resp.sendRedirect("/login"); return; } super.service(req, resp); }\n}`;
  const r = await auth({ Base: base, A: servlet('@WebServlet("/acct")', 'A', undefined, 'Base') });
  assert.equal(r['GET /acct'], 'Session_Cookie / Authenticated_Only');
});

test('isUserInRole is authorization only when the handler refuses without the role', async () => {
  const get = (b: string) => `protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException { ${b} }`;
  const r = await auth({
    Home: servlet('@WebServlet("/home")', 'Home', get('if (req.isUserInRole("admin")) { req.setAttribute("showAdmin", true); } req.getRequestDispatcher("h.jsp").forward(req, resp);')),
    Users: servlet('@WebServlet("/users")', 'Users', get('if (!req.isUserInRole("admin")) { resp.sendError(HttpServletResponse.SC_FORBIDDEN); return; } list();')),
  });
  assert.equal(r['GET /home'], OPEN);
  assert.match(r.notes['GET /home'], /isUserInRole\(admin\) .*does not refuse/);
  assert.equal(r['GET /users'], 'Unknown / RBAC');
});
