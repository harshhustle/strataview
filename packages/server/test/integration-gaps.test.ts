/** Where the packs meet: one folder with an app and a server, one line with two calls, renames, and the checks the Node pack walks. */
import test from 'node:test';
import assert from 'node:assert/strict';
import { scan } from '../../cli/src/scan.ts';
import { buildFlow } from '../src/flows.ts';
import { express, modelOf, withTree, type Tree } from './scan-tree.ts';

const scanTree = (tree: Tree, opts = {}) => withTree(tree, async (root) => (await scan(root, undefined, undefined, undefined, opts)).bundle as any);

const MIX: Tree = {
  'mix/package.json': { name: 'mix', dependencies: { express: '4', axios: '1', react: '18', 'react-dom': '18' } },
  'mix/index.html': '<script type="module" src="/main.jsx"></script>',
  'mix/server.js': `const express = require('express');\nconst app = express();\napp.get('/api/things', (req, res) => res.json([]));\napp.listen(3000);\n`,
  'mix/main.jsx': `import { createRoot } from 'react-dom/client';\nimport { load } from './load';\ncreateRoot(document.getElementById('root')).render(<button onClick={load}>x</button>);\n`,
  'mix/api.js': `import axios from 'axios';\nexport const api = axios.create({});\n`,
  'mix/load.js': `import { api } from './api';\nexport const load = () => { api.post('/api/things', { a: 1 }); setInterval(() => api.get('/api/poll', {}), 5000); };\n`,
};

test('a browser app and a server in one folder are two services, and neither reads the other\'s files', async () => {
  const b = await scanTree(MIX);
  assert.deepEqual(b.services.map((s: any) => s.name).sort(), ['mix', 'mix-web']);
  assert.deepEqual(b.endpoints.map((e: any) => e.key), ['mix|GET|/api/things']);
  assert.deepEqual(b.outbound_calls.map((c: any) => [c.key, c.method, c.url_template]), [
    ['mix/load.js:2@mix-web', 'POST', '/api/things'],
    ['mix/load.js:2@mix-web#2', 'GET', '/api/poll'],
  ]);
});

test('two different calls on one line are both kept, and both link', async () => {
  const b = await scanTree({
    ...express('shop', 'shop', '/buy', `await axios.get('http://stock/items'); await axios.get('http://price/list');`),
    ...express('stock', 'stock', '/items'), ...express('price', 'price', '/list'),
  });
  const calls = b.outbound_calls.filter((c: any) => c.service === 'shop');
  assert.equal(new Set(calls.map((c: any) => c.key)).size, 2);
  const m = modelOf(b);
  assert.deepEqual(calls.map((c: any) => m.edges.find((e) => e.call_key === c.key)?.to_endpoint).sort(), ['price|GET|/list', 'stock|GET|/items']);
});

const JWT_CHECKS: Record<string, [string, 'JWT_Custom' | 'None']> = {
  'a missing header read as an empty text': [`const token = (req.headers.authorization || '').replace('Bearer ', ''); try { req.user = jwt.verify(token, K); } catch (e) { return res.status(401).end(); } next();`, 'JWT_Custom'],
  'the same with a pattern': [`const token = (req.headers.authorization || '').replace(/^Bearer /, ''); try { req.user = jwt.verify(token, K); } catch (e) { return res.status(401).end(); } next();`, 'JWT_Custom'],
  'a token taken out by a pattern': [`const m = /^Bearer (.+)$/.exec(req.headers.authorization || ''); if (!m) return res.status(401).end(); try { req.user = jwt.verify(m[1], K); } catch (e) { return res.status(401).end(); } next();`, 'JWT_Custom'],
  'a token set inside an if': [`let token; if (req.headers.authorization && req.headers.authorization.startsWith('Bearer')) token = req.headers.authorization.split(' ')[1]; if (!token) return res.status(401).end(); try { req.user = jwt.verify(token, K); next(); } catch (e) { return next(e); }`, 'JWT_Custom'],
  'a failed check that is swallowed': [`const token = (req.headers.authorization || '').replace('Bearer ', ''); try { req.user = jwt.verify(token, K); } catch (e) { } next();`, 'None'],
  'no token goes on': [`let token; if (req.headers.authorization) token = req.headers.authorization.split(' ')[1]; if (!token) return next(); try { req.user = jwt.verify(token, K); next(); } catch (e) { res.status(401).end(); }`, 'None'],
  'a token that is only decoded': [`let token = ''; if (req.headers.authorization && req.headers.authorization.startsWith('Bearer')) token = req.headers.authorization.split(' ')[1]; if (!token) return res.status(401).end(); req.user = jwt.decode(token); next();`, 'None'],
  'a token that is only looked at': [`const m = (req.headers.authorization || '').match(/^Bearer (.+)$/); if (!m) return res.status(401).end(); req.token = m[1]; next();`, 'None'],
};
for (const [name, [body, want]] of Object.entries(JWT_CHECKS)) test(`Express token check: ${name} is ${want}`, async () => {
  const b = await scanTree({
    'a/package.json': { name: 'a', dependencies: { express: '4', jsonwebtoken: '9' } },
    'a/auth.js': `const jwt = require('jsonwebtoken');\nconst K = process.env.K;\nexports.requireAuth = (req, res, next) => { ${body} };\n`,
    'a/index.js': `const app = require('express')();\nconst { requireAuth } = require('./auth');\napp.get('/x', requireAuth, (req, res) => res.json({}));\napp.listen(1);\n`,
  });
  assert.equal(b.endpoints[0].authn.mechanism, want, b.endpoints[0].authn.notes);
});

test('C#: [AllowAnonymous] on the controller wins over [Authorize] on the action', async () => {
  const b = await scanTree({
    'api/api.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>',
    'api/Program.cs': 'var b = WebApplication.CreateBuilder(args);\nb.Services.AddControllers();\nvar app = b.Build();\napp.UseAuthentication();\napp.UseAuthorization();\napp.MapControllers();\napp.Run();\n',
    'api/C.cs': '[ApiController]\n[AllowAnonymous]\n[Route("a")]\npublic class AController : ControllerBase {\n  [Authorize]\n  [HttpGet("x")]\n  public string X() => "";\n}\n[ApiController]\n[Route("b")]\npublic class BController : ControllerBase {\n  [Authorize]\n  [HttpGet("x")]\n  public string X() => "";\n}\n',
  });
  const auth = (p: string) => b.endpoints.find((e: any) => e.path === p).authn.mechanism;
  assert.equal(auth('/a/x'), 'None');
  assert.notEqual(auth('/b/x'), 'None');
});

test('FastAPI: a database session is not a login', async () => {
  const b = await scanTree({
    'py/requirements.txt': 'fastapi\n',
    'py/main.py': `from fastapi import FastAPI, Depends, HTTPException, Cookie\napp = FastAPI()\ndef get_session():\n    with Session(engine) as s:\n        yield s\ndef require_session(sid: str = Cookie(None)):\n    if not lookup(sid):\n        raise HTTPException(401)\n@app.get("/open")\ndef a(s = Depends(get_session)):\n    return 1\n@app.get("/shut")\ndef c(s = Depends(require_session)):\n    return 1\n`,
  });
  const auth = (p: string) => b.endpoints.find((e: any) => e.path === p).authn.mechanism;
  assert.equal(auth('/open'), 'None');
  assert.notEqual(auth('/shut'), 'None');
});

const SOAP: Tree = {
  'billing/pom.xml': '<project><groupId>x</groupId><artifactId>billing</artifactId><packaging>war</packaging><dependencies><dependency><groupId>org.apache.cxf</groupId><artifactId>cxf-rt-frontend-jaxws</artifactId></dependency></dependencies></project>',
  'billing/src/main/webapp/META-INF/context.xml': '<Context path=""/>',
  'billing/src/main/webapp/WEB-INF/web.xml': '<web-app version="3.0"><context-param><param-name>contextConfigLocation</param-name><param-value>/WEB-INF/cxf.xml</param-value></context-param><listener><listener-class>org.springframework.web.context.ContextLoaderListener</listener-class></listener><servlet><servlet-name>cxf</servlet-name><servlet-class>org.apache.cxf.transport.servlet.CXFServlet</servlet-class></servlet><servlet-mapping><servlet-name>cxf</servlet-name><url-pattern>/services/*</url-pattern></servlet-mapping></web-app>',
  'billing/src/main/webapp/WEB-INF/cxf.xml': '<beans xmlns="http://www.springframework.org/schema/beans" xmlns:jaxws="http://cxf.apache.org/jaxws"><jaxws:endpoint id="o" implementor="x.OrdersWs" address="/orders"/></beans>',
  'billing/src/main/java/x/OrdersWs.java': 'package x;\nimport jakarta.jws.*;\n@WebService\npublic class OrdersWs { @WebMethod public String getOrder(String id) { return id; } }\n',
};
test('a call to the address of a SOAP service links to its operation', async () => {
  const b = await scanTree({ ...SOAP, ...express('shop', 'shop', '/buy', `await axios.post('http://billing/services/orders', '<x/>');`) });
  const e = modelOf(b).edges.find((x) => x.from_service === 'shop');
  assert.equal(e?.status, 'linked');
  assert.match(e!.to_endpoint!, /^billing\|POST\|\/services\/orders getOrder$/);
});

test('a topic nobody listens to is not an unresolved call', async () => {
  const b = await scanTree({
    'pub/package.json': { name: 'pub', dependencies: { express: '4', kafkajs: '2' } },
    'pub/index.js': `const express = require('express');\nconst { Kafka } = require('kafkajs');\nconst producer = new Kafka({ brokers: ['k:9092'] }).producer();\nconst app = express();\napp.post('/go', async (req, res) => { await producer.send({ topic: 'nobody', messages: [{ value: 'x' }] }); res.json({}); });\napp.listen(1);\n`,
  });
  assert.equal(b.outbound_calls.length, 1);
  assert.equal(buildFlow(modelOf(b), 'pub|POST|/go').summary.unresolved, 0);
});

const EVERY_KIND: Tree = {
  ...SOAP, ...MIX,
  'claims/pom.xml': '<project><groupId>x</groupId><artifactId>claims</artifactId><packaging>war</packaging><dependencies><dependency><groupId>org.apache.struts</groupId><artifactId>struts2-core</artifactId></dependency></dependencies></project>',
  'claims/src/main/webapp/WEB-INF/web.xml': '<web-app version="3.0"><filter><filter-name>s</filter-name><filter-class>org.apache.struts2.dispatcher.filter.StrutsPrepareAndExecuteFilter</filter-class></filter><filter-mapping><filter-name>s</filter-name><url-pattern>/*</url-pattern></filter-mapping></web-app>',
  'claims/src/main/resources/struts.xml': '<struts><package name="d" namespace="/claims" extends="struts-default"><action name="submit" class="x.SubmitAction"/></package></struts>',
  'claims/src/main/java/x/SubmitAction.java': 'package x;\npublic class SubmitAction extends com.opensymphony.xwork2.ActionSupport { public String execute() { return "success"; } }\n',
  'nux/package.json': { name: 'nux', dependencies: { nuxt: '3' } },
  'nux/nuxt.config.ts': 'export default defineNuxtConfig({});\n',
  'nux/server/api/a.get.ts': `export default defineEventHandler(async () => { return await $fetch('http://mix/api/things'); });\n`,
  'kit/package.json': { name: 'kit', dependencies: { '@sveltejs/kit': '2', svelte: '4' } },
  'kit/src/routes/api/b/+server.ts': `export async function GET() { const r = await fetch('http://mix/api/things'); return new Response(await r.text()); }\n`,
  'chat/requirements.txt': 'django\nchannels\n',
  'chat/chat/asgi.py': 'from channels.routing import ProtocolTypeRouter, URLRouter\nfrom django.urls import path\nfrom .consumers import C\napplication = ProtocolTypeRouter({"websocket": URLRouter([path("ws/a/", C.as_asgi())])})\n',
  'chat/chat/consumers.py': 'from channels.generic.websocket import AsyncJsonWebsocketConsumer\nclass C(AsyncJsonWebsocketConsumer):\n    async def connect(self):\n        await self.accept()\n    async def receive_json(self, content):\n        await self.send_json({"a": 1})\n',
};
/** The same tree with every service in a folder called "api", so that each name has to come from its manifest. */
const generic = (t: Tree): Tree => Object.fromEntries(Object.entries(t).map(([f, x]) => [f.replace(/^([^/]+)\//, '$1/api/'), x]));
for (const [how, tree, prefix] of [['--service-prefix', EVERY_KIND, 'acme-'], ['a name taken from the manifest', generic(EVERY_KIND), '']] as const) test(`every kind of endpoint survives ${how}: all references follow the new names`, async () => {
  const b = await scanTree(tree, prefix ? { servicePrefix: prefix } : {});
  const names = new Set(b.services.map((s: any) => s.name)), keys = new Set(b.endpoints.map((e: any) => e.key));
  if (!prefix) for (const n of ['billing', 'claims', 'nux', 'kit', 'mix']) assert.ok(names.has(n), `${n}: ${[...names]}`);
  assert.ok([...names].every((n: any) => n.startsWith(prefix)), [...names].join());
  for (const p of ['/services/orders getOrder', '/claims/submit.action', '/api/a', '/api/b', '/ws/a', '/api/things']) assert.ok(b.endpoints.some((e: any) => e.path === p), p);
  for (const e of b.endpoints) {
    assert.ok(names.has(e.service) && e.key.startsWith(`${e.service}|`), e.key);
    for (const s of e.execution ?? []) if (s.target_ref && /@/.test(s.target_ref)) assert.ok(b.outbound_calls.some((c: any) => c.key === s.target_ref), `${e.key} -> ${s.target_ref}`);
  }
  for (const c of b.outbound_calls) {
    assert.ok(names.has(c.service), c.key);
    if (c.source_endpoint) assert.ok(keys.has(c.source_endpoint), `${c.key} from ${c.source_endpoint}`);
    const at = c.key.split('@').pop()!.replace(/#\d+$/, '');
    assert.ok(keys.has(at) || names.has(at), c.key);
  }
});
