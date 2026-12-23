/**
 * Scanner and server together: one monorepo with a multi-module Maven war, a servlet war, a React app, an Express and
 * socket.io server in a folder called "node", and a Rails app no pack reads. Plus the linker, coverage and checkout
 * rules such a repo needs.
 */
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { execFileSync } from 'node:child_process';
import { express, modelOf, withTree, writeTree, type Tree } from './scan-tree.ts';

const tmp = mkdtempSync(path.join(tmpdir(), 'sv-e2e-'));
process.env.STRATAVIEW_DATA_DIR = path.join(tmp, 'data');
delete process.env.DATABASE_URL;
const { openDb } = await import('../src/db.ts');
const { Store } = await import('../src/store.ts');
const { ModelCache } = await import('../src/model.ts');
const { checkouts } = await import('../src/nav.ts');
const { toCycloneDx } = await import('../src/cbom.ts');
const { cbomToBundle } = await import('../src/cbom-import.ts');
const { pathScore } = await import('../src/linker.ts');
const { scan } = await import('../../cli/src/scan.ts');
let db: Awaited<ReturnType<typeof openDb>>;
let store: InstanceType<typeof Store>;
before(async () => { db = await openDb(); store = new Store(db); });
after(async () => { await db.close(); rmSync(tmp, { recursive: true, force: true }); });

const pom = (artifact: string, packaging: string, rest = '', parent = true) =>
  `<project>${parent ? '<parent><groupId>com.acme</groupId><artifactId>platform</artifactId><version>1</version></parent>' : '<groupId>com.acme</groupId>'}<artifactId>${artifact}</artifactId><version>1</version><packaging>${packaging}</packaging>${rest}</project>`;
const deps = (...d: string[]) => `<dependencies>${d.map((x) => { const [g, a] = x.split(':'); return `<dependency><groupId>${g}</groupId><artifactId>${a}</artifactId></dependency>`; }).join('')}</dependencies>`;

const MONO: Tree = {
  'platform/pom.xml': pom('platform', 'pom', '<modules><module>core</module><module>orders-rest</module><module>orders-war</module></modules>', false),
  'platform/core/pom.xml': pom('core', 'jar'),
  'platform/core/src/main/java/com/acme/core/Order.java': 'package com.acme.core;\nimport javax.persistence.*;\n@Entity @Table(name="orders") public class Order { @Id Long id; String email; }',
  'platform/core/src/main/java/com/acme/core/OrderDao.java': `package com.acme.core;
import javax.persistence.*;
public class OrderDao {
  @PersistenceContext EntityManager em;
  public Order find(long id) { return em.find(Order.class, id); }
  public byte[] sum(byte[] b) throws Exception { return java.security.MessageDigest.getInstance("MD5").digest(b); }
}`,
  'platform/orders-rest/pom.xml': pom('orders-rest', 'jar', deps('com.acme:core', 'org.glassfish.jersey.core:jersey-server')),
  'platform/orders-rest/src/main/java/com/acme/rest/OrderResource.java': `package com.acme.rest;
import javax.ws.rs.*;
import javax.inject.Inject;
import com.acme.core.*;
@Path("/orders") public class OrderResource {
  @Inject OrderDao dao;
  @GET @Path("/{id}") public Order get(@PathParam("id") long id) { return dao.find(id); }
}`,
  'platform/orders-war/pom.xml': pom('orders-war', 'war', deps('com.acme:orders-rest')),
  'platform/orders-war/src/main/java/com/acme/App.java': 'package com.acme;\nimport javax.ws.rs.*;\nimport javax.ws.rs.core.Application;\n@ApplicationPath("/api") public class App extends Application {}',
  'portal/pom.xml': pom('portal', 'war', deps('javax.servlet:javax.servlet-api'), false),
  'portal/src/main/java/com/acme/portal/FileServlet.java': `package com.acme.portal;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.*;
@WebServlet("/files/*") public class FileServlet extends HttpServlet {
  protected void doGet(HttpServletRequest req, HttpServletResponse resp) { resp.getWriter().print(req.getParameter("name")); }
}`,
  'storefront/package.json': { name: 'storefront', dependencies: { react: '18', 'react-dom': '18', axios: '1', 'socket.io-client': '4' } },
  'storefront/index.html': '<div id="root"></div>',
  'storefront/src/main.jsx': `import { createRoot } from 'react-dom/client';
import axios from 'axios';
import { io } from 'socket.io-client';
const socket = io('/chat');
socket.on('chat:new', (m) => console.log(m));
const App = () => {
  const load = () => axios.get('/api/orders/5');
  const file = () => fetch('/files/a/report.pdf');
  const say = () => socket.emit('chat:send', { text: 'x' });
  return <button onClick={load} onBlur={file} onFocus={say} />;
};
createRoot(document.getElementById('root')).render(<App />);`,
  'node/package.json': { name: '@acme/payments', dependencies: { express: '4', 'socket.io': '4', axios: '1', pg: '8' } },
  'node/.env': 'PORTAL_URL=http://portal:8080\n',
  'node/index.js': `const express = require('express');
const axios = require('axios');
const { Server } = require('socket.io');
const { Pool } = require('pg');
const db = new Pool();
const app = express();
app.post('/payments', async (req, res) => {
  await axios.get(\`\${process.env.PORTAL_URL}/files/invoices/1.pdf\`);
  res.json({});
});
const server = require('http').createServer(app);
const io = new Server(server);
io.of('/chat').on('connection', (socket) => {
  socket.on('chat:send', async (m) => {
    await db.query('INSERT INTO chat(text) VALUES($1)', [m.text]);
    io.of('/chat').emit('chat:new', m);
  });
});
server.listen(3000);`,
  'admin/Gemfile': "gem 'rails'\n",
  'admin/config/routes.rb': 'Rails.application.routes.draw do\n  resources :users\nend\n',
  '.env': 'SHARED_HOST=http://nobody\n',
  'docker-compose.yml': 'services:\n  pay:\n    image: acme/payments\n    environment:\n      LEVEL: info\n  db:\n    image: postgres\n    environment:\n      PGDATA: /data\n',
};
const edges = (m: any) => m.edges.map((e: any) => `${e.from_endpoint ?? e.from_service} -> ${e.to_endpoint ?? e.to_service} ${e.status}`).sort();

test('a mixed monorepo: endpoints, names, links across stacks, and what was skipped', () =>
  withTree(MONO, async (root) => {
    const { bundle, report } = await scan(root, 'mono');
    assert.deepEqual(bundle.services.map((s: any) => [s.name, s.repo_path]), [['orders-war', 'platform/orders-war'], ['portal', 'portal'], ['payments', 'node'], ['storefront', 'storefront']]);
    assert.ok(bundle.services.every((s: any) => s.detected_by));
    const want = [
      'payments|POST|/payments -> portal|GET|/files/** linked',
      'payments|WS|/chat chat:send -> storefront service_only',
      'storefront -> orders-war|GET|/api/orders/{id} linked',
      'storefront -> payments|WS|/chat chat:send linked',
      'storefront -> payments|WS|/chat linked',
      'storefront -> portal|GET|/files/** linked',
    ];
    assert.deepEqual(edges(modelOf(bundle)), want);
    // The jars of the war belong to it: their crypto is found, and they are not "outside every service".
    assert.deepEqual(bundle.crypto_assets.map((a: any) => [a.service, a.algorithm]), [['orders-war', 'MD5']]);
    assert.deepEqual(Object.keys(report.outside.by_folder), ['admin']);
    assert.ok(report.lines.some((l: string) => /Ruby on Rails/.test(l)), report.lines.join('\n'));
    // Every fact belongs to a service of the scan, names one (compose), or is flagged and reported.
    const names = new Set(bundle.services.map((s: any) => s.name));
    const loose = bundle.routing_facts.filter((f: any) => !names.has(f.scope) && f.kind !== 'compose_service');
    assert.deepEqual(loose.map((f: any) => [f.name, f.unattached]), [['PGDATA', true], ['SHARED_HOST', true]]);
    assert.ok(report.lines.some((l: string) => /1 environment value of compose containers .*: db$/.test(l)), report.lines.join('\n'));

    // A prefix changes names only: sockets, servlets, JAX-RS and calls made outside any endpoint keep their links.
    const p = (await scan(root, 'mono', undefined, undefined, { servicePrefix: 'acme-' })).bundle;
    assert.deepEqual(edges(modelOf(p)).map((e: string) => e.replace(/acme-/g, '')), want);
    assert.equal(p.routing_facts.find((f: any) => f.name === 'LEVEL').scope, 'acme-payments', 'the compose image still names the service');
    assert.doesNotMatch(JSON.stringify([p.endpoints, p.outbound_calls, p.datastores, p.crypto_assets]).replace(/acme-/g, '\u0000'), /[@"](payments|portal|orders-war|storefront)[|"#]/);

    const why = Object.fromEntries((await scan(root, 'mono', undefined, undefined, { explain: true })).folders.map((f) => [f.path, f.reason]));
    assert.match(why['platform/core'], /part of service orders-war/);
    assert.match(why.platform, /parent/);
    assert.match(why.admin, /no pack reads Ruby/);
  }));

test('wildcard endpoint paths score just below the same match spelled out', () => {
  assert.ok(pathScore('/files/a/b.pdf', '/files/**') > 0);
  assert.ok(pathScore('/files', '/files/**') > 0);
  assert.ok(pathScore('/files/a', '/files/{id}') > pathScore('/files/a', '/files/**'));
  assert.ok(pathScore('/files/a', '/files/a') > pathScore('/files/a', '/files/**'));
  assert.equal(pathScore('/other/a', '/files/**'), -1);
  assert.equal(pathScore('/anything', '/**'), 0);
  assert.ok(pathScore('/login.do', '/*.do') > 0 && pathScore('/a/login.do', '/*.do') > 0);
  assert.ok(pathScore('/login.do', '/login.do') > pathScore('/login.do', '/*.do'));
  assert.equal(pathScore('/login.html', '/*.do'), -1);
  assert.ok(pathScore('/files/**', '/files/**') > 0, 'the path itself, as find_endpoints gets it');
});

const svc = (name: string, d: any = {}) => ({ name, ...d });
const ep = (service: string, method: string, p: string, d: any = {}) => ({ key: `${service}|${method}|${p}`, service, method, path: p, protocol: 'REST', ...d });
const call = (service: string, url_template: string, d: any = {}) => ({ key: `${service}.js:1@${service}`, service, source_endpoint: null, protocol: 'REST', method: 'GET', url_template, ...d });

test('a service name beats an alias; values come from the scan folder and constants from the service of the caller', () => {
  const alias = modelOf({ services: [svc('api'), svc('billing', { aliases: ['api'] }), svc('web')], endpoints: [ep('api', 'GET', '/v'), ep('billing', 'GET', '/b')], outbound_calls: [call('web', 'http://api/v')] });
  assert.deepEqual(edges(alias), ['web -> api|GET|/v linked']);

  const env = (folder: string, value: string) => ({ key: `env_var||PEER|.env|${folder}`, kind: 'env_var', scope: null, name: 'PEER', value, repo: 'm', path_prefix: folder });
  const from = (folder: string) => ({ repo: 'm', path_prefix: folder });
  const folders = modelOf({
    services: [svc('x', from('a')), svc('y', from('b')), svc('one', from('a')), svc('two', from('b'))],
    endpoints: [ep('one', 'GET', '/v'), ep('two', 'GET', '/v')],
    outbound_calls: [call('x', '${env:PEER}/v'), call('y', '${env:PEER}/v')],
    routing_facts: [env('a', 'http://one'), env('b', 'http://two')],
  });
  assert.deepEqual(edges(folders), ['x -> one|GET|/v linked', 'y -> two|GET|/v linked']);

  const constant = (scope: string, value: string) => ({ key: `constant|${scope}|Topics.OUT`, kind: 'constant', scope, name: 'Topics.OUT', value });
  const topics = modelOf({
    services: [svc('p'), svc('q'), svc('r')],
    endpoints: [ep('r', 'N/A', 'p-out', { protocol: 'Kafka_Consumer' }), ep('r', 'N/A', 'q-out', { protocol: 'Kafka_Consumer' })],
    outbound_calls: [call('p', '', { protocol: 'Kafka_Produce', topic: '{Topics.OUT}' }), call('q', '', { protocol: 'Kafka_Produce', topic: '{Topics.OUT}' })],
    routing_facts: [constant('p', 'p-out'), constant('q', 'q-out')],
  });
  assert.deepEqual(edges(topics), ['p -> r|N/A|p-out linked', 'q -> r|N/A|q-out linked']);
});

test('unknown coverage is a coverage gap even when no endpoint was expected', () => {
  const cov = (c: any) => modelOf({ services: [svc('s', { coverage: c })] }).findings.filter((f) => f.rule === 'R13');
  const [f] = cov({ expected_endpoints: 0, extracted_endpoints: 0, status: 'unknown', notes: 'uses Hono, which no pack handles' });
  assert.equal(f.severity, 'Medium');
  assert.match(f.description, /Hono/);
  assert.ok(f.explanation.facts.some((x: any) => /lower bound/.test(x.text)));
  assert.equal(cov({ expected_endpoints: 1, extracted_endpoints: 1, status: 'unknown' }).length, 1);
  assert.equal(cov({ expected_endpoints: 0, extracted_endpoints: 0 }).length, 0);
});

test('a monorepo pushed folder by folder: checkout and CBOM paths follow the folder of each service', async () => {
  const root = path.join(tmp, 'repo');
  const git = (...a: string[]) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', ...a], { cwd: root, stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim();
  const md5 = "require('crypto').createHash('md5').update('x').digest('hex');";
  writeTree(root, { ...express('team-a/orders', 'orders', '/o', md5), ...express('team-b/billing', 'billing', '/b', md5) });
  git('init', '-q', '-b', 'main');
  git('add', '-A');
  git('commit', '-qm', 'x');
  const c1 = git('rev-parse', 'HEAD');
  const push = async (dir: string) => assert.equal((await store.ingest('e1', (await scan(path.join(root, dir), 'mono')).bundle)).errors, undefined);
  await push('team-a');
  writeTree(root, { 'team-b/billing/readme.md': 'x' });
  git('add', '-A');
  git('commit', '-qm', 'y');
  const c2 = git('rev-parse', 'HEAD');
  await push('team-b');
  await store.getTaxonomy('e1');
  const m = await new ModelCache(store).get('e1');
  const both = checkouts(m, ['orders', 'billing']);
  assert.deepEqual(Object.entries(both).map(([k, c]: any) => [k, c.path_prefix, c.model_commit, c.services]), [['mono (team-a)', 'team-a', c1, ['orders']], ['mono (team-b)', 'team-b', c2, ['billing']]]);
  assert.equal(checkouts(m, ['orders']).mono.model_commit, c1);

  const bom = toCycloneDx(m) as any;
  const at = bom.components.flatMap((c: any) => c.evidence?.occurrences ?? []).map((o: any) => o.location).sort();
  assert.deepEqual(at, ['team-a/orders/index.js', 'team-b/billing/index.js']);
  const back = cbomToBundle(bom, m, { repo: 'mono' });
  assert.deepEqual(back.stats.unmatched, []);
});
