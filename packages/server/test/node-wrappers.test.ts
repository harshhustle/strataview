/** HTTP calls made through wrappers, shared clients and client classes, and URLs that come from settings. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { withTree, modelOf, type Tree } from './scan-tree.ts';
const { scan } = await import('../../cli/src/scan.ts');

const run = (files: Tree) => withTree({ 'package.json': { name: 'node', dependencies: { express: '4', axios: '1', request: '2', got: '11', config: '3' } }, ...files }, async (root) => (await scan(root, 'r')).bundle);
const app = (routes: string, head = '') => `const app = require('express')();\n${head}\n${routes}\napp.listen(1);\n`;
/** "<route> <method> <url>" of every call. */
const list = (b: any) => b.outbound_calls.map((c: any) => `${c.source_endpoint.split('|').pop()} ${c.method} ${c.url_template}`).sort();

test('a wrapper gets the URL and method of each caller, and the call cites every step', async () => {
  const b = await run({
    'lib/call.js': "const request = require('request');\nmodule.exports = function call(opts, cb) {\n  return request(opts, cb);\n};\n",
    'lib/api.js': "const call = require('./call');\nexports.post = (path, body) => call({ method: 'POST', url: 'http://orders' + path, json: body });\nexports.find = (id) => call({ url: `http://orders/o/${id}` });\n",
    'index.js': app("app.post('/a', (req, res) => { api.post('/create', { sku: 1 }); });\napp.get('/b/:id', (req, res) => { api.find(req.params.id); api.post('/seen'); });\napp.put('/c', (req, res) => call({ method: 'put', uri: 'http://stock/s' }));", "const api = require('./lib/api'); const call = require('./lib/call');"),
  });
  assert.deepEqual(list(b), ['/a POST http://orders/create', '/b/{id} GET http://orders/o/{id}', '/b/{id} POST http://orders/seen', '/c PUT http://stock/s']);
  const a = b.outbound_calls.find((c: any) => c.source_endpoint.endsWith('/a'));
  assert.equal(a.key, 'lib/call.js:3@node|POST|/a');
  assert.deepEqual(a.citations.map((c: any) => `${c.file_path}:${c.line_start}`), ['lib/call.js:3', 'lib/api.js:2', 'index.js:3']);
  assert.deepEqual(a.request_fields.map((f: any) => f.name), ['sku']);
});

test('options put together before the call: assignments, spread, merge, defaults, destructuring', async () => {
  const b = await run({
    'w.js': `const request = require('request'), axios = require('axios'), _ = require('lodash');
exports.set = (opts) => { opts.url = 'http://a' + opts.url; if (!opts.method) opts.method = 'GET'; return request(opts); };
exports.spread = (opts) => axios({ timeout: 1, ...opts, url: 'http://b' + opts.url });
exports.merge = (opts) => axios(Object.assign({ method: 'PATCH' }, opts));
exports.defaults = (opts) => axios(_.defaults(opts, { method: 'DELETE', url: 'http://none' }));
exports.pick = ({ url, method = 'PUT', data }) => axios({ url: 'http://c' + url, method, data });
exports.verb = (verb, path) => axios[verb]('http://d' + path);
exports.inner = (o) => { const { path, kind: method } = o; return new Promise((ok) => request({ url: 'http://e' + path, method }, ok)); };
`,
    'index.js': app(`app.get('/set', (q, r) => { w.set({ url: '/1', method: 'POST' }); w.set({ url: '/2' }); });
app.get('/spread', (q, r) => { const o = {}; o.url = '/x'; o.method = 'POST'; w.spread(o); });
app.get('/merge', (q, r) => w.merge({ url: 'http://m/x' }));
app.get('/defaults', (q, r) => w.defaults({ url: 'http://n/x' }));
app.get('/pick', (q, r) => w.pick({ url: '/x', data: { a: 1 } }));
app.get('/verb', (q, r) => w.verb('delete', '/x'));
app.get('/inner', (q, r) => w.inner({ path: '/x', kind: 'POST' }));`, "const w = require('./w');"),
  });
  assert.deepEqual(list(b), ['/defaults DELETE http://n/x', '/inner POST http://e/x', '/merge PATCH http://m/x', '/pick PUT http://c/x', '/set GET http://a/2', '/set POST http://a/1', '/spread POST http://b/x', '/verb DELETE http://d/x']);
});

test('shared clients, client classes and node http options', async () => {
  const b = await run({
    'clients.js': `const axios = require('axios'), got = require('got'), { promisify } = require('util');
exports.orders = axios.create({ baseURL: process.env.ORDERS_URL + '/v1/' });
exports.stock = got.extend({ prefixUrl: 'http://stock' });
exports.send = promisify(require('request'));
class Pay { constructor(base) { this.base = base; } charge(id) { return this.call('/charge/' + id); } call(path) { return axios.post(this.base + path, { amount: 1 }); } }
exports.pay = new Pay('http://pay');
`,
    'index.js': app(`app.get('/orders', (q, r) => orders.get('/list'));
app.get('/full', (q, r) => orders.get('https://other.example.com/x'));
app.get('/stock', (q, r) => c.stock.post('items'));
app.get('/send', (q, r) => c.send({ url: 'http://s/x', method: 'POST' }));
app.get('/pay/:id', (q, r) => c.pay.charge(q.params.id));
app.get('/raw', (q, r) => http.request({ hostname: 'raw', port: 81, path: '/x', method: 'POST' }, () => {}));`, "const c = require('./clients'), { orders } = require('./clients'), http = require('http');"),
  });
  assert.deepEqual(list(b), ['/full GET https://other.example.com/x', '/orders GET ${env:ORDERS_URL}/v1/list', '/pay/{id} POST http://pay/charge/{id}', '/raw POST http://raw:81/x', '/send POST http://s/x', '/stock POST http://stock/items']);
});

test('config.get and friends keep the setting, and its value from config/default links the call', async () => {
  const b = await run({
    'config/default.json': '{\n  "orders": { "url": "http://u:p@orders:80", "token": "t0p" },\n  "unused": { "url": "http://nobody" }\n}\n',
    'settings.js': "module.exports = require('config');\n",
    'index.js': app(`app.get('/a', (q, r) => axios.get(config.get('orders.url') + '/o/' + q.params.id));
app.get('/b', (q, r) => axios.get(config.orders.url + '/b'));
app.get('/c', (q, r) => { const { url } = settings.get('orders'); axios.get(url + '/c'); });
app.get('/d', (q, r) => axios.get(\`\${config.get('orders').url}/d?k=\${config.get('orders.token')}\`));
app.get('/e', (q, r) => { const m = new Map(); axios.get(m.get('x') + '/e'); });`, "const axios = require('axios'), config = require('config'), settings = require('./settings');"),
  });
  assert.deepEqual(list(b), ['/a GET ${cfg:orders.url}/o/{id}', '/b GET ${cfg:orders.url}/b', '/c GET ${cfg:orders.url}/c', '/d GET ${cfg:orders.url}/d?k=${cfg:orders.token}', '/e GET {get}/e']);
  // Only what the calls name, without credentials; secrets not at all.
  const facts = b.routing_facts.filter((f: any) => f.kind === 'config');
  assert.deepEqual(facts.map((f: any) => [f.key, f.value, f.citations[0].line_start]), [['config|node|orders.url', 'http://orders:80', 2]]);
  assert.ok(!JSON.stringify(b).includes('t0p') && !JSON.stringify(b).includes('u:p@'));
  const orders = { services: [{ name: 'orders' }], endpoints: [{ key: 'orders|GET|/b', service: 'orders', method: 'GET', path: '/b', protocol: 'REST' }] };
  const e = modelOf(b, orders).edges.find((x) => x.from_endpoint === 'node|GET|/b')!;
  assert.deepEqual([e.status, e.to_endpoint], ['linked', 'orders|GET|/b']);
});

test('config/default.js, and NestJS services with ConfigService and HttpService', async () => {
  const b = await run({
    'config/default.js': "module.exports = {\n  pay: {\n    url: process.env.PAY_URL || 'http://pay',\n  },\n};\n",
    'index.js': app("app.get('/a', (q, r) => axios.get(config.get('pay.url')));", "const axios = require('axios'), config = require('config');"),
  });
  assert.deepEqual(b.routing_facts.filter((f: any) => f.kind === 'config').map((f: any) => f.value), ['${env:PAY_URL:http://pay}']);
  const n = await run({
    'package.json': { name: 'node', dependencies: { '@nestjs/core': '10', '@nestjs/axios': '3', '@nestjs/config': '3' } },
    'src/a.controller.ts': "import { Controller, Get } from '@nestjs/common';\nimport { AService } from './a.service';\n@Controller('a')\nexport class AController {\n  constructor(private readonly svc: AService) {}\n  @Get() all() { return this.svc.all(); }\n}\n",
    'src/a.service.ts': "import { HttpService } from '@nestjs/axios';\nimport { ConfigService } from '@nestjs/config';\nexport class AService {\n  private base: string;\n  constructor(private readonly http: HttpService, private readonly configService: ConfigService) { this.base = this.configService.get<string>('PAY_URL'); }\n  all() { return this.http.post(`${this.base}/all`, {}); }\n}\n",
  });
  assert.deepEqual(list(n), ['/a POST ${env:PAY_URL}/all']);
});

test('what cannot be followed stays a placeholder, and names from other functions are not mixed in', async () => {
  const b = await run({
    'index.js': app(`function other() { const url = 'http://wrong'; return url; }
function go(url, how) { return axios({ url, method: how }); }
app.get('/a', (q, r) => go(pick(), q.query.how));
app.get('/b', (q, r) => go(...list));
app.get('/c', (q, r) => { const loop = (n) => loop(n + 1); axios.get('http://c/' + loop(1)); });
app.post('/d', (q, r) => axios.post('http://d/x', { method: 'card' }));`, "const axios = require('axios');"),
  });
  assert.deepEqual(list(b), ['/a null {pick}', '/b null {url}', '/c GET http://c/{loop}', '/d POST http://d/x']);
});
