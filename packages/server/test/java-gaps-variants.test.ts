/** Methods told apart by media type, @ServletSecurity per method, and servlets of libraries (fixtures/java-gaps-variants). */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { org } from './org.ts';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scan } from '../../cli/src/scan.ts';

const { ep, bundles } = await org('java-gaps-variants');
const auth = (key: string) => [ep(key).data.authn.mechanism, ep(key).data.authz.model];
const fields = (key: string) => ep(key).data.request_schema.map((f: any) => f.name);

test('two methods on one verb and path are both kept; the JSON one has the plain key', () => {
  assert.equal(ep('desk|POST|/api/tickets').data.handler.symbol, 'TicketResource.create');
  assert.deepEqual(fields('desk|POST|/api/tickets'), ['subject', 'priority']);
  const xml = ep('desk|POST|/api/tickets (consumes application/xml)').data;
  assert.equal(xml.handler.symbol, 'TicketResource.createFromXml');
  assert.equal(xml.path, '/api/tickets');
  assert.deepEqual((xml as any).consumes, ['application/xml']);
  assert.equal(ep('desk|GET|/api/tickets').data.handler.symbol, 'TicketResource.list');
  assert.ok(ep('desk|GET|/api/tickets (produces text/csv)'));
});

test('keys do not depend on the order of the methods in the file', async () => {
  const tmp = mkdtempSync(path.join(tmpdir(), 'sv-variants-'));
  try {
    cpSync(path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures/java-gaps-variants/desk'), tmp, { recursive: true });
    const f = path.join(tmp, 'src/main/java/com/acme/desk/TicketResource.java'), src = readFileSync(f, 'utf8').replace(/\r\n/g, '\n');
    const [head, ...parts] = src.slice(0, src.lastIndexOf('}\n\nclass Ticket ')).split(/\n(?=  @(?:POST|GET))/);
    writeFileSync(f, `${[head, ...parts.reverse()].join('\n')}\n${src.slice(src.lastIndexOf('}\n\nclass Ticket '))}`);
    const sig = (es: any[]) => es.map((e) => `${e.key} ${e.handler.symbol}`).sort();
    assert.deepEqual(sig((await scan(tmp, 'desk')).bundle.endpoints), sig(bundles[0].endpoints));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('@ServletSecurity: the class rule, and methods with rules of their own', () => {
  assert.deepEqual(auth('desk|POST|/queue'), ['HTTP_Basic', 'RBAC']);
  assert.deepEqual(auth('desk|GET|/queue'), ['None', 'None']);
  assert.deepEqual(auth('desk|DELETE|/queue'), ['HTTP_Basic', 'Deny_All']);
});

test('servlets of libraries are endpoints: what web.xml says about them is known, their inside is not', () => {
  assert.deepEqual(auth('desk|GET|/ops/metrics'), ['None', 'None']);
  assert.match(ep('desk|GET|/ops/metrics').data.authn.notes, /MetricsServlet is library code/);
  assert.deepEqual(auth('desk|ANY|/proxy/**'), ['HTTP_Basic', 'RBAC']);
  assert.match(bundles[0].services[0].coverage.notes, /not in this source: \/ops\/metrics/);
});
