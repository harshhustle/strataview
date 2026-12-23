/** Outbound calls through clients that build a request, and through client interfaces (fixtures/java-gaps-clients). */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { org } from './org.ts';
import { withTree } from './scan-tree.ts';
import { scan } from '../../cli/src/scan.ts';

const { m, bundles, ep } = await org('java-gaps-clients');
const calls = bundles.flatMap((b) => b.outbound_calls);
const from = (key: string) => (ep(key), (m.edgesByEndpoint.get(key) ?? []).map((e) => e.to_endpoint ?? e.status).sort());
const who = (key: string) => calls.filter((c: any) => c.source_endpoint === key).map((c: any) => c.auth.identity_propagation);

const links: [string, string, string[]][] = [
  ['HttpURLConnection', 'billing|GET|/plain/{id}', ['ledger|GET|/entries/{id}']],
  ['HttpURLConnection with setRequestMethod', 'billing|POST|/plain', ['ledger|POST|/entries']],
  ['a helper given two addresses', 'billing|GET|/helper', ['ledger|GET|/balance', 'ledger|GET|/entries']],
  ['java.net.http', 'billing|GET|/jdk/{id}', ['ledger|GET|/entries/{id}']],
  ['java.net.http, builder in steps, sendAsync', 'billing|DELETE|/jdk/{id}', ['ledger|DELETE|/entries/{id}']],
  ['Apache 4 with URIBuilder', 'billing|GET|/apache/{id}', ['ledger|GET|/entries/{id}']],
  ['Apache 4 RequestBuilder', 'billing|PUT|/apache/{id}', ['ledger|PUT|/entries/{id}']],
  ['Apache 5 with HttpHost', 'billing|POST|/apache5', ['ledger|POST|/entries']],
  ['OkHttp with HttpUrl', 'billing|GET|/ok', ['ledger|GET|/entries']],
  ['OkHttp post', 'billing|POST|/ok', ['ledger|POST|/entries']],
  ['Unirest', 'billing|GET|/unirest/{id}', ['ledger|GET|/entries/{id}']],
  ['Retrofit GET', 'billing|GET|/retrofit/{id}', ['ledger|GET|/entries/{id}']],
  ['Retrofit POST', 'billing|POST|/retrofit', ['ledger|POST|/entries']],
  ['MicroProfile, configured by class name over baseUri', 'portal|GET|/portal/entries/{id}', ['ledger|GET|/entries/{id}']],
  ['MicroProfile configKey', 'portal|GET|/portal/balance', ['ledger|GET|/balance']],
  ['RESTEasy proxy', 'portal|PUT|/portal/archive/{year}', ['ledger|PUT|/archive/{year}']],
];
for (const [name, key, want] of links) test(`outbound: ${name}`, () => assert.deepEqual(from(key), want));

test('whose credentials a call carries', () => {
  assert.deepEqual(who('billing|GET|/plain/{id}'), ['none']);
  assert.deepEqual(who('billing|POST|/plain'), ['service_credential']);
  assert.deepEqual(who('billing|GET|/jdk/{id}'), ['forwarded_user_token']);
  assert.deepEqual(who('billing|GET|/unirest/{id}'), ['service_credential']);
  assert.deepEqual(who('portal|GET|/portal/balance'), ['service_credential']);
  // A Retrofit interceptor may add a token where the interface shows none.
  assert.deepEqual(who('billing|GET|/retrofit/{id}'), ['Unknown']);
});

test('types sent and read', () => {
  const c = (key: string) => calls.find((x: any) => x.source_endpoint === key)!;
  assert.deepEqual(c('billing|POST|/plain').request_fields.map((f: any) => f.name), ['account', 'cents']);
  assert.deepEqual(c('billing|GET|/jdk/{id}').response_fields.map((f: any) => f.name), ['account', 'cents']);
  assert.deepEqual(c('billing|POST|/retrofit').request_fields.map((f: any) => f.name), ['account', 'cents']);
});

test('a class path resource is no call', () => assert.deepEqual(from('billing|GET|/template'), []));

test('an address or a method that cannot be read stays open', async () => {
  await withTree({
    'pom.xml': '<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>app</artifactId><version>1</version><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>',
    'src/main/java/a/App.java': `package a;
import java.net.*;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.web.bind.annotation.*;
@SpringBootApplication @RestController public class App {
  @GetMapping("/x") public void x(@RequestParam String url, @RequestParam String how) throws Exception {
    HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
    c.setRequestMethod(how);
    c.connect();
  }
}
`,
  }, async (root) => {
    const [c] = (await scan(root, 'app')).bundle.outbound_calls;
    assert.equal(c.method, 'ANY');
    assert.match(c.url_template, /\{/);
  });
});
