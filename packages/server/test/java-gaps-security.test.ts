/** Spring Security configured in XML (fixtures/java-gaps-security). */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdtempSync, cpSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { org } from './org.ts';
import { scan } from '../../cli/src/scan.ts';

const { bundles } = await org('java-gaps-security');
const find = (bs: any[], key: string) => {
  const all = bs.flatMap((b) => b.endpoints), e = all.find((x: any) => x.key === key);
  assert.ok(e, `endpoint ${key}; have ${all.map((x: any) => x.key).join(', ')}`);
  return e;
};
const auth = (key: string, bs: any[] = bundles) => [find(bs, key).authn.mechanism, find(bs, key).authz.model];
const cited = (x: any) => x.citations.map((c: any) => `${c.file_path.split('/').pop()}:${c.line_start}`);

test('the first intercept-url that matches decides, by method and in document order', () => {
  assert.deepEqual(auth('bank|GET|/api/accounts/{id}'), ['HTTP_Basic', 'Authenticated_Only']);
  assert.deepEqual(auth('bank|DELETE|/api/accounts/{id}'), ['HTTP_Basic', 'RBAC']);
  // hasRole('AUDITOR') is written for this path, but a wider rule comes first.
  assert.deepEqual(find(bundles, 'bank|GET|/api/accounts/export').authz.rules, ['intercept-url /api/accounts/** -> isAuthenticated()']);
  assert.deepEqual(auth('bank|GET|/api/rates'), ['HTTP_Basic', 'RBAC']);
  assert.match(find(bundles, 'bank|GET|/api/rates').authn.notes, /requires-channel https/);
  assert.deepEqual(auth('bank|GET|/api/closed'), ['HTTP_Basic', 'Deny_All']);
});

test('citations point into the XML', () => {
  const e = find(bundles, 'bank|DELETE|/api/accounts/{id}');
  const lines = readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures/java-gaps-security/bank/src/main/resources/spring/security.xml'), 'utf8').split('\n');
  assert.match(lines[e.authz.citations[0].line_start - 1], /method="DELETE"/);
  assert.deepEqual(new Set(cited(e.authn).map((c: string) => c.split(':')[0])), new Set(['security.xml']));
});

test('open paths are open: permitAll, security="none", anonymous, and paths the chain is not mapped to', () => {
  for (const p of ['/api/status', '/public/branches', '/admin/login', '/internal/dump']) assert.deepEqual(auth(`bank|GET|${p}`), ['None', 'None'], p);
  assert.match(find(bundles, 'bank|GET|/public/branches').authn.notes, /security="none"/);
  assert.match(find(bundles, 'bank|GET|/internal/dump').authn.notes, /mapped to \/api\/\*/);
  assert.deepEqual(auth('claims|GET|/health'), ['None', 'None']);
});

test('auto-config signs in with a form; role lists without expressions', () => {
  assert.deepEqual(auth('bank|GET|/admin/users'), ['Session_Cookie', 'RBAC']);
});

test('security namespace as the default one, WEB-INF/applicationContext.xml by default, and a resource server', () => {
  assert.deepEqual(auth('claims|GET|/claims/{id}'), ['OAuth2_Bearer_JWT', 'RBAC']);
  assert.match(find(bundles, 'claims|GET|/claims/{id}').authn.notes, /idp\.acme\.example\/keys/);
  assert.deepEqual(auth('claims|GET|/claims/open'), ['None', 'None']);
});

test('an expression that cannot be decided is Unknown, not protected', () => {
  assert.deepEqual(auth('claims|GET|/claims/odd'), ['Unknown', 'Unknown']);
});

test('method security of the root context does not reach controllers of the servlet context', () => {
  const e = find(bundles, 'claims|POST|/claims/{id}/pay');
  assert.deepEqual(e.authz.rules, ["intercept-url /claims/** -> hasAuthority('SCOPE_claims')"]);
  assert.match(e.authn.notes, /@PreAuthorize.*is not enforced/);
});

test('no password from the XML is in the bundle; that one is there is reported', () => {
  assert.doesNotMatch(JSON.stringify(bundles), /hunter2/);
  const bank = bundles.flatMap((b) => b.services).find((s: any) => s.name === 'bank')!;
  assert.ok(bank.secret_management.some((s: any) => s.secret_type === 'Hardcoded_Secret' && s.citations[0].file_path.endsWith('security.xml')));
});

/** The bank with one file changed. */
async function changed(file: string, edit: (s: string) => string) {
  const tmp = mkdtempSync(path.join(tmpdir(), 'sv-xmlsec-'));
  try {
    cpSync(path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures/java-gaps-security/bank'), tmp, { recursive: true });
    const f = path.join(tmp, file), before = readFileSync(f, 'utf8'), after = edit(before);
    assert.notEqual(after, before);
    writeFileSync(f, after);
    return [(await scan(tmp, 'bank')).bundle];
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

test('without the filter mapping nothing in the XML protects anything', async () => {
  const b = await changed('src/main/webapp/WEB-INF/web.xml', (s) => s.replace(/<filter-mapping>[\s\S]*<\/filter-mapping>/, ''));
  for (const e of b[0].endpoints) assert.ok(!['HTTP_Basic', 'Session_Cookie'].includes(e.authn.mechanism), `${e.key} ${e.authn.mechanism}`);
});

test('a security file the context names but the repo lacks leaves Unknown', async () => {
  const b = await changed('src/main/resources/spring/app-context.xml', (s) => s.replace('security.xml', 'classpath:elsewhere/security.xml'));
  assert.deepEqual(auth('bank|GET|/api/accounts/{id}', b), ['Unknown', 'Unknown']);
});

test('a pattern that covers only part of an endpoint is not a yes', async () => {
  const b = await changed('src/main/resources/spring/security.xml', (s) => s.replace('pattern="/api/accounts/**" access="isAuthenticated()"', 'pattern="/api/accounts/1*" access="permitAll"'));
  assert.deepEqual(auth('bank|GET|/api/accounts/{id}', b), ['Unknown', 'Unknown']);
});
