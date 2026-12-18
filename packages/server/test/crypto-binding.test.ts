/**
 * Binding crypto uses to endpoints through call chains: a use in a helper method reached by one endpoint binds to
 * it; a @Bean binds to the one endpoint that calls methods on its type; code shared by several endpoints, and beans
 * nobody uses, stay unbound.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { bindingIndex } from '@strataview/schema';

const here = path.dirname(fileURLToPath(import.meta.url));
const { scan } = await import('../../cli/src/scan.ts');

test('crypto in helpers and beans binds to the endpoint whose call chain reaches it', async () => {
  const { bundle } = await scan(path.join(here, 'fixtures', 'crypto-binding'), 'crypto-binding');
  const by = (alg: string) => bundle.crypto_assets.find((a: any) => a.algorithm === alg);
  assert.deepEqual(by('bcrypt')?.bound_to, { kind: 'endpoint', key: 'bind|POST|/api/register' }, 'bean -> endpoint using PasswordEncoder');
  assert.deepEqual(by('HMAC-SHA-256')?.bound_to, { kind: 'endpoint', key: 'bind|POST|/api/login' }, 'private helper two calls down');
  const sha = bundle.crypto_assets.find((a: any) => a.algorithm === 'SHA-256');
  assert.ok(sha, 'SHA-256 detected');
  assert.equal(sha.bound_to, undefined, 'helper shared by two endpoints stays unbound');
  const aes = bundle.crypto_assets.find((a: any) => a.algorithm === 'AES');
  assert.ok(aes, 'AES key generator detected');
  assert.equal(aes.bound_to, undefined, 'bean nobody uses stays unbound');
});

test('bindingIndex: direct handler spans win over call-chain reach', () => {
  const eps = [{ key: 's|GET|/x', handler: { file: 'A.java', line_start: 10, line_end: 20 } }];
  const reach = {
    methods: [{ file: 'A.java', start: 1, end: 30, endpoints: ['s|GET|/y'] }, { file: 'B.java', start: 5, end: 9, endpoints: ['s|GET|/x', 's|GET|/y'] }],
    beans: [{ file: 'C.java', start: 3, end: 6, type: 's|BCryptPasswordEncoder' }],
    type_uses: { 's|PasswordEncoder': ['s|GET|/y'], 'other|PasswordEncoder': ['other|GET|/z'] },
  };
  const b = bindingIndex(eps, [], reach);
  assert.deepEqual(b.bind('A.java', 15), { kind: 'endpoint', key: 's|GET|/x' });
  assert.deepEqual(b.bind('A.java', 25), { kind: 'endpoint', key: 's|GET|/y' });
  assert.equal(b.bind('B.java', 6), null);
  assert.deepEqual(b.bind('C.java', 4), { kind: 'endpoint', key: 's|GET|/y' }, 'interface match within the same service only');
  assert.equal(bindingIndex(eps, []).bind('A.java', 25), null, 'no reach, no chain binding');
});
