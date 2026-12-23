/**
 * Deterministic rules engine. Each finding has a stable id (rule|target) so triage decisions survive re-ingests,
 * a category (bucket) the reader recognises, OWASP API / CWE tags, and a structured explanation (explain.ts).
 * R08 (crown-jewel reach) is no longer a finding of its own: it is folded into R01 / R03 as impact and severity.
 */
import type { Model } from './model.ts';
import { sensitiveFields, mutates } from './model.ts';
import { isSocket, isSocketPush } from './linker.ts';
import { buildFlow } from './flows.ts';
import { assess, PQC_TIMELINE, endpointOf } from './pqc.ts';
import { explain, type Confidence, type Ctx, type Explanation } from './explain.ts';

export type Bucket = 'authn_authz' | 'resource_authz' | 'data_exposure' | 'transport_secrets' | 'cryptography' | 'input' | 'lifecycle' | 'coverage';

export const BUCKETS: { key: Bucket; label: string; description: string }[] = [
  { key: 'authn_authz', label: 'Authentication & Authorization', description: 'Who may call an endpoint: missing login, missing role or scope checks, and user identity lost between services.' },
  { key: 'resource_authz', label: 'Resource-Level Authorization', description: 'Whether a caller may touch the specific object they asked for (IDOR / BOLA).' },
  { key: 'data_exposure', label: 'Sensitive data exposure', description: 'PII, card data and secrets returned, stored or published without protection.' },
  { key: 'transport_secrets', label: 'Transport & secrets', description: 'Plaintext connections and credentials kept in configuration.' },
  { key: 'cryptography', label: 'Cryptography', description: 'Broken or weak algorithms, short keys, password storage, JWT verification, TLS settings, predictable secrets, keys in source, expiring certificates and data a quantum computer could expose.' },
  { key: 'input', label: 'Input handling', description: 'Request data accepted without validation.' },
  { key: 'lifecycle', label: 'Architecture & lifecycle', description: 'Dependencies on deprecated or retired services.' },
  { key: 'coverage', label: 'Coverage gaps', description: 'Places the model could not see. Not vulnerabilities; shown on the Coverage page.' },
];
export const bucketLabel = (b: string) => BUCKETS.find((x) => x.key === b)?.label ?? b;
/** Security findings, as opposed to coverage gaps. */
export const isSecurity = (f: { bucket: string }) => f.bucket !== 'coverage';

export interface Finding {
  id: string;
  /** Human id of this occurrence, e.g. SV-12-3 (assigned by the store, stable across re-scans). */
  ref: string;
  /** Human id of the issue: this rule in this service, e.g. SV-12. */
  group_ref: string;
  rule: string;
  title: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';
  bucket: Bucket;
  /** Bucket label, kept for older consumers. */
  category: string;
  owasp: string | null;
  cwe: string[];
  confidence: Confidence;
  explanation: Explanation;
  target_type: 'endpoint' | 'edge' | 'datastore' | 'service' | 'crypto_asset';
  target_key: string;
  service: string;
  description: string;
  remediation: string;
  citations: any[];
  related: string[];
  status: string;
  note?: string | null;
}

interface RuleDef { title: string; bucket: Bucket; owasp?: string; cwe: string[]; remediation: string }
export const RULES: Record<string, RuleDef> = {
  R01: { title: 'Public endpoint without authentication', bucket: 'authn_authz', owasp: 'API2:2023 Broken Authentication', cwe: ['CWE-306'], remediation: 'Require authentication (JWT/OAuth2 or session) or document why the endpoint is intentionally anonymous.' },
  R02: { title: 'Public endpoint without authorization', bucket: 'authn_authz', owasp: 'API5:2023 Broken Function Level Authorization', cwe: ['CWE-862'], remediation: 'Add a role, scope or policy check appropriate to the operation.' },
  R03: { title: 'Possible IDOR / BOLA: object id without ownership check', bucket: 'resource_authz', owasp: 'API1:2023 Broken Object Level Authorization', cwe: ['CWE-639'], remediation: 'Verify that the caller owns (or may access) the object identified by the id before acting on it.' },
  R04: { title: 'Request body without input validation', bucket: 'input', cwe: ['CWE-20'], remediation: 'Validate the request body (Bean Validation @Valid, zod, joi...) with explicit constraints.' },
  R05: { title: 'Sensitive fields returned without masking', bucket: 'data_exposure', owasp: 'API3:2023 Broken Object Property Level Authorization', cwe: ['CWE-213'], remediation: 'Map to a response DTO that omits or masks sensitive fields.' },
  R06: { title: 'Unencrypted transport', bucket: 'transport_secrets', cwe: ['CWE-319'], remediation: 'Use TLS (https, mTLS, or a mesh with mTLS) for this connection.' },
  R07: { title: 'Confused deputy: user identity not propagated', bucket: 'authn_authz', cwe: ['CWE-441'], remediation: 'Propagate the end-user token (or a token-exchange token) so the downstream service can enforce user-level authorization.' },
  R09: { title: 'Sensitive data stored without field-level encryption', bucket: 'data_exposure', cwe: ['CWE-311', 'CWE-312'], remediation: 'Encrypt or hash sensitive fields (passwords must be hashed with a slow hash), or confirm at-rest encryption covers the risk.' },
  R10: { title: 'Static credentials in configuration', bucket: 'transport_secrets', cwe: ['CWE-798'], remediation: 'Load credentials from a secret manager (Vault, AWS Secrets Manager, K8s secrets) and remove literal defaults.' },
  R11: { title: 'Sensitive data published to a less-trusted consumer', bucket: 'data_exposure', cwe: ['CWE-359'], remediation: 'Remove or tokenize sensitive fields before publishing, or restrict consumers.' },
  R12: { title: 'Call to a deprecated or decommissioned service', bucket: 'lifecycle', owasp: 'API9:2023 Improper Inventory Management', cwe: ['CWE-1104'], remediation: 'Migrate the caller before the target is retired.' },
  R13: { title: 'Incomplete extraction coverage', bucket: 'coverage', cwe: [], remediation: 'Re-run extraction; review endpoints the parser found but the extraction did not describe.' },
  R14: { title: 'Unresolved outbound calls', bucket: 'coverage', cwe: [], remediation: 'Upload the services these calls go to, add routing facts (env vars, hostnames), or map the host manually.' },
  R15: { title: 'Broken or risky cryptographic algorithm', bucket: 'cryptography', owasp: 'A02:2021 Cryptographic Failures', cwe: ['CWE-327', 'CWE-328', 'CWE-329'], remediation: 'Use AES-GCM (or ChaCha20-Poly1305) with a random nonce, SHA-256 or better for hashing, and RSA-OAEP for encryption.' },
  R16: { title: 'Insufficient key size', bucket: 'cryptography', owasp: 'A02:2021 Cryptographic Failures', cwe: ['CWE-326'], remediation: 'Use RSA/DH/DSA keys of at least 2048 bits, EC curves of at least 224 bits (P-256), and 128-bit or larger symmetric keys.' },
  R17: { title: 'Weak password storage', bucket: 'cryptography', owasp: 'A02:2021 Cryptographic Failures', cwe: ['CWE-916', 'CWE-759'], remediation: 'Hash passwords with Argon2id, scrypt, bcrypt (cost 10 or more) or PBKDF2 at OWASP iteration counts; never a plain or single-round digest.' },
  R18: { title: 'JWT not safely verified', bucket: 'cryptography', owasp: 'API2:2023 Broken Authentication', cwe: ['CWE-347', 'CWE-345'], remediation: 'Verify every token signature with an explicit algorithms allow-list and never accept alg "none".' },
  R19: { title: 'TLS weakened', bucket: 'cryptography', owasp: 'A02:2021 Cryptographic Failures', cwe: ['CWE-295', 'CWE-757'], remediation: 'Keep certificate and hostname verification on and require TLS 1.2 or later.' },
  R20: { title: 'Predictable randomness for secrets', bucket: 'cryptography', owasp: 'A02:2021 Cryptographic Failures', cwe: ['CWE-338'], remediation: 'Generate tokens, codes and keys with a CSPRNG: SecureRandom in Java, crypto.randomBytes / crypto.randomUUID in Node, the secrets module in Python, crypto/rand in Go, RandomNumberGenerator in .NET.' },
  R22: { title: 'Sensitive data protected only when a header or flag is set', bucket: 'data_exposure', owasp: 'A02:2021 Cryptographic Failures', cwe: ['CWE-311', 'CWE-693'], remediation: 'Protect the data on every path: encrypt unconditionally, or reject the request when the protection cannot run. If a header or flag must choose, make the unprotected path fail closed and test it.' },
  R21: { title: 'Cryptographic key in source or repository', bucket: 'cryptography', owasp: 'A02:2021 Cryptographic Failures', cwe: ['CWE-321', 'CWE-798'], remediation: 'Load keys from a secret manager or KMS at run time, remove them from the repository and its history, and rotate them.' },
  R23: { title: 'Long-lived sensitive data behind quantum-vulnerable encryption', bucket: 'cryptography', owasp: 'A02:2021 Cryptographic Failures', cwe: ['CWE-327'], remediation: 'Plan a move to ML-KEM (FIPS 203), or a hybrid of X25519 and ML-KEM, for whatever encrypts this data or agrees its keys. Put algorithm names in configuration so the change is a setting, not a rewrite.' },
  R24: { title: 'Certificate expired or about to expire', bucket: 'cryptography', cwe: ['CWE-298'], remediation: 'Renew the certificate and automate renewal (ACME, cert-manager or your CA). Remove certificates nobody uses.' },
};

/**
 * Cryptography thresholds, in one place. Sources:
 *  - NIST SP 800-131A Rev. 2 (2019), Transitioning the Use of Cryptographic Algorithms and Key Lengths: RSA/DH/DSA
 *    below 2048 bits, EC below 224 bits, 2-key 3DES, SHA-1 for signatures and SSL / TLS 1.0-1.1 are disallowed.
 *  - NIST SP 800-57 Part 1 Rev. 5 (2020), Recommendation for Key Management: 112-bit minimum security strength.
 *  - NIST SP 800-52 Rev. 2: TLS 1.2 minimum.
 *  - NIST SP 800-131A Rev. 2 section 10: HMAC keys below 112 bits are disallowed. RFC 7518 section 3.2: a JWT HS256/384/512
 *    key must be at least as long as the hash output (256/384/512 bits).
 *  - NIST IR 8547 (final, October 2026): quantum-vulnerable public-key schemes; dates in PQC_TIMELINE (pqc.ts).
 *  - OWASP Password Storage Cheat Sheet (2023+): bcrypt cost >= 10, PBKDF2-HMAC-SHA256 600,000 iterations,
 *    PBKDF2-HMAC-SHA512 210,000, PBKDF2-HMAC-SHA1 1,300,000.
 */
export const CRYPTO_THRESHOLDS = {
  rsa_min_bits: 2048,
  dh_min_bits: 2048,
  dsa_min_bits: 2048,
  ec_min_bits: 224,
  symmetric_min_bits: 128,
  hmac_min_bits: 112,
  tls_min_version: '1.2',
  bcrypt_min_cost: 10,
  /** Warn this long before a certificate expires. */
  cert_expiry_days: 30,
  pbkdf2_min_iterations: { 'SHA-1': 1_300_000, 'SHA-256': 600_000, 'SHA-512': 210_000, default: 600_000 } as Record<string, number>,
  broken_ciphers: ['DES', '3DES', 'RC4', 'RC2', 'Blowfish', 'IDEA'],
  broken_hashes: ['MD2', 'MD4', 'MD5', 'SHA-1', 'RIPEMD-160'],
  /** Purposes for which a broken hash does not matter. */
  non_security_purposes: ['non_security', 'id_generation'],
  weak_random: ['java.util.Random', 'Math.random', 'ThreadLocalRandom', 'RandomStringUtils.random', 'pseudoRandomBytes', 'SplittableRandom', 'python.random', 'math/rand', 'System.Random'],
};
const SEV = ['Info', 'Low', 'Medium', 'High', 'Critical'] as const;
const raise = (s: Finding['severity'], max: Finding['severity'] = 'High'): Finding['severity'] => SEV[Math.min(SEV.indexOf(s) + 1, SEV.indexOf(max))] ?? s;

/** Why each crypto rule fires for an asset; empty when it does not. Exported for tests and the agent tools. */
export function cryptoReasons(a: any, now = new Date()): Record<string, { severity: Finding['severity']; reasons: string[] }> {
  const T = CRYPTO_THRESHOLDS;
  const out: Record<string, { severity: Finding['severity']; reasons: string[] }> = {};
  const hit = (rule: string, severity: Finding['severity'], reason: string) => {
    const cur = out[rule];
    if (!cur) out[rule] = { severity, reasons: [reason] };
    else {
      cur.reasons.push(reason);
      if (SEV.indexOf(severity) > SEV.indexOf(cur.severity)) cur.severity = severity;
    }
  };
  const alg = String(a.algorithm ?? '');
  const purpose = a.purpose ?? 'Unknown';
  const nonSec = T.non_security_purposes.includes(purpose);
  const type = a.asset_type ?? 'algorithm';

  if (type === 'algorithm') {
    // R15
    if (T.broken_ciphers.includes(alg)) hit('R15', 'Medium', `${alg} is a broken or deprecated cipher`);
    if (a.mode === 'ecb' && !T.broken_ciphers.includes(alg) && a.primitive !== 'pke') hit('R15', 'Medium', `ECB mode leaks patterns in the plaintext`);
    if (a.padding === 'pkcs1v15' && a.primitive === 'pke') hit('R15', 'Medium', 'RSA encryption with PKCS#1 v1.5 padding is open to padding-oracle attacks');
    if (a.static_iv) hit('R15', 'Medium', 'the IV or nonce is a constant');
    if (a.primitive === 'hash' && T.broken_hashes.includes(alg) && !nonSec) hit('R15', purpose === 'Unknown' ? 'Low' : purpose === 'password_hash' ? 'High' : 'Medium', `${alg} is not collision resistant${purpose === 'password_hash' ? ' and is far too fast for passwords' : ''}`);
    if (a.primitive === 'signature' && T.broken_hashes.includes(a.hash ?? '')) hit('R15', 'Medium', `signatures over ${a.hash} can be forged with collisions`);
    // R16
    const ks = a.key_size;
    if (ks != null) {
      if (alg === 'RSA' && ks < T.rsa_min_bits) hit('R16', ks < 1024 ? 'High' : 'Medium', `RSA-${ks} is below ${T.rsa_min_bits} bits`);
      if (alg === 'DH' && ks < T.dh_min_bits) hit('R16', ks < 1024 ? 'High' : 'Medium', `DH-${ks} is below ${T.dh_min_bits} bits`);
      if (alg === 'DSA' && ks < T.dsa_min_bits) hit('R16', ks < 1024 ? 'High' : 'Medium', `DSA-${ks} is below ${T.dsa_min_bits} bits`);
      if (['EC', 'ECDSA', 'ECDH', 'ECIES'].includes(alg) && ks < T.ec_min_bits) hit('R16', 'Medium', `a ${ks}-bit curve is below ${T.ec_min_bits} bits`);
      if (['AES', 'ChaCha20', 'ARIA', 'CAMELLIA'].includes(alg) && ks < T.symmetric_min_bits) hit('R16', 'Medium', `${ks}-bit ${alg} key is below ${T.symmetric_min_bits} bits`);
      if (a.primitive === 'mac') {
        const jwtBits = /^HS(256|384|512)$/.exec(String(a.jwt?.algorithms?.[0] ?? a.name ?? '').replace(/^JWT /, ''))?.[1];
        if (ks < T.hmac_min_bits) hit('R16', 'Medium', `a ${ks}-bit HMAC key is below ${T.hmac_min_bits} bits${a.jwt || jwtBits ? ' and can be brute-forced offline from any token' : ''}`);
        else if (jwtBits && ks < Number(jwtBits)) hit('R16', 'Low', `a ${ks}-bit key is shorter than HS${jwtBits} requires (${jwtBits} bits, RFC 7518)`);
      }
    }
    // R17
    if (purpose === 'password_hash') {
      if (alg === 'plaintext') hit('R17', 'High', 'passwords are stored in plain text (no-op encoder)');
      else if (a.primitive === 'hash' && !T.broken_hashes.includes(alg)) hit('R17', 'High', `a single ${alg || 'hash'} digest is far too fast for password storage${a.iterations ? ` (${a.iterations} iterations)` : ''}`);
      if (alg === 'bcrypt' && a.cost != null && a.cost < T.bcrypt_min_cost) hit('R17', 'Medium', `bcrypt cost ${a.cost} is below ${T.bcrypt_min_cost}`);
      if (alg === 'PBKDF2' && a.iterations != null) {
        const min = T.pbkdf2_min_iterations[a.hash ?? ''] ?? T.pbkdf2_min_iterations.default;
        if (a.iterations < min) hit('R17', a.iterations < min / 10 ? 'High' : 'Medium', `PBKDF2${a.hash ? `-HMAC-${a.hash}` : ''} with ${a.iterations.toLocaleString('en')} iterations is below ${min.toLocaleString('en')}`);
      }
    }
    // R18
    const j = a.jwt;
    if (j || alg === 'none') {
      if (j?.accepts_none || alg === 'none') hit('R18', 'High', 'tokens with alg "none" (no signature) are accepted');
      else if (j?.verifies === false) hit('R18', 'High', 'token claims are read without verifying the signature');
      else if (j?.verifies === true && j.algorithms == null) hit('R18', 'Low', 'verification has no algorithms allow-list');
    }
    // R20
    if (a.primitive === 'drbg' && purpose === 'secret_generation' && T.weak_random.includes(alg)) hit('R20', 'Medium', `${alg} is predictable and is used to make a secret`);
  }
  if (type === 'protocol') {
    if (a.certificate_validation === false) hit('R19', 'High', 'certificate validation is turned off: any certificate is trusted');
    if (a.hostname_verification === false) hit('R19', 'High', 'hostname verification is turned off');
    const v = String(a.version ?? '');
    if (/^(SSL|ssl)|^(2|3)\.0$/.test(v) || a.protocol === 'ssl') hit('R19', 'High', `SSL ${v} is broken`);
    else if (v === '1.0' || v === '1.1') hit('R19', 'Medium', `TLS ${v} is below TLS ${T.tls_min_version}`);
  }
  if (type === 'certificate' && a.certificate?.not_after) {
    // R24
    const end = new Date(a.certificate.not_after);
    const days = Math.floor((end.getTime() - now.getTime()) / 86_400_000);
    if (!Number.isNaN(days)) {
      const on = end.toISOString().slice(0, 10);
      if (end < now) hit('R24', 'Medium', `the certificate expired on ${on}`);
      else if (days <= T.cert_expiry_days) hit('R24', 'Medium', `the certificate expires on ${on}, in ${days === 0 ? 'less than a day' : days === 1 ? '1 day' : `${days} days`}`);
    }
  }
  if (type === 'related-crypto-material') {
    const m = a.material ?? {};
    if (m.stored_in === 'literal') hit('R21', 'High', `a ${m.type ?? 'key'} is written in the source code`);
    else if (m.stored_in === 'repository_file' && m.type === 'private-key') hit('R21', 'High', 'a private key file is committed to the repository');
    else if (m.stored_in === 'repository_file') hit('R21', 'Low', `a ${m.format ?? ''} keystore is committed to the repository`);
  }
  return out;
}

const isPublic = (v: string) => v === 'Public_Internet' || v === 'Partner_External';
const unknown = (x: any) => x == null || x === 'Unknown';
const WRITE = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
/**
 * Endpoints people use before they have an account or a session: they cannot ask for a login. The path has to say it is
 * about the caller's own account, so /devices/register and /users/{id}/reset-password are not among them, and a new
 * password counts only when the request also carries the one-time code that earned it.
 */
function signsIn(d: any): boolean {
  const at = /^(.*)\/(log-?in|sign-?in|sign-?up|register|registration|forgot-?password|reset-?password|refresh-?token)\/?$/i.exec(d.path);
  if (!at || d.method !== 'POST' || /[{]|admin/i.test(d.path)) return false;
  const parent = at[1].split('/').pop()!;
  if (/^(sign-?up|regist)/i.test(at[2]) && !/^(|api|v\d+|auth\w*|accounts?|users?|members?|customers?|identity|public|sessions?)$/i.test(parent)) return false;
  return !/^reset/i.test(at[2]) || (d.request_schema ?? []).some((f: any) => /token|code|otp|nonce/i.test(f.name));
}

export function runRules(m: Model, triage: Map<string, any>): Finding[] {
  const out: Finding[] = [];
  type Raw = Omit<Finding, 'id' | 'ref' | 'group_ref' | 'rule' | 'title' | 'bucket' | 'category' | 'owasp' | 'cwe' | 'confidence' | 'explanation' | 'remediation' | 'status'> & { title?: string };
  const add = (rule: string, f: Raw, ctx: Ctx) => {
    const id = `${rule}|${f.target_key}`;
    const t = triage.get(id);
    const r = RULES[rule];
    const { confidence, explanation } = explain(m, rule, ctx, r.remediation);
    const finding: Finding = {
      id, ref: '', group_ref: '', rule, title: r.title, bucket: r.bucket, category: bucketLabel(r.bucket), owasp: r.owasp ?? null, cwe: r.cwe,
      remediation: r.remediation, status: t?.status ?? 'Open', note: t?.note, confidence, explanation, ...f,
    };
    out.push(finding);
    return finding;
  };
  const jewelTags = m.taxonomy.crown_jewel_tags ?? ['PCI', 'Secret', 'PII'];

  // Endpoint rules
  for (const ep of m.endpoints.values()) {
    const d = ep.data;
    const pub = isPublic(ep.visibility);
    const mech = d.authn?.mechanism;
    const model = d.authz?.model;
    const admin = /admin/i.test(d.path);
    const cites = [...(d.authn?.citations ?? []), ...(d.citations ?? [])].slice(0, 3);
    const socket = isSocket(d.protocol);
    if (pub && mech === 'None') {
      const signIn = signsIn(d);
      add('R01', {
        severity: signIn ? 'Low' : admin || mutates(m, ep) ? 'High' : 'Medium', target_type: 'endpoint', target_key: ep.key, service: ep.service,
        description: `${d.method} ${d.path} is reachable from the internet (${ep.exposure ?? ep.visibility}) and requires no authentication.${signIn ? ' Its name says it signs people in or up, which has to work before login; what it needs is a limit on attempts.' : ''}${d.authn?.notes ? ' ' + d.authn.notes : ''}`,
        citations: cites, related: [],
      }, { ep, signIn, leaked: sensitiveFields(d.response_schema, ['Secret', 'PCI', 'PII']) });
    }
    // Opening a socket is not an operation to authorize; its messages are, and each is an endpoint of its own.
    if (pub && !d.handshake && mech && mech !== 'None' && (model === 'None' || model === 'Authenticated_Only' || unknown(model))) {
      add('R02', {
        severity: admin ? 'High' : unknown(model) ? 'Low' : 'Medium', target_type: 'endpoint', target_key: ep.key, service: ep.service,
        description: `${d.method} ${d.path} authenticates callers (${mech}) but ${unknown(model) ? 'its authorization model is unknown' : 'any authenticated user is allowed'}${admin ? ' — and it looks like an admin operation' : ''}.`,
        citations: [...(d.authz?.citations ?? []), ...cites].slice(0, 3), related: [],
      }, { ep });
    }
    const idParams = [...d.path.matchAll(/\{([^}]+)\}/g)].map((x: any) => x[1]).filter((p: string) => /id$|Id$|_id$|^id$|number$|No$/i.test(p));
    if (pub && idParams.length && d.authz?.ownership_check !== true && model !== 'Resource_Ownership_Check' && model !== 'Tenant_Isolation') {
      const confirmed = d.authz?.ownership_check === false;
      add('R03', {
        ...(confirmed ? { title: 'IDOR / BOLA: object fetched by id without ownership check' } : {}),
        severity: confirmed || mech === 'None' ? (confirmed && mech === 'None' ? 'Critical' : 'High') : 'Medium', target_type: 'endpoint', target_key: ep.key, service: ep.service,
        description: `${d.method} ${d.path} takes ${idParams.map((p: string) => `{${p}}`).join(', ')} from the caller; no ownership or tenant check was found${d.authz?.ownership_check === 'Unknown' || d.authz?.ownership_check == null ? ' (not yet assessed)' : ''}.`,
        citations: confirmed ? [...(d.authz?.citations ?? []), ...cites].slice(0, 3) : cites, related: [],
      }, { ep, idParams });
    }
    const hasBody = socket ? (d.request_schema ?? []).some((f: any) => f.location === 'message') : (d.request_schema ?? []).some((f: any) => (f.location ?? 'body') === 'body') && (WRITE.has(d.method) || d.method === 'ANY');
    const lib = d.input_validation?.library;
    if (hasBody && (lib === 'None' || unknown(lib))) {
      add('R04', {
        ...(socket ? { title: 'Socket message without input validation' } : {}),
        severity: pub ? 'Medium' : 'Low', target_type: 'endpoint', target_key: ep.key, service: ep.service,
        description: `${d.method} ${d.path} accepts ${socket ? 'a message from the client' : 'a request body'} with ${lib === 'None' ? 'no' : 'no detected'} validation.`,
        citations: [...(d.input_validation?.citations ?? []), ...cites].slice(0, 3), related: [],
      }, { ep });
    }
    const leaked = sensitiveFields(d.response_schema, ['Secret', 'PCI', 'PII']);
    if (leaked.length && !d.response_filtering_notes) {
      const worst = leaked.some((l) => l.tag === 'Secret' || l.tag === 'PCI');
      add('R05', {
        severity: worst ? (pub ? 'High' : 'Medium') : pub ? 'Medium' : 'Low', target_type: 'endpoint', target_key: ep.key, service: ep.service,
        description: `Response of ${d.method} ${d.path} includes ${leaked.slice(0, 8).map((l) => `${l.path} (${l.tag})`).join(', ')}${leaked.length > 8 ? '…' : ''} with no masking documented.`,
        citations: cites, related: [],
      }, { ep, leaked });
    }
  }

  // Edge rules
  const unresolvedBySvc = new Map<string, any[]>();
  for (const e of m.edges) {
    if (e.status === 'unresolved' || e.status === 'unmapped') {
      unresolvedBySvc.set(e.from_service, [...(unresolvedBySvc.get(e.from_service) ?? []), e]);
      continue;
    }
    // A push uses the connection the client opened, which is judged on the client's own edge.
    if (e.tls === false && !isSocketPush(e.protocol) && (e.crosses_trust_boundary || e.status === 'external' || (e.highest_sensitivity && ['PII', 'PCI', 'Secret'].includes(e.highest_sensitivity)))) {
      add('R06', {
        severity: e.status === 'external' || e.highest_sensitivity === 'PCI' || e.highest_sensitivity === 'Secret' ? 'High' : 'Medium',
        target_type: 'edge', target_key: e.key, service: e.from_service,
        description: `${e.from_service} calls ${e.to_service ?? e.target_host ?? e.external_name} over plain ${e.protocol === 'REST' ? 'HTTP' : e.protocol}${e.highest_sensitivity ? ` carrying ${e.highest_sensitivity} data` : ''}${e.crosses_trust_boundary ? ', crossing a trust boundary' : ''}.`,
        citations: e.citations.slice(0, 2), related: [e.to_endpoint ?? ''].filter(Boolean),
      }, { edge: e });
    }
    const target = e.to_service ? m.services.get(e.to_service) : null;
    if (target && (target.lifecycle_status === 'DEPRECATED' || target.lifecycle_status === 'DECOMMISSIONED')) {
      add('R12', {
        severity: target.lifecycle_status === 'DECOMMISSIONED' ? 'High' : 'Medium', target_type: 'edge', target_key: e.key, service: e.from_service,
        description: `${e.from_service} still calls ${target.name}, which is ${target.lifecycle_status}.`, citations: e.citations.slice(0, 2), related: [],
      }, { edge: e, target });
    }
    // R11: sensitive data published to a less-trusted consumer
    if (e.is_async && !isSocketPush(e.protocol) && target && e.highest_sensitivity && ['PII', 'PCI', 'Secret'].includes(e.highest_sensitivity)) {
      const from = m.services.get(e.from_service)!;
      if (target.boundary_rank < from.boundary_rank || target.data.is_shared_infra) {
        add('R11', {
          severity: 'Medium', target_type: 'edge', target_key: e.key, service: e.from_service,
          description: `${e.from_service} publishes ${e.highest_sensitivity} data to "${e.path}", consumed by ${target.name} (${target.trust_boundary}).`,
          citations: e.citations.slice(0, 2), related: [],
        }, { edge: e, target });
      }
    }
  }
  for (const [svc, list] of unresolvedBySvc) {
    const unmapped = list.filter((e) => e.status === 'unmapped');
    const lost = list.filter((e) => e.status === 'unresolved');
    const targets = [...new Set(unmapped.map((e) => e.target_host))];
    const parts = [
      unmapped.length ? `${unmapped.length} go to services not in the map (${targets.slice(0, 5).join(', ')}${targets.length > 5 ? '…' : ''})` : '',
      lost.length ? `${lost.length} could not be linked: ${lost.slice(0, 5).map((e) => e.resolution.at(-1)).join('; ')}${lost.length > 5 ? '…' : ''}` : '',
    ].filter(Boolean);
    add('R14', {
      severity: 'Low', target_type: 'service', target_key: svc, service: svc,
      description: `${list.length} outbound call(s) from ${svc} are not traced: ${parts.join('; ')}`,
      citations: list.flatMap((e) => e.citations).slice(0, 3), related: [],
    }, { unresolved: list, svc: m.services.get(svc) });
  }

  // R07 confused deputy: a public, user-authenticated entry whose downstream hop drops the user identity.
  for (const ep of m.endpoints.values()) {
    if (!isPublic(ep.visibility)) continue;
    const mech = ep.data.authn?.mechanism;
    if (!mech || mech === 'None' || mech === 'Unknown') continue;
    for (const e of m.edgesByEndpoint.get(ep.key) ?? []) {
      const prop = e.auth?.identity_propagation;
      if (prop === 'service_credential' || prop === 'none') {
        const target = e.to_endpoint ? m.endpoints.get(e.to_endpoint) : null;
        const tAuth = target?.data.authn?.mechanism;
        add('R07', {
          severity: tAuth && tAuth !== 'None' ? 'Medium' : 'Low', target_type: 'edge', target_key: e.key, service: ep.service,
          description: `${ep.data.method} ${ep.data.path} authenticates the user (${mech}), but its call to ${e.to_service ?? e.external_name}${target ? ` ${target.data.method} ${target.data.path}` : ''} sends ${prop === 'none' ? 'no credentials' : 'a service credential'}; the downstream service cannot apply user-level authorization${tAuth && tAuth !== 'None' ? ` and may reject or over-trust the request (it expects ${tAuth})` : ''}.`,
          citations: e.citations.slice(0, 2), related: [ep.key],
        }, { ep, edge: e, targetEp: target });
      }
    }
  }

  // Datastore rules
  for (const ds of m.datastores.values()) {
    const conn = ds.connection ?? {};
    if (conn.has_literal_default_password || conn.credential_source === 'static_config') {
      add('R10', {
        severity: 'High', target_type: 'datastore', target_key: ds.key, service: ds.service,
        description: `${ds.service} connects to ${ds.engine}${ds.instance_name ? ` (${ds.instance_name})` : ''} with ${conn.has_literal_default_password ? 'a literal default password in configuration' : 'static credentials in configuration'}.`,
        citations: (conn.citations ?? ds.citations ?? []).slice(0, 2), related: [],
      }, { ds });
    }
    if (conn.tls === false) {
      add('R06', {
        severity: 'Medium', target_type: 'datastore', target_key: `${ds.key}#transport`, service: ds.service,
        description: `${ds.service} connects to ${ds.engine} with TLS explicitly disabled.`, citations: (conn.citations ?? []).slice(0, 2), related: [ds.key],
      }, { ds });
    }
    for (const c of ds.containers ?? []) {
      const sens = (c.fields ?? []).filter((f: any) => ['PII', 'PCI', 'Secret'].includes(f.sensitivity) && !f.encryption?.is_encrypted);
      if (!sens.length) continue;
      const worst = sens.some((f: any) => f.sensitivity === 'PCI' || f.sensitivity === 'Secret');
      add('R09', {
        severity: worst ? 'High' : 'Low', target_type: 'datastore', target_key: `${ds.key}#${c.name}`, service: ds.service,
        description: `${c.kind} ${c.name} stores ${sens.map((f: any) => `${f.name} (${f.sensitivity})`).join(', ')} with no field-level encryption detected${ds.encryption_at_rest?.enabled ? '' : ' and no at-rest encryption recorded'}.`,
        citations: (c.citations ?? []).slice(0, 2), related: [ds.key],
      }, { ds, container: c, fields: sens });
    }
  }
  for (const svc of m.services.values()) {
    const ds = { service: svc.name };
    for (const p of svc.data.secret_management ?? []) {
      if (!p.has_literal_default) continue;
      add('R10', {
        severity: 'High', target_type: 'service', target_key: `${ds.service}#${p.name ?? p.secret_type}`, service: ds.service,
        description: `${ds.service} has a literal default for ${p.name ?? p.secret_type} in configuration.`, citations: (p.citations ?? []).slice(0, 2), related: [],
      }, { svc, secret: p });
    }
  }

  // Cryptography (R15-R21, R24): one finding per rule and asset.
  for (const a of m.crypto.values()) {
    if (a.status && a.status !== 'active') continue;
    const bound = a.bound_to?.kind === 'endpoint' ? m.endpoints.get(a.bound_to.key) : null;
    const exposed = !!bound && isPublic(bound.visibility);
    for (const [rule, r] of Object.entries(cryptoReasons(a))) {
      let severity = r.severity;
      if (exposed && severity !== 'Low') severity = raise(severity, rule === 'R18' ? 'Critical' : 'High');
      const where = bound ? ` in ${bound.data.method} ${bound.data.path}` : '';
      add(rule, {
        severity, target_type: 'crypto_asset', target_key: a.key, service: a.service,
        description: `${a.service}${where}: ${r.reasons.join('; ')}.`,
        citations: (a.citations ?? []).slice(0, 3), related: a.bound_to?.key ? [a.bound_to.key] : [],
      }, { asset: a, reasons: r.reasons, ep: bound ?? undefined, exposed });
    }
  }

  // R23: encryption a quantum computer breaks, over data still sensitive after the deprecation date. Low until then:
  // nothing is broken today, but recorded ciphertext is. Signatures are left to the migration view.
  const year = new Date().getUTCFullYear();
  for (const a of m.crypto.values()) {
    if (a.status && a.status !== 'active') continue;
    const q = assess(m, a);
    if (q?.wave !== 'first' || cryptoReasons(a).R16) continue; // R16: already too weak today
    const ep = endpointOf(m, a);
    const names = [...new Set(q.long_lived.map((d) => `${d.name} (${d.tag})`))];
    add('R23', {
      severity: year > PQC_TIMELINE.disallowed_after ? 'High' : year > PQC_TIMELINE.deprecated_after ? 'Medium' : 'Low',
      target_type: 'crypto_asset', target_key: a.key, service: a.service,
      description: `${a.service}${ep ? ` in ${ep.data.method} ${ep.data.path}` : ''}: ${a.name ?? a.algorithm} encrypts ${names.slice(0, 5).join(', ')}${names.length > 5 ? ` and ${names.length - 5} more` : ''}, still sensitive after ${PQC_TIMELINE.deprecated_after}.`,
      citations: (a.citations ?? []).slice(0, 3), related: [...new Set([a.bound_to?.key, ep?.key].filter(Boolean))] as string[],
    }, { asset: a, reasons: [q.reason], ep: ep ?? undefined, exposed: false, fields: q.long_lived });
  }

  // Coverage
  for (const s of m.services.values()) {
    const cov = s.data.coverage;
    // "unknown": the scanner knows there is code it could not read, whatever the counts say.
    const blind = cov?.status === 'unknown';
    if (!cov || (!cov.expected_endpoints && !blind)) continue;
    const extracted = cov.extracted_endpoints ?? s.endpoint_keys.length;
    const unknownKeys = s.endpoint_keys.filter((k) => unknown(m.endpoints.get(k)!.data.authn?.mechanism));
    const unknownAuth = unknownKeys.length;
    const ratio = cov.expected_endpoints ? extracted / cov.expected_endpoints : 0;
    if (blind || ratio < 0.95 || unknownAuth > 0) {
      add('R13', {
        severity: ratio < 0.8 ? 'Medium' : 'Info', target_type: 'service', target_key: s.name, service: s.name,
        description: `${extracted}/${cov.expected_endpoints ?? 0} endpoints extracted${cov.estimated ? ' (count estimated)' : ''}; ${unknownAuth} endpoint(s) have unknown authentication.${cov.notes ? ` Coverage note: ${String(cov.notes).replace(/\.$/, '')}.` : ''}`,
        citations: [], related: [],
      }, { svc: s, unknownAuth: unknownKeys.map((k) => { const d = m.endpoints.get(k)!.data; return `${d.method} ${d.path}`; }) });
    }
  }

  // Crown-jewel reach (formerly R08): a weak public entry point (R01, R03) whose flow reaches sensitive data.
  // Added to that finding as impact, and it raises the severity.
  const rank = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 } as const;
  const reach = new Map<string, string[]>();
  for (const f of out) {
    if ((f.rule !== 'R01' && f.rule !== 'R03') || f.target_type !== 'endpoint') continue;
    if (!reach.has(f.target_key)) {
      const hits: string[] = [];
      for (const h of buildFlow(m, f.target_key, 6).hops) {
        if (h.kind !== 'datastore') continue;
        const ds = m.datastores.get(h.datastore_key!);
        const cont = ds?.containers?.find((c: any) => c.name === h.container);
        const tags = new Set((cont?.fields ?? []).map((x: any) => x.sensitivity).filter((t: string) => jewelTags.includes(t)));
        const op = h.operation === 'read' ? 'reads' : h.operation === 'write' ? 'writes' : 'uses';
        if (tags.size) hits.push(`${h.service === f.service ? '' : 'downstream, '}${h.service} ${op} ${ds?.engine ?? ''} ${h.container} [${[...tags].join(', ')}]`);
      }
      reach.set(f.target_key, [...new Set(hits)]);
    }
    const hits = reach.get(f.target_key)!;
    if (!hits.length) continue;
    f.explanation.impact.push(`Through this endpoint a caller can reach crown-jewel data: ${hits.slice(0, 6).join('; ')}${hits.length > 6 ? '…' : ''}.`);
    // A sign-in endpoint reads the user table by design.
    const at = m.endpoints.get(f.target_key)!.data;
    if (f.rule === 'R01' && signsIn(at)) continue;
    const floor = f.rule === 'R01' ? 'Critical' : 'High';
    if (rank[floor] < rank[f.severity]) f.severity = floor;
  }

  // R22: a crypto step that runs only under a header, flag, config value or request field, with sensitive data
  // stored or sent on afterwards. Checked from each endpoint that makes such a conditional crypto call.
  const condCrypto = new Set<string>();
  for (const e of m.edges) if (e.from_endpoint && e.categories?.includes('crypto') && e.condition?.length) condCrypto.add(e.from_endpoint);
  for (const key of condCrypto) {
    const ep = m.endpoints.get(key);
    if (!ep) continue;
    const flow = buildFlow(m, key, 6);
    const exposed = flow.data_protection.filter((t) => t.verdict === 'conditional');
    if (!exposed.length) continue;
    const conds = [...new Set(m.edgesByEndpoint.get(key)!.filter((e) => e.categories?.includes('crypto') && e.condition?.length).flatMap((e) => e.condition!.map((c: any) => c.label)))];
    const stored = exposed.some((t) => t.steps.some((s) => s.carried === 'stored' && s.state === 'conditional'));
    const worst = exposed.some((t) => t.sensitivity === 'PCI' || t.sensitivity === 'Secret');
    add('R22', {
      severity: worst ? 'High' : stored ? 'Medium' : 'Low', target_type: 'endpoint', target_key: key, service: ep.service,
      description: `${ep.data.method} ${ep.data.path} protects ${exposed.slice(0, 6).map((t) => `${t.field} (${t.sensitivity})`).join(', ')}${exposed.length > 6 ? '…' : ''} ${conds.join(' or ')}; otherwise the data is ${stored ? 'stored' : 'sent on'} in cleartext.`,
      citations: m.edgesByEndpoint.get(key)!.filter((e) => e.categories?.includes('crypto') && e.condition?.length).flatMap((e) => e.citations ?? []).slice(0, 3), related: [],
    }, { ep, trails: exposed, conditions: conds });
  }

  const order = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 };
  return out.sort((a, b) => order[a.severity] - order[b.severity] || a.rule.localeCompare(b.rule));
}
