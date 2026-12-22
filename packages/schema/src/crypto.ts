/**
 * Shared cryptography knowledge, used by the scanner's detectors, the CBOM importer and the rules:
 * algorithm-name parsing, quantum-safety classification, purpose guesses and binding an occurrence to an endpoint
 * or outbound call. Pure functions, no I/O.
 */

export interface ParsedAlgorithm {
  hash?: string; // digest inside a signature / HMAC / KDF
  algorithm: string; // canonical family name: AES, DES, 3DES, RC4, RSA, EC, ECDSA, ECDH, EdDSA, DSA, DH, SHA-1, SHA-256, MD5, HMAC-SHA256, PBKDF2, bcrypt, ...
  primitive: string | null;
  mode: string | null;
  padding: string | null;
  key_size: number | null;
  curve: string | null;
}

const HASHES: [RegExp, string, number | null][] = [
  [/^MD2$/, 'MD2', null], [/^MD4$/, 'MD4', null], [/^MD5$/, 'MD5', null],
  [/^SHA-?1$|^SHA$/, 'SHA-1', null],
  [/^SHA-?224$/, 'SHA-224', 224], [/^SHA-?256$|^SHA2-?256$|^SHA2$/, 'SHA-256', 256], [/^SHA-?384$/, 'SHA-384', 384], [/^SHA-?512$/, 'SHA-512', 512],
  [/^SHA-?512\/?-?256$/, 'SHA-512/256', 256],
  [/^SHA3-?(224|256|384|512)$/, 'SHA3', null], [/^RIPEMD-?160$/, 'RIPEMD-160', 160], [/^BLAKE2[BS]?(-?\d+)?$/, 'BLAKE2', null],
];
const hashOf = (s: string): string | null => {
  const u = s.toUpperCase().replace(/_/g, '-');
  for (const [re, name] of HASHES) if (re.test(u)) return name === 'SHA3' ? `SHA3-${u.match(/\d+$/)?.[0]}` : name;
  return null;
};
const MODES = ['ECB', 'CBC', 'GCM', 'CTR', 'CCM', 'CFB', 'OFB', 'OCB', 'XTS', 'SIV', 'KW', 'KWP'];
const CURVE_BITS: Record<string, number> = {
  'P-192': 192, 'secp192r1': 192, 'prime192v1': 192, 'P-224': 224, 'secp224r1': 224, 'P-256': 256, 'secp256r1': 256, 'prime256v1': 256,
  'secp256k1': 256, 'P-384': 384, 'secp384r1': 384, 'P-521': 521, 'secp521r1': 521, 'Ed25519': 256, 'X25519': 256, 'Ed448': 448, 'X448': 448,
  'brainpoolP256r1': 256, 'brainpoolP384r1': 384, 'brainpoolP512r1': 512, 'sect163k1': 163, 'sect233k1': 233,
};
export const curveBits = (c: string | null | undefined) => (c ? CURVE_BITS[c] ?? CURVE_BITS[Object.keys(CURVE_BITS).find((k) => k.toLowerCase() === c.toLowerCase()) ?? ''] ?? null : null);

/**
 * Parses an algorithm string as it appears in code or a CBOM: Java transformations ("AES/ECB/PKCS5Padding",
 * "SHA256withRSA", "PBKDF2WithHmacSHA256", "HmacSHA1"), Node names ("aes-256-gcm", "sha1"), CBOMkit names
 * ("AES128-CBC-PKCS5", "RSA-2048", "EC-secp521r1", "HMAC-SHA256"). Unknown input returns the trimmed name as the
 * algorithm with nulls elsewhere.
 */
export function parseAlgorithm(raw: string | null | undefined): ParsedAlgorithm | null {
  if (raw == null) return null;
  const s = String(raw).trim();
  if (!s) return null;
  const out: ParsedAlgorithm = { algorithm: s, primitive: null, mode: null, padding: null, key_size: null, curve: null };
  // Java transformation: ALG/MODE/PADDING
  if (s.includes('/') && !/^SHA-?512\/256$/i.test(s)) {
    const [alg, mode, pad] = s.split('/');
    const base = parseAlgorithm(alg) ?? out;
    Object.assign(out, base);
    if (mode && MODES.includes(mode.toUpperCase())) out.mode = mode.toLowerCase();
    if (mode && /^NONE$/i.test(mode) && /RSA/i.test(alg)) out.mode = null;
    if (pad) {
      const p = pad.toUpperCase();
      out.padding = p.startsWith('PKCS5') ? 'pkcs5' : p.startsWith('PKCS7') ? 'pkcs7' : p.startsWith('PKCS1') ? 'pkcs1v15' : p.startsWith('OAEP') ? 'oaep' : p === 'NOPADDING' ? 'none' : pad.toLowerCase();
    }
    if (out.algorithm === 'RSA' && !out.primitive) out.primitive = 'pke'; // a Cipher transformation encrypts
    if (['RSA', 'EC', 'ECIES', 'ElGamal'].includes(out.algorithm)) out.mode = null; // "RSA/ECB/..." is a JCA naming quirk, not a mode
    return out;
  }
  const u = s.toUpperCase().replace(/_/g, '-');
  // Signature: SHA256withRSA, SHA1withECDSA, SHA256withRSA/PSS
  const sig = /^(\w+?)WITH(RSA|ECDSA|DSA|RSAANDMGF1|PLAIN-ECDSA)(\/PSS)?$/i.exec(s.replace(/-/g, ''));
  if (sig) {
    const h = hashOf(sig[1]) ?? sig[1].toUpperCase();
    const k = sig[2].toUpperCase();
    out.algorithm = k.startsWith('RSA') ? 'RSA' : k.includes('ECDSA') ? 'ECDSA' : 'DSA';
    out.primitive = 'signature';
    out.padding = sig[3] || /MGF1/i.test(k) ? 'pss' : k.startsWith('RSA') ? 'pkcs1v15' : null;
    out.hash = h;
    return out;
  }
  const kdf = /^PBKDF2(WITH)?HMAC-?(\w+)$/i.exec(s.replace(/-/g, ''));
  if (kdf || /^PBKDF2/i.test(s)) return { ...out, algorithm: 'PBKDF2', primitive: 'kdf', ...(kdf ? { hash: hashOf(kdf[2]) ?? kdf[2] } : {}) };
  const hmac = /^HMAC-?(\w+?)(\d+)?$/i.exec(u.replace(/-(?=\d)/, ''));
  if (hmac || /^HMAC/.test(u)) {
    const h = hashOf(u.replace(/^HMAC-?/, '')) ?? (u.replace(/^HMAC-?/, '') || 'Unknown');
    return { ...out, algorithm: `HMAC-${h}`, primitive: 'mac', hash: h };
  }
  if (/^HS(256|384|512)$/.test(u)) return { ...out, algorithm: `HMAC-SHA-${u.slice(2)}`, primitive: 'mac' };
  if (/^(RS|PS)(256|384|512)$/.test(u)) return { ...out, algorithm: 'RSA', primitive: 'signature', padding: u.startsWith('PS') ? 'pss' : 'pkcs1v15' };
  if (/^ES(256|384|512)K?$/.test(u)) return { ...out, algorithm: 'ECDSA', primitive: 'signature', curve: u === 'ES256' ? 'P-256' : u === 'ES384' ? 'P-384' : u === 'ES512' ? 'P-521' : 'secp256k1' };
  if (u === 'NONE') return { ...out, algorithm: 'none', primitive: 'signature' };
  const h = hashOf(u);
  if (h) return { ...out, algorithm: h, primitive: 'hash' };
  // Node cipher names: aes-256-gcm, aes128, des-ede3-cbc, chacha20-poly1305, bf-cbc, rc4
  const n = /^(AES|ARIA|CAMELLIA|SM4)-?(128|192|256)?-?([A-Z0-9]+)?(?:-(PKCS5|PKCS7|NOPADDING))?$/.exec(u);
  if (n) {
    const mode = n[3] && MODES.includes(n[3]) ? n[3].toLowerCase() : null;
    return { ...out, algorithm: n[1], primitive: mode === 'gcm' || mode === 'ccm' || mode === 'ocb' || mode === 'siv' ? 'ae' : 'block-cipher', key_size: n[2] ? Number(n[2]) : null, mode, padding: n[4] ? n[4].toLowerCase() : null };
  }
  if (/^(DESEDE|TRIPLEDES|3DES|DES-EDE3?|TDEA)(-[A-Z]+)?$/.test(u)) return { ...out, algorithm: '3DES', primitive: 'block-cipher', key_size: 168, mode: MODES.find((md) => u.endsWith(`-${md}`))?.toLowerCase() ?? null };
  if (/^DES(-[A-Z]+)?$/.test(u)) return { ...out, algorithm: 'DES', primitive: 'block-cipher', key_size: 56, mode: MODES.find((md) => u.endsWith(`-${md}`))?.toLowerCase() ?? null };
  if (/^(RC4|ARCFOUR|ARC4)/.test(u)) return { ...out, algorithm: 'RC4', primitive: 'stream-cipher' };
  if (/^RC2/.test(u)) return { ...out, algorithm: 'RC2', primitive: 'block-cipher' };
  if (/^(BLOWFISH|BF)(-|$)/.test(u)) return { ...out, algorithm: 'Blowfish', primitive: 'block-cipher' };
  if (/^IDEA/.test(u)) return { ...out, algorithm: 'IDEA', primitive: 'block-cipher' };
  if (/^CHACHA20/.test(u)) return { ...out, algorithm: 'ChaCha20', primitive: /POLY1305/.test(u) ? 'ae' : 'stream-cipher', key_size: 256 };
  const rsa = /^RSA(?:SSA)?-?(PSS|OAEP)?-?(\d{3,5})?$/.exec(u);
  if (rsa) return { ...out, algorithm: 'RSA', primitive: rsa[1] === 'PSS' ? 'signature' : rsa[1] === 'OAEP' ? 'pke' : null, padding: rsa[1] ? rsa[1].toLowerCase() : null, key_size: rsa[2] ? Number(rsa[2]) : null };
  const ec = /^(EC|ECDSA|ECDH|ECIES)(?:-(.+))?$/.exec(s.toUpperCase() === s ? s : s.replace(/^(ec|ecdsa|ecdh|ecies)/i, (x) => x.toUpperCase()));
  if (ec) {
    const curve = ec[2] ?? null;
    return { ...out, algorithm: ec[1], primitive: ec[1] === 'ECDSA' ? 'signature' : ec[1] === 'ECDH' ? 'key-agree' : ec[1] === 'ECIES' ? 'pke' : null, curve, key_size: curveBits(curve) };
  }
  if (/^(ED25519|ED448|EDDSA)$/.test(u)) return { ...out, algorithm: 'EdDSA', primitive: 'signature', curve: u === 'EDDSA' ? null : u === 'ED25519' ? 'Ed25519' : 'Ed448', key_size: u === 'ED448' ? 448 : u === 'ED25519' ? 256 : null };
  if (/^(X25519|X448|XDH)$/.test(u)) return { ...out, algorithm: 'ECDH', primitive: 'key-agree', curve: u === 'XDH' ? null : u === 'X25519' ? 'X25519' : 'X448' };
  const dsa = /^DSA-?(\d+)?$/.exec(u);
  if (dsa) return { ...out, algorithm: 'DSA', primitive: 'signature', key_size: dsa[1] ? Number(dsa[1]) : null };
  const dh = /^(DH|DIFFIEHELLMAN)-?(\d+)?$/.exec(u);
  if (dh) return { ...out, algorithm: 'DH', primitive: 'key-agree', key_size: dh[2] ? Number(dh[2]) : null };
  if (/^(ML-?KEM|KYBER)/.test(u)) return { ...out, algorithm: 'ML-KEM', primitive: 'kem' };
  if (/^(ML-?DSA|DILITHIUM)/.test(u)) return { ...out, algorithm: 'ML-DSA', primitive: 'signature' };
  if (/^(SLH-?DSA|SPHINCS)/.test(u)) return { ...out, algorithm: 'SLH-DSA', primitive: 'signature' };
  if (/^BCRYPT$/.test(u)) return { ...out, algorithm: 'bcrypt', primitive: 'kdf' };
  if (/^SCRYPT$/.test(u)) return { ...out, algorithm: 'scrypt', primitive: 'kdf' };
  if (/^ARGON2(I|D|ID)?$/.test(u)) return { ...out, algorithm: u === 'ARGON2' ? 'Argon2' : `Argon2${u.slice(6).toLowerCase()}`, primitive: 'kdf' };
  if (/^(HKDF|CONCATENATIONKDF|KDF)/.test(u)) return { ...out, algorithm: u.startsWith('HKDF') ? 'HKDF' : s, primitive: 'kdf' };
  if (/^(SHA1PRNG|NATIVEPRNG|DRBG|SECURERANDOM)/.test(u)) return { ...out, algorithm: s, primitive: 'drbg' };
  return out;
}

const PUBLIC_KEY = new Set(['RSA', 'EC', 'ECDSA', 'ECDH', 'ECIES', 'EdDSA', 'DSA', 'DH', 'ElGamal']);
const PQ = new Set(['ML-KEM', 'ML-DSA', 'SLH-DSA']);
/**
 * Whether an algorithm resists a cryptographically relevant quantum computer: public-key schemes based on
 * factoring or discrete logs are vulnerable (false); symmetric ciphers with >= 128-bit keys, SHA-2/3, MACs, slow
 * password hashes and NIST PQC schemes are not (true); everything else is null (unknown).
 */
export function quantumSafe(algorithm: string | null | undefined, keySize?: number | null): boolean | null {
  if (!algorithm) return null;
  if (PUBLIC_KEY.has(algorithm)) return false;
  if (PQ.has(algorithm)) return true;
  if (['AES', 'ChaCha20', 'ARIA', 'CAMELLIA'].includes(algorithm)) return keySize == null || keySize >= 128 ? true : false;
  if (/^(SHA-(224|256|384|512)|SHA3-|SHA-512\/256|HMAC-|BLAKE2)/.test(algorithm)) return true;
  if (['PBKDF2', 'bcrypt', 'scrypt', 'Argon2', 'Argon2i', 'Argon2d', 'Argon2id', 'HKDF'].includes(algorithm)) return true;
  return null;
}

/** Symmetric ciphers: a longer key is enough against quantum attacks, no new scheme needed. */
export const isSymmetric = (algorithm: string | null | undefined) => ['AES', 'ChaCha20', 'ARIA', 'CAMELLIA'].includes(algorithm ?? '');

/** Algorithms that are not cryptographically secure random generators. */
export const NON_CSPRNG = new Set(['java.util.Random', 'Math.random', 'ThreadLocalRandom', 'java.util.SplittableRandom', 'RandomStringUtils.random', 'RandomStringUtils.randomAlphanumeric', 'lodash.random', 'uuid.v1', 'python.random', 'math/rand', 'System.Random']);

const SECRET_WORDS = new Set(['password', 'passwd', 'pwd', 'pass', 'passphrase', 'secret', 'token', 'otp', 'totp', 'hotp', 'nonce', 'salt', 'iv', 'session', 'sid', 'reset', 'remember', 'csrf', 'xsrf', 'apikey', 'key', 'keys', 'credential', 'credentials', 'pin', 'seed', 'verification', 'activation', 'invite', 'magic', 'jti', 'challenge', 'captcha', 'unlock', 'recovery']);
/** Whether identifiers or text name something secret: split into words (camelCase, snake_case, kebab) and match whole words. */
export function secretish(text: string | null | undefined): boolean {
  if (!text) return false;
  const words = text.replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2').toLowerCase().split(/[^a-z0-9]+/);
  return words.some((w) => SECRET_WORDS.has(w)) || /api[_-]?key|one[_-]?time/i.test(text);
}

/**
 * Best-effort purpose from what the detector or importer can see: the primitive, the code context (file path,
 * enclosing method, variable names, the API called). Returns "Unknown" rather than guessing wildly.
 */
export function guessPurpose(o: { primitive?: string | null; asset_type?: string | null; algorithm?: string | null; context?: string | null; file?: string | null }): string {
  const ctx = `${o.file ?? ''} ${o.context ?? ''}`;
  if (o.asset_type === 'protocol') return 'transport';
  if (o.primitive === 'drbg') return secretish(ctx) ? 'secret_generation' : 'Unknown';
  if (/password|passwd|pwd|credential/i.test(ctx) && (o.primitive === 'hash' || o.primitive === 'kdf')) return 'password_hash';
  if (['bcrypt', 'scrypt', 'Argon2', 'Argon2i', 'Argon2d', 'Argon2id'].includes(o.algorithm ?? '')) return 'password_hash';
  if (/jwt|jws|jose|token/i.test(ctx) && (o.primitive === 'signature' || o.primitive === 'mac')) return /verif|pars|decod/i.test(ctx) ? 'token_verification' : 'token_signing';
  if (/etag|cache|checksum|fingerprint|dedup|hashcode|gravatar/i.test(ctx) && o.primitive === 'hash') return 'non_security';
  if (/ssl|tls|https|trust(manager|store)|keystore/i.test(ctx)) return 'transport';
  return 'Unknown';
}

export interface BindTarget { kind: 'endpoint' | 'outbound_call'; key: string }
interface Span { file: string; start: number; end: number; target: BindTarget }

/**
 * What the language pack saw while following each endpoint's call chain (handler -> service -> helper ...):
 *  - methods: every method a chain reached, with the endpoints whose chains reach it;
 *  - beans: @Bean factory methods and the type they provide;
 *  - type_uses: per type, the endpoints whose chains call a method on a value of that type.
 * Lets a crypto use in a helper method or a bean bind to the endpoint that uses it.
 */
export interface Reach {
  methods: { file: string; start: number; end: number; endpoints: string[] }[];
  beans: { file: string; start: number; end: number; type: string }[];
  type_uses: Record<string, string[]>;
}

/**
 * Index of code spans an occurrence can bind to: outbound call sites (their cited lines, +-1) and endpoint handler
 * methods (handler.line_start..line_end when the scanner recorded the span). File paths are scan-root relative.
 * With `reach`, an occurrence outside any handler binds through the call chains: to the endpoint reaching the
 * narrowest enclosing method, or, inside a @Bean method, to the endpoint that uses the bean's type. Code reached
 * by more than one endpoint is shared plumbing and stays unbound.
 */
export function bindingIndex(endpoints: any[], calls: any[], reach?: Reach | null) {
  const spans: Span[] = [];
  for (const c of calls ?? [])
    for (const ci of c.citations ?? [])
      if (ci.file_path && ci.line_start) spans.push({ file: ci.file_path, start: ci.line_start - 1, end: (ci.line_end ?? ci.line_start) + 1, target: { kind: 'outbound_call', key: c.key } });
  for (const e of endpoints ?? []) {
    const h = e.handler;
    if (h?.file && h.line_start && h.line_end) spans.push({ file: h.file, start: h.line_start, end: h.line_end, target: { kind: 'endpoint', key: e.key } });
  }
  const byFile = <T extends { file: string }>(xs: T[]) => {
    const m = new Map<string, T[]>();
    for (const x of xs) (m.get(x.file) ?? m.set(x.file, []).get(x.file)!).push(x);
    return m;
  };
  const direct = byFile(spans);
  const methods = byFile(reach?.methods ?? []);
  const beans = byFile(reach?.beans ?? []);
  const only = (eps: string[] | undefined): BindTarget | null => {
    const u = [...new Set(eps ?? [])];
    return u.length === 1 ? { kind: 'endpoint', key: u[0] } : null;
  };
  /** Endpoints calling methods on a bean's type, or on an interface it implements by name (BCryptPasswordEncoder -> PasswordEncoder). */
  const beanUsers = (type: string) => {
    const [svc, name] = [type.slice(0, type.lastIndexOf('|')), type.slice(type.lastIndexOf('|') + 1)];
    const eps: string[] = [];
    for (const [t, e] of Object.entries(reach?.type_uses ?? {})) {
      const [s2, n2] = [t.slice(0, t.lastIndexOf('|')), t.slice(t.lastIndexOf('|') + 1)];
      if (s2 === svc && (n2 === name || (/^[A-Z]/.test(n2) && n2.length >= 6 && name.endsWith(n2)))) eps.push(...e);
    }
    return eps;
  };
  const narrowest = <T extends { start: number; end: number }>(xs: T[] | undefined, line: number) =>
    (xs ?? []).filter((s) => line >= s.start && line <= s.end).sort((a, b) => a.end - a.start - (b.end - b.start))[0] ?? null;
  return {
    /** The narrowest span containing file:line; calls win over handlers; then call chains; then bean users. */
    bind(file: string, line: number): BindTarget | null {
      const hits = (direct.get(file) ?? []).filter((s) => line >= s.start && line <= s.end);
      if (hits.length) {
        hits.sort((a, b) => (a.target.kind === b.target.kind ? a.end - a.start - (b.end - b.start) : a.target.kind === 'outbound_call' ? -1 : 1));
        return hits[0].target;
      }
      const bean = narrowest(beans.get(file), line);
      if (bean) return only(beanUsers(bean.type));
      const m = narrowest(methods.get(file), line);
      return m ? only(m.endpoints) : null;
    },
  };
}

/** Display and key name for an algorithm asset: AES-128-ECB, RSA-2048, EC-secp256r1, HMAC-SHA-256, MD5. */
export function algorithmName(a: { algorithm?: string | null; key_size?: number | null; curve?: string | null; mode?: string | null; primitive?: string | null; padding?: string | null }): string {
  const parts = [a.algorithm ?? 'Unknown'];
  if (a.key_size != null && a.primitive !== 'hash' && !['DES', '3DES'].includes(String(a.algorithm)) && !String(a.algorithm ?? '').includes(String(a.key_size))) parts.push(String(a.key_size));
  if (a.curve) parts.push(a.curve);
  if (a.mode && a.mode !== 'Unknown') parts.push(String(a.mode).toUpperCase());
  if (a.primitive === 'pke' && a.padding) parts.push(a.padding === 'pkcs1v15' ? 'PKCS1v1.5' : String(a.padding).toUpperCase());
  return parts.join('-');
}

/** Test code: excluded from CBOM imports and detectors by default. */
export const isTestPath = (p: string) => /(^|\/)(src\/test|test|tests|__tests__|testsuite|testing|spec|e2e|it|fixtures?)(\/|$)|\.(test|spec)\.[jt]sx?$|Test(s|Case|Util)?\.java$|(^|\/)(test_[^/]*|[^/]*_test)\.py$|(^|\/)conftest\.py$|_test\.go$|(^|\/)[^/]*\.(Tests?|UnitTests|IntegrationTests)(\/|$)|Tests?\.cs$/.test(p);
