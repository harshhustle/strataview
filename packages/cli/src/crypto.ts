/**
 * Native cryptography detectors (CBOM C3) for Java and Node. Finds where code picks an algorithm, key size, password
 * hash, JWT handling, TLS settings, insecure randomness for secrets and literal key material, and emits crypto_assets
 * (source "parser") for the rules R15-R21. Deterministic and local: string constants are resolved within a file and
 * through .properties files; nothing is executed.
 *
 * Asset keys are "<service>|<asset type>|<name>|<file>": several uses of the same thing in one file are one asset
 * with several citations, so keys survive edits that move lines.
 * Snippets never carry secrets: string literals that are not algorithm names are replaced with "<redacted>".
 */
import path from 'node:path';
import { parseAlgorithm, quantumSafe, guessPurpose, bindingIndex, isTestPath, secretish, algorithmName, type Reach } from '@strataview/schema';
import { Ctx, parserFor, walkFiles, read, parseProperties, type Node } from './common.ts';

type Asset = Record<string, any>;
interface Svc { name: string; repo_path?: string }

const CODE_RE = /\.(java|[cm]?js|jsx|ts|tsx)$/;
const KEY_FILE_RE = /\.(pem|key|jks|p12|pfx|keystore|bks)$/i;

// ---------------------------------------------------------------- tree helpers
function walk(n: Node, fn: (n: Node) => void) {
  fn(n);
  for (const c of n.namedChildren) walk(c, fn);
}
function ancestor(n: Node, types: string[]): Node | null {
  for (let p = n.parent; p; p = p.parent) if (types.includes(p.type)) return p;
  return null;
}
const lastSeg = (t: string) => t.replace(/<.*$/s, '').split('.').pop()!.trim();
const unquote = (t: string) => t.slice(1, -1);

/** Replaces string literals that are not algorithm or protocol names, so snippets cannot leak keys. */
export function redact(text: string): string {
  return text.replace(/(["'`])((?:\\.|(?!\1)[^\\\n])*)\1/g, (all, _q, body: string) => {
    if (body.length < 6) return all;
    const p = parseAlgorithm(body);
    if (p?.primitive || /^(TLS|SSL|DTLS)v?[\d._]*(_method)?$/i.test(body) || /^(SHA1PRNG|NativePRNG|SunJCE|BC|BCFIPS|SUN|UTF-8)$/i.test(body)) return all;
    return '"<redacted>"';
  });
}

// ---------------------------------------------------------------- collector
class Collector {
  assets = new Map<string, Asset>();
  constructor(public ctx: Ctx, private binder: ReturnType<typeof bindingIndex>) {}

  add(service: string, file: string, node: Node | { line: number; text?: string }, a: Asset, opts: { snippet?: boolean } = {}): Asset {
    const rel = this.ctx.rel(file);
    const name = a.name ?? (a.asset_type === 'algorithm' || !a.asset_type ? algorithmName(a) : a.asset_type);
    const type = a.asset_type ?? 'algorithm';
    const key = `${service}|${type}|${name}|${rel}`;
    const line = 'line' in node ? node.line : node.startPosition.row + 1;
    const lineEnd = 'line' in node ? node.line : Math.min(node.endPosition.row + 1, line + 5);
    const text = 'line' in node ? node.text : node.text;
    const cite = { repo: this.ctx.repo, commit_sha: this.ctx.sha, file_path: rel, line_start: line, line_end: lineEnd, snippet: opts.snippet === false || !text ? null : redact(text.split('\n').slice(0, 6).join('\n')).slice(0, 300) };
    let cur = this.assets.get(key);
    if (!cur) {
      cur = { key, service, asset_type: type, name, source: 'parser', citations: [] as any[] };
      for (const [k, v] of Object.entries(a)) if (v !== undefined && k !== 'name' && k !== 'asset_type') cur[k] = v;
      if (type === 'algorithm' && cur.quantum_safe === undefined) cur.quantum_safe = quantumSafe(cur.algorithm, cur.key_size) ?? 'Unknown';
      if (!cur.purpose) cur.purpose = 'Unknown';
      this.assets.set(key, cur);
    } else {
      // Same thing again in the file: keep the weakest settings seen.
      for (const k of ['static_iv'] as const) if (a[k]) cur[k] = true;
      for (const k of ['certificate_validation', 'hostname_verification'] as const) if (a[k] === false) cur[k] = false;
      if (a.iterations != null && (cur.iterations == null || a.iterations < cur.iterations)) cur.iterations = a.iterations;
      if (a.cost != null && (cur.cost == null || a.cost < cur.cost)) cur.cost = a.cost;
      if (a.jwt) cur.jwt = mergeJwt(cur.jwt, a.jwt);
      if (cur.purpose === 'Unknown' && a.purpose && a.purpose !== 'Unknown') cur.purpose = a.purpose;
    }
    if (!cur.citations.some((c: any) => c.line_start === line)) cur.citations.push(cite);
    if (!cur.bound_to) {
      const b = this.binder.bind(rel, line);
      if (b) cur.bound_to = b;
    }
    return cur;
  }
}
function mergeJwt(a: any, b: any) {
  if (!a) return b;
  return {
    verifies: a.verifies === false || b.verifies === false ? false : a.verifies ?? b.verifies,
    algorithms: a.algorithms == null || b.algorithms == null ? null : [...new Set([...a.algorithms, ...b.algorithms])],
    accepts_none: !!(a.accepts_none || b.accepts_none),
    key_stored_in: a.key_stored_in === 'literal' || b.key_stored_in === 'literal' ? 'literal' : a.key_stored_in ?? b.key_stored_in,
  };
}

const fromAlg = (raw: string | null, fallback: Partial<Asset> = {}): Asset => {
  if (!raw) return { algorithm: 'Unknown', ...fallback };
  const p = parseAlgorithm(raw)!;
  const a: Asset = { algorithm: p.algorithm, primitive: p.primitive ?? fallback.primitive ?? null, mode: p.mode, padding: p.padding, key_size: p.key_size, curve: p.curve };
  if (p.hash) a.hash = p.hash;
  for (const k of Object.keys(a)) if (a[k] == null) delete a[k];
  return { ...fallback, ...a };
};
const tlsVersion = (s: string): string | null => {
  const t = s.replace(/_method$/i, '').replace(/_/g, '.').toUpperCase();
  if (/^SSL/.test(t)) return t.includes('3') ? 'SSL 3.0' : 'SSL';
  const m = /^TLSV?(1(\.[0-3])?)?$/.exec(t);
  if (!m) return null;
  return m[1] ? (m[1] === '1' ? '1.0' : m[1]) : null;
};

// ---------------------------------------------------------------- entry point
export async function scanCrypto(ctx: Ctx, services: Svc[], endpoints: any[], calls: any[], opts: { includeTests?: boolean; reach?: Reach | null } = {}) {
  const dirs = services
    .map((s) => ({ name: s.name, dir: path.resolve(ctx.root, s.repo_path ?? '.') }))
    .sort((a, b) => b.dir.length - a.dir.length);
  const svcOf = (f: string) => dirs.find((d) => f === d.dir || f.startsWith(d.dir + path.sep))?.name ?? null;
  const col = new Collector(ctx, bindingIndex(endpoints, calls, opts.reach));
  const stats = { crypto_files: 0, crypto_assets: 0 };
  if (!dirs.length) return { crypto_assets: [] as Asset[], stats };
  const files = walkFiles(ctx.root, (f) => CODE_RE.test(f) || KEY_FILE_RE.test(f) || /\.(properties|ya?ml)$|(^|[\\/])(\.env[\w.-]*|Dockerfile)$/.test(f))
    .filter((f) => !/\.min\.js$|\.d\.ts$/.test(f))
    .filter((f) => opts.includeTests || !isTestPath(ctx.rel(f)))
    // Browser assets served as-is (static/, public/, ...) are not server code.
    .filter((f) => !/\.(c|m)?jsx?$/.test(f) || !/(^|\/)(public|static|assets|www|bower_components|vendor)\//.test(ctx.rel(f)));

  // Properties for getProperty("key", "default") lookups, per service.
  const props = new Map<string, Record<string, string>>();
  for (const f of files.filter((f) => f.endsWith('.properties'))) {
    const s = svcOf(f);
    if (!s) continue;
    try {
      Object.assign(props.get(s) ?? props.set(s, {}).get(s)!, parseProperties(read(f)));
    } catch {}
  }

  const javaP = await parserFor('java');
  const jsP = await parserFor('javascript');
  const tsP = await parserFor('typescript');
  const tsxP = await parserFor('tsx');
  for (const f of files) {
    const svc = svcOf(f);
    if (!svc) continue;
    const before = col.assets.size;
    try {
      if (f.endsWith('.java')) {
        const text = read(f);
        if (!/crypto|security|Random|ssl|jwt|Jwts|JWT|PasswordEncoder|BCrypt|TrustManager|HostnameVerifier|random\(/i.test(text)) continue;
        javaFile(col, svc, f, javaP.parse(text).rootNode, props.get(svc) ?? {});
      } else if (CODE_RE.test(f)) {
        const text = read(f);
        if (!/crypto|jsonwebtoken|jose|bcrypt|random|rejectUnauthorized|TLS|secureProtocol|checkServerIdentity|minVersion/i.test(text)) continue;
        const p = f.endsWith('.tsx') ? tsxP : /\.ts$/.test(f) ? tsP : jsP;
        nodeFile(col, svc, f, p.parse(text).rootNode, text);
      } else if (KEY_FILE_RE.test(f)) keyFile(col, svc, f);
      else configFile(col, svc, f);
    } catch (e) {
      // A file the grammar cannot handle is skipped, not fatal.
    }
    if (col.assets.size > before) stats.crypto_files++;
  }
  const list = [...col.assets.values()];
  stats.crypto_assets = list.length;
  return { crypto_assets: list, stats };
}

// ---------------------------------------------------------------- Java
const JCA = new Set(['Cipher', 'MessageDigest', 'Mac', 'Signature', 'KeyGenerator', 'KeyPairGenerator', 'SecretKeyFactory', 'KeyAgreement', 'KeyFactory']);
const JCA_PRIM: Record<string, string | null> = { MessageDigest: 'hash', Mac: 'mac', Signature: 'signature', KeyAgreement: 'key-agree', Cipher: null, KeyGenerator: null, KeyPairGenerator: null, SecretKeyFactory: 'kdf', KeyFactory: null };
const JCA_FN: Record<string, string> = { Cipher: 'encrypt', MessageDigest: 'digest', Mac: 'tag', Signature: 'sign', KeyGenerator: 'keygen', KeyPairGenerator: 'keygen', SecretKeyFactory: 'keyderive', KeyAgreement: 'keyderive', KeyFactory: 'keygen' };
const WEAK_RANDOM_J = /^(java\.util\.)?Random$|^(java\.util\.concurrent\.)?ThreadLocalRandom$|^SplittableRandom$/;

function javaFile(col: Collector, svc: string, file: string, root: Node, props: Record<string, string>) {
  const rel = file;
  const literals = new Map<string, Node>(); // field / local name -> initializer
  walk(root, (n) => {
    if (n.type === 'variable_declarator') {
      const name = n.childForFieldName('name')?.text;
      const v = n.childForFieldName('value');
      if (name && v) literals.set(name, v);
    }
  });
  const method = (n: Node) => ancestor(n, ['method_declaration', 'constructor_declaration', 'lambda_expression', 'static_initializer']) ;
  /** Resolves a string expression: literals, concatenation, constants, getProperty("k", "default") via .properties. */
  const str = (n: Node | null | undefined, depth = 0): string | null => {
    if (!n || depth > 4) return null;
    switch (n.type) {
      case 'string_literal':
        return n.text.startsWith('"""') ? n.text.slice(3, -3) : unquote(n.text).replace(/\\"/g, '"');
      case 'parenthesized_expression':
        return str(n.namedChildren[0], depth + 1);
      case 'binary_expression': {
        const l = str(n.childForFieldName('left'), depth + 1);
        const r = str(n.childForFieldName('right'), depth + 1);
        return l != null && r != null ? l + r : null;
      }
      case 'identifier':
        return str(localDecl(n), depth + 1);
      case 'field_access':
        return str(literals.get(n.childForFieldName('field')?.text ?? ''), depth + 1);
      case 'method_invocation': {
        const name = n.childForFieldName('name')?.text;
        const args = n.childForFieldName('arguments')?.namedChildren ?? [];
        if (name === 'getProperty' && args.length >= 1) {
          const k = str(args[0], depth + 1);
          if (k != null && props[k] != null) return props[k];
          return args[1] ? str(args[1], depth + 1) : null;
        }
        if (name === 'toUpperCase' || name === 'toLowerCase' || name === 'trim') return str(n.childForFieldName('object'), depth + 1);
        return null;
      }
    }
    return null;
  };
  /** The initializer of a local or field named like `id`, the closest declaration before it in the same method first. */
  const localDecl = (id: Node): Node | null => {
    const m = method(id);
    let best: Node | null = null;
    if (m)
      walk(m, (n) => {
        if (n.type === 'variable_declarator' && n.childForFieldName('name')?.text === id.text && n.startIndex < id.startIndex) best = n.childForFieldName('value');
        if (n.type === 'assignment_expression' && n.childForFieldName('left')?.text === id.text && n.startIndex < id.startIndex) best = n.childForFieldName('right');
      });
    return best ?? literals.get(id.text) ?? null;
  };
  const int = (n: Node | null | undefined): number | null => {
    if (!n) return null;
    if (n.type === 'decimal_integer_literal') return Number(n.text.replace(/[_lL]/g, ''));
    if (n.type === 'identifier') return int(localDecl(n));
    if (n.type === 'field_access') return int(literals.get(n.childForFieldName('field')?.text ?? ''));
    return null;
  };
  /** Literal key bytes: "abc".getBytes(...), new byte[]{1,2,3}, or a variable holding either. */
  const literalBytes = (n: Node | null | undefined, depth = 0): boolean => {
    if (!n || depth > 3) return false;
    if (n.type === 'method_invocation' && n.childForFieldName('name')?.text === 'getBytes') return str(n.childForFieldName('object')) != null;
    if (n.type === 'array_creation_expression') {
      const init = n.namedChildren.find((c) => c.type === 'array_initializer');
      if (init) return init.namedChildren.every((c) => /literal|cast_expression|unary/.test(c.type));
      return /\[\s*\d+\s*\]/.test(n.text); // new byte[16]: all zeros
    }
    if (n.type === 'array_initializer') return true;
    if (n.type === 'identifier') return literalBytes(localDecl(n), depth + 1);
    if (n.type === 'method_invocation' && /^(decode|parseHexBinary|decodeHex)$/.test(n.childForFieldName('name')?.text ?? '')) return str(n.childForFieldName('arguments')?.namedChildren[0]) != null;
    return false;
  };
  const purposeCtx = (n: Node) => {
    const m = method(n);
    const mName = m?.childForFieldName('name')?.text ?? '';
    const cls = ancestor(n, ['class_declaration'])?.childForFieldName('name')?.text ?? '';
    const decl = ancestor(n, ['variable_declarator', 'assignment_expression']);
    return `${cls} ${mName} ${decl?.childForFieldName('name')?.text ?? decl?.childForFieldName('left')?.text ?? ''} ${m ? m.text.slice(0, 4000).match(/passwordFile|password|passwd|credential|jwt|token/gi)?.join(' ') ?? '' : ''}`;
  };
  const byMethod = new Map<number, Asset[]>(); // method node id -> assets created in it
  const inMethod = (n: Node) => byMethod.get(method(n)?.id ?? -1) ?? [];
  const remember = (n: Node, a: Asset) => {
    const id = method(n)?.id ?? -1;
    (byMethod.get(id) ?? byMethod.set(id, []).get(id)!).push(a);
  };

  walk(root, (n) => {
    if (n.type === 'method_invocation') {
      const name = n.childForFieldName('name')?.text ?? '';
      const obj = n.childForFieldName('object');
      const objT = obj ? lastSeg(obj.text) : '';
      const args = n.childForFieldName('arguments')?.namedChildren ?? [];
      // JCA factories
      if (name === 'getInstance' && JCA.has(objT)) {
        const raw = str(args[0]);
        const a = fromAlg(raw, { primitive: JCA_PRIM[objT] ?? undefined });
        if (objT === 'KeyGenerator' || objT === 'KeyPairGenerator' || objT === 'KeyFactory') a.crypto_functions = ['keygen'];
        else a.crypto_functions = [JCA_FN[objT]];
        if (!raw) a.notes = `${objT}.getInstance with an algorithm the scanner could not resolve`;
        // Java's Cipher defaults: "AES" means AES/ECB/PKCS5Padding, "RSA" means RSA/ECB/PKCS1Padding.
        if (objT === 'Cipher' && raw && !raw.includes('/')) {
          if (['AES', 'DES', '3DES', 'Blowfish', 'RC2'].includes(a.algorithm)) Object.assign(a, { mode: 'ecb', padding: 'pkcs5' });
          if (a.algorithm === 'RSA') Object.assign(a, { padding: 'pkcs1v15', primitive: 'pke' });
        }
        if (objT === 'Cipher' && a.algorithm === 'RSA' && !a.primitive) a.primitive = 'pke';
        a.library = obj!.text.includes('.') ? obj!.text.replace(/\.\w+$/, '') : objT === 'Cipher' || objT === 'Mac' || objT === 'KeyGenerator' || objT === 'SecretKeyFactory' || objT === 'KeyAgreement' ? 'javax.crypto' : 'java.security';
        a.purpose = guessPurpose({ primitive: a.primitive, algorithm: a.algorithm, context: purposeCtx(n), file: rel });
        remember(n, col.add(svc, file, n, a));
      }
      // Key sizes: kpg.initialize(1024), keyGen.init(56)
      if ((name === 'initialize' || name === 'init') && args.length >= 1) {
        const size = int(args[0]);
        if (size && size >= 40) {
          const target = inMethod(n).filter((x) => x.crypto_functions?.includes('keygen')).at(-1);
          if (target && target.key_size == null) {
            // Re-key the asset with its size in the name.
            col.assets.delete(target.key);
            target.key_size = size;
            target.name = algorithmName(target);
            target.key = `${target.service}|${target.asset_type}|${target.name}|${col.ctx.rel(file)}`;
            target.quantum_safe = quantumSafe(target.algorithm, target.key_size) ?? 'Unknown';
            const dup = col.assets.get(target.key);
            if (dup) dup.citations.push(...target.citations);
            else col.assets.set(target.key, target);
          }
        }
      }
      // TLS: SSLContext.getInstance("TLSv1")
      if (name === 'getInstance' && objT === 'SSLContext') {
        const raw = str(args[0]);
        const v = raw ? tlsVersion(raw) : null;
        col.add(svc, file, n, { asset_type: 'protocol', name: v ? `TLS ${v}`.replace('TLS SSL', 'SSL') : 'TLS', protocol: v?.startsWith('SSL') ? 'ssl' : 'tls', version: v?.startsWith('SSL') ? v.replace('SSL ', '') : v ?? 'Unknown', purpose: 'transport', library: 'javax.net.ssl' });
      }
      if (name === 'setEnabledProtocols' || name === 'setProtocols') {
        const vers = [...n.text.matchAll(/"((?:TLS|SSL)v?[\d.]*)"/gi)].map((m) => tlsVersion(m[1])).filter(Boolean) as string[];
        if (vers.length) {
          const min = vers.sort()[0];
          col.add(svc, file, n, { asset_type: 'protocol', name: `TLS ${min}`.replace('TLS SSL', 'SSL'), protocol: min.startsWith('SSL') ? 'ssl' : 'tls', version: min, purpose: 'transport' });
        }
      }
      // Hostname verification off: setHostnameVerifier((h, s) -> true) / NoopHostnameVerifier.INSTANCE
      if (/^set(Default)?HostnameVerifier$|^hostnameVerifier$/.test(name) && args[0] && (/NoopHostnameVerifier|ALLOW_ALL|AllowAllHostnameVerifier/.test(args[0].text) || (args[0].type === 'lambda_expression' && /->\s*(true|\{\s*return\s+true\s*;\s*\})\s*$/.test(args[0].text)))) {
        col.add(svc, file, n, { asset_type: 'protocol', name: 'TLS', protocol: 'tls', version: 'Unknown', hostname_verification: false, purpose: 'transport' });
      }
      if (name === 'loadTrustMaterial' && /TrustAllStrategy|TrustSelfSignedStrategy|->\s*true/.test(n.text)) {
        col.add(svc, file, n, { asset_type: 'protocol', name: 'TLS', protocol: 'tls', version: 'Unknown', certificate_validation: false, purpose: 'transport' });
      }
      // Weak random: Math.random(), ThreadLocalRandom.current()
      if ((name === 'random' && objT === 'Math') || (name === 'current' && WEAK_RANDOM_J.test(objT)) || (/^random(Alphanumeric|Numeric|Alphabetic|Ascii)?$/.test(name) && objT === 'RandomStringUtils')) {
        weakRandomJ(n, objT === 'Math' ? 'Math.random' : objT === 'RandomStringUtils' ? 'RandomStringUtils.random' : 'ThreadLocalRandom');
      }
      // Spring / jBCrypt password hashing
      if (name === 'gensalt' && objT === 'BCrypt') {
        const cost = int(args[0]) ?? 10;
        col.add(svc, file, n, { algorithm: 'bcrypt', primitive: 'kdf', name: `bcrypt (cost ${cost})`, cost, purpose: 'password_hash', library: 'jbcrypt', quantum_safe: true });
      }
      if (name === 'getInstance' && objT === 'NoOpPasswordEncoder') col.add(svc, file, n, { algorithm: 'plaintext', primitive: 'hash', name: 'NoOpPasswordEncoder', purpose: 'password_hash', library: 'spring-security', quantum_safe: 'Unknown', notes: 'passwords stored in plain text' });
      // JWT: jjwt
      if (/^(parseClaimsJwt|parseUnsecuredClaims|parsePlaintextJwt|parseUnsecuredContent)$/.test(name))
        col.add(svc, file, n, { algorithm: 'none', primitive: 'signature', name: 'JWT (unsigned)', purpose: 'token_verification', library: 'jjwt', jwt: { verifies: false, algorithms: ['none'], accepts_none: true, key_stored_in: 'Unknown' }, quantum_safe: 'Unknown' });
      if (/^(parseClaimsJws|parseSignedClaims)$/.test(name)) {
        const chain = n.text;
        const keyArg = /setSigningKey|verifyWith|signingKey/.exec(chain);
        const lit = keyArg ? signingKeyLiteral(n) : false;
        col.add(svc, file, n, { algorithm: 'JWS', primitive: 'signature', name: 'JWT verify', purpose: 'token_verification', library: 'jjwt', jwt: { verifies: true, algorithms: null, accepts_none: false, key_stored_in: lit ? 'literal' : 'Unknown' }, quantum_safe: 'Unknown' });
        if (lit) literalKey(n, 'JWT signing key');
      }
      if (name === 'signWith') {
        const algArg = args.find((a) => /SignatureAlgorithm\.|Jwts\.SIG\./.test(a.text));
        const alg = algArg ? lastSeg(algArg.text) : null;
        const keyArg = args.find((a) => a !== algArg);
        const lit = keyArg ? isLiteralKey(keyArg) : false;
        const a = fromAlg(alg ?? null, { primitive: alg?.startsWith('HS') ? 'mac' : 'signature' });
        col.add(svc, file, n, { ...a, name: `JWT ${alg ?? 'sign'}`, purpose: 'token_signing', library: 'jjwt', jwt: { verifies: null, algorithms: alg ? [alg] : null, accepts_none: false, key_stored_in: lit ? 'literal' : 'Unknown' } });
        if (lit) literalKey(n, 'JWT signing key', alg, keyArg);
      }
      // JWT: auth0 java-jwt
      if (objT === 'Algorithm' && /^(HMAC(256|384|512)|none|RSA(256|384|512)|ECDSA(256|384|512))$/.test(name)) {
        const alg = name === 'none' ? 'none' : name.replace('HMAC', 'HS').replace('RSA', 'RS').replace('ECDSA', 'ES');
        const lit = name.startsWith('HMAC') && args[0] ? isLiteralKey(args[0]) : false;
        const verifying = /JWT\s*\.\s*require/.test(ancestor(n, ['method_invocation'])?.text ?? '');
        col.add(svc, file, n, { ...fromAlg(alg === 'none' ? 'none' : alg), name: `JWT ${alg}`, purpose: verifying ? 'token_verification' : 'token_signing', library: 'java-jwt', jwt: { verifies: verifying ? true : null, algorithms: [alg], accepts_none: alg === 'none', key_stored_in: lit ? 'literal' : 'Unknown' }, quantum_safe: alg === 'none' ? 'Unknown' : undefined });
        if (lit) literalKey(n, 'JWT signing key', alg, args[0]);
      }
      if (name === 'decode' && objT === 'JWT' && !/\.verify\s*\(/.test(root.text))
        col.add(svc, file, n, { algorithm: 'JWS', primitive: 'signature', name: 'JWT decode', purpose: 'token_verification', library: 'java-jwt', jwt: { verifies: false, algorithms: null, accepts_none: false, key_stored_in: 'Unknown' }, quantum_safe: 'Unknown' });
    }

    if (n.type === 'object_creation_expression') {
      const type = lastSeg(n.childForFieldName('type')?.text ?? '');
      const args = n.childForFieldName('arguments')?.namedChildren ?? [];
      const body = n.namedChildren.find((c) => c.type === 'class_body');
      if (type === 'SecretKeySpec' && args.length >= 2 && literalBytes(args[0])) literalKey(n, 'secret-key', str(args[args.length - 1]), args[0]);
      if ((type === 'IvParameterSpec' && literalBytes(args[0])) || (type === 'GCMParameterSpec' && literalBytes(args[1]))) {
        const ciphers = inMethod(n).filter((a) => a.crypto_functions?.includes('encrypt'));
        for (const c of ciphers.length ? ciphers : [...col.assets.values()].filter((a) => a.service === svc && a.citations[0]?.file_path === col.ctx.rel(file) && a.crypto_functions?.includes('encrypt'))) c.static_iv = true;
        if (!ciphers.length) col.add(svc, file, n, { asset_type: 'related-crypto-material', name: 'initialization-vector (static)', material: { type: 'initialization-vector', size: null, format: null, stored_in: 'literal' }, static_iv: true, purpose: 'Unknown' }, { snippet: false });
      }
      if (type === 'PBEKeySpec' && args.length >= 3) {
        const iterations = int(args[2]);
        const keyLen = int(args[3]);
        const kdf = inMethod(n).find((a) => a.primitive === 'kdf');
        if (kdf) {
          if (iterations != null) kdf.iterations = iterations;
          if (keyLen != null) kdf.key_size = kdf.key_size ?? keyLen;
        } else col.add(svc, file, n, { algorithm: 'PBKDF2', primitive: 'kdf', name: `PBKDF2${iterations != null ? ` (${iterations} iterations)` : ''}`, iterations, purpose: guessPurpose({ primitive: 'kdf', context: purposeCtx(n), file: rel }) });
      }
      // Spring Security password encoders
      if (/PasswordEncoder$/.test(type)) passwordEncoder(n, type, args);
      // Weak random
      if (WEAK_RANDOM_J.test(type) || type === 'Random') weakRandomJ(n, 'java.util.Random');
      // Trust-all managers and verifiers as anonymous classes
      if (body && /X509(Extended)?TrustManager/.test(type) && trustsAll(body)) col.add(svc, file, n, { asset_type: 'protocol', name: 'TLS', protocol: 'tls', version: 'Unknown', certificate_validation: false, purpose: 'transport' }, { snippet: false });
      if (body && type === 'HostnameVerifier' && /return\s+true\s*;/.test(body.text)) col.add(svc, file, n, { asset_type: 'protocol', name: 'TLS', protocol: 'tls', version: 'Unknown', hostname_verification: false, purpose: 'transport' }, { snippet: false });
      if (type === 'NoopHostnameVerifier' || type === 'AllowAllHostnameVerifier') col.add(svc, file, n, { asset_type: 'protocol', name: 'TLS', protocol: 'tls', version: 'Unknown', hostname_verification: false, purpose: 'transport' });
    }
    if (n.type === 'class_declaration') {
      const ifaces = n.childForFieldName('interfaces')?.text ?? '';
      const sup = n.childForFieldName('superclass')?.text ?? '';
      const body = n.childForFieldName('body');
      if (body && /X509(Extended)?TrustManager/.test(ifaces + sup) && trustsAll(body)) col.add(svc, file, n.childForFieldName('name') ?? n, { asset_type: 'protocol', name: 'TLS', protocol: 'tls', version: 'Unknown', certificate_validation: false, purpose: 'transport' });
      if (body && /HostnameVerifier/.test(ifaces) && /return\s+true\s*;/.test(body.text)) col.add(svc, file, n.childForFieldName('name') ?? n, { asset_type: 'protocol', name: 'TLS', protocol: 'tls', version: 'Unknown', hostname_verification: false, purpose: 'transport' });
    }
  });

  function trustsAll(body: Node) {
    const m = body.namedChildren.find((c) => c.type === 'method_declaration' && c.childForFieldName('name')?.text === 'checkServerTrusted');
    return !!m && !/throw\s|\.checkServerTrusted\s*\(|\.checkValidity\s*\(|\.verify\s*\(/.test(m.childForFieldName('body')?.text ?? '');
  }
  function isLiteralKey(n: Node): boolean {
    if (str(n) != null) return true;
    if (literalBytes(n)) return true;
    if (n.type === 'method_invocation' && /hmacShaKeyFor|SecretKeySpec/.test(n.text)) return literalBytes(n.childForFieldName('arguments')?.namedChildren[0]);
    if (n.type === 'identifier') {
      const d = localDecl(n);
      return !!d && d.type !== 'identifier' && isLiteralKey(d);
    }
    return false;
  }
  function signingKeyLiteral(n: Node): boolean {
    let lit = false;
    walk(n, (c) => {
      if (c.type === 'method_invocation' && /^(setSigningKey|verifyWith|signingKey)$/.test(c.childForFieldName('name')?.text ?? '')) {
        const a = c.childForFieldName('arguments')?.namedChildren[0];
        if (a && isLiteralKey(a)) lit = true;
      }
    });
    return lit;
  }
  function literalKey(n: Node, label: string, alg?: string | null, keyExpr?: Node | null) {
    const algorithm = alg ? parseAlgorithm(alg)?.algorithm : undefined;
    // Cite where the literal is written too, when the key arrives through a constant or variable.
    const decl = keyExpr?.type === 'identifier' ? localDecl(keyExpr) : null;
    if (decl) col.add(svc, file, { line: decl.startPosition.row + 1, text: '' }, { asset_type: 'related-crypto-material', name: `secret-key${algorithm ? ` (${algorithm})` : ''} literal`, algorithm, material: { type: 'secret-key', size: null, format: null, stored_in: 'literal' }, purpose: label.startsWith('JWT') ? 'token_signing' : 'Unknown', notes: `${label} is a literal in source` }, { snippet: false });
    col.add(svc, file, n, { asset_type: 'related-crypto-material', name: `${label === 'secret-key' ? 'secret-key' : 'secret-key'}${algorithm ? ` (${algorithm})` : ''} literal`, algorithm, material: { type: 'secret-key', size: null, format: null, stored_in: 'literal' }, purpose: label.startsWith('JWT') ? 'token_signing' : 'Unknown', notes: `${label} is a literal in source` }, { snippet: false });
  }
  function passwordEncoder(n: Node, type: string, args: Node[]) {
    const base = { primitive: 'kdf', purpose: 'password_hash', library: 'spring-security' };
    if (type === 'BCryptPasswordEncoder') {
      const cost = args.map((a) => int(a)).find((v) => v != null && v >= 4 && v <= 31) ?? 10;
      col.add(svc, file, n, { ...base, algorithm: 'bcrypt', name: `bcrypt (cost ${cost})`, cost, quantum_safe: true });
    } else if (type === 'Pbkdf2PasswordEncoder') {
      const ints = args.map((a) => int(a));
      const iterations = args.length === 0 ? 185000 : args.length === 3 ? ints[1] : args.length >= 4 ? ints[2] : null;
      col.add(svc, file, n, { ...base, algorithm: 'PBKDF2', name: `PBKDF2${iterations != null ? ` (${iterations} iterations)` : ''}`, iterations, quantum_safe: true });
    } else if (type === 'NoOpPasswordEncoder') col.add(svc, file, n, { ...base, primitive: 'hash', algorithm: 'plaintext', name: 'NoOpPasswordEncoder', quantum_safe: 'Unknown', notes: 'passwords stored in plain text' });
    else if (type === 'StandardPasswordEncoder') col.add(svc, file, n, { ...base, primitive: 'hash', algorithm: 'SHA-256', name: 'StandardPasswordEncoder', iterations: 1024, notes: 'deprecated: SHA-256 with 1024 iterations' });
    else if (/^(MessageDigest|Md5|Md4|Sha|LdapSha)PasswordEncoder$/.test(type)) {
      const alg = type === 'MessageDigestPasswordEncoder' ? str(args[0]) ?? 'Unknown' : type.startsWith('Md5') ? 'MD5' : type.startsWith('Md4') ? 'MD4' : 'SHA-1';
      col.add(svc, file, n, { ...base, ...fromAlg(alg), primitive: 'hash', purpose: 'password_hash', name: type, notes: 'single-iteration digest of the password' });
    } else if (/^(SCrypt|Argon2)PasswordEncoder$/.test(type)) col.add(svc, file, n, { ...base, algorithm: type.startsWith('SC') ? 'scrypt' : 'Argon2', name: type.replace('PasswordEncoder', '').replace('SCrypt', 'scrypt'), quantum_safe: true });
  }
  function weakRandomJ(n: Node, algorithm: string) {
    // One hop of data flow: the variable the value lands in, and variables computed from it.
    const m = method(n);
    const names = new Set<string>();
    const decl = ancestor(n, ['variable_declarator']);
    if (decl) names.add(decl.childForFieldName('name')!.text);
    const asg = ancestor(n, ['assignment_expression']);
    if (asg) names.add(lastSeg(asg.childForFieldName('left')!.text));
    const call = ancestor(n, ['method_invocation']);
    for (const a of call?.childForFieldName('arguments')?.namedChildren ?? []) if (a.type === 'identifier') names.add(a.text);
    if (m)
      for (let i = 0; i < 2; i++)
        walk(m, (c) => {
          if (c.type !== 'variable_declarator' && c.type !== 'assignment_expression') return;
          const v = c.childForFieldName('value') ?? c.childForFieldName('right');
          const nm = c.childForFieldName('name')?.text ?? lastSeg(c.childForFieldName('left')?.text ?? '');
          if (v && c.startIndex > n.startIndex && [...names].some((x) => new RegExp(`\\b${x}\\b`).test(v.text))) names.add(nm);
        });
    const ctxText = `${[...names].join(' ')} ${m?.childForFieldName('name')?.text ?? ''}`;
    if (!secretish(ctxText)) return;
    col.add(svc, file, n, { algorithm, primitive: 'drbg', name: algorithm, purpose: 'secret_generation', library: 'java.util', quantum_safe: 'Unknown', notes: `value flows into ${[...names].join(', ')}` });
  }
}

// ---------------------------------------------------------------- Node
const NODE_MODS = /^(node:)?(crypto|jsonwebtoken|bcrypt|bcryptjs|jose|crypto-js|tls|https)$/;
function importsOf(text: string) {
  const def = new Map<string, string>(); // local identifier -> module (default / namespace import)
  const named = new Map<string, { mod: string; name: string }>(); // local identifier -> module export
  const norm = (m: string) => m.replace(/^node:/, '');
  for (const m of text.matchAll(/(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)/g)) if (NODE_MODS.test(m[2])) def.set(m[1], norm(m[2]));
  for (const m of text.matchAll(/import\s+(?:\*\s+as\s+)?(\w+)(?:\s*,\s*\{[^}]*\})?\s+from\s+['"]([^'"]+)['"]/g)) if (NODE_MODS.test(m[2])) def.set(m[1], norm(m[2]));
  for (const m of text.matchAll(/(?:(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\))|(?:import\s+(?:\w+\s*,\s*)?\{([^}]+)\}\s*from\s+['"]([^'"]+)['"])/g)) {
    const list = m[1] ?? m[3];
    const mod = m[2] ?? m[4];
    if (!NODE_MODS.test(mod)) continue;
    for (const part of list.split(',')) {
      const [orig, local] = part.split(/\s*(?::|\bas\b)\s*/).map((s) => s.trim());
      if (orig) named.set(local || orig, { mod: norm(mod), name: orig });
    }
  }
  return { def, named };
}

function nodeFile(col: Collector, svc: string, file: string, root: Node, text: string) {
  const { def, named } = importsOf(text);
  const decls = new Map<string, Node>();
  walk(root, (n) => {
    if (n.type === 'variable_declarator') {
      const nm = n.childForFieldName('name');
      const v = n.childForFieldName('value');
      if (nm?.type === 'identifier' && v) decls.set(nm.text, v);
    }
  });
  const str = (n: Node | null | undefined, depth = 0): string | null => {
    if (!n || depth > 4) return null;
    if (n.type === 'string') return unquote(n.text);
    if (n.type === 'template_string' && !n.namedChildren.some((c) => c.type === 'template_substitution')) return unquote(n.text);
    if (n.type === 'identifier') return str(decls.get(n.text), depth + 1);
    if (n.type === 'parenthesized_expression') return str(n.namedChildren[0], depth + 1);
    if (n.type === 'binary_expression' && n.childForFieldName('operator')?.text === '+') {
      const l = str(n.childForFieldName('left'), depth + 1);
      const r = str(n.childForFieldName('right'), depth + 1);
      return l != null && r != null ? l + r : null;
    }
    if (n.type === 'binary_expression' && /\|\||\?\?/.test(n.childForFieldName('operator')?.text ?? '')) return str(n.childForFieldName('right'), depth + 1); // process.env.X || 'default'
    return null;
  };
  const num = (n: Node | null | undefined): number | null => {
    if (!n) return null;
    if (n.type === 'number') return Number(n.text.replace(/_/g, ''));
    if (n.type === 'identifier') return num(decls.get(n.text));
    return null;
  };
  const obj = (n: Node | null | undefined): Node | null => (n?.type === 'object' ? n : n?.type === 'identifier' ? obj(decls.get(n.text)) : null);
  const prop = (o: Node | null, key: string): Node | null => {
    for (const p of o?.namedChildren ?? []) {
      if (p.type === 'pair' && p.childForFieldName('key')!.text.replace(/['"]/g, '') === key) return p.childForFieldName('value');
      if (p.type === 'shorthand_property_identifier' && p.text === key) return decls.get(key) ?? null;
    }
    return null;
  };
  /** Literal key material: 'abc', Buffer.from('abc'), Buffer.alloc(16), new Buffer('abc'), or a const holding one. */
  const literal = (n: Node | null | undefined, depth = 0): boolean => {
    if (!n || depth > 3) return false;
    if (n.type === 'string' || (n.type === 'template_string' && !n.namedChildren.some((c) => c.type === 'template_substitution'))) return true;
    if (n.type === 'identifier') return literal(decls.get(n.text), depth + 1);
    if (n.type === 'call_expression' || n.type === 'new_expression') {
      const callee = (n.childForFieldName('function') ?? n.childForFieldName('constructor'))?.text ?? '';
      const a = n.childForFieldName('arguments')?.namedChildren ?? [];
      if (/^Buffer\.(from|alloc)$|^(new\s+)?Buffer$/.test(callee)) return callee.endsWith('alloc') || literal(a[0], depth + 1) || a[0]?.type === 'array';
    }
    return false;
  };
  const resolve = (fn: Node | null): { mod: string; name: string } | null => {
    if (!fn) return null;
    if (fn.type === 'identifier') return named.get(fn.text) ?? null;
    if (fn.type === 'member_expression') {
      const o = fn.childForFieldName('object');
      const p = fn.childForFieldName('property')?.text ?? '';
      if (o?.type === 'identifier' && def.has(o.text)) return { mod: def.get(o.text)!, name: p };
      if (o?.type === 'call_expression' && /^require\(\s*['"](node:)?crypto['"]\s*\)$/.test(o.text)) return { mod: 'crypto', name: p };
      if (o?.type === 'identifier' && o.text === 'crypto' && !def.size && /\b(createHash|createCipheriv|createHmac)\b/.test(p)) return { mod: 'crypto', name: p }; // global webcrypto-style
    }
    return null;
  };
  const purposeCtx = (n: Node) => {
    const fnNode = ancestor(n, ['function_declaration', 'method_definition', 'arrow_function', 'function_expression', 'function']);
    let fname = fnNode?.childForFieldName('name')?.text ?? '';
    if (!fname && fnNode?.parent?.type === 'variable_declarator') fname = fnNode.parent.childForFieldName('name')?.text ?? '';
    if (!fname && fnNode?.parent?.type === 'pair') fname = fnNode.parent.childForFieldName('key')?.text ?? '';
    const decl = ancestor(n, ['variable_declarator', 'assignment_expression', 'pair']);
    const args = n.childForFieldName('arguments')?.namedChildren.map((a) => (a.type === 'identifier' || a.type === 'member_expression' ? a.text : '')).join(' ') ?? '';
    const left = decl?.childForFieldName('left');
    const target = left?.type === 'member_expression' ? left.childForFieldName('property')?.text : left?.text; // only the assigned name, not the object path
    return `${fname} ${decl?.childForFieldName('name')?.text ?? target ?? decl?.childForFieldName('key')?.text ?? ''} ${args}`;
  };
  const tlsAsset = (n: Node, extra: Asset) => col.add(svc, file, n, { asset_type: 'protocol', name: extra.version && extra.version !== 'Unknown' ? `TLS ${extra.version}`.replace('TLS SSL', 'SSL') : 'TLS', protocol: 'tls', version: 'Unknown', purpose: 'transport', ...extra });
  const hasVerify = /\.verify\s*\(|\bjwtVerify\s*\(|\bverify\s*\(/.test(text);

  walk(root, (n) => {
    if (n.type === 'call_expression') {
      const fn = n.childForFieldName('function');
      const args = n.childForFieldName('arguments')?.namedChildren.filter((c) => c.type !== 'comment') ?? [];
      // Math.random() feeding something secret
      if (fn?.text === 'Math.random' && secretish(purposeCtx(n))) {
        col.add(svc, file, n, { algorithm: 'Math.random', primitive: 'drbg', name: 'Math.random', purpose: 'secret_generation', quantum_safe: 'Unknown', notes: 'Math.random is not a CSPRNG' });
        return;
      }
      const r = resolve(fn);
      if (!r) return;
      const ctxText = purposeCtx(n);
      if (r.mod === 'crypto') {
        const alg = str(args[0]);
        switch (r.name) {
          case 'createHash': {
            const a = fromAlg(alg, { primitive: 'hash' });
            col.add(svc, file, n, { ...a, crypto_functions: ['digest'], library: 'node:crypto', purpose: guessPurpose({ primitive: 'hash', algorithm: a.algorithm, context: ctxText, file }) });
            break;
          }
          case 'createHmac': {
            const a = fromAlg(alg ? `HMAC-${alg}` : null, { primitive: 'mac' });
            col.add(svc, file, n, { ...a, crypto_functions: ['tag'], library: 'node:crypto', purpose: guessPurpose({ primitive: 'mac', algorithm: a.algorithm, context: ctxText, file }) });
            if (literal(args[1])) col.add(svc, file, n, { asset_type: 'related-crypto-material', name: `secret-key (${a.algorithm}) literal`, algorithm: a.algorithm, material: { type: 'secret-key', size: null, format: null, stored_in: 'literal' }, purpose: 'Unknown', notes: 'HMAC key is a literal in source' }, { snippet: false });
            break;
          }
          case 'createCipheriv':
          case 'createDecipheriv':
          case 'createCipher':
          case 'createDecipher': {
            const a = fromAlg(alg);
            if (!a.primitive) a.primitive = 'block-cipher';
            const ivLess = !r.name.endsWith('iv');
            const staticIv = ivLess || (args[2] ? literal(args[2]) : false);
            col.add(svc, file, n, { ...a, crypto_functions: [r.name.includes('Decipher') ? 'decrypt' : 'encrypt'], library: 'node:crypto', static_iv: staticIv || undefined, notes: ivLess ? `${r.name} derives the key and IV from a password with one MD5 round (deprecated)` : undefined, purpose: guessPurpose({ primitive: a.primitive, algorithm: a.algorithm, context: ctxText, file }) });
            if (literal(args[1])) col.add(svc, file, n, { asset_type: 'related-crypto-material', name: `secret-key (${a.algorithm}) literal`, algorithm: a.algorithm, material: { type: 'secret-key', size: null, format: null, stored_in: 'literal' }, purpose: 'Unknown', notes: 'cipher key is a literal in source' }, { snippet: false });
            break;
          }
          case 'createSign':
          case 'createVerify':
          case 'sign':
          case 'verify': {
            if (!alg && r.name.length <= 6) break;
            const a = fromAlg(alg, { primitive: 'signature' });
            col.add(svc, file, n, { ...a, primitive: 'signature', crypto_functions: [r.name.toLowerCase().includes('verify') ? 'verify' : 'sign'], library: 'node:crypto', purpose: guessPurpose({ primitive: 'signature', algorithm: a.algorithm, context: ctxText, file }) });
            break;
          }
          case 'generateKeyPair':
          case 'generateKeyPairSync': {
            const o = obj(args[1]);
            const size = num(prop(o, 'modulusLength')) ?? num(prop(o, 'primeLength'));
            const curve = str(prop(o, 'namedCurve'));
            const a = fromAlg(alg ? (alg === 'ec' ? 'EC' : alg) : null);
            col.add(svc, file, n, { ...a, key_size: size ?? (curve ? null : a.key_size), curve: curve ?? a.curve, crypto_functions: ['keygen'], library: 'node:crypto' });
            break;
          }
          case 'pbkdf2':
          case 'pbkdf2Sync': {
            const iterations = num(args[2]);
            const digest = str(args[4]);
            col.add(svc, file, n, { algorithm: 'PBKDF2', primitive: 'kdf', hash: digest ? parseAlgorithm(digest)?.algorithm ?? digest : undefined, name: `PBKDF2${digest ? `-HMAC-${parseAlgorithm(digest)?.algorithm ?? digest}` : ''}${iterations != null ? ` (${iterations} iterations)` : ''}`, iterations, crypto_functions: ['keyderive'], library: 'node:crypto', quantum_safe: true, purpose: guessPurpose({ primitive: 'kdf', algorithm: 'PBKDF2', context: ctxText, file }) });
            break;
          }
          case 'scrypt':
          case 'scryptSync':
            col.add(svc, file, n, { algorithm: 'scrypt', primitive: 'kdf', name: 'scrypt', crypto_functions: ['keyderive'], library: 'node:crypto', quantum_safe: true, purpose: guessPurpose({ primitive: 'kdf', algorithm: 'scrypt', context: ctxText, file }) });
            break;
          case 'createDiffieHellman': {
            const size = num(args[0]);
            col.add(svc, file, n, { algorithm: 'DH', primitive: 'key-agree', key_size: size, crypto_functions: ['keygen'], library: 'node:crypto' });
            break;
          }
          case 'createECDH':
            col.add(svc, file, n, { algorithm: 'ECDH', primitive: 'key-agree', curve: alg, key_size: null, crypto_functions: ['keygen'], library: 'node:crypto' });
            break;
          case 'pseudoRandomBytes':
            col.add(svc, file, n, { algorithm: 'pseudoRandomBytes', primitive: 'drbg', name: 'pseudoRandomBytes', purpose: secretish(ctxText) ? 'secret_generation' : 'Unknown', library: 'node:crypto', quantum_safe: 'Unknown', notes: 'crypto.pseudoRandomBytes is not cryptographically strong' });
            break;
        }
      }
      if (r.mod === 'jsonwebtoken') {
        if (r.name === 'sign') {
          const o = obj(args[2]);
          const alg = str(prop(o, 'algorithm')) ?? 'HS256';
          const lit = literal(args[1]) || (args[1] && str(args[1]) != null);
          const a = fromAlg(alg);
          col.add(svc, file, n, { ...a, name: `JWT ${alg}`, primitive: alg.startsWith('HS') ? 'mac' : alg === 'none' ? 'signature' : 'signature', purpose: 'token_signing', library: 'jsonwebtoken', crypto_functions: ['sign'], jwt: { verifies: null, algorithms: [alg], accepts_none: alg === 'none', key_stored_in: lit ? 'literal' : /process\.env/.test(args[1]?.text ?? '') ? 'env' : 'Unknown' }, quantum_safe: alg === 'none' ? 'Unknown' : undefined });
          if (lit) col.add(svc, file, n, { asset_type: 'related-crypto-material', name: `secret-key (${a.algorithm}) literal`, algorithm: a.algorithm, material: { type: 'secret-key', size: null, format: null, stored_in: 'literal' }, purpose: 'token_signing', notes: 'JWT signing key is a literal in source' }, { snippet: false });
        }
        if (r.name === 'verify') {
          const o = obj(args[2]);
          const algsNode = prop(o, 'algorithms');
          const algs = algsNode?.type === 'array' ? algsNode.namedChildren.map((c) => str(c)).filter((x): x is string => !!x) : null;
          const lit = literal(args[1]) || (args[1] && str(args[1]) != null);
          col.add(svc, file, n, { algorithm: algs?.length === 1 ? fromAlg(algs[0]).algorithm : 'JWS', primitive: algs?.every((x) => x.startsWith('HS')) ? 'mac' : 'signature', name: `JWT verify${algs ? ` (${algs.join(', ')})` : ''}`, purpose: 'token_verification', library: 'jsonwebtoken', crypto_functions: ['verify'], jwt: { verifies: true, algorithms: algs, accepts_none: !!algs?.includes('none'), key_stored_in: lit ? 'literal' : /process\.env/.test(args[1]?.text ?? '') ? 'env' : 'Unknown' }, quantum_safe: 'Unknown' });
          if (lit) col.add(svc, file, n, { asset_type: 'related-crypto-material', name: 'secret-key (HMAC) literal', algorithm: 'HMAC', material: { type: 'secret-key', size: null, format: null, stored_in: 'literal' }, purpose: 'token_verification', notes: 'JWT verification key is a literal in source' }, { snippet: false });
        }
        if (r.name === 'decode' && !/\b\w+\.verify\s*\(/.test(text.replace(/\bjwt\.decode/g, '')))
          col.add(svc, file, n, { algorithm: 'JWS', primitive: 'signature', name: 'JWT decode', purpose: 'token_verification', library: 'jsonwebtoken', jwt: { verifies: false, algorithms: null, accepts_none: false, key_stored_in: 'Unknown' }, quantum_safe: 'Unknown', notes: 'jwt.decode reads claims without checking the signature' });
      }
      if (r.mod === 'bcrypt' || r.mod === 'bcryptjs') {
        if (/^(hash|hashSync|genSalt|genSaltSync)$/.test(r.name)) {
          const cost = r.name.startsWith('gen') ? num(args[0]) ?? 10 : num(args[1]) ?? (args[1] && str(args[1]) == null && args[1].type !== 'identifier' ? null : num(args[1]));
          if (r.name.startsWith('hash') && cost == null && args[1] && !/^\d+$/.test(args[1].text)) return; // salt from genSalt: the cost is recorded there
          col.add(svc, file, n, { algorithm: 'bcrypt', primitive: 'kdf', name: `bcrypt (cost ${cost ?? 10})`, cost: cost ?? 10, purpose: 'password_hash', library: r.mod, quantum_safe: true });
        }
      }
      if (r.mod === 'crypto-js') {
        const m = /^(MD5|SHA1|SHA256|SHA512|SHA3|RIPEMD160|HmacMD5|HmacSHA1|HmacSHA256|HmacSHA512|PBKDF2)$/.exec(r.name);
        if (m) col.add(svc, file, n, { ...fromAlg(m[1]), library: 'crypto-js', purpose: guessPurpose({ primitive: fromAlg(m[1]).primitive, algorithm: fromAlg(m[1]).algorithm, context: ctxText, file }) });
      }
    }
    if (n.type === 'member_expression' && /^(\w+)\.(AES|DES|TripleDES|RC4|Rabbit)\.(encrypt|decrypt)$/.test(n.text)) {
      const [, mod, alg] = /^(\w+)\.(\w+)/.exec(n.text)!;
      if (def.get(mod) === 'crypto-js') col.add(svc, file, n, { ...fromAlg(alg === 'TripleDES' ? '3DES' : alg), library: 'crypto-js', notes: 'crypto-js with a passphrase derives key and IV with one MD5 round (EVP_BytesToKey)' });
    }
    // TLS options anywhere in an object literal
    if (n.type === 'pair') {
      const k = n.childForFieldName('key')?.text.replace(/['"]/g, '');
      const v = n.childForFieldName('value');
      if (k === 'rejectUnauthorized' && v?.text === 'false') tlsAsset(n, { certificate_validation: false });
      if ((k === 'secureProtocol' || k === 'minVersion') && v) {
        const s = str(v);
        const ver = s ? tlsVersion(s) : null;
        if (ver && (ver.startsWith('SSL') || ver === '1.0' || ver === '1.1')) tlsAsset(n, { version: ver, protocol: ver.startsWith('SSL') ? 'ssl' : 'tls' });
      }
      if (k === 'checkServerIdentity' && v && /=>\s*(undefined|null|\{\s*\}|\{\s*return\s*(undefined|null)?\s*;?\s*\})\s*$|function\s*\([^)]*\)\s*\{\s*(return\s*(undefined|null)?\s*;?)?\s*\}/.test(v.text)) tlsAsset(n, { hostname_verification: false });
      if (k === 'strictSSL' && v?.text === 'false') tlsAsset(n, { certificate_validation: false });
    }
    if (n.type === 'assignment_expression' && /process\.env(\.NODE_TLS_REJECT_UNAUTHORIZED|\[['"]NODE_TLS_REJECT_UNAUTHORIZED['"]\])/.test(n.childForFieldName('left')?.text ?? '') && /^['"`]?0['"`]?$/.test(n.childForFieldName('right')?.text ?? ''))
      tlsAsset(n, { certificate_validation: false });
  });
}

// ---------------------------------------------------------------- key files and config
function keyFile(col: Collector, svc: string, file: string) {
  const ext = path.extname(file).slice(1).toLowerCase();
  if (ext === 'pem' || ext === 'key') {
    let text = '';
    try {
      text = read(file);
    } catch {
      return;
    }
    const priv = /-----BEGIN (RSA |EC |DSA |ENCRYPTED |OPENSSH )?PRIVATE KEY-----/.exec(text);
    if (priv) {
      const line = text.slice(0, priv.index).split('\n').length;
      const algorithm = priv[1]?.trim() === 'EC' ? 'EC' : priv[1]?.trim() === 'DSA' ? 'DSA' : priv[1]?.trim() === 'RSA' ? 'RSA' : undefined;
      col.add(svc, file, { line, text: '' }, { asset_type: 'related-crypto-material', name: 'private-key file', algorithm, material: { type: 'private-key', size: null, format: 'PEM', stored_in: 'repository_file' }, purpose: 'Unknown', notes: priv[1]?.trim() === 'ENCRYPTED' ? 'passphrase-encrypted private key committed to the repository' : 'private key committed to the repository' }, { snippet: false });
    } else if (/-----BEGIN CERTIFICATE-----/.test(text)) {
      col.add(svc, file, { line: 1, text: '' }, { asset_type: 'certificate', name: path.basename(file), certificate: { subject: null, issuer: null, not_before: null, not_after: null, format: 'X.509' }, purpose: 'Unknown' }, { snippet: false });
    }
    return;
  }
  const format = ext === 'jks' || ext === 'keystore' ? 'JKS' : ext === 'bks' ? 'BKS' : 'PKCS12';
  col.add(svc, file, { line: 1, text: '' }, { asset_type: 'related-crypto-material', name: 'keystore file', material: { type: 'key', size: null, format, stored_in: 'repository_file' }, purpose: 'Unknown', notes: `${format} keystore committed to the repository` }, { snippet: false });
}

function configFile(col: Collector, svc: string, file: string) {
  let text = '';
  try {
    text = read(file);
  } catch {
    return;
  }
  const lines = text.split('\n');
  lines.forEach((l, i) => {
    if (/NODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*['"]?0\b/.test(l)) col.add(svc, file, { line: i + 1, text: l.trim() }, { asset_type: 'protocol', name: 'TLS', protocol: 'tls', version: 'Unknown', certificate_validation: false, purpose: 'transport' });
    const m = /(server\.ssl\.(enabled-protocols|protocol)|enabled-protocols|ssl-protocol)\s*[=:]\s*(.+)$/i.exec(l.trim());
    if (m) {
      const vers = [...m[3].matchAll(/(TLS|SSL)v?[\d.]*/gi)].map((x) => tlsVersion(x[0])).filter(Boolean) as string[];
      const weak = vers.filter((v) => v.startsWith('SSL') || v === '1.0' || v === '1.1').sort()[0];
      if (weak) col.add(svc, file, { line: i + 1, text: l.trim() }, { asset_type: 'protocol', name: `TLS ${weak}`.replace('TLS SSL', 'SSL'), protocol: weak.startsWith('SSL') ? 'ssl' : 'tls', version: weak, purpose: 'transport' });
    }
  });
}
