/**
 * Go crypto detectors: crypto/md5, sha1, sha256, sha512, sha3 and x/crypto hashes, crypto/des, rc4, aes with the
 * cipher block modes (static IVs), crypto/rsa key sizes, PKCS#1 v1.5 encryption and signatures, ecdsa / elliptic
 * curves, dsa, hmac, x/crypto pbkdf2 / bcrypt / scrypt / argon2, crypto/tls Config (InsecureSkipVerify,
 * MinVersion / MaxVersion), math/rand feeding secrets, golang-jwt (signing methods, none, literal keys, Parse
 * without a method check, ParseUnverified) and literal keys.
 */
import { guessPurpose, secretish } from '@strataview/schema';
import type { Node } from './common.ts';
import { Collector, walk, ancestor, fromAlg, literalKeyAsset, tlsAsset, type Asset } from './crypto-core.ts';
import { goLit } from './golang.ts';

const HASH_PKGS: Record<string, string> = { 'crypto/md5': 'MD5', 'crypto/sha1': 'SHA-1', 'crypto/sha256': 'SHA-256', 'crypto/sha512': 'SHA-512', 'golang.org/x/crypto/md4': 'MD4', 'golang.org/x/crypto/ripemd160': 'RIPEMD160', 'golang.org/x/crypto/sha3': 'SHA3-256', 'golang.org/x/crypto/blake2b': 'BLAKE2b', 'golang.org/x/crypto/blake2s': 'BLAKE2s' };
const HASH_FNS: Record<string, string> = { Sum224: 'SHA-224', New224: 'SHA-224', Sum384: 'SHA-384', New384: 'SHA-384', Sum512_256: 'SHA-512/256', New512_256: 'SHA-512/256', Sum512: 'SHA-512', New512: 'SHA-512', Sum256: 'SHA-256', New256: 'SHA-256' };
const CRYPTO_HASH: Record<string, string> = { MD4: 'MD4', MD5: 'MD5', SHA1: 'SHA-1', SHA224: 'SHA-224', SHA256: 'SHA-256', SHA384: 'SHA-384', SHA512: 'SHA-512', MD5SHA1: 'MD5', RIPEMD160: 'RIPEMD160', SHA3_256: 'SHA3-256', SHA3_512: 'SHA3-512' };
const TLS_VERSIONS: Record<string, string> = { VersionSSL30: 'SSL 3.0', VersionTLS10: '1.0', VersionTLS11: '1.1', VersionTLS12: '1.2', VersionTLS13: '1.3' };
const CURVES: Record<string, string> = { P224: 'secp224r1', P256: 'secp256r1', P384: 'secp384r1', P521: 'secp521r1' };
const MODE_FNS: Record<string, string> = { NewCBCEncrypter: 'cbc', NewCBCDecrypter: 'cbc', NewCFBEncrypter: 'cfb', NewCFBDecrypter: 'cfb', NewOFB: 'ofb', NewCTR: 'ctr', NewGCM: 'gcm', NewGCMWithNonceSize: 'gcm', NewGCMWithTagSize: 'gcm' };
const WEAK_RAND = /^(Int|Intn|Int31|Int31n|Int63|Int63n|Uint32|Uint64|Float32|Float64|Perm|Read|Shuffle|N|IntN|Int64|Int64N|Uint32N|Uint64N|UintN)$/;

export function goFile(col: Collector, svc: string, file: string, root: Node, text: string) {
  const imports = new Map<string, string>(); // alias -> path
  walk(root, (n) => {
    if (n.type !== 'import_spec') return;
    const p = goLit(n.childForFieldName('path')) ?? '';
    const alias = n.childForFieldName('name')?.text ?? p.split('/').filter((s) => !/^v\d+$/.test(s)).pop()!;
    imports.set(alias, p);
  });
  const pkgOf = (alias: string) => imports.get(alias) ?? '';
  /** "pkgpath.Func" for a selector on an imported package, else the raw text. */
  const qual = (f: Node): string => {
    if (f.type === 'selector_expression') {
      const op = f.childForFieldName('operand')!;
      if (op.type === 'identifier' && imports.has(op.text)) return `${pkgOf(op.text)}.${f.childForFieldName('field')!.text}`;
    }
    return f.text;
  };
  const args = (call: Node) => call.childForFieldName('arguments')?.namedChildren.filter((c) => c.type !== 'comment') ?? [];
  // assignments in the file, by name
  const assigns = new Map<string, Node[]>();
  walk(root, (n) => {
    if (n.type === 'short_var_declaration' || n.type === 'assignment_statement' || n.type === 'var_spec' || n.type === 'const_spec') {
      const left = n.type === 'var_spec' || n.type === 'const_spec' ? n.namedChildren.filter((x) => x.type === 'identifier') : n.childForFieldName('left')?.namedChildren ?? [];
      const right = n.type === 'var_spec' || n.type === 'const_spec' ? n.childForFieldName('value')?.namedChildren ?? [] : n.childForFieldName('right')?.namedChildren ?? [];
      left.forEach((l, i) => {
        const r = right[i] ?? (right.length === 1 ? right[0] : null);
        if (r) (assigns.get(l.text) ?? assigns.set(l.text, []).get(l.text)!).push(r);
      });
    }
  });
  const valueOf = (id: Node): Node | null => {
    const c = assigns.get(id.text) ?? [];
    let best: Node | null = null;
    for (const v of c) if (v.startIndex < id.startIndex) best = v;
    return best ?? c[0] ?? null;
  };
  const str = (n: Node | null | undefined, depth = 0): string | null => {
    if (!n || depth > 4) return null;
    const l = goLit(n);
    if (l != null) return l;
    if (n.type === 'identifier') return str(valueOf(n), depth + 1);
    if (n.type === 'type_conversion_expression' || (n.type === 'call_expression' && /^\[\]byte$|^string$/.test(n.childForFieldName('function')?.text ?? ''))) return str(n.childForFieldName('operand') ?? args(n)[0], depth + 1);
    return null;
  };
  const int = (n: Node | null | undefined, depth = 0): number | null => {
    if (!n || depth > 4) return null;
    if (n.type === 'int_literal') return Number(n.text.replace(/_/g, ''));
    if (n.type === 'identifier') return int(valueOf(n), depth + 1);
    if (n.type === 'binary_expression') {
      const l = int(n.childForFieldName('left'), depth + 1);
      const r = int(n.childForFieldName('right'), depth + 1);
      const op = n.childForFieldName('operator')?.text;
      if (l != null && r != null) return op === '*' ? l * r : op === '<<' ? l << r : op === '+' ? l + r : null;
    }
    return null;
  };
  /** Literal key / IV bytes: []byte("..."), "...", []byte{0x00, ...}, make([]byte, n) never filled, hex.DecodeString("..."), a name holding one. */
  const literal = (n: Node | null | undefined, depth = 0): boolean => {
    if (!n || depth > 4) return false;
    if (goLit(n) != null) return true;
    if (n.type === 'identifier') {
      const v = valueOf(n);
      if (!v || v === n) return false;
      if (v.type === 'call_expression' && v.childForFieldName('function')?.text === 'make') {
        // make([]byte, 16) that is never passed to a Read / ReadFull / copy
        const fn = ancestor(n, ['function_declaration', 'method_declaration', 'func_literal']);
        const filled = fn ? new RegExp(`(Read|ReadFull|copy)\\([^)]*\\b${n.text}\\b`).test(fn.text) : false;
        return !filled;
      }
      return literal(v, depth + 1);
    }
    if (n.type === 'type_conversion_expression') return literal(n.childForFieldName('operand'), depth + 1);
    if (n.type === 'call_expression') {
      const ft = n.childForFieldName('function')?.text ?? '';
      if (/^\[\]byte$/.test(ft)) return literal(args(n)[0], depth + 1);
      if (/^(hex\.DecodeString|base64\.\w+\.DecodeString|hex\.MustDecode)$/.test(ft)) return literal(args(n)[0], depth + 1);
    }
    if (n.type === 'composite_literal' && /^\[\d*\]byte$/.test(n.childForFieldName('type')?.text ?? '')) return true;
    if (n.type === 'slice_expression') return literal(n.childForFieldName('operand'), depth + 1);
    return false;
  };
  const enclosingFn = (n: Node) => ancestor(n, ['function_declaration', 'method_declaration', 'func_literal']);
  const purposeCtx = (n: Node) => {
    const fn = enclosingFn(n);
    const asg = ancestor(n, ['short_var_declaration', 'assignment_statement', 'keyed_element', 'return_statement']);
    const target = asg?.type === 'keyed_element' ? asg.namedChildren[0]?.text : asg?.childForFieldName('left')?.text ?? '';
    return `${fn?.childForFieldName('name')?.text ?? ''} ${target ?? ''} ${args(n).filter((a) => a.type === 'identifier').map((a) => a.text).join(' ')}`;
  };
  const add = (n: Node, a: Asset, opts?: { snippet?: boolean }) => col.add(svc, file, n, a, opts);
  const hashAsset = (n: Node, alg: string, lib: string) => {
    const a = fromAlg(alg, { primitive: 'hash' });
    return add(n, { ...a, crypto_functions: ['digest'], library: lib, purpose: guessPurpose({ primitive: 'hash', algorithm: a.algorithm, context: purposeCtx(n), file }) });
  };
  /** The hash a hash constructor names: sha1.New, crypto.SHA1 (or .New()), sha256.New. */
  const hashOf = (n: Node | null | undefined): string | null => {
    if (!n) return null;
    const t = n.type === 'call_expression' ? n.childForFieldName('function')! : n;
    if (t.type !== 'selector_expression') return null;
    const op = t.childForFieldName('operand')!;
    const field = t.childForFieldName('field')!.text;
    if (op.type === 'selector_expression' && pkgOf(op.childForFieldName('operand')!.text) === 'crypto') return CRYPTO_HASH[op.childForFieldName('field')!.text] ?? null; // crypto.SHA1.New
    const p = pkgOf(op.text);
    if (p === 'crypto') return CRYPTO_HASH[field] ?? null;
    if (HASH_PKGS[p]) return HASH_FNS[field] ?? (p.endsWith('sha3') && /512/.test(field) ? 'SHA3-512' : HASH_PKGS[p]);
    return null;
  };
  const keyStore = (k: Node | null | undefined) => (literal(k) ? 'literal' : /Getenv|LookupEnv/.test(k?.text ?? '') ? 'env' : /viper|config|cfg|Config/.test(k?.text ?? '') ? 'config' : 'Unknown');

  walk(root, (n) => {
    if (n.type === 'call_expression') {
      const f = n.childForFieldName('function')!;
      const q = qual(f);
      const a = args(n);
      const pkg = q.slice(0, q.lastIndexOf('.'));
      const fn = q.slice(q.lastIndexOf('.') + 1);
      // ---- hashes: md5.Sum(b), sha1.New(), sha256.Sum256(b)
      if (HASH_PKGS[pkg] && /^(New|Sum|New\d+|Sum\d+|New512_\d+|Sum512_\d+|NewLegacyKeccak\d+)$/.test(fn)) {
        // a hash used as hmac.New(sha1.New, ...) / pbkdf2.Key(..., sha1.New) is reported by that call
        if (ancestor(n, ['call_expression']) && /hmac\.New|pbkdf2\.Key|hkdf\.New/.test(ancestor(n, ['call_expression'])!.childForFieldName('function')!.text)) return;
        hashAsset(n, HASH_FNS[fn] ?? (pkg.endsWith('sha3') && /512/.test(fn) ? 'SHA3-512' : HASH_PKGS[pkg]), pkg);
        return;
      }
      if (pkg === 'crypto/hmac' && fn === 'New') {
        const h = hashOf(a[0]);
        const alg = fromAlg(h ? `HMAC-${h}` : null, { primitive: 'mac' });
        add(n, { ...alg, crypto_functions: ['tag'], library: 'crypto/hmac', purpose: guessPurpose({ primitive: 'mac', algorithm: alg.algorithm, context: purposeCtx(n), file }) });
        if (literal(a[1])) literalKeyAsset(col, svc, file, n, alg.algorithm, 'HMAC key');
        return;
      }
      // ---- ciphers
      if ((pkg === 'crypto/des' && /^New(TripleDES)?Cipher$/.test(fn)) || (pkg === 'crypto/rc4' && fn === 'NewCipher') || (pkg === 'crypto/aes' && fn === 'NewCipher') || (/blowfish$/.test(pkg) && fn === 'NewCipher')) {
        const algorithm = pkg === 'crypto/rc4' ? 'RC4' : pkg === 'crypto/aes' ? 'AES' : /blowfish/.test(pkg) ? 'Blowfish' : fn === 'NewTripleDESCipher' ? '3DES' : 'DES';
        // the mode comes from the cipher.NewXxx call the block flows into
        const asg = ancestor(n, ['short_var_declaration', 'assignment_statement']);
        const blockVar = asg?.childForFieldName('left')?.namedChildren[0]?.text;
        let mode: string | null = algorithm === 'RC4' ? null : null;
        let ivNode: Node | null = null;
        const scope = enclosingFn(n);
        if (blockVar && scope)
          walk(scope, (c) => {
            if (mode || c.type !== 'call_expression') return;
            const cf = c.childForFieldName('function')!;
            const cq = qual(cf);
            const ca = args(c);
            if (cq.startsWith('crypto/cipher.') && MODE_FNS[cq.slice(14)] && ca[0]?.text === blockVar) {
              mode = MODE_FNS[cq.slice(14)];
              ivNode = ca[1] ?? null;
            } else if (/^(Encrypt|Decrypt)$/.test(cf.type === 'selector_expression' ? cf.childForFieldName('field')!.text : '') && cf.childForFieldName('operand')?.text === blockVar && algorithm !== 'RC4') mode = 'ecb'; // block.Encrypt(dst, src) is raw ECB
          });
        const keyLen = str(a[0])?.length ?? null;
        const asset: Asset = { ...fromAlg(algorithm), mode: mode ?? undefined, crypto_functions: ['encrypt'], library: pkg, static_iv: ivNode && mode !== 'gcm' && literal(ivNode) ? true : undefined };
        if (algorithm === 'AES' && keyLen && [16, 24, 32].includes(keyLen)) asset.key_size = keyLen * 8;
        if (mode === 'gcm') asset.primitive = 'ae';
        asset.purpose = guessPurpose({ primitive: asset.primitive, algorithm, context: purposeCtx(n), file });
        add(n, asset);
        if (literal(a[0])) literalKeyAsset(col, svc, file, n, algorithm, 'cipher key');
        return;
      }
      // gcm.Seal(nil, nonce, ...) with a fixed nonce
      if (f.type === 'selector_expression' && f.childForFieldName('field')!.text === 'Seal' && a.length >= 3 && literal(a[1]) && /cipher\.NewGCM/.test(text)) {
        add(n, { algorithm: 'AES', primitive: 'ae', mode: 'gcm', static_iv: true, crypto_functions: ['encrypt'], library: 'crypto/cipher', notes: 'GCM nonce is fixed' });
        return;
      }
      // ---- RSA / ECDSA / DSA / Ed25519
      if (pkg === 'crypto/rsa') {
        if (fn === 'GenerateKey' || fn === 'GenerateMultiPrimeKey') {
          add(n, { algorithm: 'RSA', key_size: int(a[fn === 'GenerateKey' ? 1 : 2]), crypto_functions: ['keygen'], library: 'crypto/rsa' });
          return;
        }
        if (fn === 'EncryptPKCS1v15' || fn === 'DecryptPKCS1v15' || fn === 'DecryptPKCS1v15SessionKey') {
          add(n, { algorithm: 'RSA', primitive: 'pke', padding: 'pkcs1v15', crypto_functions: [fn.startsWith('Enc') ? 'encrypt' : 'decrypt'], library: 'crypto/rsa' });
          return;
        }
        if (fn === 'EncryptOAEP' || fn === 'DecryptOAEP') {
          const h = hashOf(a[0]);
          add(n, { algorithm: 'RSA', primitive: 'pke', padding: 'oaep', hash: h ?? undefined, crypto_functions: [fn.startsWith('Enc') ? 'encrypt' : 'decrypt'], library: 'crypto/rsa' });
          return;
        }
        if (/^(Sign|Verify)(PKCS1v15|PSS)$/.test(fn)) {
          const h = hashOf(a[fn.startsWith('Sign') ? 2 : 1]);
          const pss = fn.endsWith('PSS');
          add(n, { algorithm: 'RSA', primitive: 'signature', padding: pss ? 'pss' : 'pkcs1v15', hash: h ?? undefined, name: `${h ? `${h.replace('-', '')}with` : ''}RSA${pss ? '-PSS' : ''}`, crypto_functions: [fn.startsWith('Sign') ? 'sign' : 'verify'], library: 'crypto/rsa' });
          return;
        }
      }
      if (pkg === 'crypto/ecdsa' && fn === 'GenerateKey') {
        const cm = /elliptic\.(P\d+)\(\)/.exec(a[0]?.text ?? '');
        const curve = cm ? CURVES[cm[1]] : null;
        add(n, { ...fromAlg(curve ? `ECDSA-${curve}` : 'ECDSA'), crypto_functions: ['keygen'], library: 'crypto/ecdsa' });
        return;
      }
      if (pkg === 'crypto/ecdh' && /^(P\d+|X25519)$/.test(fn)) {
        add(n, { ...fromAlg(fn === 'X25519' ? 'X25519' : `ECDH-${CURVES[fn]}`, { primitive: 'key-agree' }), crypto_functions: ['keygen'], library: 'crypto/ecdh' });
        return;
      }
      if (pkg === 'crypto/dsa' && fn === 'GenerateParameters') {
        const sz = /L(\d+)N\d+/.exec(a[2]?.text ?? '')?.[1];
        add(n, { algorithm: 'DSA', primitive: 'signature', key_size: sz ? Number(sz) : undefined, crypto_functions: ['keygen'], library: 'crypto/dsa' });
        return;
      }
      if (pkg === 'crypto/ed25519' && fn === 'GenerateKey') {
        add(n, { ...fromAlg('Ed25519'), crypto_functions: ['keygen'], library: 'crypto/ed25519' });
        return;
      }
      // ---- KDFs and password hashing
      if (/x\/crypto\/pbkdf2$|^crypto\/pbkdf2$/.test(pkg) && fn === 'Key') {
        // x/crypto: Key(password, salt, iter, keyLen, h); Go 1.24 crypto/pbkdf2: Key(h, password, salt, iter, keyLen)
        const std = pkg === 'crypto/pbkdf2';
        const iterations = int(a[std ? 3 : 2]);
        const h = hashOf(a[std ? 0 : 4]);
        add(n, { algorithm: 'PBKDF2', primitive: 'kdf', hash: h ?? undefined, name: `PBKDF2${h ? `-HMAC-${h}` : ''}${iterations != null ? ` (${iterations} iterations)` : ''}`, iterations, crypto_functions: ['keyderive'], library: pkg, quantum_safe: true, purpose: guessPurpose({ primitive: 'kdf', algorithm: 'PBKDF2', context: purposeCtx(n), file }) });
        return;
      }
      if (/x\/crypto\/bcrypt$/.test(pkg) && fn === 'GenerateFromPassword') {
        const c = a[1];
        const cost = c?.text === 'bcrypt.DefaultCost' ? 10 : c?.text === 'bcrypt.MinCost' ? 4 : int(c) ?? null;
        add(n, { algorithm: 'bcrypt', primitive: 'kdf', name: `bcrypt${cost != null ? ` (cost ${cost})` : ''}`, cost, purpose: 'password_hash', library: 'x/crypto/bcrypt', quantum_safe: true });
        return;
      }
      if (/x\/crypto\/scrypt$/.test(pkg) && fn === 'Key') {
        add(n, { algorithm: 'scrypt', primitive: 'kdf', name: 'scrypt', cost: int(a[2]), crypto_functions: ['keyderive'], library: 'x/crypto/scrypt', quantum_safe: true, purpose: guessPurpose({ primitive: 'kdf', algorithm: 'scrypt', context: purposeCtx(n), file }) });
        return;
      }
      if (/x\/crypto\/argon2$/.test(pkg) && /^(I?D?Key)$/.test(fn)) {
        const iterations = int(a[2]);
        add(n, { algorithm: fn === 'IDKey' ? 'Argon2id' : 'Argon2i', primitive: 'kdf', name: `${fn === 'IDKey' ? 'Argon2id' : 'Argon2i'}${iterations != null ? ` (t=${iterations})` : ''}`, iterations, crypto_functions: ['keyderive'], library: 'x/crypto/argon2', quantum_safe: true, purpose: guessPurpose({ primitive: 'kdf', algorithm: 'Argon2', context: purposeCtx(n), file }) });
        return;
      }
      // ---- JWT (golang-jwt / dgrijalva / jwt-go)
      const jwtPkg = /(golang-jwt\/jwt|dgrijalva\/jwt-go|form3tech-oss\/jwt-go)/.test(pkg);
      if (jwtPkg && /^New(WithClaims)?$/.test(fn)) {
        const m = /SigningMethod(HS|RS|ES|PS)(256|384|512)|SigningMethodNone|SigningMethodEdDSA/.exec(a[0]?.text ?? '');
        const alg = m ? (m[0] === 'SigningMethodNone' ? 'none' : m[0] === 'SigningMethodEdDSA' ? 'EdDSA' : `${m[1]}${m[2]}`) : null;
        if (!alg) return;
        // the key comes from the .SignedString(key) call on this token
        let key: Node | null = null;
        const asg = ancestor(n, ['short_var_declaration', 'assignment_statement']);
        const tokVar = asg?.childForFieldName('left')?.namedChildren[0]?.text;
        const outer = n.parent?.type === 'selector_expression' && n.parent.childForFieldName('field')?.text === 'SignedString' ? n.parent.parent : null;
        if (outer?.type === 'call_expression') key = args(outer)[0] ?? null;
        else if (tokVar && enclosingFn(n))
          walk(enclosingFn(n)!, (c) => {
            if (!key && c.type === 'call_expression' && c.childForFieldName('function')?.text === `${tokVar}.SignedString`) key = args(c)[0] ?? null;
          });
        const store = keyStore(key);
        add(n, { ...fromAlg(alg === 'none' ? null : alg), algorithm: alg === 'none' ? 'none' : fromAlg(alg).algorithm, name: `JWT ${alg}`, primitive: alg.startsWith('HS') ? 'mac' : 'signature', purpose: 'token_signing', library: 'golang-jwt', crypto_functions: ['sign'], jwt: { verifies: null, algorithms: [alg], accepts_none: alg === 'none', key_stored_in: store }, quantum_safe: alg === 'none' ? 'Unknown' : undefined });
        if (store === 'literal') literalKeyAsset(col, svc, file, n, fromAlg(alg).algorithm, 'JWT signing key', 'token_signing');
        return;
      }
      if (jwtPkg && /^Parse(WithClaims)?$/.test(fn)) {
        const kf = a.find((x) => x.type === 'func_literal') ?? null;
        const opts = a.filter((x) => x.type === 'call_expression' && /WithValidMethods/.test(x.text));
        const algs = opts.length ? opts.flatMap((o) => [...o.text.matchAll(/"([A-Za-z0-9]+)"/g)].map((m) => m[1])) : null;
        const kfText = kf?.text ?? (a.at(-1)?.type === 'identifier' ? (valueOf(a.at(-1)!)?.text ?? '') : '');
        const checksMethod = !!algs || /\.Method\.\(\*?jwt\.SigningMethod|\.Method\.Alg\(\)|\.Header\[\s*"alg"\s*\]|SigningMethodHS256\.Alg\(\)/.test(kfText);
        const keyRet = kf ? (() => {
          let r: Node | null = null;
          walk(kf, (c) => {
            if (!r && c.type === 'return_statement') {
              const e = c.namedChildren[0]?.namedChildren[0] ?? c.namedChildren[0];
              if (e && e.text !== 'nil') r = e;
            }
          });
          return r;
        })() : null;
        const store = keyStore(keyRet);
        const methodAlgs = algs ?? (/SigningMethodHMAC/.test(kfText) ? ['HS256', 'HS384', 'HS512'] : /SigningMethodRSA\b/.test(kfText) ? ['RS256', 'RS384', 'RS512'] : /SigningMethodECDSA/.test(kfText) ? ['ES256', 'ES384', 'ES512'] : null);
        add(n, { algorithm: methodAlgs?.length ? fromAlg(methodAlgs[0]).algorithm : 'JWS', primitive: methodAlgs?.every((x) => x.startsWith('HS')) ? 'mac' : 'signature', name: `JWT verify${methodAlgs ? ` (${methodAlgs.join(', ')})` : ''}`, purpose: 'token_verification', library: 'golang-jwt', crypto_functions: ['verify'], jwt: { verifies: true, algorithms: methodAlgs, accepts_none: /UnsafeAllowNoneSignatureType/.test(kfText), key_stored_in: store }, quantum_safe: 'Unknown', notes: checksMethod ? undefined : 'the key function does not check the token\'s signing method' });
        if (store === 'literal') literalKeyAsset(col, svc, file, n, 'HMAC', 'JWT verification key', 'token_verification');
        return;
      }
      if (f.type === 'selector_expression' && f.childForFieldName('field')!.text === 'ParseUnverified' && /jwt/.test(text)) {
        add(n, { algorithm: 'JWS', primitive: 'signature', name: 'JWT decode', purpose: 'token_verification', library: 'golang-jwt', jwt: { verifies: false, algorithms: null, accepts_none: false, key_stored_in: 'Unknown' }, quantum_safe: 'Unknown', notes: 'ParseUnverified reads claims without checking the signature' });
        return;
      }
      // ---- predictable randomness: math/rand feeding a secret
      if (/^math\/rand(\/v2)?$/.test(pkg) && WEAK_RAND.test(fn)) {
        if (secretish(`${purposeCtx(n)} ${randomFlow(n)}`)) add(n, { algorithm: 'math/rand', primitive: 'drbg', name: 'math/rand', purpose: 'secret_generation', library: 'math/rand', quantum_safe: 'Unknown', notes: 'math/rand is not a CSPRNG; use crypto/rand' });
        return;
      }
    }
    // ---- TLS config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}
    if (n.type === 'keyed_element') {
      const k = n.namedChildren[0]?.text;
      const vRaw = n.namedChildren[1];
      const v = vRaw?.type === 'literal_element' ? vRaw.namedChildren[0] : vRaw;
      if (!k || !v) return;
      const lit = ancestor(n, ['composite_literal']);
      const isTls = /tls\.Config$/.test(lit?.childForFieldName('type')?.text ?? '');
      if (k === 'InsecureSkipVerify' && v.text === 'true') tlsAsset(col, svc, file, n, { certificate_validation: false });
      if (isTls && (k === 'MinVersion' || k === 'MaxVersion')) {
        const ver = TLS_VERSIONS[/Version\w+/.exec(v.text)?.[0] ?? ''];
        if (ver && (ver.startsWith('SSL') || ver === '1.0' || ver === '1.1')) tlsAsset(col, svc, file, n, { version: ver });
      }
      if (isTls && k === 'CipherSuites' && /RC4|3DES|_CBC_SHA\b/.test(v.text)) tlsAsset(col, svc, file, n, { notes: 'weak cipher suites enabled' });
    }
    if (n.type === 'assignment_statement') {
      const l = n.childForFieldName('left')?.text ?? '';
      const r = n.childForFieldName('right')?.text ?? '';
      if (/\.InsecureSkipVerify$/.test(l) && r === 'true') tlsAsset(col, svc, file, n, { certificate_validation: false });
      if (/\.MinVersion$/.test(l)) {
        const ver = TLS_VERSIONS[/Version\w+/.exec(r)?.[0] ?? ''];
        if (ver && (ver.startsWith('SSL') || ver === '1.0' || ver === '1.1')) tlsAsset(col, svc, file, n, { version: ver });
      }
    }
    // ---- literal secrets in package-level vars: var jwtKey = []byte("...")
    if ((n.type === 'var_spec' || n.type === 'const_spec') && !enclosingFn(n)) {
      const name = n.namedChildren.find((x) => x.type === 'identifier')?.text ?? '';
      const v = n.childForFieldName('value')?.namedChildren[0];
      const s = str(v);
      if (/^(jwt|signing|hmac|secret|token)_?(key|secret)$|^(jwtSecret|jwtKey|signingKey|hmacKey|secretKey|tokenSecret|appSecret)$/i.test(name) && s && s.length >= 8 && !/change|example|placeholder|xxx/i.test(s))
        literalKeyAsset(col, svc, file, n, /jwt|token|signing/i.test(name) ? 'HMAC' : null, `${name} (signing key)`, 'token_signing');
    }
  });

  /** One hop of data flow from a random call: names the value lands in and names computed from them. */
  function randomFlow(n: Node): string {
    const fn = enclosingFn(n);
    const names = new Set<string>();
    const asg = ancestor(n, ['short_var_declaration', 'assignment_statement']);
    if (asg) names.add(asg.childForFieldName('left')?.text ?? '');
    if (!fn) return [...names].join(' ');
    for (let i = 0; i < 2; i++)
      walk(fn, (c) => {
        if ((c.type !== 'short_var_declaration' && c.type !== 'assignment_statement') || c.startIndex <= n.startIndex) return;
        const r = c.childForFieldName('right')?.text ?? '';
        if ([...names].some((x) => x && new RegExp(`\\b${x.replace(/\W/g, '')}\\b`).test(r))) names.add(c.childForFieldName('left')?.text ?? '');
      });
    const ret = ancestor(n, ['return_statement']);
    return `${[...names].join(' ')}${ret || ancestor(n, ['for_statement']) ? ` ${fn.childForFieldName('name')?.text ?? ''}` : ''}`;
  }
}
