/**
 * Python crypto detectors: hashlib / hmac, PyCryptodome (Crypto / Cryptodome), pyca/cryptography (ciphers, hashes,
 * RSA / DSA / EC / DH key generation, PBKDF2HMAC, Fernet), bcrypt, passlib, werkzeug and Django password hashers,
 * PyJWT and python-jose, the ssl module and verify=False on HTTP clients, the random module feeding secrets, and
 * literal keys (cipher / HMAC / JWT keys, SECRET_KEY settings).
 */
import { parseAlgorithm, guessPurpose, secretish } from '@strataview/schema';
import type { Node } from './common.ts';
import { Collector, walk, ancestor, fromAlg, tlsVersion, literalKeyAsset, tlsAsset, type Asset } from './crypto-core.ts';
import { pyLit } from './python.ts';

const PYCRYPTO_CIPHERS: Record<string, string> = { AES: 'AES', DES: 'DES', DES3: '3DES', ARC4: 'RC4', ARC2: 'RC2', Blowfish: 'Blowfish', CAST: 'CAST5', ChaCha20: 'ChaCha20', ChaCha20_Poly1305: 'ChaCha20-Poly1305', Salsa20: 'Salsa20' };
const PYCA_CIPHERS: Record<string, string> = { AES: 'AES', AES128: 'AES', AES256: 'AES', TripleDES: '3DES', Blowfish: 'Blowfish', ARC4: 'RC4', CAST5: 'CAST5', IDEA: 'IDEA', SEED: 'SEED', ChaCha20: 'ChaCha20', Camellia: 'CAMELLIA', SM4: 'SM4' };
const MODES = /MODE_(ECB|CBC|CFB|OFB|CTR|GCM|CCM|EAX|SIV|OCB|OPENPGP)\b/;
const WEAK_RANDOM = /^random\.(random|randint|randrange|choice|choices|getrandbits|sample|shuffle|uniform|randbytes)$/;
const DJANGO_WEAK_HASHERS: Record<string, [string, string]> = {
  MD5PasswordHasher: ['MD5', 'salted MD5'], UnsaltedMD5PasswordHasher: ['MD5', 'unsalted MD5'], SHA1PasswordHasher: ['SHA-1', 'salted SHA-1'],
  UnsaltedSHA1PasswordHasher: ['SHA-1', 'unsalted SHA-1'], CryptPasswordHasher: ['DES', 'crypt(3)'],
};
const PASSLIB_WEAK: Record<string, string> = { md5_crypt: 'MD5', apr_md5_crypt: 'MD5', des_crypt: 'DES', bsdi_crypt: 'DES', hex_md5: 'MD5', hex_sha1: 'SHA-1', hex_sha256: 'SHA-256', ldap_md5: 'MD5', ldap_sha1: 'SHA-1', ldap_salted_md5: 'MD5', ldap_salted_sha1: 'SHA-1', plaintext: 'plaintext', mysql323: 'MD5', mysql41: 'SHA-1', postgres_md5: 'MD5', oracle10: 'DES', lmhash: 'DES', nthash: 'MD4' };

export function pythonFile(col: Collector, svc: string, file: string, root: Node, text: string) {
  // imports: local name -> qualified name
  const imports = new Map<string, string>();
  walk(root, (n) => {
    if (n.type === 'import_statement')
      for (const c of n.namedChildren) {
        if (c.type === 'dotted_name') imports.set(c.text.split('.')[0], c.text.split('.')[0]);
        if (c.type === 'aliased_import') imports.set(c.childForFieldName('alias')!.text, c.childForFieldName('name')!.text);
      }
    if (n.type === 'import_from_statement') {
      const mod = n.childForFieldName('module_name')?.text ?? '';
      for (const c of n.namedChildren.slice(1)) {
        if (c.type === 'dotted_name') imports.set(c.text, `${mod}.${c.text}`);
        if (c.type === 'aliased_import') imports.set(c.childForFieldName('alias')!.text, `${mod}.${c.childForFieldName('name')!.text}`);
      }
    }
  });
  const qual = (n: Node | null | undefined): string => {
    if (!n) return '';
    if (n.type === 'identifier') return (imports.get(n.text) ?? n.text).replace(/^Cryptodome\./, 'Crypto.');
    if (n.type === 'attribute') return `${qual(n.childForFieldName('object'))}.${n.childForFieldName('attribute')?.text}`;
    if (n.type === 'call') return `${qual(n.childForFieldName('function'))}()`;
    return n.text;
  };
  // assignments in the file, by name (module constants and locals alike; the closest earlier one wins)
  const assigns = new Map<string, Node[]>();
  walk(root, (n) => {
    if (n.type === 'assignment') {
      const l = n.childForFieldName('left');
      const r = n.childForFieldName('right');
      if (l && r && (l.type === 'identifier' || l.type === 'attribute')) (assigns.get(l.text) ?? assigns.set(l.text, []).get(l.text)!).push(r);
    }
  });
  const valueOf = (id: Node): Node | null => {
    const c = assigns.get(id.text) ?? [];
    let best: Node | null = null;
    for (const v of c) if (v.startIndex < id.startIndex) best = v;
    return best ?? c[0] ?? null;
  };
  const args = (call: Node) => (call.childForFieldName('arguments')?.namedChildren ?? []).filter((a) => a.type !== 'keyword_argument' && a.type !== 'comment');
  const kw = (call: Node, name: string): Node | null => {
    for (const a of call.childForFieldName('arguments')?.namedChildren ?? []) if (a.type === 'keyword_argument' && a.childForFieldName('name')?.text === name) return a.childForFieldName('value');
    return null;
  };
  const arg = (call: Node, i: number, name: string) => kw(call, name) ?? args(call)[i] ?? null;
  const str = (n: Node | null | undefined, depth = 0): string | null => {
    if (!n || depth > 4) return null;
    const l = pyLit(n);
    if (l != null) return l;
    if (n.type === 'identifier' || n.type === 'attribute') return str(valueOf(n), depth + 1);
    if (n.type === 'call' && /\.(encode|upper|lower)$/.test(n.childForFieldName('function')?.text ?? '')) return str(n.childForFieldName('function')!.childForFieldName('object'), depth + 1);
    return null;
  };
  const int = (n: Node | null | undefined, depth = 0): number | null => {
    if (!n || depth > 4) return null;
    if (n.type === 'integer') return Number(n.text.replace(/_/g, ''));
    if (n.type === 'identifier' || n.type === 'attribute') return int(valueOf(n), depth + 1);
    return null;
  };
  /** Literal key bytes: 'abc', b'abc', 'abc'.encode(), bytes.fromhex('..'), b'\x00' * 16, a name holding one. */
  const literal = (n: Node | null | undefined, depth = 0): boolean => {
    if (!n || depth > 4) return false;
    if (pyLit(n) != null) return true;
    if (n.type === 'identifier' || n.type === 'attribute') {
      const v = valueOf(n);
      return !!v && v !== n && literal(v, depth + 1);
    }
    if (n.type === 'call') {
      const f = n.childForFieldName('function')!;
      const ft = f.text;
      if (/\.encode$/.test(ft)) return literal(f.childForFieldName('object'), depth + 1);
      if (/^(bytes\.fromhex|bytes|bytearray|base64\.b64decode|binascii\.unhexlify|unhexlify|b64decode)$/.test(ft)) return literal(args(n)[0], depth + 1) || (/^bytes$/.test(ft) && args(n)[0]?.type === 'integer');
    }
    if (n.type === 'binary_operator' && n.childForFieldName('operator')?.text === '*') return literal(n.childForFieldName('left'), depth + 1);
    return false;
  };
  const enclosingFn = (n: Node) => ancestor(n, ['function_definition']);
  const purposeCtx = (n: Node) => {
    const fn = enclosingFn(n);
    const asg = ancestor(n, ['assignment', 'keyword_argument', 'return_statement']);
    const target = asg?.type === 'assignment' ? asg.childForFieldName('left')?.text : asg?.type === 'keyword_argument' ? asg.childForFieldName('name')?.text : '';
    const argNames = args(n).filter((a) => a.type === 'identifier' || a.type === 'attribute').map((a) => a.text).join(' ');
    return `${fn?.childForFieldName('name')?.text ?? ''} ${target ?? ''} ${argNames}`;
  };
  const add = (n: Node, a: Asset, opts?: { snippet?: boolean }) => col.add(svc, file, n, a, opts);
  const hashAsset = (n: Node, alg: string, lib: string, extra: Asset = {}) => {
    const a = fromAlg(alg, { primitive: 'hash' });
    return add(n, { ...a, crypto_functions: ['digest'], library: lib, purpose: guessPurpose({ primitive: 'hash', algorithm: a.algorithm, context: purposeCtx(n), file }), ...extra });
  };

  walk(root, (n) => {
    if (n.type === 'call') {
      const f = n.childForFieldName('function')!;
      const q = qual(f);
      const a = args(n);
      // ---- hashlib / hmac
      let m = /^hashlib\.(md5|sha1|sha224|sha256|sha384|sha512|sha3_224|sha3_256|sha3_384|sha3_512|blake2b|blake2s|new)$/.exec(q);
      if (m) {
        const alg = m[1] === 'new' ? str(a[0]) : m[1].replace('sha3_', 'SHA3-');
        if (alg) hashAsset(n, alg, 'hashlib', kw(n, 'usedforsecurity')?.text === 'False' ? { purpose: 'non_security' } : {});
        return;
      }
      if (q === 'hashlib.pbkdf2_hmac') {
        const h = str(a[0]);
        const iterations = int(arg(n, 3, 'iterations'));
        const hash = h ? parseAlgorithm(h)?.algorithm ?? h : undefined;
        add(n, { algorithm: 'PBKDF2', primitive: 'kdf', hash, name: `PBKDF2${hash ? `-HMAC-${hash}` : ''}${iterations != null ? ` (${iterations} iterations)` : ''}`, iterations, crypto_functions: ['keyderive'], library: 'hashlib', quantum_safe: true, purpose: guessPurpose({ primitive: 'kdf', algorithm: 'PBKDF2', context: purposeCtx(n), file }) });
        return;
      }
      if (q === 'hashlib.scrypt') {
        add(n, { algorithm: 'scrypt', primitive: 'kdf', name: 'scrypt', crypto_functions: ['keyderive'], library: 'hashlib', quantum_safe: true, purpose: guessPurpose({ primitive: 'kdf', algorithm: 'scrypt', context: purposeCtx(n), file }) });
        return;
      }
      if (q === 'hmac.new' || q === 'hmac.digest' || q === 'hmac.HMAC') {
        const dm = arg(n, 2, 'digestmod');
        const h = dm ? str(dm) ?? /(?:hashlib\.|SHA)?(md5|sha1|sha224|sha256|sha384|sha512|sha3_256)\b/i.exec(dm.text)?.[1] ?? null : 'md5'; // Python 2 / <3.8 default: MD5
        const alg = fromAlg(h ? `HMAC-${h}` : null, { primitive: 'mac' });
        add(n, { ...alg, crypto_functions: ['tag'], library: 'hmac', purpose: guessPurpose({ primitive: 'mac', algorithm: alg.algorithm, context: purposeCtx(n), file }) });
        if (literal(arg(n, 0, 'key'))) literalKeyAsset(col, svc, file, n, alg.algorithm, 'HMAC key');
        return;
      }
      // ---- PyCryptodome / PyCrypto
      m = /^Crypto\.Cipher\.(\w+)\.new$/.exec(q) ?? (/^(\w+)\.new$/.exec(q) && imports.get(q.split('.')[0])?.startsWith('Crypto') ? [q, q.split('.')[0]] as any : null);
      if (m && PYCRYPTO_CIPHERS[m[1]]) {
        const algorithm = PYCRYPTO_CIPHERS[m[1]];
        const modeNode = arg(n, 1, 'mode');
        const mode = modeNode ? MODES.exec(modeNode.text)?.[1]?.toLowerCase() ?? null : ['AES', 'DES', '3DES', 'Blowfish', 'RC2', 'CAST5'].includes(algorithm) ? 'ecb' : null;
        const ivNode = kw(n, 'iv') ?? kw(n, 'nonce') ?? kw(n, 'IV') ?? a[2];
        const key = arg(n, 0, 'key');
        const keyLen = str(key)?.length ?? null;
        const asset: Asset = { ...fromAlg(algorithm), mode: mode ?? undefined, crypto_functions: ['encrypt'], library: 'pycryptodome', static_iv: ivNode && literal(ivNode) ? true : undefined };
        if (algorithm === 'AES' && keyLen && [16, 24, 32].includes(keyLen)) asset.key_size = keyLen * 8;
        if (mode === 'gcm' || mode === 'ccm' || mode === 'eax' || mode === 'siv' || mode === 'ocb') asset.primitive = 'ae';
        asset.purpose = guessPurpose({ primitive: asset.primitive, algorithm, context: purposeCtx(n), file });
        add(n, asset);
        if (literal(key)) literalKeyAsset(col, svc, file, n, algorithm, 'cipher key');
        return;
      }
      if (/^Crypto\.Cipher\.(PKCS1_v1_5|PKCS1_OAEP)\.new$/.test(q) || (/^(PKCS1_v1_5|PKCS1_OAEP)\.new$/.test(q) && imports.get(q.split('.')[0])?.startsWith('Crypto.Cipher'))) {
        const oaep = /OAEP/.test(q);
        add(n, { algorithm: 'RSA', primitive: 'pke', padding: oaep ? 'oaep' : 'pkcs1v15', crypto_functions: ['encrypt'], library: 'pycryptodome', purpose: 'Unknown' });
        return;
      }
      m = /^Crypto\.Hash\.(MD2|MD4|MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_256|SHA3_512|RIPEMD160|RIPEMD)\.new$/.exec(q) ?? (/^(MD5|SHA1|MD4|SHA256|SHA512)\.new$/.exec(q) && imports.get(q.split('.')[0])?.startsWith('Crypto.Hash') ? [q, q.split('.')[0]] as any : null);
      if (m) {
        hashAsset(n, m[1].replace('SHA3_', 'SHA3-').replace(/^RIPEMD$/, 'RIPEMD160'), 'pycryptodome');
        return;
      }
      if (/^(Crypto\.PublicKey\.)?(RSA|DSA)\.generate$/.test(q) && (q.startsWith('Crypto') || imports.get(q.split('.')[0])?.startsWith('Crypto'))) {
        const alg = q.includes('DSA') ? 'DSA' : 'RSA';
        add(n, { algorithm: alg, primitive: alg === 'DSA' ? 'signature' : undefined, key_size: int(arg(n, 0, 'bits')), crypto_functions: ['keygen'], library: 'pycryptodome' });
        return;
      }
      if (/^(Crypto\.Protocol\.KDF\.)?PBKDF2$/.test(q) && (q.startsWith('Crypto') || imports.get('PBKDF2')?.startsWith('Crypto'))) {
        const iterations = int(arg(n, 3, 'count')) ?? 1000;
        const hm = kw(n, 'hmac_hash_module')?.text;
        const hash = hm ? /(MD5|SHA1|SHA256|SHA512)/.exec(hm)?.[1] : 'SHA1';
        const h = hash ? parseAlgorithm(hash)?.algorithm : undefined;
        add(n, { algorithm: 'PBKDF2', primitive: 'kdf', hash: h, name: `PBKDF2${h ? `-HMAC-${h}` : ''} (${iterations} iterations)`, iterations, crypto_functions: ['keyderive'], library: 'pycryptodome', quantum_safe: true, purpose: guessPurpose({ primitive: 'kdf', algorithm: 'PBKDF2', context: purposeCtx(n), file }) });
        return;
      }
      // ---- pyca/cryptography
      if (/(^|\.)ciphers\.Cipher$|^Cipher$/.test(q) && /cryptography/.test(imports.get('Cipher') ?? q)) {
        const algNode = arg(n, 0, 'algorithm');
        const modeNode = arg(n, 1, 'mode');
        const am = algNode?.type === 'call' ? /(\w+)$/.exec(algNode.childForFieldName('function')!.text)?.[1] : null;
        const algorithm = am ? PYCA_CIPHERS[am] ?? am : 'Unknown';
        const mm = modeNode?.type === 'call' ? /(\w+)$/.exec(modeNode.childForFieldName('function')!.text)?.[1]?.toLowerCase() ?? null : null;
        const iv = modeNode?.type === 'call' ? args(modeNode)[0] : null;
        const key = algNode?.type === 'call' ? args(algNode)[0] : null;
        const keyLen = str(key)?.length ?? null;
        const asset: Asset = { ...fromAlg(algorithm), mode: mm ?? undefined, crypto_functions: ['encrypt'], library: 'cryptography', static_iv: iv && literal(iv) ? true : undefined };
        if (algorithm === 'AES' && keyLen && [16, 24, 32].includes(keyLen)) asset.key_size = keyLen * 8;
        if (mm === 'gcm') asset.primitive = 'ae';
        asset.purpose = guessPurpose({ primitive: asset.primitive, algorithm, context: purposeCtx(n), file });
        add(n, asset);
        if (literal(key)) literalKeyAsset(col, svc, file, n, algorithm, 'cipher key');
        return;
      }
      if (/(^|\.)hashes\.Hash$|^Hash$/.test(q) && /cryptography/.test(imports.get('hashes') ?? imports.get('Hash') ?? '')) {
        const h = a[0]?.type === 'call' ? /(\w+)$/.exec(a[0].childForFieldName('function')!.text)?.[1] : null;
        if (h) hashAsset(n, h.replace(/^SHA3_/, 'SHA3-'), 'cryptography');
        return;
      }
      if (/(^|\.)(rsa|dsa)\.generate_private_key$/.test(q)) {
        const alg = /dsa\./.test(q) && !/rsa\./.test(q) ? 'DSA' : 'RSA';
        add(n, { algorithm: alg, primitive: alg === 'DSA' ? 'signature' : undefined, key_size: int(arg(n, alg === 'RSA' ? 1 : 0, 'key_size')), crypto_functions: ['keygen'], library: 'cryptography' });
        return;
      }
      if (/(^|\.)ec\.generate_private_key$/.test(q)) {
        const c = arg(n, 0, 'curve');
        const curveName = c ? /(SECP\w+|SECT\w+|BrainpoolP\w+)/i.exec(c.text)?.[1] ?? null : null;
        const curve = curveName ? curveName.toLowerCase().replace(/^brainpoolp/, 'brainpoolP') : null;
        add(n, { ...fromAlg(curve ? `EC-${curve}` : 'EC'), crypto_functions: ['keygen'], library: 'cryptography' });
        return;
      }
      if (/(^|\.)dh\.generate_parameters$/.test(q)) {
        add(n, { algorithm: 'DH', primitive: 'key-agree', key_size: int(arg(n, 1, 'key_size')), crypto_functions: ['keygen'], library: 'cryptography' });
        return;
      }
      if (/(^|\.)PBKDF2HMAC$/.test(q)) {
        const hn = kw(n, 'algorithm') ?? a[0];
        const h = hn?.type === 'call' ? /(\w+)$/.exec(hn.childForFieldName('function')!.text)?.[1] : null;
        const hash = h ? parseAlgorithm(h)?.algorithm : undefined;
        const iterations = int(kw(n, 'iterations') ?? a[3]);
        add(n, { algorithm: 'PBKDF2', primitive: 'kdf', hash, name: `PBKDF2${hash ? `-HMAC-${hash}` : ''}${iterations != null ? ` (${iterations} iterations)` : ''}`, iterations, crypto_functions: ['keyderive'], library: 'cryptography', quantum_safe: true, purpose: guessPurpose({ primitive: 'kdf', algorithm: 'PBKDF2', context: purposeCtx(n), file }) });
        return;
      }
      if (/(^|\.)Fernet$/.test(q) && literal(a[0])) {
        literalKeyAsset(col, svc, file, n, 'AES', 'Fernet key');
        return;
      }
      if (/(^|\.)padding\.PKCS1v15$/.test(q) && /\.encrypt$/.test(ancestor(n, ['call'])?.childForFieldName('function')?.text ?? '')) {
        add(n, { algorithm: 'RSA', primitive: 'pke', padding: 'pkcs1v15', crypto_functions: ['encrypt'], library: 'cryptography', purpose: 'Unknown' });
        return;
      }
      // ---- password hashing
      if (/^bcrypt\.gensalt$/.test(q)) {
        const cost = int(arg(n, 0, 'rounds')) ?? 12;
        add(n, { algorithm: 'bcrypt', primitive: 'kdf', name: `bcrypt (cost ${cost})`, cost, purpose: 'password_hash', library: 'bcrypt', quantum_safe: true });
        return;
      }
      m = /(?:^|\.)(?:passlib\.hash\.)?(\w+)\.(hash|encrypt|using)$/.exec(q);
      if (m && (imports.get(m[1]) ?? '').startsWith('passlib')) {
        const scheme = m[1];
        if (PASSLIB_WEAK[scheme]) {
          const alg = PASSLIB_WEAK[scheme];
          add(n, { ...fromAlg(alg === 'plaintext' ? null : alg, { primitive: 'hash' }), algorithm: alg, primitive: 'hash', name: scheme, purpose: 'password_hash', library: 'passlib', notes: `passlib ${scheme} is not a slow password hash` });
        } else if (/^bcrypt/.test(scheme) && m[2] === 'using') {
          const cost = int(kw(n, 'rounds'));
          if (cost != null) add(n, { algorithm: 'bcrypt', primitive: 'kdf', name: `bcrypt (cost ${cost})`, cost, purpose: 'password_hash', library: 'passlib', quantum_safe: true });
        } else if (/^pbkdf2_sha(1|256|512)$/.test(scheme) && m[2] === 'using') {
          const iterations = int(kw(n, 'rounds'));
          const hash = parseAlgorithm(`sha${scheme.slice(10)}`)?.algorithm;
          if (iterations != null) add(n, { algorithm: 'PBKDF2', primitive: 'kdf', hash, name: `PBKDF2-HMAC-${hash} (${iterations} iterations)`, iterations, purpose: 'password_hash', library: 'passlib', quantum_safe: true });
        }
        return;
      }
      if (/(^|\.)CryptContext$/.test(q)) {
        const schemes = (kw(n, 'schemes')?.namedChildren ?? []).map((c) => pyLit(c)).filter((x): x is string => !!x);
        const weak = schemes.find((s) => PASSLIB_WEAK[s]);
        if (weak && schemes[0] === weak) add(n, { algorithm: PASSLIB_WEAK[weak], primitive: 'hash', name: weak, purpose: 'password_hash', library: 'passlib', notes: `CryptContext hashes new passwords with ${weak}` });
        return;
      }
      if (/(^|\.)generate_password_hash$/.test(q)) {
        const method = str(arg(n, 1, 'method'));
        if (method) {
          const [scheme, hash, iters] = method.split(':');
          if (scheme === 'pbkdf2') {
            const iterations = iters ? Number(iters) : null;
            const h = parseAlgorithm(hash ?? 'sha256')?.algorithm;
            add(n, { algorithm: 'PBKDF2', primitive: 'kdf', hash: h, name: `PBKDF2-HMAC-${h}${iterations != null ? ` (${iterations} iterations)` : ''}`, iterations, purpose: 'password_hash', library: 'werkzeug', quantum_safe: true });
          } else if (scheme !== 'scrypt') add(n, { ...fromAlg(scheme === 'plain' ? null : scheme, { primitive: 'hash' }), algorithm: scheme === 'plain' ? 'plaintext' : fromAlg(scheme).algorithm, primitive: 'hash', name: `werkzeug ${scheme}`, purpose: 'password_hash', library: 'werkzeug' });
        }
        return;
      }
      // ---- JWT (PyJWT, python-jose)
      if (/^(jwt|jose\.jwt)\.encode$/.test(q) && /^(jwt|jose)/.test(imports.get(q.split('.')[0]) ?? q)) {
        const alg = str(arg(n, 2, 'algorithm')) ?? 'HS256';
        const key = arg(n, 1, 'key');
        const lit = literal(key);
        add(n, { ...fromAlg(alg), name: `JWT ${alg}`, primitive: alg.startsWith('HS') ? 'mac' : 'signature', purpose: 'token_signing', library: q.startsWith('jose') ? 'python-jose' : 'PyJWT', crypto_functions: ['sign'], jwt: { verifies: null, algorithms: [alg], accepts_none: alg === 'none', key_stored_in: lit ? 'literal' : /environ|getenv/.test(key?.text ?? '') ? 'env' : 'Unknown' }, quantum_safe: alg === 'none' ? 'Unknown' : undefined });
        if (lit) literalKeyAsset(col, svc, file, n, fromAlg(alg).algorithm, 'JWT signing key', 'token_signing');
        return;
      }
      if (/^(jwt|jose\.jwt)\.decode$/.test(q) && /^(jwt|jose)/.test(imports.get(q.split('.')[0]) ?? q)) {
        const opts = kw(n, 'options')?.text ?? '';
        const noVerify = /['"]verify_signature['"]\s*:\s*False/.test(opts) || kw(n, 'verify')?.text === 'False';
        const algsNode = kw(n, 'algorithms') ?? a[2];
        const algs = algsNode && (algsNode.type === 'list' || algsNode.type === 'tuple') ? algsNode.namedChildren.map((c) => pyLit(c)).filter((x): x is string => !!x) : algsNode && pyLit(algsNode) ? [pyLit(algsNode)!] : null;
        const key = arg(n, 1, 'key');
        const lit = !noVerify && literal(key);
        if (noVerify) add(n, { algorithm: 'JWS', primitive: 'signature', name: 'JWT decode', purpose: 'token_verification', library: q.startsWith('jose') ? 'python-jose' : 'PyJWT', jwt: { verifies: false, algorithms: algs, accepts_none: !!algs?.includes('none'), key_stored_in: 'Unknown' }, quantum_safe: 'Unknown', notes: 'claims are read with signature verification turned off' });
        else add(n, { algorithm: algs?.length === 1 ? fromAlg(algs[0]).algorithm : 'JWS', primitive: algs?.every((x) => x.startsWith('HS')) ? 'mac' : 'signature', name: `JWT verify${algs ? ` (${algs.join(', ')})` : ''}`, purpose: 'token_verification', library: q.startsWith('jose') ? 'python-jose' : 'PyJWT', crypto_functions: ['verify'], jwt: { verifies: true, algorithms: algs, accepts_none: !!algs?.includes('none'), key_stored_in: lit ? 'literal' : /environ|getenv/.test(key?.text ?? '') ? 'env' : 'Unknown' }, quantum_safe: 'Unknown' });
        if (lit) literalKeyAsset(col, svc, file, n, 'HMAC', 'JWT verification key', 'token_verification');
        return;
      }
      if (/^(jose\.)?jwt\.get_unverified_(claims|header)$|^jwt\.api_jwt\.decode_complete$/.test(q) && /get_unverified_claims/.test(q)) {
        add(n, { algorithm: 'JWS', primitive: 'signature', name: 'JWT decode', purpose: 'token_verification', library: 'python-jose', jwt: { verifies: false, algorithms: null, accepts_none: false, key_stored_in: 'Unknown' }, quantum_safe: 'Unknown', notes: 'get_unverified_claims reads claims without checking the signature' });
        return;
      }
      // ---- TLS
      if (q === 'ssl._create_unverified_context') return void tlsAsset(col, svc, file, n, { certificate_validation: false });
      if (q === 'ssl.SSLContext' || q === 'ssl.wrap_socket') {
        const p = arg(n, 0, q === 'ssl.SSLContext' ? 'protocol' : 'ssl_version')?.text ?? (q === 'ssl.wrap_socket' ? kw(n, 'ssl_version')?.text : '') ?? '';
        const v = /PROTOCOL_(SSLv2|SSLv3|SSLv23|TLSv1_2|TLSv1_1|TLSv1|TLS_CLIENT|TLS_SERVER|TLS)\b/.exec(p)?.[1];
        const ver = v ? (v === 'SSLv2' ? 'SSL 2.0' : v === 'SSLv3' ? 'SSL 3.0' : tlsVersion(v)) : null;
        if (ver && (ver.startsWith('SSL') || ver === '1.0' || ver === '1.1')) tlsAsset(col, svc, file, n, { version: ver });
        if (q === 'ssl.wrap_socket' && /CERT_NONE/.test(kw(n, 'cert_reqs')?.text ?? '')) tlsAsset(col, svc, file, n, { certificate_validation: false });
        return;
      }
      // verify=False on requests / httpx / aiohttp (ssl=False)
      const v = kw(n, 'verify') ?? (/aiohttp|ClientSession|TCPConnector/.test(q + text.slice(0, 2000)) ? kw(n, 'ssl') : null);
      if (v?.text === 'False' && /^(requests|httpx|aiohttp)|\.(get|post|put|delete|patch|head|request|Client|AsyncClient|Session|TCPConnector|ClientSession)$/.test(q)) {
        tlsAsset(col, svc, file, n, { certificate_validation: false });
        return;
      }
      // ---- predictable randomness
      if (WEAK_RANDOM.test(q) && (imports.get('random') === 'random' || !imports.has('random'))) {
        const ctxText = `${purposeCtx(n)} ${randomFlow(n)}`;
        if (secretish(ctxText)) add(n, { algorithm: 'python.random', primitive: 'drbg', name: 'random (Mersenne Twister)', purpose: 'secret_generation', library: 'random', quantum_safe: 'Unknown', notes: 'the random module is not a CSPRNG; use secrets' });
        return;
      }
    }
    if (n.type === 'assignment') {
      const l = n.childForFieldName('left')?.text ?? '';
      const r = n.childForFieldName('right');
      if (!r) return;
      // ctx.check_hostname = False / ctx.verify_mode = ssl.CERT_NONE / ctx.minimum_version = ssl.TLSVersion.TLSv1 / session.verify = False
      if (/\.check_hostname$/.test(l) && r.text === 'False') tlsAsset(col, svc, file, n, { hostname_verification: false });
      if (/\.verify_mode$/.test(l) && /CERT_NONE/.test(r.text)) tlsAsset(col, svc, file, n, { certificate_validation: false });
      if (/\.verify$/.test(l) && r.text === 'False') tlsAsset(col, svc, file, n, { certificate_validation: false });
      if (/\.minimum_version$/.test(l)) {
        const vv = /TLSVersion\.(SSLv3|TLSv1_1|TLSv1)\b/.exec(r.text)?.[1];
        const ver = vv ? (vv === 'SSLv3' ? 'SSL 3.0' : tlsVersion(vv)) : null;
        if (ver) tlsAsset(col, svc, file, n, { version: ver });
      }
      // SECRET_KEY = 'literal' (Django settings, Flask config)
      if (/(^|\.|\[['"])SECRET_KEY(['"]\])?$|^(JWT_SECRET(_KEY)?|SIGNING_KEY)$/.test(l) && pyLit(r) != null && (pyLit(r) ?? '').length >= 8 && !/change|example|placeholder|xxx/i.test(pyLit(r)!))
        literalKeyAsset(col, svc, file, n, /JWT/.test(l) ? 'HMAC' : null, /JWT|SIGNING/.test(l) ? 'JWT signing key' : 'SECRET_KEY (session and token signing key)', 'token_signing');
      if (l === 'PASSWORD_HASHERS' && (r.type === 'list' || r.type === 'tuple')) {
        const first = pyLit(r.namedChildren[0])?.split('.').pop();
        const weak = first ? DJANGO_WEAK_HASHERS[first] : null;
        if (weak) col.add(svc, file, r.namedChildren[0], { ...fromAlg(weak[0], { primitive: 'hash' }), primitive: 'hash', name: first!, purpose: 'password_hash', library: 'django', notes: `new passwords are hashed with ${weak[1]}` });
      }
    }
    if (n.type === 'dictionary') {
      // SIMPLE_JWT = {'ALGORITHM': 'none', 'SIGNING_KEY': 'literal'}
      const get = (k: string) => n.namedChildren.find((p) => p.type === 'pair' && pyLit(p.childForFieldName('key')) === k)?.childForFieldName('value') ?? null;
      const sk = get('SIGNING_KEY') ?? get('JWT_SECRET_KEY');
      if (sk && pyLit(sk) != null && (pyLit(sk) ?? '').length >= 8) literalKeyAsset(col, svc, file, sk, 'HMAC', 'JWT signing key', 'token_signing');
    }
  });

  /** One hop of data flow from a random call: names the value lands in and names computed from them. */
  function randomFlow(n: Node): string {
    const fn = enclosingFn(n);
    const names = new Set<string>();
    const asg = ancestor(n, ['assignment']);
    if (asg) names.add(asg.childForFieldName('left')?.text ?? '');
    if (!fn) return [...names].join(' ');
    for (let i = 0; i < 2; i++)
      walk(fn, (c) => {
        if (c.type !== 'assignment' || c.startIndex <= n.startIndex) return;
        const r = c.childForFieldName('right')?.text ?? '';
        if ([...names].some((x) => x && new RegExp(`\\b${x.replace(/\W/g, '')}\\b`).test(r))) names.add(c.childForFieldName('left')?.text ?? '');
      });
    const ret = ancestor(n, ['return_statement']);
    return `${[...names].join(' ')}${ret ? ` ${fn.childForFieldName('name')?.text ?? ''}` : ''}`;
  }
}
