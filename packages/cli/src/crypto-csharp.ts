/**
 * C# / .NET crypto detectors: System.Security.Cryptography hashes (MD5.Create, SHA1.HashData, the *CryptoServiceProvider
 * and *Managed classes), symmetric ciphers (DES, TripleDES, RC2, Aes, Rijndael: Mode, Padding, KeySize, literal Key / IV),
 * RSA (key sizes, PKCS#1 v1.5 encryption and SHA-1 signatures), DSA, ECDsa / ECDiffieHellman curves, HMACs, PBKDF2
 * (Rfc2898DeriveBytes with its SHA-1 / 1000-iteration defaults, Rfc2898DeriveBytes.Pbkdf2, KeyDerivation.Pbkdf2), ASP.NET
 * Core Identity PasswordHasherOptions, BCrypt.Net, certificate validation callbacks and SslProtocols / SecurityProtocolType,
 * System.Random feeding secrets, and Microsoft.IdentityModel JWT signing and validation (literal SymmetricSecurityKey,
 * SigningCredentials, TokenValidationParameters, ReadJwtToken without validation).
 */
import { guessPurpose, secretish } from '@strataview/schema';
import type { Node } from './common.ts';
import { Collector, walk, ancestor, fromAlg, literalKeyAsset, tlsAsset, type Asset } from './crypto-core.ts';
import { csLit } from './csharp.ts';

const HASHES: Record<string, string> = { MD5: 'MD5', SHA1: 'SHA-1', SHA256: 'SHA-256', SHA384: 'SHA-384', SHA512: 'SHA-512', SHA3_256: 'SHA3-256', SHA3_384: 'SHA3-384', SHA3_512: 'SHA3-512', RIPEMD160: 'RIPEMD160', MD4: 'MD4' };
const CIPHERS: Record<string, string> = { DES: 'DES', TripleDES: '3DES', RC2: 'RC2', Aes: 'AES', Rijndael: 'AES', AesGcm: 'AES', AesCcm: 'AES', ChaCha20Poly1305: 'ChaCha20-Poly1305' };
const CURVES: Record<string, string> = { nistP256: 'secp256r1', nistP384: 'secp384r1', nistP521: 'secp521r1', brainpoolP256r1: 'brainpoolP256r1', brainpoolP384r1: 'brainpoolP384r1', brainpoolP512r1: 'brainpoolP512r1', ECDSA_P256: 'secp256r1', ECDSA_P384: 'secp384r1', ECDSA_P521: 'secp521r1' };
const JWT_ALGS: Record<string, string> = { HmacSha256: 'HS256', HmacSha384: 'HS384', HmacSha512: 'HS512', RsaSha256: 'RS256', RsaSha384: 'RS384', RsaSha512: 'RS512', EcdsaSha256: 'ES256', EcdsaSha384: 'ES384', EcdsaSha512: 'ES512', RsaSsaPssSha256: 'PS256', RsaSsaPssSha384: 'PS384', RsaSsaPssSha512: 'PS512', None: 'none', HmacSha256Signature: 'HS256', HmacSha512Signature: 'HS512', RsaSha256Signature: 'RS256' };
const WEAK_RANDOM = /^(Next|NextBytes|NextDouble|NextInt64|NextSingle|GetItems|Shuffle)$/;

const typeName = (t: string) => t.replace(/<.*$/s, '').replace(/^.*\./, '').replace(/\?$/, '');

export function csharpFile(col: Collector, svc: string, file: string, root: Node, text: string) {
  const args = (n: Node) => (n.childForFieldName('arguments')?.namedChildren ?? []).filter((a) => a.type === 'argument').map((a) => a.namedChildren.at(-1)!);
  const named = (n: Node, k: string) => (n.childForFieldName('arguments')?.namedChildren ?? []).find((a) => a.type === 'argument' && a.namedChildren[0]?.type === 'name_colon' && a.namedChildren[0].namedChildren[0]?.text === k)?.namedChildren.at(-1) ?? null;
  // object initializers: new X { Prop = v } -> Prop -> v
  const init = (n: Node) => {
    const m = new Map<string, Node>();
    const ie = n.childForFieldName('initializer') ?? n.namedChildren.find((c) => c.type === 'initializer_expression');
    for (const e of ie?.namedChildren ?? []) if (e.type === 'assignment_expression') m.set(e.childForFieldName('left')!.text, e.childForFieldName('right')!);
    return m;
  };
  // locals / fields by name
  const assigns = new Map<string, Node[]>();
  walk(root, (n) => {
    if (n.type === 'variable_declarator') {
      const v = n.namedChildren.find((x) => x.type === 'equals_value_clause')?.namedChildren[0];
      if (v) (assigns.get(n.namedChildren[0].text) ?? assigns.set(n.namedChildren[0].text, []).get(n.namedChildren[0].text)!).push(v);
    }
    if (n.type === 'assignment_expression') {
      const l = n.childForFieldName('left')!.text.replace(/^this\./, '');
      (assigns.get(l) ?? assigns.set(l, []).get(l)!).push(n.childForFieldName('right')!);
    }
  });
  const valueOf = (id: Node): Node | null => {
    const c = assigns.get(id.text.replace(/^this\./, '')) ?? [];
    let best: Node | null = null;
    for (const v of c) if (v.startIndex < id.startIndex) best = v;
    return best ?? c[0] ?? null;
  };
  const str = (n: Node | null | undefined, depth = 0): string | null => {
    if (!n || depth > 4) return null;
    const l = csLit(n);
    if (l != null) return l;
    if (n.type === 'identifier') return str(valueOf(n), depth + 1);
    if (n.type === 'invocation_expression' && /Encoding\.\w+\.GetBytes$/.test(n.childForFieldName('function')!.text)) return str(args(n)[0], depth + 1);
    return null;
  };
  const int = (n: Node | null | undefined, depth = 0): number | null => {
    if (!n || depth > 4) return null;
    if (n.type === 'integer_literal') return Number(n.text.replace(/[_uUlL]/g, ''));
    if (n.type === 'identifier') return int(valueOf(n), depth + 1);
    if (n.type === 'binary_expression') {
      const l = int(n.namedChildren[0], depth + 1);
      const r = int(n.namedChildren.at(-1), depth + 1);
      if (l != null && r != null) return /\*/.test(n.text) ? l * r : /\+/.test(n.text) ? l + r : null;
    }
    return null;
  };
  /** Literal key / IV bytes: "..", Encoding.UTF8.GetBytes(".."), new byte[] { .. }, new byte[16] never filled, Convert.FromBase64String(".."). */
  const literal = (n: Node | null | undefined, depth = 0): boolean => {
    if (!n || depth > 4) return false;
    if (csLit(n) != null) return true;
    if (n.type === 'identifier' || (n.type === 'member_access_expression' && n.childForFieldName('expression')?.type === 'this_expression')) {
      const v = valueOf(n);
      if (!v || v === n) return false;
      if (v.type === 'array_creation_expression' && !v.namedChildren.some((c) => c.type === 'initializer_expression')) {
        const fn = enclosingFn(n);
        return !(fn && new RegExp(`(GetBytes|Fill|NextBytes|RandomNumberGenerator\\.\\w+)\\([^)]*\\b${n.text.replace(/^this\./, '')}\\b`).test(fn.text));
      }
      return literal(v, depth + 1);
    }
    if (n.type === 'array_creation_expression' || n.type === 'implicit_array_creation_expression') return n.namedChildren.some((c) => c.type === 'initializer_expression') && /byte/.test(n.text.slice(0, 20));
    if (n.type === 'invocation_expression') {
      const ft = n.childForFieldName('function')!.text;
      if (/Encoding\.\w+\.GetBytes$|Convert\.From(Base64|Hex)String$/.test(ft)) return literal(args(n)[0], depth + 1);
    }
    return false;
  };
  const enclosingFn = (n: Node) => ancestor(n, ['method_declaration', 'constructor_declaration', 'local_function_statement', 'lambda_expression', 'property_declaration']);
  const purposeCtx = (n: Node) => {
    const fn = enclosingFn(n);
    const d = ancestor(n, ['variable_declarator', 'assignment_expression', 'return_statement']);
    const target = d?.type === 'variable_declarator' ? d.namedChildren[0]?.text : d?.type === 'assignment_expression' ? d.childForFieldName('left')?.text : '';
    return `${fn?.childForFieldName('name')?.text ?? ''} ${target ?? ''} ${args(n).filter((a) => a.type === 'identifier').map((a) => a.text).join(' ')}`;
  };
  const add = (n: Node, a: Asset, opts?: { snippet?: boolean }) => col.add(svc, file, n, a, opts);
  const hashAsset = (n: Node, alg: string) => {
    const a = fromAlg(alg, { primitive: 'hash' });
    return add(n, { ...a, crypto_functions: ['digest'], library: 'System.Security.Cryptography', purpose: guessPurpose({ primitive: 'hash', algorithm: a.algorithm, context: purposeCtx(n), file }) });
  };
  const hashName = (n: Node | null | undefined): string | null => {
    const m = /HashAlgorithmName\.(MD5|SHA1|SHA256|SHA384|SHA512|SHA3_256|SHA3_384|SHA3_512)/.exec(n?.text ?? '') ?? /KeyDerivationPrf\.HMAC(SHA1|SHA256|SHA512)/.exec(n?.text ?? '');
    return m ? HASHES[m[1]] : null;
  };
  const pbkdf2 = (n: Node, iterations: number | null, hash: string | null, lib: string) =>
    add(n, { algorithm: 'PBKDF2', primitive: 'kdf', hash: hash ?? undefined, name: `PBKDF2${hash ? `-HMAC-${hash}` : ''}${iterations != null ? ` (${iterations} iterations)` : ''}`, iterations, crypto_functions: ['keyderive'], library: lib, quantum_safe: true, purpose: guessPurpose({ primitive: 'kdf', algorithm: 'PBKDF2', context: purposeCtx(n), file }) });
  /** Properties set on a cipher object after creation: aes.Mode = CipherMode.ECB; aes.Key = ...; aes.IV = ...; aes.KeySize = 128. */
  const cipherProps = (n: Node) => {
    const props = init(n);
    const d = ancestor(n, ['variable_declarator', 'assignment_expression']);
    const name = d?.type === 'variable_declarator' ? d.namedChildren[0]?.text : d?.childForFieldName('left')?.text;
    const scope = ancestor(n, ['method_declaration', 'constructor_declaration', 'local_function_statement']) ?? root;
    if (name)
      walk(scope, (c) => {
        if (c.type !== 'assignment_expression') return;
        const m = new RegExp(`^${name.replace(/[.$]/g, '\\$&')}\\.(\\w+)$`).exec(c.childForFieldName('left')!.text);
        if (m) props.set(m[1], c.childForFieldName('right')!);
      });
    // CreateEncryptor(key, iv)
    if (name)
      walk(scope, (c) => {
        if (c.type === 'invocation_expression' && new RegExp(`^${name}\\.Create(En|De)cryptor$`).test(c.childForFieldName('function')!.text)) {
          const a = args(c);
          if (a[0] && !props.has('Key')) props.set('Key', a[0]);
          if (a[1] && !props.has('IV')) props.set('IV', a[1]);
        }
        // EncryptEcb / EncryptCbc (.NET 6+ one-shot APIs)
        const one = c.type === 'invocation_expression' ? new RegExp(`^${name}\\.(En|De)crypt(Ecb|Cbc|Cfb)$`).exec(c.childForFieldName('function')!.text) : null;
        if (one && !props.has('Mode')) props.set('Mode', { text: `CipherMode.${one[2].toUpperCase()}` } as any);
        if (one && one[2] !== 'Ecb' && args(c)[1] && !props.has('IV')) props.set('IV', args(c)[1]);
      });
    return props;
  };
  const cipherAsset = (n: Node, algorithm: string, lib: string) => {
    const p = cipherProps(n);
    const modeText = p.get('Mode')?.text ?? '';
    const mode = /CipherMode\.(\w+)/.exec(modeText)?.[1]?.toLowerCase() ?? (['AES', 'DES', '3DES', 'RC2'].includes(algorithm) ? 'cbc' : undefined); // .NET default: CBC
    const padding = /PaddingMode\.(\w+)/.exec(p.get('Padding')?.text ?? '')?.[1]?.toLowerCase();
    const keySize = int(p.get('KeySize')) ?? (str(p.get('Key'))?.length ? str(p.get('Key'))!.length * 8 : null);
    const asset: Asset = { ...fromAlg(algorithm), mode, padding: padding === 'none' ? 'none' : undefined, key_size: algorithm === 'AES' && keySize && [128, 192, 256].includes(keySize) ? keySize : undefined, crypto_functions: ['encrypt'], library: lib, static_iv: p.has('IV') && literal(p.get('IV')) ? true : undefined };
    asset.purpose = guessPurpose({ primitive: asset.primitive, algorithm, context: purposeCtx(n), file });
    add(n, asset);
    if (p.has('Key') && literal(p.get('Key'))) literalKeyAsset(col, svc, file, n, algorithm, 'cipher key');
  };
  const keyStore = (k: Node | null | undefined) => (literal(k) ? 'literal' : /GetEnvironmentVariable/.test(k?.text ?? '') ? 'env' : /config|Configuration|Options|settings|_cfg|\.Value\./i.test(k?.text ?? '') ? 'config' : 'Unknown');
  /** Where a SymmetricSecurityKey's bytes come from (follows a variable holding one). */
  const securityKeyStore = (k: Node | null | undefined, depth = 0): string => {
    if (!k || depth > 3) return 'Unknown';
    if (k.type === 'identifier') return securityKeyStore(valueOf(k), depth + 1);
    if (k.type === 'object_creation_expression' && /SymmetricSecurityKey/.test(k.childForFieldName('type')?.text ?? '')) return keyStore(args(k)[0]);
    return keyStore(k);
  };

  walk(root, (n) => {
    if (n.type === 'invocation_expression') {
      const f = n.childForFieldName('function')!;
      const ft = f.text;
      const a = args(n);
      const m0 = f.type === 'member_access_expression' ? f.childForFieldName('name')!.text.replace(/<.*$/s, '') : ft;
      const recv = f.type === 'member_access_expression' ? f.childForFieldName('expression')!.text : '';
      // ---- hashes: MD5.Create(), SHA1.HashData(b), SHA256.Create()
      if (HASHES[recv.replace(/^.*\./, '')] && /^(Create|HashData|HashDataAsync|TryHashData)$/.test(m0)) {
        hashAsset(n, HASHES[recv.replace(/^.*\./, '')]);
        return;
      }
      if (/^(HMAC)?(MD5|SHA1|SHA256|SHA384|SHA512)$/.test(recv.replace(/^.*\./, '')) && /^HMAC/.test(recv.replace(/^.*\./, '')) && /^(HashData|HashDataAsync|TryHashData)$/.test(m0)) {
        const h = HASHES[recv.replace(/^.*\.HMAC|^HMAC/, '')];
        add(n, { ...fromAlg(`HMAC-${h}`, { primitive: 'mac' }), crypto_functions: ['tag'], library: 'System.Security.Cryptography', purpose: guessPurpose({ primitive: 'mac', algorithm: `HMAC-${h}`, context: purposeCtx(n), file }) });
        if (literal(a[0])) literalKeyAsset(col, svc, file, n, `HMAC-${h}`, 'HMAC key');
        return;
      }
      // ---- symmetric: Aes.Create(), DES.Create(), TripleDES.Create()
      if (CIPHERS[recv.replace(/^.*\./, '')] && m0 === 'Create') {
        cipherAsset(n, CIPHERS[recv.replace(/^.*\./, '')], 'System.Security.Cryptography');
        return;
      }
      // ---- RSA / DSA / EC
      if (/^(RSA|DSA)$/.test(recv.replace(/^.*\./, '')) && m0 === 'Create') {
        const alg = recv.replace(/^.*\./, '');
        add(n, { algorithm: alg, primitive: alg === 'DSA' ? 'signature' : undefined, key_size: int(a[0]) ?? (alg === 'RSA' ? 2048 : 1024), crypto_functions: ['keygen'], library: 'System.Security.Cryptography' });
        return;
      }
      if (/^(ECDsa|ECDiffieHellman)$/.test(recv.replace(/^.*\./, '')) && m0 === 'Create') {
        const c = /ECCurve\.NamedCurves\.(\w+)/.exec(a[0]?.text ?? '')?.[1];
        const curve = c ? CURVES[c] ?? c : int(a[0]) === 256 ? 'secp256r1' : int(a[0]) === 384 ? 'secp384r1' : int(a[0]) === 521 ? 'secp521r1' : null;
        const ecdh = /DiffieHellman/.test(recv);
        add(n, { ...fromAlg(curve ? `${ecdh ? 'ECDH' : 'ECDSA'}-${curve}` : ecdh ? 'ECDH' : 'ECDSA', ecdh ? { primitive: 'key-agree' } : {}), crypto_functions: ['keygen'], library: 'System.Security.Cryptography' });
        return;
      }
      if (/^(Encrypt|Decrypt|TryEncrypt|TryDecrypt)$/.test(m0) && a.length >= 2 && /RSAEncryptionPadding\.Pkcs1|^false$/.test(a[1].text) && /rsa|RSA/.test(recv + text.slice(0, 4000))) {
        add(n, { algorithm: 'RSA', primitive: 'pke', padding: 'pkcs1v15', crypto_functions: [/Enc/.test(m0) ? 'encrypt' : 'decrypt'], library: 'System.Security.Cryptography' });
        return;
      }
      if (/^(SignData|SignHash|VerifyData|VerifyHash)$/.test(m0) && /rsa|ecdsa|dsa|key|signer/i.test(recv)) {
        const h = hashName(a.find((x) => /HashAlgorithmName/.test(x.text))) ?? (a.find((x) => /CryptoConfig\.MapNameToOID\("SHA1"\)|"SHA1"/.test(x.text)) ? 'SHA-1' : null);
        const pss = a.some((x) => /RSASignaturePadding\.Pss/.test(x.text));
        if (h === 'SHA-1' || h === 'MD5' || a.some((x) => /RSASignaturePadding\.Pkcs1/.test(x.text)))
          add(n, { algorithm: /ecdsa/i.test(recv) ? 'ECDSA' : 'RSA', primitive: 'signature', hash: h ?? undefined, padding: /ecdsa/i.test(recv) ? undefined : pss ? 'pss' : 'pkcs1v15', name: `${h ? `${h.replace('-', '')}with` : ''}${/ecdsa/i.test(recv) ? 'ECDSA' : 'RSA'}`, crypto_functions: [/^Sign/.test(m0) ? 'sign' : 'verify'], library: 'System.Security.Cryptography' });
        return;
      }
      // ---- PBKDF2: Rfc2898DeriveBytes.Pbkdf2(pw, salt, iters, HashAlgorithmName.SHA256, len); KeyDerivation.Pbkdf2(pw, salt, prf, iters, len)
      if (/(^|\.)Rfc2898DeriveBytes\.Pbkdf2$/.test(ft)) {
        pbkdf2(n, int(named(n, 'iterations') ?? a[2]), hashName(named(n, 'hashAlgorithm') ?? a[3]), 'System.Security.Cryptography');
        return;
      }
      if (/(^|\.)KeyDerivation\.Pbkdf2$/.test(ft)) {
        pbkdf2(n, int(named(n, 'iterationCount') ?? a[3]), hashName(named(n, 'prf') ?? a[2]), 'Microsoft.AspNetCore.Cryptography.KeyDerivation');
        return;
      }
      // ---- BCrypt.Net
      if (/(^|\.)BCrypt\.(HashPassword|EnhancedHashPassword|GenerateSalt)$/.test(ft)) {
        const wf = named(n, 'workFactor') ?? (/GenerateSalt/.test(ft) ? a[0] : a.find((x, i) => i > 0 && x.type === 'integer_literal'));
        const cost = int(wf) ?? (/GenerateSalt/.test(ft) && !a.length ? 11 : /HashPassword/.test(ft) && a.length === 1 ? 11 : null);
        add(n, { algorithm: 'bcrypt', primitive: 'kdf', name: `bcrypt${cost != null ? ` (cost ${cost})` : ''}`, cost, purpose: 'password_hash', library: 'BCrypt.Net', quantum_safe: true });
        return;
      }
      // ---- predictable randomness: new Random().Next() / Random.Shared feeding secrets
      if (WEAK_RANDOM.test(m0) && (/^Random\.Shared$|^(System\.)?Random$/.test(recv) || /^new (System\.)?Random\(/.test(recv) || (f.type === 'member_access_expression' && /^(System\.)?Random$/.test(typeName(declType(f.childForFieldName('expression')!) ?? ''))))) {
        if (secretish(`${purposeCtx(n)} ${randomFlow(n)}`)) add(n, { algorithm: 'System.Random', primitive: 'drbg', name: 'System.Random', purpose: 'secret_generation', library: 'System', quantum_safe: 'Unknown', notes: 'System.Random is not a CSPRNG; use RandomNumberGenerator' });
        return;
      }
      // ---- JWT: ReadJwtToken / ReadToken without validation
      if (/^(ReadJwtToken|ReadToken)$/.test(m0) && /Jwt|handler|Handler/.test(recv + text.slice(0, 3000)) && !/\.ValidateToken(Async)?\(/.test(enclosingFn(n)?.text ?? '')) {
        add(n, { algorithm: 'JWS', primitive: 'signature', name: 'JWT decode', purpose: 'token_verification', library: 'System.IdentityModel.Tokens.Jwt', jwt: { verifies: false, algorithms: null, accepts_none: false, key_stored_in: 'Unknown' }, quantum_safe: 'Unknown', notes: `${m0} parses the token without checking its signature` });
        return;
      }
    }
    if (n.type === 'object_creation_expression') {
      const t = typeName(n.childForFieldName('type')?.text ?? '');
      const a = args(n);
      // legacy hash / cipher classes
      let m = /^(MD5|SHA1|SHA256|SHA384|SHA512)(CryptoServiceProvider|Managed|Cng)$/.exec(t);
      if (m) return void hashAsset(n, HASHES[m[1]]);
      if (/^RIPEMD160Managed$/.test(t)) return void hashAsset(n, 'RIPEMD160');
      m = /^(DES|TripleDES|RC2|Aes|Rijndael)(CryptoServiceProvider|Managed|Cng)$/.exec(t);
      if (m) return void cipherAsset(n, CIPHERS[m[1]], 'System.Security.Cryptography');
      if (/^(AesGcm|AesCcm|ChaCha20Poly1305)$/.test(t)) {
        add(n, { ...fromAlg(CIPHERS[t]), primitive: 'ae', mode: t === 'AesGcm' ? 'gcm' : t === 'AesCcm' ? 'ccm' : undefined, crypto_functions: ['encrypt'], library: 'System.Security.Cryptography' });
        if (literal(a[0])) literalKeyAsset(col, svc, file, n, CIPHERS[t], 'cipher key');
        return;
      }
      m = /^HMAC(MD5|SHA1|SHA256|SHA384|SHA512)$/.exec(t);
      if (m) {
        const alg = `HMAC-${HASHES[m[1]]}`;
        add(n, { ...fromAlg(alg, { primitive: 'mac' }), crypto_functions: ['tag'], library: 'System.Security.Cryptography', purpose: guessPurpose({ primitive: 'mac', algorithm: alg, context: purposeCtx(n), file }) });
        if (literal(a[0]) || literal(init(n).get('Key'))) literalKeyAsset(col, svc, file, n, alg, 'HMAC key');
        return;
      }
      if (/^RSACryptoServiceProvider$/.test(t) || /^RSACng$/.test(t)) {
        add(n, { algorithm: 'RSA', key_size: int(a[0]) ?? (t === 'RSACryptoServiceProvider' ? 1024 : 2048), crypto_functions: ['keygen'], library: 'System.Security.Cryptography' });
        return;
      }
      if (/^DSACryptoServiceProvider$/.test(t)) {
        add(n, { algorithm: 'DSA', primitive: 'signature', key_size: int(a[0]) ?? 1024, crypto_functions: ['keygen'], library: 'System.Security.Cryptography' });
        return;
      }
      if (t === 'Rfc2898DeriveBytes') {
        // (password, salt[, iterations[, hashAlgorithm]]): defaults 1000 iterations, SHA-1
        const its = int(named(n, 'iterations') ?? a[2]) ?? (a.length <= 2 ? 1000 : null);
        pbkdf2(n, its, hashName(named(n, 'hashAlgorithm') ?? a[3]) ?? (a.length < 4 ? 'SHA-1' : null), 'System.Security.Cryptography');
        return;
      }
      if (t === 'PasswordDeriveBytes') {
        add(n, { algorithm: 'PBKDF1', primitive: 'kdf', hash: 'SHA-1', name: 'PasswordDeriveBytes (PBKDF1)', iterations: int(a[3]) ?? 100, crypto_functions: ['keyderive'], library: 'System.Security.Cryptography', quantum_safe: true });
        return;
      }
      // JWT keys and signing
      if (t === 'SymmetricSecurityKey' && literal(a[0])) {
        literalKeyAsset(col, svc, file, n, 'HMAC', 'JWT key (SymmetricSecurityKey)', /Validat/.test(ancestor(n, ['object_creation_expression', 'assignment_expression'])?.text.slice(0, 200) ?? '') ? 'token_verification' : 'token_signing');
        return;
      }
      if (t === 'SigningCredentials') {
        const am = /SecurityAlgorithms\.(\w+)/.exec(a[1]?.text ?? '');
        const alg = am ? JWT_ALGS[am[1]] ?? null : str(a[1]);
        if (!alg) return;
        const store = securityKeyStore(a[0]);
        add(n, { ...fromAlg(alg === 'none' ? null : alg), algorithm: alg === 'none' ? 'none' : fromAlg(alg).algorithm, name: `JWT ${alg}`, primitive: alg.startsWith('HS') ? 'mac' : 'signature', purpose: 'token_signing', library: 'Microsoft.IdentityModel.Tokens', crypto_functions: ['sign'], jwt: { verifies: null, algorithms: [alg], accepts_none: alg === 'none', key_stored_in: store }, quantum_safe: alg === 'none' ? 'Unknown' : undefined });
        return;
      }
      if (t === 'TokenValidationParameters') {
        const p = init(n);
        const off = (k: string) => p.get(k)?.text === 'false';
        const noSig = off('RequireSignedTokens') || (p.has('SignatureValidator') && /=>\s*new\s+JwtSecurityToken|=>\s*new\s+JsonWebToken|ReadJwtToken|ReadToken/.test(p.get('SignatureValidator')!.text)) || off('ValidateIssuerSigningKey') && !p.has('IssuerSigningKey') && !p.has('IssuerSigningKeys');
        const algsNode = p.get('ValidAlgorithms');
        const algs = algsNode ? [...algsNode.text.matchAll(/SecurityAlgorithms\.(\w+)|"(\w+)"/g)].map((m) => (m[1] ? JWT_ALGS[m[1]] ?? m[1] : m[2])) : null;
        const store = securityKeyStore(p.get('IssuerSigningKey'));
        add(n, { algorithm: algs?.length === 1 ? fromAlg(algs[0]).algorithm : 'JWS', primitive: algs?.every((x) => x.startsWith('HS')) ? 'mac' : 'signature', name: `JWT verify${algs ? ` (${algs.join(', ')})` : ''}`, purpose: 'token_verification', library: 'Microsoft.IdentityModel.Tokens', crypto_functions: ['verify'], jwt: { verifies: !noSig, algorithms: algs, accepts_none: !!algs?.includes('none') || off('RequireSignedTokens'), key_stored_in: store }, quantum_safe: 'Unknown', notes: noSig ? 'token signatures are not validated' : undefined });
        return;
      }
      // HttpClientHandler { ServerCertificateCustomValidationCallback = (..) => true }
      const p = init(n);
      const cb = p.get('ServerCertificateCustomValidationCallback') ?? p.get('RemoteCertificateValidationCallback');
      if (cb && acceptsAll(cb)) tlsAsset(col, svc, file, n, { certificate_validation: false });
      const sp = p.get('SslProtocols') ?? p.get('EnabledSslProtocols');
      if (sp) weakProtocols(n, sp.text);
    }
    if (n.type === 'assignment_expression') {
      const l = n.childForFieldName('left')!.text;
      const r = n.childForFieldName('right')!;
      if (/(ServerCertificateCustomValidationCallback|ServerCertificateValidationCallback|RemoteCertificateValidationCallback)$/.test(l) && acceptsAll(r)) tlsAsset(col, svc, file, n, { certificate_validation: false });
      if (/(SecurityProtocol|SslProtocols|EnabledSslProtocols)$/.test(l)) weakProtocols(n, r.text);
      // PasswordHasherOptions: o.IterationCount = 1000; o.CompatibilityMode = PasswordHasherCompatibilityMode.IdentityV2
      if (/\.IterationCount$/.test(l) && /PasswordHasher|AddIdentity|Configure<PasswordHasherOptions>/.test(text)) {
        const it = int(r);
        if (it != null) add(n, { algorithm: 'PBKDF2', primitive: 'kdf', hash: 'SHA-512', name: `ASP.NET Core Identity PBKDF2 (${it} iterations)`, iterations: it, purpose: 'password_hash', library: 'Microsoft.AspNetCore.Identity', quantum_safe: true });
      }
      if (/\.CompatibilityMode$/.test(l) && /IdentityV2/.test(r.text)) add(n, { algorithm: 'PBKDF2', primitive: 'kdf', hash: 'SHA-1', name: 'ASP.NET Identity V2 PBKDF2 (1000 iterations)', iterations: 1000, purpose: 'password_hash', library: 'Microsoft.AspNetCore.Identity', quantum_safe: true, notes: 'IdentityV2 compatibility hashes new passwords with PBKDF2-HMAC-SHA1, 1000 iterations' });
      if (/(RequireSignedTokens)$/.test(l) && r.text === 'false' && !ancestor(n, ['initializer_expression'])) add(n, { algorithm: 'JWS', primitive: 'signature', name: 'JWT verify', purpose: 'token_verification', library: 'Microsoft.IdentityModel.Tokens', jwt: { verifies: false, algorithms: null, accepts_none: true, key_stored_in: 'Unknown' }, quantum_safe: 'Unknown', notes: 'unsigned tokens are accepted' });
    }
    if (n.type === 'member_access_expression' && /^HttpClientHandler\.DangerousAcceptAnyServerCertificateValidator$/.test(n.text)) tlsAsset(col, svc, file, n, { certificate_validation: false });
    // const string JwtKey = "..."; private static readonly string Secret = "..."
    if (n.type === 'variable_declarator' && ancestor(n, ['field_declaration'])) {
      const name = n.namedChildren[0]?.text ?? '';
      const s = csLit(n.namedChildren.find((x) => x.type === 'equals_value_clause')?.namedChildren[0]);
      if (/^_?(jwt|signing|hmac|secret|token|app)_?(key|secret)$|^_?(jwtSecret|jwtKey|signingKey|hmacKey|secretKey|tokenSecret|appSecret|encryptionKey)$/i.test(name) && s && s.length >= 8 && !/change|example|placeholder|xxx/i.test(s))
        literalKeyAsset(col, svc, file, n, /jwt|token|signing/i.test(name) ? 'HMAC' : null, `${name} (key)`, /jwt|token|signing/i.test(name) ? 'token_signing' : 'Unknown');
    }
  });

  function acceptsAll(cb: Node): boolean {
    const t = cb.text.replace(/\s+/g, ' ');
    return /=>\s*true\b/.test(t) || /DangerousAcceptAnyServerCertificateValidator/.test(t) || /\{\s*return true;\s*\}$/.test(t);
  }
  function weakProtocols(n: Node, t: string) {
    for (const m of t.matchAll(/(?:SslProtocols|SecurityProtocolType)\.(Ssl2|Ssl3|Tls11|Tls\b|Tls10)/g)) tlsAsset(col, svc, file, n, { version: m[1] === 'Ssl2' ? 'SSL 2.0' : m[1] === 'Ssl3' ? 'SSL 3.0' : m[1] === 'Tls11' ? '1.1' : '1.0' });
  }
  function declType(id: Node): string | null {
    const v = valueOf(id);
    if (v?.type === 'object_creation_expression') return v.childForFieldName('type')?.text ?? null;
    let t: string | null = null;
    walk(root, (c) => {
      if (!t && c.type === 'variable_declaration' && c.namedChildren.some((d) => d.type === 'variable_declarator' && d.namedChildren[0]?.text === id.text)) t = c.childForFieldName('type')?.text ?? null;
    });
    return t;
  }
  /** One hop of data flow from a random call: names the value lands in and names computed from them. */
  function randomFlow(n: Node): string {
    const fn = enclosingFn(n);
    const names = new Set<string>();
    const d = ancestor(n, ['variable_declarator', 'assignment_expression']);
    if (d) names.add(d.type === 'variable_declarator' ? d.namedChildren[0]?.text ?? '' : d.childForFieldName('left')?.text ?? '');
    if (!fn) return [...names].join(' ');
    for (let i = 0; i < 2; i++)
      walk(fn, (c) => {
        if (c.startIndex <= n.startIndex) return;
        if (c.type === 'variable_declarator') {
          const r = c.namedChildren.find((x) => x.type === 'equals_value_clause')?.text ?? '';
          if ([...names].some((x) => x && new RegExp(`\\b${x.replace(/\W/g, '')}\\b`).test(r))) names.add(c.namedChildren[0]?.text ?? '');
        }
        if (c.type === 'invocation_expression' && /\.(Append|Add|Insert)$/.test(c.childForFieldName('function')!.text) && [...names].some((x) => x && c.text.includes(x))) names.add(c.childForFieldName('function')!.text.split('.')[0]);
      });
    const ret = ancestor(n, ['return_statement', 'arrow_expression_clause', 'for_statement']);
    return `${[...names].join(' ')}${ret ? ` ${fn.childForFieldName('name')?.text ?? ''}` : ''}`;
  }
}
