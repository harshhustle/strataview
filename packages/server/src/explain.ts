/**
 * Turns a raw rule hit into an explanation a reader can act on: the specific facts behind it (each with its
 * citation), how the target is reached, what an attacker could do, how sure we are, and a fix for the stack
 * the service actually uses. Everything here is derived from the model; nothing is guessed.
 */
import type { Model, Ep, Svc } from './model.ts';
import { isSocket, socketParts, type Edge } from './linker.ts';
import { mutates } from './model.ts';
import { PQC_TIMELINE } from './pqc.ts';

export type Confidence = 'confirmed' | 'agent' | 'scanner' | 'unassessed';
export interface Fact { text: string; citation?: any }
export interface Fix { summary: string; snippet?: string; lang?: string }
export interface Explanation {
  facts: Fact[];
  path: string[];
  scenario: string;
  impact: string[];
  confidence_reason: string;
  fix: Fix;
}
export interface Ctx {
  ep?: Ep;
  idParams?: string[];
  /** R01 on an endpoint that signs people in or up. */
  signIn?: boolean;
  leaked?: { path: string; tag: string }[];
  edge?: Edge;
  target?: Svc | null;
  targetEp?: Ep | null;
  ds?: any;
  container?: any;
  fields?: any[];
  secret?: any;
  unresolved?: Edge[];
  svc?: Svc;
  unknownAuth?: string[];
  asset?: any;
  reasons?: string[];
  exposed?: boolean;
  trails?: any[];
  conditions?: string[];
}

const unknown = (x: any) => x == null || x === 'Unknown';
const WRITE = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const first = (a?: any[]) => (a && a.length ? a[0] : undefined);
const list = (xs: string[], n = 6) => (xs.length > n ? `${xs.slice(0, n).join(', ')} and ${xs.length - n} more` : xs.join(', '));
const code = (s: string) => `\`${s}\``;
const srcLabel = (s?: string | null) => (s === 'human' ? 'set by a person' : s === 'llm' ? 'judged by an agent' : 'found by the scanner');

function confidenceOf(value: any, source: string | null | undefined, what: string): { confidence: Confidence; reason: string } {
  if (unknown(value)) return { confidence: 'unassessed', reason: `${what} has not been assessed yet; nothing in the model says one way or the other.` };
  if (source === 'human') return { confidence: 'confirmed', reason: `${what} was confirmed by a person.` };
  if (source === 'llm') return { confidence: 'agent', reason: `${what} was judged by an agent that read the code. Worth a quick check.` };
  return { confidence: 'scanner', reason: `${what} comes from the scanner, which can miss custom filters or code it cannot follow.` };
}

const stack = (m: Model, service: string) => {
  const d = m.services.get(service)?.data ?? {};
  const s = `${d.framework ?? ''} ${d.language ?? ''}`;
  return /spring|\bjava\b|kotlin/i.test(s) ? 'spring'
    : /flask|django|fastapi|starlette|python/i.test(s) ? 'python'
      : /asp\.net|c#|csharp|\.net\b/i.test(s) ? 'dotnet'
        : /\bgo\b|golang|\bgin\b|\becho\b|\bchi\b|fiber|gorilla|net\/http/i.test(s) ? 'go'
          : /express|node|javascript|typescript|nest|koa|fastify/i.test(s) ? 'node' : 'other';
};
type Snip = { summary: string; lang: string; snippet: string };
const route = (p: string, st: string) => (st === 'go' || st === 'dotnet' ? p : p.replace(/\{([^}]+)\}/g, '<$1>'));
/** Fix snippets for Python, Go and .NET services (Spring and Node snippets live with each rule). */
function stackFix(rule: string, st: string, ctx: Ctx): Snip | null {
  const d = ctx.ep?.data;
  const verb = (d?.method ?? 'GET').toLowerCase();
  const p = d?.path ?? '/';
  const fn = d?.handler?.symbol?.split('.').pop() ?? 'handler';
  const admin = /admin/i.test(p);
  const S = (summary: string, py: string, go: string, cs: string): Snip => (st === 'python' ? { summary, lang: 'python', snippet: py } : st === 'go' ? { summary, lang: 'go', snippet: go } : { summary, lang: 'csharp', snippet: cs });
  switch (rule) {
    case 'R01':
      return S('Require an authenticated user for this route, or document why it is intentionally anonymous.',
        `@app.${verb}("${route(p, st)}")\n@login_required  # FastAPI: def ${fn}(user = Depends(get_current_user))\ndef ${fn}(...): ...`,
        `api := r.Group("/", authMiddleware)\napi.${d?.method ?? 'GET'}("${p.replace(/\{([^}]+)\}/g, ':$1')}", ${fn})`,
        `[Authorize]\n[Http${(d?.method ?? 'GET').charAt(0)}${(d?.method ?? 'GET').slice(1).toLowerCase()}("${p}")]\npublic IActionResult ${fn}(...)  // minimal API: .RequireAuthorization()`);
    case 'R02':
      return S('Check a role, scope or policy that fits the operation.',
        `@app.${verb}("${route(p, st)}")\n@roles_required("${admin ? 'admin' : 'user'}")  # DRF: permission_classes = [IsAdminUser]\ndef ${fn}(...): ...`,
        `r.${d?.method ?? 'GET'}("${p.replace(/\{([^}]+)\}/g, ':$1')}", authMiddleware, requireRole("${admin ? 'admin' : 'user'}"), ${fn})`,
        `[Authorize(Roles = "${admin ? 'Admin' : 'User'}")] // or [Authorize(Policy = "...")]\npublic IActionResult ${fn}(...)`);
    case 'R03': {
      const id = ctx.idParams?.[0] ?? 'id';
      const ent = entityOf(id);
      return S(`After loading the ${ent}, check that it belongs to the caller (or their tenant). Return 404 rather than 403 so ids can't be probed.`,
        `${ent} = repo.get(${id})\nif ${ent} is None or ${ent}.user_id != current_user.id:\n    abort(404)`,
        `${ent}, err := repo.Find(ctx, ${id})\nif err != nil || ${ent}.UserID != currentUser(c).ID {\n\tc.AbortWithStatus(http.StatusNotFound)\n\treturn\n}`,
        `var ${ent} = await db.Set<Entity>().FindAsync(${id});\nif (${ent} is null || ${ent}.UserId != User.FindFirstValue(ClaimTypes.NameIdentifier)) return NotFound();`);
    }
    case 'R04': {
      const fs = (d?.request_schema ?? []).filter((f: any) => (f.location ?? 'body') === 'body').map((f: any) => f.name);
      const f0 = fs[0] ?? 'field';
      return S('Validate the body against a schema with explicit constraints, and reject unknown fields.',
        `class Body(BaseModel):  # pydantic; Django: a DRF Serializer\n    model_config = ConfigDict(extra="forbid")\n    ${f0}: constr(max_length=64)`,
        `type Body struct {\n\t${f0.charAt(0).toUpperCase() + f0.slice(1)} string \`json:"${f0}" binding:"required,max=64"\`\n}\nif err := c.ShouldBindJSON(&body); err != nil { c.AbortWithStatus(400); return }`,
        `public record Body([Required, MaxLength(64)] string ${f0.charAt(0).toUpperCase() + f0.slice(1)});\n// [ApiController] returns 400 when validation fails`);
    }
    case 'R05':
      return S('Return an explicit allow-list of fields instead of the whole object.',
        `class View(BaseModel):  # response_model=View\n    id: int  # leave out: ${(ctx.leaked ?? []).slice(0, 3).map((l) => l.path).join(', ')}`,
        `type view struct {\n\tID int \`json:"id"\` // leave out: ${(ctx.leaked ?? []).slice(0, 3).map((l) => l.path).join(', ')}\n}`,
        `public record View(int Id); // leave out: ${(ctx.leaked ?? []).slice(0, 3).map((l) => l.path).join(', ')}\nreturn Ok(new View(entity.Id));`);
    case 'R07':
      return S("Forward the user's token (or exchange it for a downstream token) so the target can authorize per user.",
        `requests.get(url, headers={"Authorization": request.headers["Authorization"]})`,
        `req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)\nreq.Header.Set("Authorization", c.GetHeader("Authorization"))`,
        `var token = await HttpContext.GetTokenAsync("access_token");\n_http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);`);
    case 'R09':
      return S('Encrypt these fields in the application, and hash passwords with a slow hash.',
        `from cryptography.fernet import Fernet\nrow.field = Fernet(os.environ["FIELD_KEY"]).encrypt(value.encode())`,
        `aead, _ := cipher.NewGCM(block) // key from KMS\nnonce := make([]byte, aead.NonceSize()); rand.Read(nonce)\nrow.Field = aead.Seal(nonce, nonce, []byte(value), nil)`,
        `var protector = provider.CreateProtector("fields"); // IDataProtectionProvider\nentity.Field = protector.Protect(value);`);
    case 'R10':
      return S('Read the value from a secret manager or an injected secret, and fail at start-up if it is missing.',
        `password = os.environ["DB_PASSWORD"]  # no default`,
        `password, ok := os.LookupEnv("DB_PASSWORD")\nif !ok { log.Fatal("DB_PASSWORD not set") }`,
        `// appsettings.json: no password; set ConnectionStrings__Default from Key Vault / user-secrets\nbuilder.Configuration.AddAzureKeyVault(vaultUri, new DefaultAzureCredential());`);
  }
  return null;
}
/** Fixes for WebSocket endpoints (R01-R04): the check sits on the handshake or in the message handler, not on a route. */
function socketFix(rule: string, st: string, ctx: Ctx): Fix | null {
  const d = ctx.ep!.data;
  const { path: ns, event } = socketParts(d.path);
  const fs = inputFields(d);
  const f0 = fs[0] ?? 'field';
  const ent = entityOf(ctx.idParams?.[0] ?? 'id');
  const id = ctx.idParams?.[0] ?? 'id';
  const io = !!event || !!d.handshake; // named events: socket.io, Flask-SocketIO, SignalR
  const fix = (summary: string, by: Record<string, [string, string] | undefined>): Fix => (by[st] ? { summary, lang: by[st]![0], snippet: by[st]![1] } : { summary });
  switch (rule) {
    case 'R01':
      return fix('Check who is connecting before the socket is accepted, and refuse the handshake otherwise. Browsers cannot set headers on a WebSocket, so take a short-lived token or a session cookie, and check the Origin header if you rely on cookies.', {
        node: ['js', io ? `io.of('${ns}').use((socket, next) => {\n  try { socket.user = jwt.verify(socket.handshake.auth.token, key, { algorithms: ['RS256'] }); next(); }\n  catch { next(new Error('unauthorized')); }\n});` : `new WebSocketServer({ path: '${ns}', verifyClient: ({ req, origin }, done) => done(isAllowed(origin) && isSignedIn(req), 401) });`],
        python: ['python', io ? `@socketio.on("connect", namespace="${ns}")\ndef connect(auth):\n    if not current_user.is_authenticated:\n        return False  # refuses the connection` : `@app.websocket("${ns}")\nasync def ws(websocket: WebSocket, user = Depends(get_current_user_ws)):  # raise WebSocketException(1008) when invalid\n    await websocket.accept()`],
        go: ['go', `user, err := authenticate(r) // before the upgrade\nif err != nil { http.Error(w, "unauthorized", http.StatusUnauthorized); return }\nconn, err := upgrader.Upgrade(w, r, nil) // keep CheckOrigin strict`],
        dotnet: ['csharp', `[Authorize]\npublic class ${d.handler?.symbol?.split('.')[0] ?? 'ChatHub'} : Hub { ... } // or app.MapHub<...>("${ns}").RequireAuthorization()`],
      });
    case 'R02':
      return fix('Check in the message handler that this user may do this. The handshake only proves who they are.', {
        node: ['js', io ? `socket.on('${event}', (msg) => {\n  if (!can(socket.user, '${event}', msg)) return socket.emit('error', 'forbidden');\n  ...\n});` : `ws.on('message', (data) => {\n  if (!can(ws.user, data)) return ws.close(1008);\n  ...\n});`],
        python: ['python', io ? `@socketio.on("${event}", namespace="${ns}")\ndef handler(data):\n    if not can(current_user, "${event}", data):\n        return {"error": "forbidden"}` : `if not can(user, message):\n    await websocket.close(code=1008)`],
        go: ['go', 'if !can(user, msg) {\n\tconn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(1008, "forbidden"), deadline)\n\treturn\n}'],
        dotnet: ['csharp', `[Authorize(Policy = "...")]\npublic Task ${event ?? 'Send'}(...)`],
      });
    case 'R03':
      return fix(`Check that the ${ent} belongs to the connected user before joining them to it or acting on their messages, and close the socket otherwise.`, {
        node: ['js', `const ${ent} = await repo.findById(req.params.${id});\nif (!${ent} || ${ent}.userId !== req.user.id) return ws.close(1008);`],
        python: ['python', `${ent} = await repo.get(${id})\nif ${ent} is None or ${ent}.user_id != user.id:\n    await websocket.close(code=1008)`],
        go: ['go', `${ent}, err := repo.Find(r.Context(), ${id})\nif err != nil || ${ent}.UserID != user.ID { http.NotFound(w, r); return } // before the upgrade`],
      });
    case 'R04':
      return fix('Validate every message against a schema, drop the ones that do not match, and cap the message size.', {
        node: ['js', `const Message = z.object({ ${(fs.length ? fs : ['field']).slice(0, 3).map((f: string) => `${f}: z.string().max(64)`).join(', ')} }).strict();\nconst msg = Message.safeParse(${io ? 'payload' : 'JSON.parse(data)'});\nif (!msg.success) return;${io ? '' : ' // and set maxPayload on the server'}`],
        python: ['python', `class Message(BaseModel):  # pydantic\n    model_config = ConfigDict(extra="forbid")\n    ${f0}: constr(max_length=64)\n\nmsg = Message.model_validate(data)`],
        go: ['go', 'conn.SetReadLimit(4096)\nif err := validate.Struct(msg); err != nil { continue } // go-playground/validator'],
        dotnet: ['csharp', `Validator.ValidateObject(${f0}, new ValidationContext(${f0}), true); // hubs do not run [ApiController] validation\n// AddSignalR(o => o.MaximumReceiveMessageSize = 4096)`],
      });
  }
  return null;
}
/** Crypto fix snippets for Python, Go and .NET, by rule and asset. */
function cryptoStackFix(rule: string, st: string, a: any): Snip | null {
  const S = (summary: string, py: string, go: string, cs: string): Snip => (st === 'python' ? { summary, lang: 'python', snippet: py } : st === 'go' ? { summary, lang: 'go', snippet: go } : { summary, lang: 'csharp', snippet: cs });
  const pw = a.purpose === 'password_hash';
  switch (rule) {
    case 'R15':
      if (a.primitive === 'hash' && pw) return S('Hash passwords with a slow, salted algorithm.', 'from argon2 import PasswordHasher\nhash = PasswordHasher().hash(password)  # or bcrypt.hashpw(pw, bcrypt.gensalt(12))', 'hash, err := bcrypt.GenerateFromPassword([]byte(password), 12) // or argon2.IDKey', 'var hash = new PasswordHasher<User>().HashPassword(user, password); // PBKDF2-SHA512, 100k iterations');
      if (a.primitive === 'hash') return S(`Replace ${a.algorithm} with SHA-256 or SHA-3.`, 'hashlib.sha256(data).hexdigest()', 'sum := sha256.Sum256(data)', 'var digest = SHA256.HashData(data);');
      if (a.primitive === 'signature') return S('Sign with SHA-256 or better.', 'key.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())', 'h := sha256.Sum256(data)\nsig, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, h[:], nil)', 'var sig = rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);');
      if (a.padding === 'pkcs1v15' && a.primitive === 'pke') return S('Encrypt with RSA-OAEP, or use hybrid encryption.', 'public_key.encrypt(data, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))', 'ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, data, nil)', 'var ct = rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256);');
      return S('Use AES-GCM with a fresh random 12-byte nonce for every message.', 'from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nnonce = os.urandom(12)\nct = AESGCM(key).encrypt(nonce, data, None)', 'aead, _ := cipher.NewGCM(block)\nnonce := make([]byte, aead.NonceSize())\nrand.Read(nonce)\nct := aead.Seal(nonce, nonce, data, nil)', 'var nonce = RandomNumberGenerator.GetBytes(12);\nusing var gcm = new AesGcm(key, 16);\ngcm.Encrypt(nonce, data, ct, tag);');
    case 'R16':
      if (a.primitive === 'mac') return S('Use a random key at least as long as the hash output (32 bytes for HS256), kept outside the code.', 'key = base64.b64decode(os.environ["JWT_SECRET"])  # secrets.token_bytes(32)', 'key, _ := base64.StdEncoding.DecodeString(os.Getenv("JWT_SECRET")) // 32 random bytes', 'var key = Convert.FromBase64String(builder.Configuration["Jwt:Key"]!); // RandomNumberGenerator.GetBytes(32)');
      return S('Generate longer keys.', 'rsa.generate_private_key(public_exponent=65537, key_size=3072)', 'key, err := rsa.GenerateKey(rand.Reader, 3072)', 'using var rsa = RSA.Create(3072);');
    case 'R17':
      return S('Use a slow, salted password hash with current parameters.', 'from argon2 import PasswordHasher\nhash = PasswordHasher().hash(password)  # Django: PASSWORD_HASHERS = ["...Argon2PasswordHasher", ...]', 'hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)\n// PBKDF2: pbkdf2.Key(pw, salt, 600000, 32, sha256.New)', 'var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, 600_000, HashAlgorithmName.SHA256, 32);\n// Identity: options.IterationCount = 600_000');
    case 'R18':
      return S('Verify the signature with a fixed algorithm list.', 'claims = jwt.decode(token, key, algorithms=["RS256"])', 'tok, err := jwt.Parse(s, keyFunc, jwt.WithValidMethods([]string{"RS256"}))', 'new TokenValidationParameters { ValidateIssuerSigningKey = true, IssuerSigningKey = key, ValidAlgorithms = new[] { SecurityAlgorithms.RsaSha256 } }');
    case 'R19':
      if (a.certificate_validation === false || a.hostname_verification === false) return S('Remove the trust-all code; trust a specific CA if the server uses a private one.', 'requests.get(url, verify="/etc/ssl/private-ca.pem")  # never verify=False', 'pool := x509.NewCertPool()\npool.AppendCertsFromPEM(caPEM)\ncfg := &tls.Config{RootCAs: pool} // no InsecureSkipVerify', '// remove ServerCertificateCustomValidationCallback; for a private CA install it in the trust store\n// or check chain.ChainPolicy.CustomTrustStore');
      return S('Require TLS 1.2 or later.', 'ctx = ssl.create_default_context()\nctx.minimum_version = ssl.TLSVersion.TLSv1_2', 'cfg := &tls.Config{MinVersion: tls.VersionTLS12}', '// leave SslProtocols at None (OS default) or set SslProtocols.Tls12 | SslProtocols.Tls13');
    case 'R20':
      return S('Use a cryptographically secure generator.', 'token = secrets.token_urlsafe(32)', 'b := make([]byte, 32)\nif _, err := rand.Read(b); err != nil { ... } // crypto/rand', 'var token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));');
    case 'R21':
      return S('Load the key at run time from a secret manager or KMS, then rotate it.', 'key = os.environ["JWT_SECRET"]  # injected from Vault / a K8s secret, no default', 'key := []byte(os.Getenv("JWT_SECRET")) // fail at start-up if empty', 'var key = builder.Configuration["Jwt:Key"] ?? throw new InvalidOperationException("Jwt:Key not set"); // Key Vault / user-secrets');
  }
  return null;
}

/** Entity name from an id parameter: orderId -> order, user_id -> user. */
const entityOf = (p: string) => p.replace(/(_?id|Id|_?number|No)$/i, '') || 'resource';

function endpointPath(m: Model, ep: Ep): string[] {
  const self = `${ep.service} · ${ep.data.method} ${ep.data.path}`;
  if (ep.visibility === 'Public_Internet' || ep.visibility === 'Partner_External') {
    const who = ep.visibility === 'Partner_External' ? 'Partner network' : 'Internet';
    const ex = ep.exposure ?? '';
    if (ex.startsWith('via ')) return [who, ex.slice(4), self];
    return [ex ? `${who} (${ex})` : who, self];
  }
  const callers = [...new Set((m.inboundByEndpoint.get(ep.key) ?? []).map((e) => e.from_service))];
  return callers.length ? [list(callers, 3), self] : [`${ep.visibility.replace(/_/g, ' ')}`, self];
}

function edgePath(m: Model, e: Edge): string[] {
  const from = e.from_endpoint ? `${e.from_service} · ${m.endpoints.get(e.from_endpoint)?.data.path ?? ''}` : e.from_service;
  const via = `${e.protocol === 'REST' ? (e.tls === false ? 'HTTP (plaintext)' : 'HTTP') : e.protocol}${e.path ? ` ${e.path}` : ''}`;
  const to = e.to_endpoint ? `${e.to_service} · ${m.endpoints.get(e.to_endpoint)?.data.method} ${m.endpoints.get(e.to_endpoint)?.data.path}` : e.to_service ?? e.target_host ?? e.external_name ?? '?';
  return [from, via, to];
}

/** Facts every endpoint finding can use. */
function epFacts(ep: Ep, which: ('handler' | 'exposure' | 'authn' | 'authz' | 'ownership' | 'validation')[]): Fact[] {
  const d = ep.data;
  const out: Fact[] = [];
  for (const w of which) {
    if (w === 'handler' && d.handler?.symbol) out.push({ text: `Handled by ${code(d.handler.symbol)}${d.handler.file ? ` in ${d.handler.file}` : ''}.`, citation: first(d.citations) });
    if (w === 'exposure') {
      if (ep.visibility === 'Public_Internet') out.push({ text: `Reachable from the internet${ep.exposure ? ` (${ep.exposure})` : ''}.` });
      else if (ep.visibility === 'Partner_External') out.push({ text: `Reachable by partners${ep.exposure ? ` (${ep.exposure})` : ''}.` });
      else out.push({ text: `Visibility: ${ep.visibility.replace(/_/g, ' ')}.` });
    }
    if (w === 'authn') {
      const a = d.authn;
      if (!a || unknown(a.mechanism)) out.push({ text: 'Authentication: not yet determined.' });
      else out.push({ text: `Authentication: ${a.mechanism === 'None' ? 'none' : code(a.mechanism)}${a.issuer_or_verifier ? `, verified by ${a.issuer_or_verifier}` : ''} (${srcLabel(a.source)}).${a.notes ? ` ${a.notes}` : ''}`, citation: first(a.citations) });
    }
    if (w === 'authz') {
      const a = d.authz;
      if (!a || unknown(a.model)) out.push({ text: 'Authorization: not yet determined.' });
      else {
        const model = a.model === 'Authenticated_Only' ? 'any authenticated user is allowed' : a.model === 'None' ? 'none' : code(a.model);
        out.push({
          text: `Authorization: ${model}${a.rules?.length ? ` (${a.rules.slice(0, 3).join('; ')})` : ''}${a.enforcement_point ? `, enforced at ${a.enforcement_point}` : ''} (${srcLabel(a.source)}).${a.notes ? ` ${a.notes}` : ''}`,
          citation: first(a.citations),
        });
      }
    }
    if (w === 'ownership') {
      const o = d.authz?.ownership_check;
      out.push({ text: o === false ? `No check that the caller owns the object (${srcLabel(d.authz?.source)}).` : o === true ? 'Ownership is checked.' : 'Ownership check: not yet assessed.', citation: o === false ? first(d.authz?.citations) : undefined });
    }
    if (w === 'validation') {
      const v = d.input_validation;
      out.push({
        text: !v || unknown(v.library) ? 'Input validation: none detected, not yet assessed.' : v.library === 'None' ? `Input validation: none (${srcLabel(v.source)}).` : `Input validation: ${code(v.library)}${v.validated_surfaces?.length ? ` on ${v.validated_surfaces.join(', ')}` : ''}.`,
        citation: first(v?.citations),
      });
    }
  }
  return out;
}

const PURPOSE: Record<string, string> = {
  password_hash: 'password storage', token_signing: 'signing tokens', token_verification: 'verifying tokens', transport: 'transport security',
  field_encryption: 'encrypting stored data', integrity: 'integrity checks', secret_generation: 'generating a secret', id_generation: 'generating ids', non_security: 'a non-security use',
};
/** Explanation for the cryptography rules R15-R21, R23 and R24: the asset, where it is used, why it is weak, and a fix for the stack. */
function explainCrypto(m: Model, rule: string, ctx: Ctx, ex: Explanation, st: string): { confidence: Confidence; reason: string } {
  const a = ctx.asset;
  const reasons = ctx.reasons ?? [];
  const label = a.name ?? a.algorithm ?? a.asset_type;
  const lib = a.library ? ` via ${code(a.library)}` : '';
  const cites = a.citations ?? [];
  ex.facts.push({ text: `${a.service} uses ${code(label)}${lib}${cites.length > 1 ? ` in ${cites.length} places${new Set(cites.map((c: any) => c.file_path)).size > 1 ? "" : " in this file"}` : ''} (${a.source === 'import' ? `from a ${a.tool ?? 'CBOM'} import` : srcLabel(a.source)}).`, citation: first(cites) });
  for (const r of reasons) ex.facts.push({ text: r.charAt(0).toUpperCase() + r.slice(1) + '.' });
  ex.facts.push({ text: unknown(a.purpose) ? 'Purpose: not yet determined.' : `Purpose: ${PURPOSE[a.purpose] ?? a.purpose}.` });
  if (a.bound_to?.key) {
    const ep = a.bound_to.kind === 'endpoint' ? m.endpoints.get(a.bound_to.key) : null;
    ex.facts.push({ text: ep ? `Used while handling ${code(`${ep.data.method} ${ep.data.path}`)}${ctx.exposed ? ', which is reachable from outside' : ''}.` : `Used by ${code(a.bound_to.key)}.` });
  }
  if (a.notes) ex.facts.push({ text: a.notes });
  const target = a.bound_to?.kind === 'endpoint' && m.endpoints.get(a.bound_to.key) ? `${m.endpoints.get(a.bound_to.key)!.data.method} ${m.endpoints.get(a.bound_to.key)!.data.path}` : a.bound_to?.key;
  ex.path = [a.service, ...(target ? [target] : []), label];
  if (ctx.exposed) ex.impact.push('The weak use sits on an endpoint reachable from outside, which raised the severity one level.');

  const spring = st === 'spring';
  const node = st === 'node';
  const fix = (summary: string, j?: string, n?: string) => (ex.fix = spring && j ? { summary, lang: 'java', snippet: j } : node && n ? { summary, lang: 'js', snippet: n } : (st === 'python' || st === 'go' || st === 'dotnet') && cryptoStackFix(rule, st, a) ? cryptoStackFix(rule, st, a)! : { summary });
  switch (rule) {
    case 'R15':
      if (a.primitive === 'hash') {
        ex.scenario = a.purpose === 'password_hash'
          ? `Stored ${a.algorithm} password hashes fall to precomputed tables and GPU cracking within hours.`
          : `An attacker can craft two inputs with the same ${a.algorithm} digest, so anything trusted because its hash matched can be swapped.`;
        if (a.purpose === 'password_hash') fix('Hash passwords with a slow, salted algorithm.', 'PasswordEncoder encoder = PasswordEncoderFactories.createDelegatingPasswordEncoder(); // bcrypt; upgrades old hashes on login', "const hash = await bcrypt.hash(password, 12); // or argon2.hash(password)");
        else fix(`Replace ${a.algorithm} with SHA-256 or SHA-3.`, 'MessageDigest md = MessageDigest.getInstance("SHA-256");', "crypto.createHash('sha256').update(data).digest('hex');");
      } else if (a.primitive === 'signature') {
        ex.scenario = `Signatures over ${a.hash} can be forged with a chosen-prefix collision, so a signed artifact can be replaced.`;
        fix('Sign with SHA-256 or better.', 'Signature s = Signature.getInstance("SHA256withRSA"); // or RSASSA-PSS / Ed25519', "crypto.sign('sha256', data, privateKey);");
      } else if (a.padding === 'pkcs1v15' && a.primitive === 'pke') {
        ex.scenario = 'A service that reports decryption errors lets an attacker decrypt ciphertexts with a padding oracle (Bleichenbacher).';
        fix('Encrypt with RSA-OAEP, or use hybrid encryption.', 'Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");', "crypto.publicEncrypt({ key, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, data);");
      } else {
        ex.scenario = a.static_iv && !CRYPTO_BROKEN_CIPHERS.has(a.algorithm) && a.mode !== 'ecb'
          ? 'With a fixed IV the same plaintext always gives the same ciphertext, and in CTR or GCM mode a reused nonce exposes the plaintext and the key stream.'
          : a.mode === 'ecb' && !CRYPTO_BROKEN_CIPHERS.has(a.algorithm)
            ? 'ECB encrypts equal blocks to equal ciphertext, so structure in the data (repeated fields, images) shows through.'
            : `${a.algorithm} keys can be brute-forced or its output distinguished with practical effort, so data it protects should be treated as readable.`;
        fix('Use AES-GCM with a fresh random 12-byte nonce for every message.', 'byte[] iv = new byte[12]; new SecureRandom().nextBytes(iv);\nCipher c = Cipher.getInstance("AES/GCM/NoPadding");\nc.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));', "const iv = crypto.randomBytes(12);\nconst c = crypto.createCipheriv('aes-256-gcm', key, iv);");
      }
      break;
    case 'R16':
      if (ctx.asset?.primitive === 'mac') {
        ex.scenario = 'Anyone holding one token or MAC can guess the key offline; with the key they mint valid tokens for any user or role.';
        fix('Use a random key at least as long as the hash output (32 bytes for HS256), kept outside the code.',
          'byte[] keyBytes = Base64.getDecoder().decode(System.getenv("JWT_SECRET")); // 32+ random bytes\nSecretKey key = Keys.hmacShaKeyFor(keyBytes);',
          "const key = Buffer.from(process.env.JWT_SECRET, 'base64'); // crypto.randomBytes(32), stored in a secret manager");
      } else {
        ex.scenario = 'Keys this short can be factored or solved with well-funded effort today, and anything recorded now can be decrypted later.';
        fix('Generate longer keys.', 'KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");\nkpg.initialize(3072);', "crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });");
      }
      break;
    case 'R17':
      ex.scenario = 'If the user table leaks, weakly hashed passwords are cracked offline at billions of guesses a second, and reused passwords open other accounts.';
      fix('Use a slow, salted password hash with current parameters.', 'PasswordEncoder encoder = new BCryptPasswordEncoder(12); // or Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8()', "const hash = await bcrypt.hash(password, 12); // or argon2.hash(password, { type: argon2.argon2id })");
      break;
    case 'R18':
      ex.scenario = a.jwt?.accepts_none || a.algorithm === 'none' || a.jwt?.verifies === false
        ? 'Anyone can write a token with any claims (user id, roles) and the service will believe it.'
        : 'Without an allow-list a library may accept an algorithm the issuer never uses, such as HS256 signed with the public RSA key.';
      fix('Verify the signature with a fixed algorithm list.', 'Jwts.parser().verifyWith(key).build().parseSignedClaims(token); // rejects unsigned tokens', "jwt.verify(token, key, { algorithms: ['RS256'] });");
      break;
    case 'R19':
      ex.scenario = a.certificate_validation === false || a.hostname_verification === false
        ? 'Anyone on the network path can present their own certificate and read or change the traffic.'
        : 'Old protocol versions allow downgrade and known attacks (BEAST, POODLE) against the connection.';
      if (a.certificate_validation === false || a.hostname_verification === false)
        fix('Remove the trust-all code; trust a specific CA if the server uses a private one.', '// delete the custom TrustManager / HostnameVerifier; for a private CA:\nSSLContext ctx = SSLContexts.custom().loadTrustMaterial(trustStore, null).build();', "// remove rejectUnauthorized: false; for a private CA:\nhttps.request(url, { ca: fs.readFileSync('ca.pem') });");
      else fix('Require TLS 1.2 or later.', 'server.ssl.enabled-protocols=TLSv1.3,TLSv1.2', "tls.connect({ host, port, minVersion: 'TLSv1.2' });");
      break;
    case 'R20':
      ex.scenario = `${a.algorithm} output can be predicted from a few observed values, so tokens or codes made with it can be guessed.`;
      fix('Use a cryptographically secure generator.', 'SecureRandom rnd = new SecureRandom();\nbyte[] token = new byte[32]; rnd.nextBytes(token);', "const token = crypto.randomBytes(32).toString('base64url');");
      break;
    case 'R21':
      ex.scenario = `Anyone who can read the repository, a build artifact or its history has the key${a.purpose === 'token_signing' || a.purpose === 'token_verification' ? ' and can mint valid tokens for any user' : ' and can decrypt or sign as the service'}. Removing it from the code does not remove it from git history.`;
      fix('Load the key at run time from a secret manager or KMS, then rotate it.', '@Value("${jwt.secret}") String secret; // injected from Vault / K8s secret, no default', "const key = process.env.JWT_SECRET ?? fail('JWT_SECRET not set');");
      break;
    case 'R23': {
      const names = [...new Set((ctx.fields ?? []).map((f: any) => code(f.name)))];
      ex.facts.push({ text: `Sensitive data here: ${list(names, 6)}.` });
      ex.facts.push({ text: `NIST deprecates ${a.algorithm} after ${PQC_TIMELINE.deprecated_after} and disallows it after ${PQC_TIMELINE.disallowed_after}, at any key size (${PQC_TIMELINE.source}).` });
      ex.scenario = `Someone who records the encrypted data today can keep it and decrypt it once a large enough quantum computer exists. A longer ${a.algorithm} key does not prevent that.`;
      fix('Move to ML-KEM, or a hybrid of X25519 and ML-KEM so the data is safe if either one holds. Start by making the algorithm a setting.',
        '// JDK 24+ (JEP 496); BouncyCastle on older versions\nKeyPairGenerator g = KeyPairGenerator.getInstance("ML-KEM");\ng.initialize(NamedParameterSpec.ML_KEM_768);',
        "// Node 24.7+ (OpenSSL 3.5)\nconst { publicKey, privateKey } = crypto.generateKeyPairSync('ml-kem-768');\nconst { sharedKey, ciphertext } = crypto.encapsulate(publicKey); // sharedKey -> AES-256-GCM");
      break;
    }
    case 'R24': {
      const c = a.certificate ?? {};
      if (c.subject) ex.facts.push({ text: `Subject: ${code(c.subject)}${c.issuer ? `, issued by ${code(c.issuer)}` : ''}.` });
      const past = new Date(c.not_after) < new Date();
      ex.scenario = past
        ? 'If this certificate is still served, clients refuse the connection, or have been told to skip certificate checks, which lets anyone on the path impersonate the service.'
        : 'When it expires, clients refuse to connect. The usual quick fix, turning certificate checks off, lets anyone on the path impersonate the service.';
      ex.fix = { summary: 'Renew the certificate, automate renewal, and delete the file if nothing uses it.' };
      break;
    }
  }
  if (unknown(a.purpose) && (rule === 'R15' && a.primitive === 'hash')) return { confidence: 'unassessed', reason: 'Whether this use is security-relevant has not been assessed; an agent or a person should set its purpose.' };
  if (rule === 'R24') return { confidence: a.source === 'human' ? 'confirmed' : a.source === 'llm' ? 'agent' : 'scanner', reason: 'The date comes from the certificate itself; whether the certificate is in use is not known.' };
  if (a.source === 'import') return { confidence: 'scanner', reason: `From a ${a.tool ?? 'CBOM'} import; the tool's detection was not reviewed.` };
  return confidenceOf(a.algorithm ?? a.asset_type, a.source, 'This cryptographic use');
}
const CRYPTO_BROKEN_CIPHERS = new Set(['DES', '3DES', 'RC4', 'RC2', 'Blowfish', 'IDEA']);

/** What the caller sends: body fields, or the message payload on a socket. */
const inputFields = (d: any): string[] => (d.request_schema ?? []).filter((f: any) => (f.location ?? 'body') === (isSocket(d.protocol) ? 'message' : 'body')).map((f: any) => f.name);

export function explain(m: Model, rule: string, ctx: Ctx, generic: string): { confidence: Confidence; explanation: Explanation } {
  const ep = ctx.ep;
  const d = ep?.data;
  const st = stack(m, ctx.asset?.service ?? ep?.service ?? ctx.edge?.from_service ?? ctx.ds?.service ?? ctx.svc?.name ?? '');
  const ex: Explanation = { facts: [], path: [], scenario: '', impact: [], confidence_reason: '', fix: { summary: generic } };
  let conf: { confidence: Confidence; reason: string } = { confidence: 'scanner', reason: 'Found by the scanner.' };
  const op = d ? `${d.method} ${d.path}` : '';
  const admin = d ? /admin/i.test(d.path) : false;

  switch (rule) {
    case 'R01': {
      const leaked = ctx.leaked ?? [];
      ex.facts = epFacts(ep!, ['exposure', 'authn', 'handler']);
      ex.path = endpointPath(m, ep!);
      ex.scenario = admin
        ? `Anyone on the internet can call the admin operation ${code(op)} without logging in.`
        : ctx.signIn
          ? `${code(op)} is open so that people can sign in or sign up. Without a limit on attempts, someone can try stolen passwords or create accounts in bulk.`
        : mutates(m, ep!)
          ? `Anyone on the internet can call ${code(op)} without logging in and change data through it${inputFields(d).length ? ` (${list(inputFields(d), 5)})` : ''}.`
        : isSocket(d.protocol)
          ? `Anyone on the internet, and any web page a user visits, can open ${code(socketParts(d.path).path)} without logging in${socketParts(d.path).event ? ` and send ${code(socketParts(d.path).event!)}` : ' and receive what the server pushes on it'}.`
          : `Anyone on the internet can call ${code(op)} without logging in and read what it returns${leaked.length ? `, including ${list(leaked.map((l) => `${l.path} (${l.tag})`), 4)}` : ''}.`;
      conf = confidenceOf(d.authn?.mechanism, d.authn?.source, 'The absence of authentication');
      ex.fix = st === 'spring'
        ? { summary: 'Require an authenticated principal for this route in the security filter chain, or document why it is intentionally anonymous.', lang: 'java', snippet: `http.authorizeHttpRequests(a -> a\n    .requestMatchers(HttpMethod.${d.method}, "${d.path.replace(/\{[^}]+\}/g, '*')}").authenticated());` }
        : st === 'node'
          ? { summary: 'Put the auth middleware in front of this route, or document why it is intentionally anonymous.', lang: 'js', snippet: `router.${d.method.toLowerCase()}('${d.path.replace(/\{([^}]+)\}/g, ':$1')}', requireAuth, handler);` }
          : ex.fix;
      break;
    }
    case 'R02': {
      const mech = d.authn?.mechanism;
      const unk = unknown(d.authz?.model);
      ex.facts = epFacts(ep!, ['exposure', 'authn', 'authz', 'handler']);
      ex.path = endpointPath(m, ep!);
      ex.scenario = unk
        ? `Callers must log in (${mech}), but nothing in the model shows a role, scope or policy check on ${code(op)}. If there is none, any logged-in user can call it${admin ? ', including this admin operation' : ''}.`
        : `Any user who can log in (${mech}) can call ${code(op)}; nothing checks their role, scope or permissions${admin ? ', so an ordinary user can perform this admin operation' : ''}.`;
      conf = confidenceOf(d.authz?.model, d.authz?.source, 'The authorization model');
      ex.fix = st === 'spring'
        ? { summary: 'Check a role, scope or policy that fits the operation.', lang: 'java', snippet: `@PreAuthorize("hasRole('${admin ? 'ADMIN' : 'USER'}')") // or hasAuthority('SCOPE_...')\npublic ... ${d.handler?.symbol?.split('.').pop() ?? 'handler'}(...)` }
        : st === 'node'
          ? { summary: 'Check a role, scope or policy that fits the operation.', lang: 'js', snippet: `router.${d.method.toLowerCase()}('${d.path.replace(/\{([^}]+)\}/g, ':$1')}', requireAuth, requireRole('${admin ? 'admin' : 'user'}'), handler);` }
          : ex.fix;
      break;
    }
    case 'R03': {
      const ps = ctx.idParams ?? [];
      const p = ps[0] ?? 'id';
      const ent = entityOf(p);
      const who = d.authn?.mechanism === 'None' ? 'Anyone' : 'Any logged-in user';
      const act = d.method === 'DELETE' ? `delete another user's ${ent}` : WRITE.has(d.method) ? `change another user's ${ent}` : isSocket(d.protocol) ? `listen or write to another user's ${ent}` : `read another user's ${ent}`;
      ex.facts = [{ text: `Takes ${ps.map((x) => code(`{${x}}`)).join(', ')} from the URL, so the caller chooses which object to act on.` }, ...epFacts(ep!, ['handler', 'ownership', 'authz', 'authn', 'exposure'])];
      ex.path = endpointPath(m, ep!);
      ex.scenario = `${who} can put a different ${code(p)} into ${code(op)} and ${act}. Ids that are sequential or appear in other responses make this easy to try.`;
      conf = d.authz?.ownership_check === false
        ? confidenceOf(false, d.authz?.source, 'The missing ownership check')
        : { confidence: 'unassessed', reason: 'Nobody has checked yet whether the handler compares the object owner with the caller. Ask your agent to assess it, or confirm it yourself.' };
      ex.fix = st === 'spring'
        ? { summary: `After loading the ${ent}, check that it belongs to the caller (or their tenant) before using it. Return 404 rather than 403 so ids can't be probed.`, lang: 'java', snippet: `var ${ent} = repo.findById(${p}).orElseThrow(NotFoundException::new);\nif (!${ent}.getUserId().equals(currentUser.getId())) throw new NotFoundException();` }
        : st === 'node'
          ? { summary: `After loading the ${ent}, check that it belongs to the caller (or their tenant) before using it. Return 404 rather than 403 so ids can't be probed.`, lang: 'js', snippet: `const ${ent} = await repo.findById(req.params.${p});\nif (!${ent} || ${ent}.userId !== req.user.id) return res.sendStatus(404);` }
          : { summary: `Verify that the caller owns (or may access) the ${ent} identified by ${code(p)} before acting on it.` };
      break;
    }
    case 'R04': {
      const fs = inputFields(d);
      ex.facts = [{ text: `Accepts ${isSocket(d.protocol) ? 'a message' : 'a request body'} with ${fs.length} field(s): ${list(fs, 8)}.` }, ...epFacts(ep!, ['validation', 'handler', 'exposure'])];
      ex.path = endpointPath(m, ep!);
      ex.scenario = `A caller can send wrong types, oversized strings or unexpected fields to ${code(op)}. Without validation they reach business logic and queries as sent, which is where injection and mass-assignment bugs start.`;
      conf = confidenceOf(d.input_validation?.library, d.input_validation?.source, 'The missing validation');
      ex.fix = st === 'spring'
        ? { summary: 'Validate the body with Bean Validation and explicit constraints on each field.', lang: 'java', snippet: `public ... ${d.handler?.symbol?.split('.').pop() ?? 'handler'}(@Valid @RequestBody Request body)\n// in Request: @NotBlank @Size(max = 64) String ${fs[0] ?? 'field'};` }
        : st === 'node'
          ? { summary: 'Validate the body with a schema and reject unknown fields.', lang: 'js', snippet: `const Body = z.object({ ${fs.slice(0, 3).map((f: string) => `${f}: z.string().max(64)`).join(', ')} }).strict();\nconst body = Body.parse(req.body);` }
          : ex.fix;
      break;
    }
    case 'R05': {
      const leaked = ctx.leaked ?? [];
      ex.facts = [{ text: `The response contains ${list(leaked.map((l) => `${code(l.path)} (${l.tag})`), 8)}.` }, { text: 'No masking or response filtering is documented for this endpoint.' }, ...epFacts(ep!, ['exposure', 'authn', 'handler'])];
      ex.path = endpointPath(m, ep!);
      ex.scenario = `Every caller of ${code(op)} gets these fields, whether or not the screen that calls it shows them. Anyone who can call the endpoint, or read its responses in logs or caches, sees the data.`;
      ex.impact = [`${leaked.length} sensitive field(s) leave the service: ${list([...new Set(leaked.map((l) => l.tag))])}.`];
      conf = { confidence: 'scanner', reason: 'Field sensitivity is inferred from field names using the sensitivity dictionary; a person or agent can correct it.' };
      ex.fix = st === 'spring'
        ? { summary: 'Map the entity to a response DTO that leaves out or masks these fields.', lang: 'java', snippet: `record View(${leaked.filter((l) => l.tag === 'PII').slice(0, 1).map((l) => `String ${l.path.split('.').pop()}Masked`).join('') || '...'}) {}\nreturn View.from(entity); // omit: ${leaked.slice(0, 4).map((l) => l.path).join(', ')}` }
        : st === 'node'
          ? { summary: 'Return an explicit allow-list of fields instead of the whole object.', lang: 'js', snippet: `res.json(pick(entity, ['id', /* not: ${leaked.slice(0, 4).map((l) => l.path).join(', ')} */]));` }
          : ex.fix;
      break;
    }
    case 'R06': {
      if (ctx.edge) {
        const e = ctx.edge;
        ex.facts = [{ text: `${e.from_service} calls ${e.to_service ?? e.target_host ?? e.external_name} over plain ${e.protocol === 'REST' ? 'HTTP' : e.protocol}.`, citation: first(e.citations) }];
        if (e.highest_sensitivity) ex.facts.push({ text: `The call carries ${e.highest_sensitivity} data.` });
        if (e.crosses_trust_boundary) ex.facts.push({ text: 'The call crosses a trust boundary.' });
        if (e.status === 'external') ex.facts.push({ text: 'The target is outside the estate.' });
        ex.path = edgePath(m, e);
        ex.scenario = `Anyone on the network path between ${e.from_service} and ${e.to_service ?? e.target_host ?? e.external_name} can read ${e.highest_sensitivity ? `the ${e.highest_sensitivity} data` : 'the traffic'} and change it in transit, including any credentials in headers.`;
        ex.fix = { summary: 'Call the target over https, or run both services in a mesh with mutual TLS.' };
      } else {
        const ds = ctx.ds;
        ex.facts = [{ text: `${ds.service} connects to ${ds.engine}${ds.instance_name ? ` (${ds.instance_name})` : ''} with TLS turned off.`, citation: first(ds.connection?.citations) }];
        ex.path = [ds.service, `${ds.engine}${ds.instance_name ? ` · ${ds.instance_name}` : ''}`];
        ex.scenario = `Anyone on the network between ${ds.service} and the database can read query results and the database credentials.`;
        ex.fix = { summary: `Enable TLS on the ${ds.engine} connection (driver option or connection-string flag) and require it on the server.` };
      }
      conf = { confidence: 'scanner', reason: 'Taken from the connection URL or configuration, which is reliable unless TLS is added by a proxy or mesh the scanner cannot see.' };
      break;
    }
    case 'R07': {
      const e = ctx.edge!;
      const prop = e.auth?.identity_propagation;
      const tEp = ctx.targetEp;
      const tAuth = tEp?.data.authn?.mechanism;
      ex.facts = [
        ...epFacts(ep!, ['authn']),
        { text: `Its call to ${e.to_service ?? e.external_name}${tEp ? ` ${tEp.data.method} ${tEp.data.path}` : ''} sends ${prop === 'none' ? 'no credentials' : 'a service credential'}, not the user's token (${srcLabel(e.auth?.source)}).`, citation: first(e.citations) },
      ];
      if (tEp) ex.facts.push({ text: `The downstream endpoint expects ${tAuth && tAuth !== 'None' ? code(tAuth) : 'no authentication'}${tEp.data.authz?.model && !unknown(tEp.data.authz.model) ? ` and authorizes with ${code(tEp.data.authz.model)}` : ''}.` });
      ex.path = [...endpointPath(m, ep!), ...edgePath(m, e).slice(1)];
      ex.scenario = `${e.to_service ?? e.external_name} sees ${prop === 'none' ? 'an anonymous call' : `${e.from_service}`}, not the end user, so it cannot tell whose request it is serving. A user who can reach ${code(op)} can get ${e.to_service ?? e.external_name} to act with ${e.from_service}'s rights, for example on another user's data.`;
      conf = confidenceOf(prop, e.auth?.source, 'How the identity is passed on');
      ex.fix = st === 'spring'
        ? { summary: "Forward the user's token (or exchange it for a downstream token) so the target can authorize per user.", lang: 'java', snippet: 'webClient.get().uri(...)\n    .headers(h -> h.setBearerAuth(currentUserToken()))' }
        : st === 'node'
          ? { summary: "Forward the user's token (or exchange it for a downstream token) so the target can authorize per user.", lang: 'js', snippet: "await http.get(url, { headers: { authorization: req.headers.authorization } });" }
          : ex.fix;
      break;
    }
    case 'R09': {
      const ds = ctx.ds;
      const c = ctx.container;
      const fs = ctx.fields ?? [];
      const hasPw = fs.some((f: any) => /pass(word)?|pwd/i.test(f.name));
      ex.facts = [
        { text: `${c.kind} ${code(c.name)} in ${ds.engine} stores ${list(fs.map((f: any) => `${code(f.name)} (${f.sensitivity})`), 8)} with no field-level encryption detected.`, citation: first(c.citations) },
        { text: ds.encryption_at_rest?.enabled ? 'At-rest encryption is recorded for the store.' : 'No at-rest encryption is recorded for the store.' },
      ];
      ex.path = [ds.service, `${ds.engine} · ${c.name}`];
      ex.scenario = `Anyone who gets read access to ${code(c.name)} (a backup, a replica, a reporting user, a leaked database password) reads these fields in plain text.${hasPw ? ' Stored passwords can be reused against other systems.' : ''}`;
      conf = { confidence: 'scanner', reason: 'Field sensitivity is inferred from column names; encryption done in application code the scanner did not follow would be missed.' };
      ex.fix = st === 'spring'
        ? { summary: `Encrypt these fields in the application${hasPw ? ', and hash passwords with a slow hash' : ''}.`, lang: 'java', snippet: `${hasPw ? '// passwords: passwordEncoder.encode(raw) with BCrypt/Argon2\n' : ''}@Convert(converter = EncryptedStringConverter.class)\nprivate String ${fs.find((f: any) => !/pass/i.test(f.name))?.name ?? 'field'};` }
        : ex.fix;
      break;
    }
    case 'R10': {
      if (ctx.ds) {
        const ds = ctx.ds;
        const lit = ds.connection?.has_literal_default_password;
        ex.facts = [{ text: `${ds.service} connects to ${ds.engine}${ds.instance_name ? ` (${ds.instance_name})` : ''} with ${lit ? 'a literal default password' : 'credentials'} written in configuration.`, citation: first(ds.connection?.citations ?? ds.citations) }];
        ex.path = [ds.service, `${ds.engine}${ds.instance_name ? ` · ${ds.instance_name}` : ''}`];
        ex.scenario = `Anyone who can read the repository, an image or the deployed config has the ${ds.engine} credentials${lit ? ', and a default password is often the same in every environment' : ''}. Rotating them needs a code change.`;
      } else {
        const s = ctx.secret;
        ex.facts = [{ text: `${ctx.svc!.name} has a literal default for ${code(s.name ?? s.secret_type)} (${s.secret_type}) in configuration.`, citation: first(s.citations) }];
        ex.path = [ctx.svc!.name];
        ex.scenario = `Anyone who can read the repository or the built image has this ${s.secret_type}. If the default is not overridden in production, it is the live value.`;
      }
      conf = { confidence: 'scanner', reason: 'The literal value was found in configuration.' };
      ex.fix = st === 'spring'
        ? { summary: 'Read the value from a secret manager or an injected secret, and remove the literal default.', lang: 'properties', snippet: 'spring.datasource.password=${DB_PASSWORD}   # no default; injected from Vault / K8s secret' }
        : st === 'node'
          ? { summary: 'Read the value from a secret manager or an injected secret, and fail at start-up if it is missing.', lang: 'js', snippet: "const password = process.env.DB_PASSWORD ?? fail('DB_PASSWORD not set');" }
          : ex.fix;
      break;
    }
    case 'R11': {
      const e = ctx.edge!;
      const t = ctx.target!;
      ex.facts = [{ text: `${e.from_service} publishes ${e.highest_sensitivity} data to ${code(e.path ?? '?')}.`, citation: first(e.citations) }, { text: `${t.name} consumes it and sits in ${t.trust_boundary}${t.data.is_shared_infra ? ' (shared infrastructure)' : ''}, a less-trusted zone than ${e.from_service}.` }];
      ex.path = edgePath(m, e);
      ex.scenario = `Every consumer of ${code(e.path ?? '?')}, including ${t.name}, receives the ${e.highest_sensitivity} data whether it needs it or not. A compromise of the weaker consumer exposes it.`;
      conf = { confidence: 'scanner', reason: 'Message fields and trust zones come from the model.' };
      ex.fix = { summary: 'Drop or tokenize the sensitive fields before publishing, or limit who may subscribe to the topic.' };
      break;
    }
    case 'R12': {
      const e = ctx.edge!;
      const t = ctx.target!;
      ex.facts = [{ text: `${e.from_service} calls ${t.name}, which is marked ${t.lifecycle_status}.`, citation: first(e.citations) }];
      ex.path = edgePath(m, e);
      ex.scenario = t.lifecycle_status === 'DECOMMISSIONED'
        ? `${t.name} is decommissioned. The call either fails or reaches something nobody maintains or patches.`
        : `When ${t.name} is retired, this call breaks. Until then it depends on a service that may no longer get security fixes.`;
      conf = { confidence: 'scanner', reason: 'Lifecycle status comes from the service catalog in the model.' };
      break;
    }
    case 'R13': {
      const s = ctx.svc!;
      const cov = s.data.coverage;
      const ua = ctx.unknownAuth ?? [];
      const blind = cov.status === 'unknown';
      ex.facts = [{ text: `${cov.extracted_endpoints ?? s.endpoint_keys.length} of ${cov.expected_endpoints ?? 0} expected endpoints were extracted${blind ? ' (the expected count is a lower bound: part of the code could not be read)' : cov.estimated ? ' (expected count is estimated)' : ''}.` }];
      if (cov.notes) ex.facts.push({ text: `Coverage note: ${String(cov.notes).replace(/\.$/, '')}.` });
      if (ua.length) ex.facts.push({ text: `${ua.length} endpoint(s) have unknown authentication: ${list(ua, 6)}.` });
      ex.path = [s.name];
      ex.scenario = 'Rules only see what was extracted. Problems in missing endpoints, or in endpoints whose authentication is unknown, are invisible here.';
      conf = { confidence: 'scanner', reason: 'Counts come from the scanner and the extraction run.' };
      break;
    }
    case 'R15':
    case 'R16':
    case 'R17':
    case 'R18':
    case 'R19':
    case 'R20':
    case 'R21':
    case 'R23':
    case 'R24': {
      conf = explainCrypto(m, rule, ctx, ex, st);
      break;
    }
    case 'R22': {
      const ts = ctx.trails ?? [];
      ex.facts = [
        { text: `The crypto step runs ${list((ctx.conditions ?? []).map(code), 3)}.` },
        ...ts.slice(0, 6).map((t: any) => ({ text: `${code(t.field)} (${t.sensitivity}): ${t.steps.filter((s: any) => s.state === 'conditional').map((s: any) => `${s.carried === 'stored' ? 'stored by' : 'sent to'} ${s.service} ${s.title}`).join('; ')}` })),
      ];
      ex.path = [ep!.service, op];
      ex.scenario = `A request without the header or flag (or with it switched off) skips the protection, and ${list(ts.map((t: any) => code(t.field)), 4)} ${ts.some((t: any) => t.steps.some((s: any) => s.carried === 'stored')) ? 'end up stored' : 'travel on'} in cleartext. Callers decide whether the data is protected.`;
      conf = { confidence: 'scanner', reason: 'The condition and the crypto call come from the code; that the field passes through the crypto call is inferred from the order of steps.' };
      break;
    }
    case 'R14': {
      const us = ctx.unresolved ?? [];
      ex.facts = us.slice(0, 8).map((e) => ({ text: `${e.method ?? e.protocol} ${e.path ?? ''}: ${e.resolution.at(-1)}`, citation: first(e.citations) }));
      ex.path = [ctx.svc?.name ?? us[0]?.from_service ?? ''];
      ex.scenario = us.some((e) => e.status === 'unmapped')
        ? 'Flows stop where a call reaches a service that was not uploaded, so what that service does with the data (its checks, stores and further calls) is not traced.'
        : 'Calls that cannot be linked are left out of flows and attack paths, so data reaching other services through them is not traced.';
      conf = { confidence: 'scanner', reason: 'Reported by the linker.' };
      break;
    }
  }
  if ((st === 'python' || st === 'go' || st === 'dotnet') && !/^R1[5-9]$|^R2[0134]$/.test(rule)) ex.fix = stackFix(rule, st, ctx) ?? ex.fix;
  if (d && isSocket(d.protocol) && /^R0[1-4]$/.test(rule)) ex.fix = socketFix(rule, st, ctx) ?? ex.fix;
  if (ctx.signIn) ex.fix = { summary: 'Leave it open, and limit attempts per account and per address (rate limiting, lockout or a challenge after repeated failures). Mark the finding as accepted once that is in place.' };
  ex.confidence_reason = conf.reason;
  // Show each piece of evidence once: a later fact that cites the same lines keeps its text but drops the citation.
  const seen = new Set<string>();
  ex.facts = ex.facts.filter((f) => f.text).map((f) => {
    if (!f.citation) return f;
    const k = `${f.citation.file_path}:${f.citation.line_start}`;
    if (seen.has(k)) return { text: f.text };
    seen.add(k);
    return f;
  });
  return { confidence: conf.confidence, explanation: ex };
}
