/**
 * Threat model of one request flow, one service or the whole estate, generated from the org model: a data-flow diagram (DFD) and STRIDE
 * threats for its elements.
 *
 * Every threat comes from a template in CATALOGUE and gets a computed status:
 *  - mitigated: the control is recorded and cited in code. A control with no code location counts as unknown.
 *  - open: the model says the control is missing; the matching findings are attached.
 *  - unknown: the model cannot tell. Listed, never hidden.
 * A template that does not apply to a target returns null and is not listed.
 *
 * A status depends only on the target, never on the scope it is looked at from, and a threat's id is
 * `template|target key`, so the same threat keeps its id across scopes and re-scans.
 *
 * The threats are written for StrataView's own facts. `threagile` names the built-in risk rule of Threagile
 * (https://github.com/Threagile/threagile, MIT) that covers the same threat; no text or code was copied from it.
 */
import type { Model, Ep, Svc } from './model.ts';
import { highestSensitivity, isTriggered, sensitiveFields, viaApp } from './model.ts';
import { clientApp, isSocket, isSocketPush, type Edge } from './linker.ts';
import type { Finding } from './rules.ts';
import { buildFlow } from './flows.ts';
import { assess } from './pqc.ts';
import { endpointCrypto } from './crypto-view.ts';
import { isRead } from './tables.ts';

export type Stride = 'Spoofing' | 'Tampering' | 'Repudiation' | 'Information disclosure' | 'Denial of service' | 'Elevation of privilege';
export type ThreatStatus = 'mitigated' | 'open' | 'unknown';
export const STRIDE: Stride[] = ['Spoofing', 'Tampering', 'Repudiation', 'Information disclosure', 'Denial of service', 'Elevation of privilege'];

type Target =
  | { kind: 'endpoint'; key: string; ep: Ep }
  | { kind: 'edge'; key: string; edge: Edge }
  | { kind: 'datastore'; key: string; ds: any }
  | { kind: 'container'; key: string; ds: any; container: any }
  | { kind: 'service'; key: string; svc: Svc }
  | { kind: 'secret'; key: string; svc: Svc; secret: any }
  | { kind: 'crypto_asset'; key: string; asset: any };
type TargetOf<K extends Target['kind']> = Extract<Target, { kind: K }>;

interface Verdict { status: ThreatStatus; reason: string; citations?: any[]; needs?: string }

interface TemplateInfo {
  id: string;
  stride: Stride;
  target: Target['kind'];
  title: string;
  threat: string;
  mitigation: string;
  cwe: string[];
  capec: string | null;
  /** StrataView rules that report the open state. */
  rules: string[];
  threagile: string | null;
}
export interface Template extends TemplateInfo { check: (m: Model, t: any) => Verdict | null }

const unknown = (x: any) => x == null || x === '' || x === 'Unknown';
const SENSITIVE = ['PII', 'PCI', 'Secret'];
const isPublic = (ep: Ep) => ep.visibility === 'Public_Internet' || ep.visibility === 'Partner_External';
const nice = (s: any) => String(s).replace(/_/g, ' ');
const listOf = (xs: string[], n = 5) => `${xs.slice(0, n).join(', ')}${xs.length > n ? ` and ${xs.length - n} more` : ''}`;
const def = <K extends Target['kind']>(t: Omit<TemplateInfo, 'target'> & { target: K; check: (m: Model, t: TargetOf<K>) => Verdict | null }): Template => t;

const idParamsOf = (path: string) => [...path.matchAll(/\{([^}]+)\}/g)].map((x) => x[1]).filter((p) => /id$|Id$|_id$|^id$|number$|No$/i.test(p));
const writersOf = (ds: any, container: string): string[] => (ds.access ?? []).filter((a: any) => a.container === container && !isRead(a.operation)).map((a: any) => a.endpoint);
const sensitiveIn = (c: any): any[] => (c.fields ?? []).filter((f: any) => SENSITIVE.includes(f.sensitivity));
/** Findings by target and crypto assets by what they are bound to, built once per model. */
const indexes = new WeakMap<Model, { findings: Map<string, Finding[]>; bound: Map<string, any[]> }>();
function indexOf(m: Model) {
  let x = indexes.get(m);
  if (!x) {
    x = { findings: new Map(), bound: new Map() };
    const put = <V>(map: Map<string, V[]>, k: string, v: V) => { const a = map.get(k); if (a) a.push(v); else map.set(k, [v]); };
    for (const f of m.findings) put(x.findings, f.target_key, f);
    for (const a of m.crypto.values()) if (a.bound_to?.key) put(x.bound, a.bound_to.key, a);
    indexes.set(m, x);
  }
  return x;
}
const findingsOn = (m: Model, rules: string[], key: string) => (indexOf(m).findings.get(key) ?? []).filter((f) => rules.includes(f.rule));

/** A service-wide control as recorded: covers everything, exists somewhere, confirmed absent, or not known. */
function controlOf(c: any): { state: 'all' | 'some' | 'none' | 'unknown'; what: string; citations: any[] } {
  const what = c?.library ? nice(c.library) : 'a control';
  return { state: c?.detected === true ? (c.coverage === 'all' ? 'all' : 'some') : c?.detected === false ? 'none' : 'unknown', what, citations: c?.citations ?? [] };
}
/** What an outside caller goes through first: a gateway or the app that makes the call; null when nothing in the map. */
const frontOf = (ep: Ep): string | null => viaRoute(ep)?.[1] ?? viaApp(ep);
const viaRoute = (ep: Ep) => /^via (\S+) route (.+)$/.exec(ep.exposure ?? '');

/** Transport security of a call: its TLS flag, overruled by a TLS weakness (R19) bound to the same call. */
function transport(m: Model, e: Edge): Verdict {
  const weak = (indexOf(m).bound.get(e.call_key) ?? []).flatMap((a) => findingsOn(m, ['R19'], a.key))[0];
  if (weak) return { status: 'open', reason: `TLS is used but weakened. ${weak.description}`, citations: weak.citations };
  if (e.tls === true) return { status: 'mitigated', reason: 'The call uses TLS', citations: e.citations };
  if (e.tls === false) return { status: 'open', reason: `The call uses plain ${e.protocol === 'REST' ? 'HTTP' : e.protocol}`, citations: e.citations };
  return { status: 'unknown', reason: 'The scanner could not tell whether this call uses TLS', needs: 'tls on the outbound call' };
}

export const CATALOGUE: Template[] = [
  def({
    id: 'TM-S-01', stride: 'Spoofing', target: 'endpoint', title: 'Caller pretends to be someone else',
    threat: 'Anyone who can reach the endpoint can act as any user or service.', mitigation: 'Require authentication on the endpoint.',
    cwe: ['CWE-306'], capec: 'CAPEC-151', rules: ['R01'], threagile: 'missing-authentication',
    check: (_m, { ep }) => {
      if (isTriggered(ep.data.protocol)) return null;
      const a = ep.data.authn;
      if (unknown(a?.mechanism)) return { status: 'unknown', reason: 'How callers authenticate is not known', needs: 'authn.mechanism on the endpoint' };
      if (a.mechanism === 'None') return { status: 'open', reason: `No authentication${isPublic(ep) ? ', and it is reachable from outside' : '; reachable from inside the network'}`, citations: [...(a.citations ?? []), ...(ep.data.citations ?? [])] };
      return { status: 'mitigated', reason: `Callers authenticate with ${nice(a.mechanism)}`, citations: a.citations };
    },
  }),
  def({
    id: 'TM-S-02', stride: 'Spoofing', target: 'crypto_asset', title: 'Forged token is accepted',
    threat: 'An attacker makes or alters a JWT and the service trusts its claims.', mitigation: 'Verify every signature against an explicit list of allowed algorithms.',
    cwe: ['CWE-347'], capec: 'CAPEC-196', rules: ['R18'], threagile: null,
    check: (m, { asset: a }) => {
      if (!a.jwt && a.algorithm !== 'none') return null;
      const bad = findingsOn(m, ['R18'], a.key)[0];
      if (bad) return { status: 'open', reason: bad.description, citations: a.citations };
      if (a.jwt?.verifies === true) return { status: 'mitigated', reason: `Signatures are verified, only ${listOf(a.jwt.algorithms ?? [])} allowed`, citations: a.citations };
      if (a.purpose === 'token_signing') return null; // issues tokens; the verifier is where forging matters
      return { status: 'unknown', reason: 'Whether the token signature is verified is not known', needs: 'jwt.verifies on the crypto asset' };
    },
  }),
  def({
    id: 'TM-S-03', stride: 'Spoofing', target: 'edge', title: 'Downstream service cannot tell which user is acting',
    threat: 'The called service trusts the caller for everything, so one user can act on another through it.', mitigation: "Forward the user's token, or exchange it for one meant for the called service.",
    cwe: ['CWE-441'], capec: null, rules: ['R07'], threagile: 'missing-identity-propagation',
    check: (m, { edge: e }) => {
      const from = e.from_endpoint ? m.endpoints.get(e.from_endpoint) : null;
      const mech = from?.data.authn?.mechanism;
      if (!from || unknown(mech) || mech === 'None' || e.is_async || !e.to_service) return null;
      const p = e.auth?.identity_propagation;
      if (p === 'none' || p === 'service_credential') return { status: 'open', reason: p === 'none' ? 'The call sends no credentials' : 'The call sends only a service credential', citations: e.citations };
      if (!unknown(p) && /user|exchange|on_behalf/i.test(p)) return { status: 'mitigated', reason: `User identity is passed on (${nice(p)})`, citations: e.citations };
      return { status: 'unknown', reason: 'What identity the call carries is not known', needs: 'auth.identity_propagation on the outbound call' };
    },
  }),
  def({
    id: 'TM-S-04', stride: 'Spoofing', target: 'datastore', title: 'Someone else connects as the service',
    threat: 'Database credentials read from code or configuration let others log in as the service.', mitigation: 'Load credentials at run time from a secret manager.',
    cwe: ['CWE-798'], capec: null, rules: ['R10'], threagile: 'accidental-secret-leak',
    check: (_m, { ds }) => {
      const c = ds.connection ?? {};
      const cites = c.citations ?? ds.citations;
      if (c.has_literal_default_password) return { status: 'open', reason: 'A default password is written in configuration', citations: cites };
      if (c.credential_source === 'static_config') return { status: 'open', reason: 'Credentials are written in configuration', citations: cites };
      if (c.credential_source === 'none') return { status: 'open', reason: 'The connection uses no credentials', citations: cites };
      if (c.credential_source === 'secret_manager') return { status: 'mitigated', reason: 'Credentials come from a secret manager', citations: c.citations };
      if (c.credential_source === 'env') return { status: 'mitigated', reason: 'Credentials come from the environment, not from code', citations: c.citations };
      return { status: 'unknown', reason: 'Where the credentials come from is not known', needs: 'connection.credential_source on the data store' };
    },
  }),
  def({
    id: 'TM-T-01', stride: 'Tampering', target: 'endpoint', title: 'Malicious or malformed input is accepted',
    threat: 'Unchecked request data reaches business logic, queries or other services.', mitigation: 'Validate the request body against explicit constraints.',
    cwe: ['CWE-20'], capec: 'CAPEC-153', rules: ['R04'], threagile: null,
    check: (_m, { ep }) => {
      const d = ep.data;
      const socket = isSocket(d.protocol);
      if (!(socket || ['POST', 'PUT', 'PATCH', 'DELETE'].includes(d.method)) || !(d.request_schema ?? []).some((f: any) => (f.location ?? 'body') === (socket ? 'message' : 'body'))) return null;
      const v = d.input_validation;
      if (unknown(v?.library)) return { status: 'unknown', reason: `Whether the ${socket ? 'message' : 'body'} is validated is not known`, needs: 'input_validation.library on the endpoint' };
      if (v.library === 'None') return { status: 'open', reason: `The ${socket ? 'socket message' : 'request body'} is not validated`, citations: [...(v.citations ?? []), ...(d.citations ?? [])] };
      return { status: 'mitigated', reason: `The ${socket ? 'message' : 'request'} is validated with ${nice(v.library)}${v.constraints_summary ? ` (${v.constraints_summary})` : ''}`, citations: v.citations };
    },
  }),
  def({
    id: 'TM-T-02', stride: 'Tampering', target: 'edge', title: 'Traffic changed on the way across a trust boundary',
    threat: 'Someone on the network path alters requests or responses.', mitigation: 'Use TLS or mTLS on the connection.',
    cwe: ['CWE-319'], capec: 'CAPEC-94', rules: ['R06', 'R19'], threagile: 'unencrypted-communication',
    // A push uses the connection its client opened; that connection is assessed on the client's edge.
    check: (m, { edge: e }) => (isSocketPush(e.protocol) ? null : e.crosses_trust_boundary || e.status === 'external' ? transport(m, e) : null),
  }),
  def({
    id: 'TM-R-01', stride: 'Repudiation', target: 'service', title: 'No record of who changed sensitive data',
    threat: 'A user or operator denies a change and nothing proves otherwise.', mitigation: 'Write an audit event with user, action and object for every sensitive change.',
    cwe: ['CWE-778'], capec: null, rules: [], threagile: null,
    check: (m, { svc }) => {
      const mine = new Set(svc.endpoint_keys);
      const writes = [...m.datastores.values()].some((ds) => (ds.containers ?? []).some((c: any) => sensitiveIn(c).length && writersOf(ds, c.name).some((k) => mine.has(k))));
      if (!writes) return null;
      const c = controlOf(svc.data.audit_logging);
      if (c.state === 'all') return { status: 'mitigated', reason: `Sensitive changes are recorded (${c.what})`, citations: c.citations };
      if (c.state === 'none') return { status: 'open', reason: 'The service changes sensitive data and writes no audit log', citations: [...c.citations, ...(svc.data.citations ?? [])] };
      return { status: 'unknown', reason: c.state === 'some' ? `Audit logging exists (${c.what}), but nothing proves it covers every sensitive change` : 'The service changes sensitive data and the scanner found no audit logging', needs: 'audit_logging on the service (detected, coverage "all")', citations: c.citations };
    },
  }),
  def({
    id: 'TM-I-01', stride: 'Information disclosure', target: 'endpoint', title: 'Response gives away sensitive fields',
    threat: 'Callers receive personal data, card data or secrets they do not need.', mitigation: 'Return a response type that leaves out or masks the sensitive fields.',
    cwe: ['CWE-213'], capec: null, rules: ['R05'], threagile: null,
    check: (_m, { ep }) => {
      const leaked = sensitiveFields(ep.data.response_schema, SENSITIVE);
      if (!leaked.length) return null;
      if (ep.data.response_filtering_notes) return { status: 'mitigated', reason: `Filtering is recorded: ${ep.data.response_filtering_notes}`, citations: ep.data.citations };
      return { status: 'open', reason: `Returns ${listOf(leaked.map((l) => `${l.path} (${l.tag})`))} with no masking recorded`, citations: ep.data.citations };
    },
  }),
  def({
    id: 'TM-I-02', stride: 'Information disclosure', target: 'edge', title: 'Sensitive data read in transit',
    threat: 'Someone on the network path reads the data this call carries.', mitigation: 'Use TLS or mTLS on the connection.',
    cwe: ['CWE-319'], capec: 'CAPEC-157', rules: ['R06', 'R19'], threagile: 'unencrypted-communication',
    check: (m, { edge: e }) => (!isSocketPush(e.protocol) && SENSITIVE.includes(e.highest_sensitivity ?? '') ? transport(m, e) : null),
  }),
  def({
    id: 'TM-I-03', stride: 'Information disclosure', target: 'edge', title: 'Sensitive data published to a less trusted consumer',
    threat: 'A consumer with weaker protection gets a copy of the data.', mitigation: 'Remove or tokenize the sensitive fields before publishing.',
    cwe: ['CWE-359'], capec: null, rules: ['R11'], threagile: null,
    check: (m, { edge: e }) => {
      const f = findingsOn(m, ['R11'], e.key)[0];
      return f ? { status: 'open', reason: f.description, citations: e.citations } : null;
    },
  }),
  def({
    id: 'TM-I-04', stride: 'Information disclosure', target: 'container', title: 'Stored sensitive data read directly',
    threat: 'A backup, a replica or database access gives away the data in plain text.', mitigation: 'Encrypt sensitive fields before storing them, and hash passwords.',
    cwe: ['CWE-311', 'CWE-312'], capec: null, rules: ['R09'], threagile: 'unencrypted-asset',
    check: (m, { ds, container: c }) => {
      const sens = sensitiveIn(c);
      if (!sens.length) return null;
      const plain = sens.filter((f) => !f.encryption?.is_encrypted);
      if (!plain.length) return { status: 'mitigated', reason: `${listOf(sens.map((f) => f.name))} ${sens.length === 1 ? 'is' : 'are'} encrypted per field`, citations: c.citations };
      const names = listOf(plain.map((f) => `${f.name} (${f.sensitivity})`));
      const atRest = ds.encryption_at_rest?.enabled ? '. The disk is encrypted, which does not stop someone with database access' : '';
      const guarded = writersOf(ds, c.name).filter((k) => m.endpoints.get(k)?.crypto_local || (m.edgesByEndpoint.get(k) ?? []).some((e) => e.categories?.includes('crypto')));
      if (guarded.length) return { status: 'unknown', reason: `${names}: a crypto step runs in ${listOf(guarded.map((k) => k.split('|').slice(1).join(' ')), 2)} before the write, but nothing proves it covers these fields${atRest}`, needs: 'fields[].encryption on the container' };
      return { status: 'open', reason: `${names} stored with no field-level encryption found${atRest}`, citations: c.citations };
    },
  }),
  def({
    id: 'TM-I-05', stride: 'Information disclosure', target: 'datastore', title: 'Database traffic read on the network',
    threat: 'Someone on the network path reads queries, results or the login.', mitigation: 'Turn on TLS for the database connection.',
    cwe: ['CWE-319'], capec: 'CAPEC-157', rules: ['R06'], threagile: 'unencrypted-communication',
    check: (_m, { ds }) => {
      const c = ds.connection ?? {};
      if (c.tls === true) return { status: 'mitigated', reason: 'The connection uses TLS', citations: c.citations };
      if (c.tls === false) return { status: 'open', reason: 'TLS is turned off for the connection', citations: c.citations ?? ds.citations };
      return { status: 'unknown', reason: 'Whether the connection uses TLS is not known', needs: 'connection.tls on the data store' };
    },
  }),
  def({
    id: 'TM-I-06', stride: 'Information disclosure', target: 'crypto_asset', title: 'Weak cryptography is broken',
    threat: 'An attacker recovers data, passwords or secrets that weak cryptography was meant to protect.', mitigation: 'Use current algorithms, key sizes and password hashing.',
    cwe: ['CWE-327', 'CWE-326'], capec: 'CAPEC-97', rules: ['R15', 'R16', 'R17', 'R20'], threagile: null,
    check: (m, { asset: a }) => {
      if ((a.asset_type ?? 'algorithm') !== 'algorithm' || ['non_security', 'id_generation'].includes(a.purpose) || a.algorithm === 'none') return null;
      const bad = findingsOn(m, ['R15', 'R16', 'R17', 'R20'], a.key);
      if (bad.length) return { status: 'open', reason: bad.map((f) => f.description).join(' '), citations: a.citations };
      const missing = unknown(a.algorithm) ? 'algorithm' : a.algorithm === 'AES' && unknown(a.mode) ? 'mode' : ['RSA', 'DH', 'DSA'].includes(a.algorithm) && a.key_size == null ? 'key_size' : ['EC', 'ECDSA', 'ECDH'].includes(a.algorithm) && unknown(a.curve) && a.key_size == null ? 'curve' : null;
      if (missing) return { status: 'unknown', reason: `The ${nice(missing)} is not known, so its strength cannot be judged`, needs: `${missing} on the crypto asset` };
      return { status: 'mitigated', reason: `${a.name ?? a.algorithm} has no known weakness`, citations: a.citations };
    },
  }),
  def({
    id: 'TM-I-07', stride: 'Information disclosure', target: 'secret', title: 'Secret read from the repository',
    threat: 'Anyone with the source code has a working secret.', mitigation: 'Remove the default value, load it at run time and rotate it.',
    cwe: ['CWE-798'], capec: null, rules: ['R10'], threagile: 'accidental-secret-leak',
    check: (_m, { secret: s }) => {
      if (s.has_literal_default === true) return { status: 'open', reason: 'Configuration contains a literal default value', citations: s.citations };
      if (s.has_literal_default === false) return { status: 'mitigated', reason: `Loaded from ${nice(s.provider)}, with no default in the repository`, citations: s.citations };
      return { status: 'unknown', reason: 'Whether configuration contains a default value is not known', needs: 'secret_management[].has_literal_default on the service' };
    },
  }),
  def({
    id: 'TM-D-01', stride: 'Denial of service', target: 'service', title: 'Service exhausted by too many requests',
    threat: 'Anyone outside can send enough requests to slow or stop the service.', mitigation: 'Limit requests per caller at the gateway or in the service.',
    cwe: ['CWE-770'], capec: 'CAPEC-125', rules: [], threagile: 'dos-risky-access-across-trust-boundary',
    check: (m, { svc }) => {
      const pub = svc.endpoint_keys.map((k) => m.endpoints.get(k)!).filter(isPublic);
      if (!pub.length) return null;
      const own = controlOf(svc.data.rate_limiting);
      if (own.state === 'all') return { status: 'mitigated', reason: `Requests are limited (${own.what})`, citations: own.citations };
      // Limited before it arrives: every public endpoint sits behind a gateway that limits everything.
      const gws = [...new Set(pub.map((e) => viaRoute(e)?.[1] ?? ''))];
      const at = gws.map((g) => controlOf(m.services.get(g)?.data.rate_limiting));
      if (gws.every(Boolean) && at.every((c) => c.state === 'all')) return { status: 'mitigated', reason: `Requests are limited at ${gws.join(', ')} (${at[0].what})`, citations: at.flatMap((c) => c.citations) };
      if (own.state === 'none' && gws.every((g, i) => !g || at[i].state === 'none')) return { status: 'open', reason: 'The service is reachable from outside and nothing limits requests', citations: [...own.citations, ...(svc.data.citations ?? [])] };
      const some = [own, ...at].find((c) => c.state === 'some' || c.state === 'all');
      return { status: 'unknown', reason: some ? `Rate limiting exists (${some.what}), but nothing proves it covers every public endpoint` : 'The service is reachable from outside and the scanner found no rate limiting', needs: 'rate_limiting on the service or its gateway (detected, coverage "all")', citations: some?.citations };
    },
  }),
  def({
    id: 'TM-E-01', stride: 'Elevation of privilege', target: 'endpoint', title: 'Any signed-in caller can use the function',
    threat: 'A normal user reaches a function meant for another role.', mitigation: 'Check a role, scope or policy that fits the operation.',
    cwe: ['CWE-862'], capec: 'CAPEC-122', rules: ['R02'], threagile: null,
    check: (_m, { ep }) => {
      const mech = ep.data.authn?.mechanism;
      // No login at all is TM-S-01. Opening a socket is not a function to authorize; its messages are.
      if (isTriggered(ep.data.protocol) || mech === 'None' || ep.data.handshake) return null;
      const z = ep.data.authz;
      if (unknown(z?.model)) return { status: 'unknown', reason: 'What callers are allowed to do is not known', needs: 'authz.model on the endpoint' };
      if (z.model === 'None' || z.model === 'Authenticated_Only') return { status: 'open', reason: z.model === 'None' ? 'No authorization check' : 'Any signed-in caller is allowed', citations: [...(z.citations ?? []), ...(ep.data.citations ?? [])] };
      return { status: 'mitigated', reason: `Access is checked with ${nice(z.model)}${z.rules?.length ? `: ${listOf(z.rules, 2)}` : ''}`, citations: z.citations };
    },
  }),
  def({
    id: 'TM-E-02', stride: 'Elevation of privilege', target: 'endpoint', title: "Caller reaches another user's object",
    threat: 'Changing the id in the request returns or changes an object the caller does not own.', mitigation: 'Check that the caller owns, or may access, the object before using it.',
    cwe: ['CWE-639'], capec: 'CAPEC-122', rules: ['R03'], threagile: null,
    check: (_m, { ep }) => {
      const ids = idParamsOf(ep.data.path);
      if (isTriggered(ep.data.protocol) || !ids.length) return null;
      const z = ep.data.authz ?? {};
      if (z.ownership_check === true || z.model === 'Resource_Ownership_Check' || z.model === 'Tenant_Isolation') return { status: 'mitigated', reason: 'Ownership or tenant is checked', citations: z.citations };
      const which = ids.map((p) => `{${p}}`).join(', ');
      if (z.ownership_check === false) return { status: 'open', reason: `${which} comes from the caller and ownership is not checked`, citations: [...(z.citations ?? []), ...(ep.data.citations ?? [])] };
      return { status: 'unknown', reason: `${which} comes from the caller; no ownership check was found, and nobody has confirmed there is none`, needs: 'authz.ownership_check on the endpoint' };
    },
  }),
  def({
    id: 'TM-T-03', stride: 'Tampering', target: 'container', title: 'Another service changes the data directly',
    threat: 'A second service writes to the store and bypasses the checks of the service that owns it.', mitigation: "Send changes through the owning service, or give the second service its own store.",
    cwe: ['CWE-668'], capec: null, rules: [], threagile: 'unguarded-direct-datastore-access',
    check: (m, { ds, container: c }) => {
      const others = [...new Set(writersOf(ds, c.name).map((k) => m.endpoints.get(k)?.service).filter((s): s is string => !!s && s !== ds.service))];
      return others.length ? { status: 'open', reason: `${listOf(others)} ${others.length === 1 ? 'writes' : 'write'} to a store owned by ${ds.service}`, citations: c.citations ?? ds.citations } : null;
    },
  }),
  def({
    id: 'TM-I-08', stride: 'Information disclosure', target: 'crypto_asset', title: 'Encrypted data recorded now, decrypted later',
    threat: 'Someone records ciphertext today and decrypts it once a quantum computer can.', mitigation: 'Move to ML-KEM, or a hybrid of X25519 and ML-KEM.',
    cwe: ['CWE-327'], capec: null, rules: ['R23'], threagile: null,
    check: (m, { asset: a }) => {
      const f = findingsOn(m, ['R23'], a.key)[0];
      if (f) return { status: 'open', reason: f.description, citations: a.citations };
      const q = assess(m, a);
      return q?.wave === 'unknown' ? { status: 'unknown', reason: `Not quantum-safe. ${q.reason}`, needs: 'purpose and bound_to on the crypto asset' } : null;
    },
  }),
  def({
    id: 'TM-I-09', stride: 'Information disclosure', target: 'endpoint', title: 'Protection skipped when a flag or header is off',
    threat: 'The data goes out or is stored in clear text on the path where the protection does not run.', mitigation: 'Protect on every path, or reject the request when protection cannot run.',
    cwe: ['CWE-693'], capec: null, rules: ['R22'], threagile: null,
    check: (m, { ep }) => { const f = findingsOn(m, ['R22'], ep.key)[0]; return f ? { status: 'open', reason: f.description, citations: f.citations.length ? f.citations : ep.data.citations } : null; },
  }),
  def({
    id: 'TM-I-10', stride: 'Information disclosure', target: 'crypto_asset', title: 'Cryptographic key read from the repository',
    threat: 'Anyone with the source code can decrypt data or sign tokens.', mitigation: 'Load the key at run time from a vault or KMS, and rotate it.',
    cwe: ['CWE-321'], capec: null, rules: ['R21'], threagile: 'accidental-secret-leak',
    check: (m, { asset: a }) => {
      if (a.asset_type !== 'related-crypto-material' || /public|salt|vector|nonce/i.test(a.material?.type ?? '')) return null;
      const f = findingsOn(m, ['R21'], a.key)[0];
      if (f) return { status: 'open', reason: f.description, citations: a.citations };
      const at = a.material?.stored_in;
      if (['vault', 'kms', 'keystore', 'env'].includes(at)) return { status: 'mitigated', reason: `The key comes from ${at === 'env' ? 'the environment' : `a ${at === 'kms' ? 'KMS' : at}`}, not from code`, citations: a.citations };
      return { status: 'unknown', reason: 'Where the key is stored is not known', needs: 'material.stored_in on the crypto asset' };
    },
  }),
  def({
    id: 'TM-D-02', stride: 'Denial of service', target: 'crypto_asset', title: 'Connections fail when a certificate expires',
    threat: 'Clients refuse the connection, or people turn verification off to get by.', mitigation: 'Renew the certificate automatically.',
    cwe: ['CWE-298'], capec: null, rules: ['R24'], threagile: null,
    check: (m, { asset: a }) => {
      if (a.asset_type !== 'certificate') return null;
      const f = findingsOn(m, ['R24'], a.key)[0];
      if (f) return { status: 'open', reason: f.description, citations: a.citations };
      const end = new Date(a.certificate?.not_after ?? NaN);
      return Number.isNaN(end.getTime()) ? { status: 'unknown', reason: 'When the certificate expires is not known', needs: 'certificate.not_after on the crypto asset' } : { status: 'mitigated', reason: `Valid until ${end.toISOString().slice(0, 10)}`, citations: a.citations };
    },
  }),
  def({
    id: 'TM-D-03', stride: 'Denial of service', target: 'edge', title: 'Call depends on a retired service',
    threat: 'The service stops getting fixes, then disappears, and the caller fails with it.', mitigation: 'Move the caller off the retired service.',
    cwe: ['CWE-1104'], capec: null, rules: ['R12'], threagile: null,
    check: (m, { edge: e }) => { const f = findingsOn(m, ['R12'], e.key)[0]; return f ? { status: 'open', reason: f.description, citations: e.citations } : null; },
  }),
  def({
    id: 'TM-E-03', stride: 'Elevation of privilege', target: 'service', title: 'Internal service reached without passing the gateway',
    threat: 'Callers skip the checks the gateway makes for everyone else.', mitigation: 'Expose the service only through the gateway.',
    cwe: ['CWE-923'], capec: null, rules: [], threagile: 'unguarded-access-from-internet',
    check: (m, { svc }) => {
      const pub = svc.endpoint_keys.map((k) => m.endpoints.get(k)!).filter(isPublic);
      if (!pub.length || svc.boundary_rank <= 1 || svc.tier === 'Frontend' || svc.tier === 'Gateway / BFF') return null;
      const routes = new Set(pub.map((e) => viaRoute(e)).map((r) => (r ? `${r[1]}|${r[2]}` : '')));
      const direct = pub.filter((e) => !viaRoute(e));
      if (direct.length) return { status: 'unknown', reason: `${direct.length} public ${direct.length === 1 ? 'endpoint has' : 'endpoints have'} no gateway route in the model`, needs: 'the gateway_route that leads to them, or a corrected visibility' };
      return { status: 'mitigated', reason: `Public endpoints are reached through ${[...new Set([...routes].map((r) => r.split('|')[0]))].join(', ')}`, citations: m.facts.filter((f) => f.kind === 'gateway_route' && routes.has(`${f.scope}|${f.name}`)).flatMap((f) => f.citations ?? []) };
    },
  }),
];

export interface Threat {
  /** `template|target key`: stable across scopes and re-scans. */
  id: string;
  template: string;
  stride: Stride;
  title: string;
  threat: string;
  mitigation: string;
  cwe: string[];
  capec: string | null;
  status: ThreatStatus;
  reason: string;
  /** For unknown threats: the fact that would settle it. */
  needs: string | null;
  /** Worst attached finding; an open threat without a finding is Low. Null unless open. */
  severity: Finding['severity'] | null;
  /** DFD element or flow the threat belongs to. */
  element: string;
  target: { kind: Target['kind']; key: string; label: string };
  citations: any[];
  /** The service that owns the target. */
  service: string;
  /** Where the target is in the code: the place to look to settle an unknown threat. */
  at: any[];
  /** catalogue, or who added it: a person, or an agent (then `confirmed` says whether a person agreed). */
  source: 'catalogue' | 'human' | 'llm';
  confirmed: boolean;
  decision: Decision | null;
  findings: { ref: string; id: string; rule: string; severity: string; status: string }[];
}
export interface Decision {
  status: 'Accepted' | 'Mitigated_Elsewhere' | 'Transferred' | 'Not_Applicable';
  rationale: string;
  owner: string | null;
  due: string | null;
  by: string;
  at: string;
  /** Computed status when it was decided. */
  status_then: ThreatStatus;
  /** Why it needs another look: the status changed since, or the due date passed. */
  revisit: string | null;
}
export interface DfdElement {
  id: string;
  type: 'process' | 'datastore' | 'external_entity';
  name: string;
  /** Trust boundary id; null for anything outside the org's own zones. */
  boundary: string | null;
  /** False: a neighbour, drawn for context. Its own threats are not listed. */
  in_scope: boolean;
  key: string | null;
  entry_points: string[];
  /** Estate scope: the services or data stores drawn as this one element. */
  members?: string[];
  note?: string;
}
export interface DfdFlow {
  id: string;
  from: string;
  to: string;
  label: string;
  tls: boolean | null;
  /** Sensitivity tags carried. */
  data: string[];
  crosses_boundary: boolean;
  edge_keys: string[];
}
export interface ThreatModel {
  scope: 'flow' | 'service' | 'estate';
  key: string;
  title: string;
  generated_at: string;
  boundaries: { id: string; label: string; rank: number }[];
  elements: DfdElement[];
  flows: DfdFlow[];
  threats: Threat[];
  /** needs_decision: open or unknown with no standing decision. unconfirmed: an agent added it and nobody agreed yet. */
  summary: { mitigated: number; open: number; unknown: number; needs_decision: number; decided: number; unconfirmed: number };
  /** What the diagram cannot show, so a reader does not take silence for safety. */
  gaps: string[];
}

const SEV = ['Info', 'Low', 'Medium', 'High', 'Critical'];
const epLabel = (m: Model, k: string) => { const d = m.endpoints.get(k)?.data; return d ? `${d.method} ${d.path}` : k; };
const edgeTarget = (e: Edge) => e.to_service ?? e.target_host ?? e.external_name ?? 'unresolved target';
const edgeLabel = (e: Edge) => `${e.from_service} → ${edgeTarget(e)}${e.path ? ` (${[e.method, e.path].filter(Boolean).join(' ')})` : ''}`;
/** `${env:NAME:default}` reads as its default, or as NAME when there is none. */
const plainName = (s: string) => s.replace(/\$\{(?:env|cfg):([^:}]+)(?::([^}]*))?\}/g, (_x, n, d) => d || n);

export interface TargetRef { kind: string; key: string; element: string; label: string; service: string; at: any[] }
/** What a model's threats can attach to, by `kind|key`: for threats people add. */
const targetIndex = new WeakMap<ThreatModel, Map<string, TargetRef>>();
export const targetsOf = (t: ThreatModel) => targetIndex.get(t)!;

class Builder {
  elements = new Map<string, DfdElement>();
  flows = new Map<string, DfdFlow>();
  targets = new Map<string, { t: Target; element: string; label: string }>();
  gaps = new Set<string>();
  constructor(private m: Model, private estate = false) {}
  private group = (service: string) => { const s = this.m.services.get(service); return `${s?.domain_cluster ?? service}|${s?.trust_boundary ?? ''}`; };
  /** Element ids. In estate scope, services share one element per domain and trust boundary, and so do their stores. */
  pid(name: string) { return this.estate ? `domain|${this.group(name)}` : `process|${name}`; }
  did(ds: any) { return this.estate ? `stores|${this.group(ds.service)}` : `datastore|${ds.key}`; }

  private put(e: DfdElement) {
    const cur = this.elements.get(e.id);
    if (!cur) { this.elements.set(e.id, e); return e; }
    cur.in_scope ||= e.in_scope;
    for (const p of e.entry_points) if (!cur.entry_points.includes(p)) cur.entry_points.push(p);
    for (const x of e.members ?? []) if (!cur.members!.includes(x)) cur.members!.push(x);
    return cur;
  }
  process(name: string, in_scope: boolean, entry?: string): string {
    const s = this.m.services.get(name);
    if (this.estate) return this.put({ id: this.pid(name), type: 'process', name: s?.domain_cluster ?? name, boundary: s?.trust_boundary ?? null, in_scope, key: null, entry_points: [], members: [name] }).id;
    return this.put({ id: this.pid(name), type: 'process', name, boundary: s?.trust_boundary ?? null, in_scope, key: name, entry_points: entry ? [entry] : [] }).id;
  }
  external(id: string, name: string, note?: string): string {
    return this.put({ id: `external|${id}`, type: 'external_entity', name, boundary: null, in_scope: false, key: null, entry_points: [], ...(note ? { note } : {}) }).id;
  }
  topic(name: string): string {
    return this.put({ id: `topic|${name}`, type: 'datastore', name, boundary: null, in_scope: false, key: null, entry_points: [], note: 'message topic' }).id;
  }
  datastore(ds: any, in_scope: boolean): string {
    const s = this.m.services.get(ds.service);
    if (this.estate) return this.put({ id: this.did(ds), type: 'datastore', name: `${s?.domain_cluster ?? ds.service} data`, boundary: s?.trust_boundary ?? null, in_scope, key: null, entry_points: [], members: [ds.key] }).id;
    return this.put({ id: this.did(ds), type: 'datastore', name: `${ds.engine}${ds.instance_name ? ` ${plainName(ds.instance_name)}` : ''}`, boundary: s?.trust_boundary ?? null, in_scope, key: ds.key, entry_points: [] }).id;
  }
  flow(from: string, to: string, x: { label: string; tls: boolean | null; data: string[]; edge?: string }): string {
    if (this.estate && from === to) return from; // inside one domain: no arrow, the threat belongs to the domain
    const id = `flow|${from}>${to}`;
    const a = this.elements.get(from)!.boundary, b = this.elements.get(to)!.boundary;
    const f = this.flows.get(id);
    if (!f) this.flows.set(id, { id, from, to, label: x.label, tls: x.tls, data: [...new Set(x.data)], crosses_boundary: a !== b, edge_keys: x.edge ? [x.edge] : [] });
    else {
      // Several calls between two elements are one arrow: it is only as safe as its weakest call.
      f.tls = f.tls === false || x.tls === false ? false : f.tls === null || x.tls === null ? null : true;
      for (const t of x.data) if (!f.data.includes(t)) f.data.push(t);
      if (x.edge && !f.edge_keys.includes(x.edge)) f.edge_keys.push(x.edge);
      const parts = f.label.split(', ');
      if (!parts.includes(x.label) && x.label) f.label = [...parts, x.label].filter(Boolean).join(', ');
    }
    return id;
  }
  /** The element a call ends at, and the arrow to it. */
  edge(e: Edge, inScopeTarget: boolean): string {
    const from = this.process(e.from_service, false);
    const to = e.to_service ? this.process(e.to_service, inScopeTarget)
      : e.status === 'external' ? this.external(`third-party|${e.external_name}`, String(e.external_name), isSocketPush(e.protocol) ? 'connected clients' : 'third party')
      : e.status === 'unmapped' ? this.external(`unmapped|${e.target_host}`, String(e.target_host), 'not in the map')
      : this.external(`unresolved|${e.from_service}`, 'Unresolved target', 'target not known');
    if (e.status === 'unmapped') this.gaps.add(`${e.target_host} is called but not in the map, so its own controls are not assessed`);
    if (e.status === 'unresolved') this.gaps.add(`${e.from_service}: a call could not be linked to a target (${e.resolution.at(-1)})`);
    if (e.status === 'service_only' && !isSocketPush(e.protocol)) this.gaps.add(`${edgeLabel(e)}: no endpoint of ${e.to_service} matches this call`);
    return this.flow(from, to, { label: e.is_async ? 'async' : e.protocol, tls: e.tls, data: SENSITIVE.includes(e.highest_sensitivity ?? '') ? [e.highest_sensitivity!] : [], edge: e.key });
  }
  target(t: Target, element: string, label: string) { this.targets.set(`${t.kind}|${t.key}`, { t, element, label }); }

  endpointTargets(key: string) {
    const ep = this.m.endpoints.get(key)!;
    const el = this.process(ep.service, true, key);
    this.target({ kind: 'endpoint', key, ep }, el, `${epLabel(this.m, key)} in ${ep.service}`);
    // Estate scope adds every service's assets in one go instead.
    if (!this.estate) for (const r of endpointCrypto(this.m, key)) this.cryptoTarget(this.m.crypto.get(r.key));
  }
  cryptoTarget(a: any) {
    if (a && (!a.status || a.status === 'active')) this.target({ kind: 'crypto_asset', key: a.key, asset: a }, this.pid(a.service), `${a.name ?? a.algorithm ?? a.key} in ${a.service}`);
  }
  serviceTargets(name: string) {
    const svc = this.m.services.get(name);
    if (!svc) return;
    this.target({ kind: 'service', key: name, svc }, this.pid(name), name);
    for (const s of svc.data.secret_management ?? []) this.target({ kind: 'secret', key: `${name}#${s.name ?? s.secret_type}`, svc, secret: s }, this.pid(name), `${s.name ?? s.secret_type} in ${name}`);
  }
  storeTargets(ds: any, only?: string) {
    const el = this.did(ds);
    this.target({ kind: 'datastore', key: ds.key, ds }, el, `${ds.engine}${ds.instance_name ? ` ${plainName(ds.instance_name)}` : ''} of ${ds.service}`);
    for (const c of ds.containers ?? []) if (!only || c.name === only) this.target({ kind: 'container', key: `${ds.key}#${c.name}`, ds, container: c }, el, `${c.kind} ${c.name} of ${ds.service}`);
  }
  storeFlow(service: string, ds: any, op: string | undefined, container?: string) {
    const tags = (ds.containers ?? []).filter((c: any) => !container || c.name === container).flatMap((c: any) => sensitiveIn(c).map((f) => f.sensitivity));
    return this.flow(this.pid(service), this.did(ds), { label: op ?? 'access', tls: ds.connection?.tls ?? null, data: tags });
  }

  finish(scope: ThreatModel['scope'], key: string, title: string): ThreatModel {
    const threats: Threat[] = [];
    if (this.estate) for (const e of this.elements.values()) if (e.members) e.note = `${e.members.length} ${e.type === 'process' ? 'service' : 'data store'}${e.members.length === 1 ? '' : 's'}`;
    for (const { t, element, label } of this.targets.values())
      for (const tpl of CATALOGUE) if (tpl.target === t.kind) { const x = evaluate(this.m, tpl, t, element, label); if (x) threats.push(x); }
    threats.sort(worstThreat);
    const used = new Set([...this.elements.values()].map((e) => e.boundary));
    const out: ThreatModel = {
      scope, key, title, generated_at: new Date().toISOString(),
      boundaries: this.m.taxonomy.trust_boundaries.filter((b) => used.has(b.id)).map(({ id, label, rank }) => ({ id, label, rank })),
      elements: [...this.elements.values()], flows: [...this.flows.values()], threats,
      summary: summarize(threats), gaps: [...this.gaps],
    };
    targetIndex.set(out, new Map([...this.targets].map(([k, x]) => [k, { kind: x.t.kind, key: x.t.key, element: x.element, label: x.label, service: ownerOf(x.t), at: placeOf(x.t) }])));
    return out;
  }
}

const RANK = { open: 0, unknown: 1, mitigated: 2 };
export const worstThreat = (a: Threat, b: Threat) => RANK[a.status] - RANK[b.status] || SEV.indexOf(b.severity ?? 'Info') - SEV.indexOf(a.severity ?? 'Info') || a.id.localeCompare(b.id);
export function summarize(ts: Threat[]): ThreatModel['summary'] {
  const mine = ts.filter((t) => t.confirmed);
  const n = (f: (t: Threat) => boolean) => mine.filter(f).length;
  const standing = (t: Threat) => !!t.decision && !t.decision.revisit;
  return {
    mitigated: n((t) => t.status === 'mitigated'), open: n((t) => t.status === 'open'), unknown: n((t) => t.status === 'unknown'),
    needs_decision: n((t) => t.status !== 'mitigated' && !standing(t)), decided: n(standing), unconfirmed: ts.length - mine.length,
  };
}
const ownerOf = (t: Target): string => t.kind === 'endpoint' ? t.ep.service : t.kind === 'edge' ? t.edge.from_service : t.kind === 'datastore' || t.kind === 'container' ? t.ds.service : t.kind === 'crypto_asset' ? t.asset.service : t.svc.name;
function placeOf(t: Target): any[] {
  const c = t.kind === 'endpoint' ? t.ep.data.citations : t.kind === 'edge' ? t.edge.citations : t.kind === 'datastore' ? t.ds.connection?.citations ?? t.ds.citations
    : t.kind === 'container' ? t.container.citations ?? t.ds.citations : t.kind === 'secret' ? t.secret.citations : t.kind === 'service' ? t.svc.data.citations : t.asset.citations;
  return (c ?? []).slice(0, 2);
}

function evaluate(m: Model, tpl: Template, t: Target, element: string, label: string): Threat | null {
  let v = tpl.check(m, t);
  if (!v) return null;
  if (v.status === 'mitigated' && !v.citations?.length) v = { status: 'unknown', reason: `${v.reason}, but no code location backs this up`, needs: 'a citation for the recorded control' };
  const keys = t.kind === 'datastore' ? [t.key, `${t.key}#transport`] : t.kind === 'edge' ? [t.key, ...(indexOf(m).bound.get(t.edge.call_key) ?? []).map((a) => a.key)] : [t.key];
  const fs = keys.flatMap((k) => findingsOn(m, tpl.rules, k));
  const { check: _c, rules: _r, target: _t, threagile: _g, id, ...info } = tpl;
  return {
    id: `${id}|${t.key}`, template: id, ...info, status: v.status, reason: v.reason, needs: v.needs ?? null,
    severity: v.status !== 'open' ? null : fs.reduce<Finding['severity']>((w, f) => (SEV.indexOf(f.severity) > SEV.indexOf(w) ? f.severity : w), 'Low'),
    element, target: { kind: t.kind, key: t.key, label },
    citations: (v.citations ?? []).slice(0, 3), service: ownerOf(t), at: placeOf(t), source: 'catalogue', confirmed: true, decision: null,
    findings: fs.map((f) => ({ ref: f.ref, id: f.id, rule: f.rule, severity: f.severity, status: f.status })),
  };
}

/** The entry endpoint and everything it reaches. Callers before the entry are drawn, but only the calls into the entry are assessed. */
export function flowThreats(m: Model, key: string): ThreatModel | null {
  const ep = m.endpoints.get(key);
  if (!ep) return null;
  const flow = buildFlow(m, key, 10, { upstream: true });
  const b = new Builder(m);
  const edges = new Map(m.edges.map((e) => [e.key, e]));
  const at = new Map<string, string>();
  for (const h of flow.hops) {
    if (h.kind === 'origin') {
      if (h.title === 'No known caller') { b.gaps.add('At least one caller chain ends inside the network with no known caller: who starts it is outside the model'); continue; }
      at.set(h.id, b.external(`origin|${h.title}`, h.title));
    } else if (h.kind === 'event') at.set(h.id, b.topic(h.title));
    else if (h.upstream) at.set(h.id, b.process(h.service, false, h.endpoint_key));
    else if (h.kind === 'endpoint') { at.set(h.id, b.pid(h.service)); b.endpointTargets(h.endpoint_key!); }
    if (h.truncated) b.gaps.add(`${h.service} ${h.title}: ${h.truncated} further step(s) past the depth limit`);
  }
  for (const h of flow.hops) {
    if (h.upstream || !h.parent) continue;
    const from = flow.hops.find((x) => x.id === h.parent)!;
    if (h.kind === 'datastore') {
      const ds = m.datastores.get(h.datastore_key!);
      b.datastore(ds, true);
      b.storeFlow(from.service, ds, h.operation, h.container);
      b.storeTargets(ds, h.container);
      continue;
    }
    const e = h.edge_key ? edges.get(h.edge_key) : undefined;
    if (e) b.target({ kind: 'edge', key: e.key, edge: e }, b.edge(e, h.kind === 'endpoint'), edgeLabel(e));
  }
  for (const l of flow.links) {
    const from = at.get(l.from), to = at.get(l.to);
    if (!from || !to) continue;
    const e = l.edge_key ? edges.get(l.edge_key) : undefined;
    const id = b.flow(from, to, { label: e ? (e.is_async ? 'async' : e.protocol) : '', tls: e?.tls ?? null, data: e && SENSITIVE.includes(e.highest_sensitivity ?? '') ? [e.highest_sensitivity!] : [], edge: e?.key });
    if (e && l.to === flow.entry_id) b.target({ kind: 'edge', key: e.key, edge: e }, id, edgeLabel(e));
  }
  for (const e of [...b.elements.values()]) if (e.type === 'process' && e.in_scope) b.serviceTargets(e.name);
  return b.finish('flow', key, `${ep.data.method} ${ep.data.path} (${ep.service})`);
}

/** A service, its data stores, and one hop out on either side. */
export function serviceThreats(m: Model, name: string): ThreatModel | null {
  const svc = m.services.get(name);
  if (!svc) return null;
  const b = new Builder(m);
  const self = b.process(name, true);
  for (const k of svc.endpoint_keys) {
    b.endpointTargets(k);
    const ep = m.endpoints.get(k)!;
    if (!isPublic(ep)) continue;
    const caller = ep.visibility === 'Partner_External' ? 'Partner' : 'Internet user';
    const who = b.external(`origin|${caller}`, caller);
    const gw = viaRoute(ep)?.[1];
    // The app's calls are drawn with the other edges; the user sits in front of the app.
    const app = viaApp(ep);
    const tags = [highestSensitivity(ep.data.request_schema), highestSensitivity(ep.data.response_schema)].filter((t): t is string => SENSITIVE.includes(t ?? ''));
    if (gw && gw !== name) { const g = b.process(gw, false); b.flow(who, g, { label: '', tls: null, data: tags }); b.flow(g, self, { label: 'route', tls: null, data: tags }); }
    else b.flow(who, app ? b.process(app, false) : self, { label: '', tls: null, data: tags });
  }
  if (clientApp(svc)) b.flow(b.external('origin|Internet user', 'Internet user'), self, { label: '', tls: null, data: [] });
  for (const e of m.edges) if (e.from_service === name || e.to_service === name) b.target({ kind: 'edge', key: e.key, edge: e }, b.edge(e, false), edgeLabel(e));
  for (const ds of m.datastores.values()) {
    const mine = (ds.access ?? []).filter((a: any) => m.endpoints.get(a.endpoint)?.service === name);
    if (ds.service !== name && !mine.length) continue;
    b.datastore(ds, true);
    if (mine.length) for (const a of mine) b.storeFlow(name, ds, a.operation, a.container);
    else b.storeFlow(name, ds, undefined);
    if (ds.service === name) b.storeTargets(ds);
    else for (const c of new Set<string>(mine.map((a: any) => a.container))) b.storeTargets(ds, c);
  }
  for (const k of svc.crypto_keys) b.cryptoTarget(m.crypto.get(k));
  b.serviceTargets(name);
  return b.finish('service', name, name);
}

/** The whole estate, one element per domain and trust boundary, with the threats of every service. Built once per model. */
const estates = new WeakMap<Model, ThreatModel>();
export function estateThreats(m: Model): ThreatModel {
  const hit = estates.get(m);
  if (hit) return hit;
  const b = new Builder(m, true);
  for (const s of m.services.values()) {
    b.process(s.name, true);
    b.serviceTargets(s.name);
    for (const k of s.crypto_keys) b.cryptoTarget(m.crypto.get(k));
  }
  for (const ep of m.endpoints.values()) {
    b.endpointTargets(ep.key);
    if (!isPublic(ep)) continue;
    const caller = ep.visibility === 'Partner_External' ? 'Partner' : 'Internet user';
    b.flow(b.external(`origin|${caller}`, caller), b.process(frontOf(ep) ?? ep.service, true), { label: '', tls: null, data: [] });
  }
  for (const e of m.edges) b.target({ kind: 'edge', key: e.key, edge: e }, b.edge(e, true), edgeLabel(e));
  for (const f of m.facts) if (f.kind === 'gateway_route' && m.services.has(f.scope)) {
    const to = [...m.endpoints.values()].find((ep) => viaRoute(ep)?.[1] === f.scope && viaRoute(ep)?.[2] === f.name)?.service;
    if (to) b.flow(b.process(f.scope, true), b.process(to, true), { label: 'route', tls: null, data: [] });
  }
  for (const ds of m.datastores.values()) {
    b.datastore(ds, true);
    b.storeTargets(ds);
    const by = new Set<string>((ds.access ?? []).map((a: any) => m.endpoints.get(a.endpoint)?.service).filter(Boolean));
    for (const s of by.size ? by : [ds.service]) b.storeFlow(s, ds, undefined);
  }
  const t = b.finish('estate', '', 'Whole estate');
  estates.set(m, t);
  return t;
}

export function buildThreats(m: Model, scope: string, key: string): ThreatModel | null {
  return scope === 'flow' ? flowThreats(m, key) : scope === 'service' ? serviceThreats(m, key) : scope === 'estate' ? estateThreats(m) : null;
}
