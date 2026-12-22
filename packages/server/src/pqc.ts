/**
 * Post-quantum readiness: which quantum-vulnerable crypto to migrate first. The order comes from two questions:
 * does it keep data secret (traffic or ciphertext recorded today can be decrypted once a quantum computer exists), and
 * will that data still be sensitive by then. Signatures cannot be harvested, so they come after.
 * Dates: NIST IR 8547 (final, October 2026), tables 2 and 4: every quantum-vulnerable signature and key-establishment
 * scheme, at any key size, is deprecated after 2030 and disallowed after 2035.
 */
import { DEFAULT_DATA_LIFETIME_YEARS, isSymmetric, quantumSafe } from '@strataview/schema';
import type { Model } from './model.ts';

export const PQC_TIMELINE = { deprecated_after: 2030, disallowed_after: 2035, source: 'NIST IR 8547, October 2026', url: 'https://csrc.nist.gov/pubs/ir/8547/final' };
/** For a sensitivity tag with no lifetime of its own (an org's custom tag). */
const OTHER_LIFETIME = 10;

export type Usage = 'confidentiality' | 'authentication' | 'unknown';
export type Wave = 'first' | 'next' | 'later' | 'unknown';
export interface Protected { name: string; tag: string; where: string }

const known = (v: unknown) => v != null && v !== '' && v !== 'Unknown';

/** The recorded value, else derived from the algorithm (certificates and keys carry one too). */
export function effectiveQuantumSafe(a: any): boolean | 'Unknown' {
  if (typeof a.quantum_safe === 'boolean') return a.quantum_safe;
  return known(a.algorithm) ? quantumSafe(a.algorithm, a.key_size) ?? 'Unknown' : 'Unknown';
}

/** Whether an asset keeps data secret or proves who made it. RSA does both, so the primitive and operations decide. */
export function usageOf(a: any): Usage {
  if (a.asset_type === 'certificate') return 'authentication';
  if (isSymmetric(a.algorithm)) return 'confidentiality';
  const p = String(a.primitive ?? '');
  if (p === 'signature') return 'authentication';
  if (['pke', 'key-agree', 'kem'].includes(p)) return 'confidentiality';
  if (['ECDSA', 'EdDSA', 'DSA'].includes(a.algorithm)) return 'authentication';
  if (['ECDH', 'ECIES', 'DH', 'ElGamal'].includes(a.algorithm)) return 'confidentiality';
  const fns: string[] = a.crypto_functions ?? [];
  if (fns.some((f) => /encrypt|decrypt|wrap|encapsulate|decapsulate/i.test(f))) return 'confidentiality';
  if (fns.some((f) => /^(sign|verify)$/i.test(f))) return 'authentication';
  if (a.purpose === 'field_encryption') return 'confidentiality';
  if (['token_signing', 'token_verification', 'integrity'].includes(a.purpose)) return 'authentication';
  return 'unknown';
}

const isSensitive = (t: unknown) => known(t) && !['Public', 'Internal'].includes(String(t));
function collect(fields: any[] | undefined, where: string, out: Protected[], prefix = '') {
  for (const f of fields ?? []) {
    const name = prefix ? `${prefix}.${f.name}` : f.name;
    if (isSensitive(f.sensitivity)) out.push({ name, tag: f.sensitivity, where });
    collect(f.children, where, out, name);
  }
}

/** Endpoint an asset is used from: its own binding, or the caller of the outbound call it is bound to. */
export function endpointOf(m: Model, a: any) {
  const key = a.bound_to?.kind === 'endpoint' ? a.bound_to.key : a.bound_to?.kind === 'outbound_call' ? m.calls.get(a.bound_to.key)?.source_endpoint : null;
  return key ? m.endpoints.get(key) ?? null : null;
}

/** Sensitive data that passes the asset, or null when the model does not know what it is used on. */
export function protectedData(m: Model, a: any): Protected[] | null {
  const out: Protected[] = [];
  let found = false;
  const b = a.bound_to;
  const ep = b?.kind === 'endpoint' ? m.endpoints.get(b.key) : null;
  const call = b?.kind === 'outbound_call' ? m.calls.get(b.key) : null;
  const ds = b?.kind === 'datastore' ? m.datastores.get(b.key) : null;
  if (ep) { found = true; collect(ep.data.request_schema, 'request', out); collect(ep.data.response_schema, 'response', out); }
  if (call) { found = true; collect(call.request_fields, 'sent', out); collect(call.response_fields, 'received', out); }
  if (ds) { found = true; for (const c of ds.containers ?? []) collect(c.fields, c.name, out); }
  // Stored fields of the service recorded as encrypted with this algorithm.
  const alg = String(a.algorithm ?? '').toUpperCase();
  if (known(a.algorithm))
    for (const dk of m.services.get(a.service)?.datastore_keys ?? [])
      for (const c of m.datastores.get(dk)?.containers ?? [])
        for (const f of c.fields ?? [])
          if (f.encryption?.is_encrypted && f.encryption.algorithm && new RegExp(`(^|[^A-Z])${alg.replace(/[^A-Z0-9-]/g, '\\$&')}([^A-Z]|$)`).test(String(f.encryption.algorithm).toUpperCase())) {
            found = true;
            if (isSensitive(f.sensitivity)) out.push({ name: f.name, tag: f.sensitivity, where: c.name });
          }
  if (!found) return null;
  const seen = new Set<string>();
  return out.filter((x) => { const k = `${x.name}|${x.where}`; return seen.has(k) ? false : (seen.add(k), true); });
}

export const lifetimesOf = (m: Model): Record<string, number> => ({ ...DEFAULT_DATA_LIFETIME_YEARS, ...(m.taxonomy.data_lifetime_years ?? {}) });

/** What to move to. */
export function replacementFor(a: any): string {
  if (isSymmetric(a.algorithm)) return 'AES-256';
  const u = usageOf(a);
  if (a.asset_type === 'certificate') return 'ML-DSA certificate, once your CA and clients support it';
  return u === 'confidentiality' ? 'ML-KEM-768, or a hybrid of X25519 and ML-KEM-768' : u === 'authentication' ? 'ML-DSA-65 (or SLH-DSA)' : 'ML-KEM for encryption, ML-DSA for signing';
}

/** Why an asset is in its migration group; null when it is not known to be quantum-vulnerable. */
export function assess(m: Model, a: any, now = new Date()) {
  if (effectiveQuantumSafe(a) !== false) return null;
  const usage = usageOf(a);
  const data = protectedData(m, a);
  const life = lifetimesOf(m);
  const year = now.getUTCFullYear();
  const until = (t: string) => year + (life[t] ?? OTHER_LIFETIME);
  const longLived = (data ?? []).filter((d) => until(d.tag) > PQC_TIMELINE.deprecated_after);
  const sensitive_until = data?.length ? Math.max(...data.map((d) => until(d.tag))) : null;
  const tags = (xs: Protected[]) => [...new Set(xs.map((x) => x.tag))].join(', ');
  const [wave, reason]: [Wave, string] =
    usage === 'authentication' ? ['later', a.asset_type === 'certificate' ? 'A certificate proves identity; recording traffic today does not help forge it later' : 'A signature cannot be harvested now and broken later']
      : usage === 'unknown' ? ['unknown', 'Not known whether it encrypts or signs']
        : data === null ? ['unknown', 'Encrypts something, but not linked to an endpoint, call or data store']
          : longLived.length ? ['first', `Encrypts ${tags(longLived)} data that stays sensitive until about ${Math.max(...longLived.map((d) => until(d.tag)))}; ciphertext recorded today can be decrypted later`]
            : data.length ? ['next', `Encrypts ${tags(data)} data expected to lose its value before ${PQC_TIMELINE.deprecated_after + 1}`]
              : ['next', 'Encrypts data with no sensitive fields recorded'];
  return { usage, wave, reason, data, long_lived: longLived, sensitive_until, replacement: replacementFor(a) };
}
