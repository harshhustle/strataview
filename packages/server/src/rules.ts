/**
 * Deterministic rules engine. Each finding has a stable id (rule|target) so triage decisions survive re-ingests,
 * a category (bucket) the reader recognises, OWASP API / CWE tags, and a structured explanation (explain.ts).
 * R08 (crown-jewel reach) is no longer a finding of its own: it is folded into R01 / R03 as impact and severity.
 */
import type { Model } from './model.ts';
import { sensitiveFields } from './model.ts';
import { buildFlow } from './flows.ts';
import { explain, type Confidence, type Ctx, type Explanation } from './explain.ts';

export type Bucket = 'authn_authz' | 'resource_authz' | 'data_exposure' | 'transport_secrets' | 'input' | 'lifecycle' | 'coverage';

export const BUCKETS: { key: Bucket; label: string; description: string }[] = [
  { key: 'authn_authz', label: 'Authentication & Authorization', description: 'Who may call an endpoint: missing login, missing role or scope checks, and user identity lost between services.' },
  { key: 'resource_authz', label: 'Resource-Level Authorization', description: 'Whether a caller may touch the specific object they asked for (IDOR / BOLA).' },
  { key: 'data_exposure', label: 'Sensitive data exposure', description: 'PII, card data and secrets returned, stored or published without protection.' },
  { key: 'transport_secrets', label: 'Transport & secrets', description: 'Plaintext connections and credentials kept in configuration.' },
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
  target_type: 'endpoint' | 'edge' | 'datastore' | 'service';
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
  R14: { title: 'Unresolved outbound calls', bucket: 'coverage', cwe: [], remediation: 'Add routing facts (env vars, hostnames) or map the host manually.' },
};

const isPublic = (v: string) => v === 'Public_Internet' || v === 'Partner_External';
const unknown = (x: any) => x == null || x === 'Unknown';
const WRITE = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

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
    if (pub && mech === 'None') {
      add('R01', {
        severity: admin || WRITE.has(d.method) ? 'High' : 'Medium', target_type: 'endpoint', target_key: ep.key, service: ep.service,
        description: `${d.method} ${d.path} is reachable from the internet (${ep.exposure ?? ep.visibility}) and requires no authentication.${d.authn?.notes ? ' ' + d.authn.notes : ''}`,
        citations: cites, related: [],
      }, { ep, leaked: sensitiveFields(d.response_schema, ['Secret', 'PCI', 'PII']) });
    }
    if (pub && mech && mech !== 'None' && (model === 'None' || model === 'Authenticated_Only' || unknown(model))) {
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
    const hasBody = (d.request_schema ?? []).some((f: any) => (f.location ?? 'body') === 'body') && WRITE.has(d.method);
    const lib = d.input_validation?.library;
    if (hasBody && (lib === 'None' || unknown(lib))) {
      add('R04', {
        severity: pub ? 'Medium' : 'Low', target_type: 'endpoint', target_key: ep.key, service: ep.service,
        description: `${d.method} ${d.path} accepts a request body with ${lib === 'None' ? 'no' : 'no detected'} validation.`,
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
    if (e.status === 'unresolved') {
      unresolvedBySvc.set(e.from_service, [...(unresolvedBySvc.get(e.from_service) ?? []), e]);
      continue;
    }
    if (e.tls === false && (e.crosses_trust_boundary || e.status === 'external' || (e.highest_sensitivity && ['PII', 'PCI', 'Secret'].includes(e.highest_sensitivity)))) {
      add('R06', {
        severity: e.status === 'external' || e.highest_sensitivity === 'PCI' || e.highest_sensitivity === 'Secret' ? 'High' : 'Medium',
        target_type: 'edge', target_key: e.key, service: e.from_service,
        description: `${e.from_service} calls ${e.to_service ?? e.external_name} over plain ${e.protocol === 'REST' ? 'HTTP' : e.protocol}${e.highest_sensitivity ? ` carrying ${e.highest_sensitivity} data` : ''}${e.crosses_trust_boundary ? ', crossing a trust boundary' : ''}.`,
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
    if (e.is_async && target && e.highest_sensitivity && ['PII', 'PCI', 'Secret'].includes(e.highest_sensitivity)) {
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
    add('R14', {
      severity: 'Low', target_type: 'service', target_key: svc, service: svc,
      description: `${list.length} outbound call(s) from ${svc} could not be linked: ${list.slice(0, 5).map((e) => e.resolution.at(-1)).join('; ')}${list.length > 5 ? '…' : ''}`,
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

  // Coverage
  for (const s of m.services.values()) {
    const cov = s.data.coverage;
    if (!cov?.expected_endpoints) continue;
    const extracted = cov.extracted_endpoints ?? s.endpoint_keys.length;
    const unknownKeys = s.endpoint_keys.filter((k) => unknown(m.endpoints.get(k)!.data.authn?.mechanism));
    const unknownAuth = unknownKeys.length;
    if (extracted / cov.expected_endpoints < 0.95 || unknownAuth > 0) {
      add('R13', {
        severity: extracted / cov.expected_endpoints < 0.8 ? 'Medium' : 'Info', target_type: 'service', target_key: s.name, service: s.name,
        description: `${extracted}/${cov.expected_endpoints} endpoints extracted${cov.estimated ? ' (count estimated)' : ''}; ${unknownAuth} endpoint(s) have unknown authentication.`,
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
    const floor = f.rule === 'R01' ? 'Critical' : 'High';
    if (rank[floor] < rank[f.severity]) f.severity = floor;
  }

  const order = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 };
  return out.sort((a, b) => order[a.severity] - order[b.severity] || a.rule.localeCompare(b.rule));
}
