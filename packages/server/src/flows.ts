/**
 * End-to-end flow resolution from an entry endpoint: a depth-first walk over
 * execution steps (outbound calls -> linked edges -> target endpoints, DB steps
 * -> data store containers), plus a Markdown "Flow Security Dossier".
 */
import type { Model } from './model.ts';
import { sensitiveFields } from './model.ts';

export interface Hop {
  id: string;
  parent: string | null;
  depth: number;
  step_order: number | null;
  kind: 'endpoint' | 'datastore' | 'external' | 'unresolved' | 'service';
  service: string;
  title: string;
  endpoint_key?: string;
  datastore_key?: string;
  container?: string;
  operation?: string;
  edge_key?: string;
  repeat?: boolean;
  passport: {
    transport: string;
    authn: string;
    identity: string;
    authz: string;
    validation: string;
    at_rest: string;
  };
  request_fields: any[];
  response_fields: any[];
  warnings: string[];
}
export interface Flow {
  entry: string;
  hops: Hop[];
  summary: { hops: number; services: number; datastores: number; max_depth: number; warnings: number };
}

const fmtAuthz = (a: any) => (a ? `${a.model}${a.rules?.length ? `: ${a.rules.slice(0, 2).join('; ')}` : ''}` : 'Unknown');

export function buildFlow(m: Model, entryKey: string, maxDepth = 10): Flow {
  const hops: Hop[] = [];
  const entry = m.endpoints.get(entryKey);
  if (!entry) return { entry: entryKey, hops, summary: { hops: 0, services: 0, datastores: 0, max_depth: 0, warnings: 0 } };
  let n = 0;
  const onPath = new Set<string>();

  const epHop = (key: string, parent: Hop | null, depth: number, edge: any | null, order: number | null): Hop => {
    const ep = m.endpoints.get(key)!;
    const d = ep.data;
    const warnings: string[] = [];
    if (depth === 0) {
      const leaks = sensitiveFields(d.response_schema, ['Secret', 'PCI', 'PII']);
      if (leaks.length && !d.response_filtering_notes)
        warnings.push(`Response returns ${leaks.map((l) => `${l.path} (${l.tag})`).join(', ')} to the caller unmasked`);
    }
    if (edge?.auth?.identity_propagation === 'none' && d.authn?.mechanism && d.authn.mechanism !== 'None')
      warnings.push(`Caller sends no credentials but this endpoint expects ${d.authn.mechanism}`);
    if (edge?.tls === false && (edge.crosses_trust_boundary || edge.highest_sensitivity)) warnings.push('Plain-text transport');
    if (d.authn?.mechanism === 'None' && (ep.visibility === 'Public_Internet' || depth === 0)) warnings.push('No authentication');
    return {
      id: `h${n++}`,
      parent: parent?.id ?? null,
      depth,
      step_order: order,
      kind: 'endpoint',
      service: ep.service,
      title: `${d.method} ${d.path}`,
      endpoint_key: key,
      edge_key: edge?.key,
      passport: {
        transport: depth === 0 ? (ep.exposure ? `Internet → ${ep.exposure}` : ep.visibility) : edge?.tls === true ? 'TLS' : edge?.tls === false ? 'Plain HTTP' : 'Unknown',
        authn: d.authn?.mechanism ?? 'Unknown',
        identity: depth === 0 ? 'End user' : edge?.auth?.identity_propagation ?? 'Unknown',
        authz: fmtAuthz(d.authz),
        validation: d.input_validation?.library ?? 'Unknown',
        at_rest: '—',
      },
      request_fields: d.request_schema ?? [],
      response_fields: d.response_schema ?? [],
      warnings,
    };
  };

  const walk = (key: string, hop: Hop, depth: number) => {
    if (depth >= maxDepth) return;
    const ep = m.endpoints.get(key)!;
    const out = m.edgesByEndpoint.get(key) ?? [];
    const byCall = new Map<string, any[]>();
    for (const e of out) byCall.set(e.call_key, [...(byCall.get(e.call_key) ?? []), e]);
    type Step = { order: number; kind: 'call' | 'db'; ref: string; op?: string };
    const steps: Step[] = [];
    const usedCalls = new Set<string>();
    for (const s of ep.data.execution_steps ?? []) {
      if ((s.target_type === 'outbound_call' || s.step_type === 'Outbound_Call' || s.step_type === 'Publish_Event') && s.target_ref) {
        steps.push({ order: s.step_order, kind: 'call', ref: s.target_ref });
        usedCalls.add(s.target_ref);
      } else if ((s.target_type === 'datastore' || s.step_type === 'DB_Query') && s.target_ref)
        steps.push({ order: s.step_order, kind: 'db', ref: s.target_ref, op: s.operation ?? undefined });
    }
    for (const [ck, es] of byCall) if (!usedCalls.has(ck)) steps.push({ order: es[0].step_order ?? 999, kind: 'call', ref: ck });
    if (!steps.some((s) => s.kind === 'db'))
      for (const ds of m.datastores.values())
        for (const a of ds.access ?? []) if (a.endpoint === key) steps.push({ order: 900, kind: 'db', ref: `${ds.key}#${a.container}`, op: a.operation });
    steps.sort((a, b) => a.order - b.order);

    for (const s of steps) {
      if (s.kind === 'db') {
        const [dsKey, container] = s.ref.split('#');
        const ds = m.datastores.get(dsKey);
        if (!ds) continue;
        const cont = ds.containers?.find((c: any) => c.name === container);
        const enc = (cont?.fields ?? []).filter((f: any) => f.encryption?.is_encrypted).map((f: any) => f.name);
        const sens = (cont?.fields ?? []).filter((f: any) => ['PII', 'PCI', 'Secret'].includes(f.sensitivity));
        hops.push({
          id: `h${n++}`, parent: hop.id, depth: depth + 1, step_order: s.order, kind: 'datastore', service: ds.service,
          title: `${s.op ?? 'access'} ${ds.engine} ${container}`, datastore_key: dsKey, container, operation: s.op,
          passport: {
            transport: ds.connection?.tls === true ? 'TLS' : ds.connection?.tls === false ? 'TLS disabled' : 'Unknown',
            authn: ds.connection?.auth_method ?? ds.connection?.credential_source ?? 'Unknown',
            identity: 'Service credential',
            authz: '—',
            validation: '—',
            at_rest: `${ds.encryption_at_rest?.enabled ? 'Encrypted' : 'Not recorded'}${enc.length ? `; field-encrypted: ${enc.join(', ')}` : ''}`,
          },
          request_fields: [], response_fields: cont?.fields ?? [],
          warnings: sens.filter((f: any) => !f.encryption?.is_encrypted).length
            ? [`Stores ${sens.filter((f: any) => !f.encryption?.is_encrypted).map((f: any) => `${f.name} (${f.sensitivity})`).join(', ')} without field-level encryption`]
            : [],
        });
        continue;
      }
      for (const e of byCall.get(s.ref) ?? []) {
        if (e.to_endpoint) {
          const child = epHop(e.to_endpoint, hop, depth + 1, e, s.order);
          child.request_fields = m.calls.get(e.call_key)?.request_fields?.length ? m.calls.get(e.call_key).request_fields : child.request_fields;
          hops.push(child);
          if (onPath.has(e.to_endpoint)) {
            child.repeat = true;
            child.warnings.push('Cycle: endpoint already on this path');
            continue;
          }
          onPath.add(e.to_endpoint);
          walk(e.to_endpoint, child, depth + 1);
          onPath.delete(e.to_endpoint);
        } else {
          const kind = e.status === 'external' ? 'external' : e.status === 'service_only' ? 'service' : 'unresolved';
          hops.push({
            id: `h${n++}`, parent: hop.id, depth: depth + 1, step_order: s.order, kind, service: e.to_service ?? e.external_name ?? '?',
            title: `${e.method ?? ''} ${e.path ?? ''}`.trim() || e.protocol, edge_key: e.key,
            passport: { transport: e.tls === true ? 'TLS' : e.tls === false ? 'Plain HTTP' : 'Unknown', authn: 'Unknown', identity: e.auth?.identity_propagation ?? 'Unknown', authz: 'Unknown', validation: 'Unknown', at_rest: '—' },
            request_fields: m.calls.get(e.call_key)?.request_fields ?? [], response_fields: m.calls.get(e.call_key)?.response_fields ?? [],
            warnings: [kind === 'unresolved' ? `Unresolved call: ${e.resolution.at(-1)}` : kind === 'service' ? 'Target endpoint not identified' : `External service ${e.external_name}`],
          });
        }
      }
    }
  };

  const root = epHop(entryKey, null, 0, null, null);
  hops.push(root);
  onPath.add(entryKey);
  walk(entryKey, root, 0);
  return {
    entry: entryKey,
    hops,
    summary: {
      hops: hops.length,
      services: new Set(hops.map((h) => h.service)).size,
      datastores: hops.filter((h) => h.kind === 'datastore').length,
      max_depth: Math.max(...hops.map((h) => h.depth)),
      warnings: hops.reduce((a, h) => a + h.warnings.length, 0),
    },
  };
}

const fieldList = (fs: any[]): string =>
  fs.length ? fs.map((f) => `\`${f.name}\`${f.type ? `: ${f.type}` : ''}${f.sensitivity ? ` **[${f.sensitivity}]**` : ''}`).join(', ') : '—';

export function flowDossier(m: Model, flow: Flow): string {
  const ep = m.endpoints.get(flow.entry);
  if (!ep) return '# Flow not found\n';
  const findings = m.findings.filter((f) => flow.hops.some((h) => h.endpoint_key === f.target_key || h.edge_key === f.target_key || (h.datastore_key && f.target_key.startsWith(h.datastore_key))));
  const lines: string[] = [
    `# Flow Security Dossier: ${ep.data.method} ${ep.data.path}`,
    '',
    `- **Entry service:** ${ep.service}`,
    `- **Exposure:** ${ep.visibility}${ep.exposure ? ` (${ep.exposure})` : ''}`,
    `- **Hops:** ${flow.summary.hops} across ${flow.summary.services} services, ${flow.summary.datastores} data store accesses, max depth ${flow.summary.max_depth}`,
    `- **Generated:** ${new Date().toISOString()} by StrataView`,
    '',
    '## Hops',
    '',
    '| # | Depth | Kind | Service | Operation | Transport | AuthN | Identity | AuthZ | Validation | At rest |',
    '|---|---|---|---|---|---|---|---|---|---|---|',
    ...flow.hops.map((h, i) => `| ${i + 1} | ${h.depth} | ${h.kind} | ${h.service} | ${h.title.replace(/\|/g, '\\|')} | ${h.passport.transport} | ${h.passport.authn} | ${h.passport.identity} | ${h.passport.authz.replace(/\|/g, '\\|')} | ${h.passport.validation} | ${h.passport.at_rest} |`),
    '',
    '## Data carried',
    '',
    ...flow.hops.flatMap((h, i) => [`### ${i + 1}. ${h.service} — ${h.title}`, '', `- Request: ${fieldList(h.request_fields)}`, `- Response / stored: ${fieldList(h.response_fields)}`, ...h.warnings.map((w) => `- ⚠️ ${w}`), '']),
    '## Findings on this flow',
    '',
    ...(findings.length
      ? findings.map((f) => `- **${f.severity} · ${f.rule} · ${f.title}** (${f.status}) — ${f.description}${f.citations[0] ? ` _(${f.citations[0].file_path}:${f.citations[0].line_start})_` : ''}`)
      : ['- None']),
    '',
  ];
  return lines.join('\n');
}
