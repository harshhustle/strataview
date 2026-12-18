/**
 * End-to-end flow resolution from an entry endpoint: a depth-first walk over
 * execution steps (outbound calls -> linked edges -> target endpoints, DB steps
 * -> data store containers), plus a Markdown "Flow Security Dossier".
 * With `upstream`, it also walks back from the entry to where the request starts:
 * an internet user through a gateway route, an event and its publishers, a calling
 * service, or "no known caller" when the origin is outside the model.
 */
import type { Model } from './model.ts';
import { sensitiveFields } from './model.ts';

export interface Hop {
  id: string;
  parent: string | null;
  depth: number;
  step_order: number | null;
  kind: 'endpoint' | 'datastore' | 'external' | 'unresolved' | 'service' | 'origin' | 'gateway' | 'event';
  service: string;
  title: string;
  endpoint_key?: string;
  datastore_key?: string;
  container?: string;
  operation?: string;
  edge_key?: string;
  repeat?: boolean;
  /** Before the entry: a caller, gateway or origin. Its depth is minus its distance to the entry. */
  upstream?: boolean;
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
/** Upstream connection: `from` calls (or leads to) `to`. Downstream hops use `parent` instead. */
export interface FlowLink { from: string; to: string; edge_key?: string }
export interface Flow {
  entry: string;
  /** Hop id of the entry endpoint. */
  entry_id: string;
  /** Upstream hops come first, origins before their callees, then the entry and its downstream hops. */
  hops: Hop[];
  links: FlowLink[];
  summary: { hops: number; services: number; datastores: number; max_depth: number; warnings: number; upstream: number; origins: number };
}

const fmtAuthz = (a: any) => (a ? `${a.model}${a.rules?.length ? `: ${a.rules.slice(0, 2).join('; ')}` : ''}` : 'Unknown');

const NO_PASSPORT = { transport: '—', authn: '—', identity: '—', authz: '—', validation: '—', at_rest: '—' };

export function buildFlow(m: Model, entryKey: string, maxDepth = 10, opts: { upstream?: boolean } = {}): Flow {
  const hops: Hop[] = [];
  const entry = m.endpoints.get(entryKey);
  if (!entry) return { entry: entryKey, entry_id: '', hops, links: [], summary: { hops: 0, services: 0, datastores: 0, max_depth: 0, warnings: 0, upstream: 0, origins: 0 } };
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
        transport: !edge ? (ep.exposure ? `Internet → ${ep.exposure}` : ep.visibility) : edge.tls === true ? 'TLS' : edge.tls === false ? 'Plain HTTP' : 'Unknown',
        authn: d.authn?.mechanism ?? 'Unknown',
        identity: !edge ? (ep.visibility === 'Public_Internet' ? 'End user' : 'Unknown') : edge.auth?.identity_propagation ?? 'Unknown',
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

  // An internal entry with exactly one caller: describe the call that reaches it rather than its zone.
  const inbound = m.inboundByEndpoint.get(entryKey) ?? [];
  const root = epHop(entryKey, null, 0, entry.visibility !== 'Public_Internet' && inbound.length === 1 ? inbound[0] : null, null);
  hops.push(root);
  onPath.add(entryKey);
  walk(entryKey, root, 0);
  const { up, links } = opts.upstream ? upstream(m, entryKey, root, epHop) : { up: [], links: [] };
  const all = [...up, ...hops];
  return {
    entry: entryKey,
    entry_id: root.id,
    hops: all,
    links,
    summary: {
      hops: all.length,
      services: new Set(all.filter((h) => h.kind !== 'origin').map((h) => h.service)).size,
      datastores: hops.filter((h) => h.kind === 'datastore').length,
      max_depth: Math.max(...hops.map((h) => h.depth)),
      warnings: all.reduce((a, h) => a + h.warnings.length, 0),
      upstream: up.length,
      origins: up.filter((h) => h.kind === 'origin').length,
    },
  };
}

const UP_MAX_HOPS = 40;
const UP_MAX_DEPTH = 8;

/**
 * Walk callers back from the entry until each branch reaches an origin. Callers met on two branches are one node
 * (a small graph, not a tree), a caller already on the branch stops it (cycle), and the walk is capped in size.
 */
function upstream(m: Model, entryKey: string, root: Hop, epHop: (key: string, parent: Hop | null, depth: number, edge: any, order: number | null) => Hop) {
  const up: Hop[] = [];
  const links: FlowLink[] = [];
  const linked = new Set<string>();
  const nodes = new Map<string, Hop>();
  let u = 0;
  let capped = false;
  const mk = (kind: Hop['kind'], service: string, title: string, extra: Partial<Hop> = {}): Hop => ({
    id: `u${u++}`, parent: null, depth: -1, step_order: null, kind, service, title, upstream: true,
    passport: NO_PASSPORT, request_fields: [], response_fields: [], warnings: [], ...extra,
  });
  /** One node per identity; null once the cap is reached. Returns [hop, created]. */
  const node = (id: string, make: () => Hop): [Hop | null, boolean] => {
    const h = nodes.get(id);
    if (h) return [h, false];
    if (up.length >= UP_MAX_HOPS) { capped = true; return [null, false]; }
    const n = make();
    nodes.set(id, n);
    up.push(n);
    return [n, true];
  };
  const link = (from: Hop, to: Hop, edge?: any) => {
    const k = `${from.id}>${to.id}`;
    if (linked.has(k)) return;
    linked.add(k);
    links.push({ from: from.id, to: to.id, edge_key: edge?.key });
  };
  const user = () => node('origin|internet', () => mk('origin', 'Internet', 'Internet user', { passport: { ...NO_PASSPORT, identity: 'End user' } }))[0];

  const walk = (key: string, to: Hop, lvl: number, path: Set<string>) => {
    const ep = m.endpoints.get(key)!;
    const inbound = m.inboundByEndpoint.get(key) ?? [];
    const consumer = /Consumer/i.test(ep.data.protocol ?? '');
    let target = to;
    if (consumer) {
      // Messages: the endpoint is triggered by an event; its publishers lead to the event.
      const [ev] = node(`event|${ep.data.path}`, () => mk(inbound.length ? 'event' : 'origin', String(ep.data.protocol).replace(/_Consumer$/i, ''), `Event ${ep.data.path}`, {
        warnings: inbound.length ? [] : ['No publisher of this topic found in the model'],
      }));
      if (ev) { link(ev, to); target = ev; }
    }
    if (/Scheduled/i.test(ep.data.protocol ?? '')) {
      // A job the service starts itself: the scheduler is the origin.
      const when = ep.data.schedule ? String(ep.data.schedule) : 'schedule not resolved';
      const [o] = node(`schedule|${key}`, () => mk('origin', ep.service, `Scheduler (${when})`, { passport: { ...NO_PASSPORT, identity: 'Service itself (no caller)' } }));
      if (o) link(o, to);
    } else if (ep.visibility === 'Public_Internet') {
      const gw = /^via (\S+) route (.+)$/.exec(ep.exposure ?? '');
      const origin = user();
      if (gw) {
        const [g] = node(`route|${gw[1]}|${gw[2]}`, () => mk('gateway', gw[1], `route ${gw[2]}`, { passport: { ...NO_PASSPORT, transport: 'Internet' } }));
        if (g) { link(g, to); if (origin) link(origin, g); }
      } else if (origin) link(origin, to);
    } else if (/Webhook/i.test(ep.data.protocol ?? '')) {
      const [o] = node('origin|webhook', () => mk('origin', 'External system', 'Webhook sender'));
      if (o) link(o, to);
    }
    for (const e of inbound) {
      if (e.from_endpoint) {
        if (path.has(e.from_endpoint)) continue; // cycle back onto this branch
        const [h, created] = node(`ep|${e.from_endpoint}`, () => ({ ...epHop(e.from_endpoint!, null, -lvl, null, null), id: `u${u++}`, upstream: true }));
        if (!h) continue;
        link(h, target, e);
        if (created && lvl < UP_MAX_DEPTH) {
          path.add(e.from_endpoint);
          walk(e.from_endpoint, h, lvl + 1, path);
          path.delete(e.from_endpoint);
        } else if (created) h.warnings.push('Callers further up not shown (depth limit)');
      } else {
        // The call is known only at service level (no source endpoint extracted): a UI, job or listener.
        const svc = m.services.get(e.from_service);
        const [h, created] = node(`svc|${e.from_service}`, () => mk('service', e.from_service, 'caller (source endpoint not identified)', {
          passport: { ...NO_PASSPORT, transport: e.tls === true ? 'TLS' : e.tls === false ? 'Plain HTTP' : 'Unknown', identity: e.auth?.identity_propagation ?? 'Unknown' },
          request_fields: m.calls.get(e.call_key)?.request_fields ?? [],
          warnings: ['Which code in this service makes the call is not in the model'],
        }));
        if (!h) continue;
        link(h, target, e);
        if (created && svc && svc.boundary_rank <= 1) {
          const [o] = node('origin|client', () => mk('origin', 'User', 'User (browser or client app)', { passport: { ...NO_PASSPORT, identity: 'End user' } }));
          if (o) link(o, h);
        }
      }
    }
    const reached = links.some((l) => l.to === to.id || l.to === target.id);
    if (!reached) {
      const [o] = node(`none|${key}`, () => mk('origin', ep.service, 'No known caller', {
        warnings: ['Not exposed to the internet and no caller in the model: the origin is outside what was extracted'],
      }));
      if (o) link(o, to);
    }
  };
  walk(entryKey, root, 1, new Set([entryKey]));
  if (capped) root.warnings.push(`More than ${UP_MAX_HOPS} upstream callers; the rest are not shown`);

  // Depth = minus the longest distance to the entry, so origins sit furthest left and come first.
  const out = new Map<string, string[]>();
  for (const l of links) out.set(l.from, [...(out.get(l.from) ?? []), l.to]);
  const dist = new Map<string, number>([[root.id, 0]]);
  const d = (id: string, seen = new Set<string>()): number => {
    if (dist.has(id)) return dist.get(id)!;
    if (seen.has(id)) return 0;
    seen.add(id);
    const v = 1 + Math.max(0, ...(out.get(id) ?? []).map((t) => d(t, seen)));
    dist.set(id, v);
    return v;
  };
  for (const h of up) h.depth = -d(h.id);
  up.sort((a, b) => a.depth - b.depth);
  return { up, links };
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
    ...(flow.summary.origins ? [`- **Starts from:** ${flow.hops.filter((h) => h.kind === 'origin').map((h) => h.title).join('; ')}`] : []),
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
