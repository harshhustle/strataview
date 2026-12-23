/**
 * End-to-end flow resolution from an entry endpoint: a depth-first walk over
 * execution steps (outbound calls -> linked edges -> target endpoints, DB steps
 * -> data store containers), plus a Markdown "Flow Security Dossier".
 * With `upstream`, it also walks back from the entry to where the request starts:
 * an internet user through a gateway route, an event and its publishers, a calling
 * service, or "no known caller" when the origin is outside the model.
 * Downstream, the mirror: a call to a service that was not uploaded ends in an `unmapped` hop ("not in map"), and a
 * hop cut off by the depth limit carries `truncated` with the number of steps not shown.
 */
import type { Model } from './model.ts';
import { sensitiveFields, viaApp } from './model.ts';
import { clientApp, isSocket, isSocketPush } from './linker.ts';
import { tableOf, isRead } from './tables.ts';
import { endpointCrypto, PURPOSE } from './crypto-view.ts';

export interface Hop {
  id: string;
  parent: string | null;
  depth: number;
  step_order: number | null;
  kind: 'endpoint' | 'datastore' | 'external' | 'unmapped' | 'unresolved' | 'service' | 'origin' | 'gateway' | 'event';
  service: string;
  title: string;
  endpoint_key?: string;
  datastore_key?: string;
  container?: string;
  operation?: string;
  edge_key?: string;
  repeat?: boolean;
  /** Steps (calls and data store accesses) this hop makes that are past the depth limit and not shown. */
  truncated?: number;
  /** What the model does not cover at this hop (not uploaded, unresolved, third party). Not a security warning. */
  note?: string;
  /** A message to clients already connected over a socket: it ends here by design, nothing is missing. */
  push?: boolean;
  /** A message to a topic nobody in the map consumes: a gap in what was uploaded, not a target the scan failed to work out. */
  topic?: boolean;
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
  /** Kinds of work the target does (crypto, auth, notification…). */
  categories?: string[];
  /** The step runs only when these hold (a header, feature flag, config value or request field). */
  condition?: Condition[];
  /** Data stores: other endpoints that read what this step writes (or write what it reads), through the same table. */
  handoff?: { direction: 'read_by' | 'written_by'; service: string; endpoint: string; operation: string }[];
  /** Crypto steps earlier on this path that may have protected the data this hop carries. */
  protected_by?: Protector[];
}
export interface Condition { kind: string; name: string | null; text: string; negated: boolean; label: string }
interface Protector { hop: string; label: string; condition?: Condition[] }
/** One sensitive field and its state at every hop that carries or stores it. */
export interface FieldTrail {
  field: string;
  sensitivity: string;
  steps: { hop: string; service: string; title: string; carried: 'request' | 'stored' | 'response'; state: 'protected' | 'likely_protected' | 'conditional' | 'cleartext'; via: string | null; to_crypto?: boolean }[];
  /** Worst state where the field leaves the entry service: stored or sent on. */
  verdict: 'protected' | 'likely_protected' | 'conditional' | 'cleartext';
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
  summary: {
    hops: number; services: number; datastores: number; max_depth: number; warnings: number; upstream: number; origins: number;
    /** Calls that go to services not in the model (unmapped hops). */
    leaves_map: number;
    /** Calls whose target could not be worked out, or whose endpoint was not found. */
    unresolved: number;
    /** Steps hidden by the depth limit, summed over the hops that were cut. */
    truncated: number;
  };
  /** Each sensitive field along the downstream path: cleartext or protected at every hop. */
  data_protection: FieldTrail[];
}

const fmtAuthz = (a: any) => (a ? `${a.model}${a.rules?.length ? `: ${a.rules.slice(0, 2).join('; ')}` : ''}` : 'Unknown');

const transportOf = (e: any) => (e.tls === true ? 'TLS' : e.tls === false ? (isSocket(e.protocol) || isSocketPush(e.protocol) ? 'Plain WebSocket (ws)' : 'Plain HTTP') : 'Unknown');

const NO_PASSPORT = { transport: '—', authn: '—', identity: '—', authz: '—', validation: '—', at_rest: '—' };

export function buildFlow(m: Model, entryKey: string, maxDepth = 10, opts: { upstream?: boolean } = {}): Flow {
  const hops: Hop[] = [];
  const entry = m.endpoints.get(entryKey);
  if (!entry) return { entry: entryKey, entry_id: '', hops, links: [], summary: { hops: 0, services: 0, datastores: 0, max_depth: 0, warnings: 0, upstream: 0, origins: 0, leaves_map: 0, unresolved: 0, truncated: 0 }, data_protection: [] };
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
        transport: !edge ? (ep.exposure ? `Internet → ${ep.exposure}` : ep.visibility) : transportOf(edge),
        authn: d.authn?.mechanism ?? 'Unknown',
        identity: !edge ? (ep.visibility === 'Public_Internet' ? 'End user' : 'Unknown') : edge.auth?.identity_propagation ?? 'Unknown',
        authz: fmtAuthz(d.authz),
        validation: d.input_validation?.library ?? 'Unknown',
        at_rest: '—',
      },
      request_fields: d.request_schema ?? [],
      response_fields: d.response_schema ?? [],
      warnings,
      ...(ep.categories?.length ? { categories: ep.categories } : {}),
      ...(edge?.condition?.length ? { condition: edge.condition } : {}),
    };
  };

  type Step = { order: number; kind: 'call' | 'db'; ref: string; op?: string; condition?: Condition[] };
  /** An endpoint's steps in execution order, and its outbound edges grouped by call. */
  const stepsOf = (key: string) => {
    const ep = m.endpoints.get(key)!;
    const out = m.edgesByEndpoint.get(key) ?? [];
    const byCall = new Map<string, any[]>();
    for (const e of out) byCall.set(e.call_key, [...(byCall.get(e.call_key) ?? []), e]);
    const steps: Step[] = [];
    const usedCalls = new Set<string>();
    for (const s of ep.data.execution_steps ?? []) {
      if ((s.target_type === 'outbound_call' || s.step_type === 'Outbound_Call' || s.step_type === 'Publish_Event') && s.target_ref) {
        steps.push({ order: s.step_order, kind: 'call', ref: s.target_ref, condition: s.condition });
        usedCalls.add(s.target_ref);
      } else if ((s.target_type === 'datastore' || s.step_type === 'DB_Query') && s.target_ref)
        steps.push({ order: s.step_order, kind: 'db', ref: s.target_ref, op: s.operation ?? undefined, condition: s.condition });
    }
    for (const [ck, es] of byCall) if (!usedCalls.has(ck)) steps.push({ order: es[0].step_order ?? 999, kind: 'call', ref: ck });
    if (!steps.some((s) => s.kind === 'db'))
      for (const ds of m.datastores.values())
        for (const a of ds.access ?? []) if (a.endpoint === key) steps.push({ order: 900, kind: 'db', ref: `${ds.key}#${a.container}`, op: a.operation });
    steps.sort((a, b) => a.order - b.order);
    return { steps, byCall };
  };

  const walk = (key: string, hop: Hop, depth: number, inherited: Protector[]) => {
    const { steps, byCall } = stepsOf(key);
    if (depth >= maxDepth) {
      const hidden = steps.reduce((a, s) => a + (s.kind === 'db' ? (m.datastores.has(s.ref.split('#')[0]) ? 1 : 0) : (byCall.get(s.ref)?.length ?? 0)), 0);
      if (hidden) hop.truncated = hidden;
      return;
    }
    const ep = m.endpoints.get(key)!;
    // Crypto that protects data: inherited from callers, this endpoint's own, then each crypto call as it happens.
    const prot: Protector[] = [...inherited];
    if (ep.crypto_local) prot.push({ hop: hop.id, label: `crypto in ${ep.service} ${ep.data.method} ${ep.data.path}`, ...(hop.condition ? { condition: hop.condition } : {}) });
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
          warnings: sens.filter((f: any) => !f.encryption?.is_encrypted).length && !isRead(s.op)
            ? [storeWarning(sens.filter((f: any) => !f.encryption?.is_encrypted), prot)]
            : [],
          ...(s.condition?.length ? { condition: s.condition } : {}),
          ...(prot.length ? { protected_by: [...prot] } : {}),
          ...handoff(dsKey, container, key, s.op),
        });
        continue;
      }
      const before = [...prot];
      for (const e of byCall.get(s.ref) ?? []) {
        const cond = e.condition ?? s.condition;
        if (e.categories?.includes('crypto')) prot.push({ hop: `h${n}`, label: `${e.to_service ?? e.target_host ?? e.external_name ?? '?'} ${`${e.method ?? ''} ${e.path ?? ''}`.trim() || e.protocol}`, ...(cond?.length ? { condition: cond } : {}) });
        if (e.to_endpoint) {
          const child = epHop(e.to_endpoint, hop, depth + 1, e, s.order);
          child.request_fields = m.calls.get(e.call_key)?.request_fields?.length ? m.calls.get(e.call_key).request_fields : child.request_fields;
          if (cond?.length) child.condition = cond;
          if (before.length) child.protected_by = before;
          hops.push(child);
          if (onPath.has(e.to_endpoint)) {
            child.repeat = true;
            child.warnings.push('Cycle: endpoint already on this path');
            continue;
          }
          onPath.add(e.to_endpoint);
          walk(e.to_endpoint, child, depth + 1, before);
          onPath.delete(e.to_endpoint);
        } else {
          hops.push(leafHop(e, hop, depth + 1, s.order, cond, before));
        }
      }
    }
  };

  /** A call that ends outside the model: a service not uploaded, a third party, or a target that is not known. */
  const leafHop = (e: any, parent: Hop, depth: number, order: number, cond: Condition[] | undefined, before: Protector[]): Hop => {
    const kind: Hop['kind'] = e.status === 'external' ? 'external' : e.status === 'unmapped' ? 'unmapped' : e.status === 'service_only' ? 'service' : 'unresolved';
    // Past this call the receiving side is unknown; what the caller sends is still known.
    const push = isSocketPush(e.protocol);
    const beyond = push ? 'Connected client' : kind === 'unmapped' ? 'Not in map' : kind === 'external' ? 'Third party' : 'Unknown';
    const call = m.calls.get(e.call_key);
    const warnings: string[] = [];
    if (e.tls === false && (e.status === 'external' || e.crosses_trust_boundary || ['PII', 'PCI', 'Secret'].includes(e.highest_sensitivity)))
      warnings.push(`Plain-text transport${e.highest_sensitivity ? ` carrying ${e.highest_sensitivity} data` : ''}`);
    const note =
      push ? (e.to_service ? `Pushed to ${e.to_service} over the socket it opened` : `Pushed to connected clients: ${e.resolution.at(-1)}`)
      : kind === 'unmapped' ? `${e.target_host} is not in the map: upload it to trace this call further. Controls on the receiving side are unknown.`
      : kind === 'external' ? `External service ${e.external_name}`
      : kind === 'service' ? `${e.to_service} is in the map, but no endpoint matches this call`
      : `Unresolved call: ${e.resolution.at(-1)}`;
    return {
      id: `h${n++}`, parent: parent.id, depth, step_order: order, kind,
      service: e.to_service ?? e.target_host ?? e.external_name ?? '?',
      title: `${e.method ?? ''} ${e.path ?? ''}`.trim() || e.protocol, edge_key: e.key,
      passport: {
        transport: transportOf(e), authn: beyond, identity: e.auth?.identity_propagation ?? 'Unknown',
        authz: beyond, validation: beyond, at_rest: '—',
      },
      request_fields: call?.request_fields ?? [], response_fields: call?.response_fields ?? [],
      warnings, note, ...(push ? { push } : {}), ...(kind === 'unresolved' && /^no consumer found for topic/.test(e.resolution.at(-1) ?? '') ? { topic: true } : {}),
      ...(e.categories?.length ? { categories: e.categories } : {}),
      ...(cond?.length ? { condition: cond } : {}),
      ...(before.length ? { protected_by: before } : {}),
    };
  };

  // An internal entry with exactly one caller: describe the call that reaches it rather than its zone.
  const inbound = m.inboundByEndpoint.get(entryKey) ?? [];
  const root = epHop(entryKey, null, 0, entry.visibility !== 'Public_Internet' && inbound.length === 1 ? inbound[0] : null, null);
  hops.push(root);
  onPath.add(entryKey);
  walk(entryKey, root, 0, []);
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
      leaves_map: hops.filter((h) => h.kind === 'unmapped').length,
      unresolved: hops.filter((h) => (h.kind === 'unresolved' && !h.topic) || (h.kind === 'service' && !h.push)).length,
      truncated: hops.reduce((a, h) => a + (h.truncated ?? 0), 0),
    },
    data_protection: fieldTrails(hops),
  };

  /** Other endpoints that pick up what this step writes through the same table (or wrote what it reads). */
  function handoff(dsKey: string, container: string, self: string, op?: string): Pick<Hop, 'handoff'> {
    const t = tableOf(m, dsKey, container);
    if (!t) return {};
    const read = isRead(op);
    const other = (read ? t.writers : t.readers).filter((u) => u.endpoint !== self);
    if (!other.length) return {};
    return { handoff: other.slice(0, 20).map((u) => ({ direction: read ? 'written_by' : 'read_by', service: u.service, endpoint: u.endpoint, operation: u.operation })) };
  }
}

const condText = (c?: Condition[]) => (c ?? []).map((x) => x.label).join(' and ');

function storeWarning(fields: any[], prot: Protector[]): string {
  const list = fields.map((f: any) => `${f.name} (${f.sensitivity})`).join(', ');
  if (!prot.length) return `Stores ${list} without field-level encryption`;
  const always = prot.find((p) => !p.condition?.length);
  if (always) return `Stores ${list} with no field-level encryption recorded; ${always.label} runs earlier and may protect it (not proven)`;
  return `Stores ${list}; it is protected ${prot.map((p) => `${condText(p.condition)} (${p.label})`).join(' or ')}. Otherwise it is stored in cleartext`;
}

/** Variants of a field name that hold a protected form: encryptedEmail, email_hash, cardToken, maskedPan… */
const PROTECTED_NAME = /encrypt|cipher|hash|digest|token(?!s?_?(type|expir))|masked|redact|hmac|_enc$|^enc_|enc[A-Z]|secure/i;
const STATE_RANK = { protected: 0, likely_protected: 1, conditional: 2, cleartext: 3 } as const;

function fieldTrails(hops: Hop[]): FieldTrail[] {
  const trails = new Map<string, FieldTrail>();
  const visit = (h: Hop, fields: any[] | undefined, carried: FieldTrail['steps'][number]['carried'], prefix = '') => {
    for (const f of fields ?? []) {
      if (f.children?.length) visit(h, f.children, carried, prefix ? `${prefix}.${f.name}` : f.name);
      if (!['PII', 'PCI', 'Secret'].includes(f.sensitivity)) continue;
      const id = String(f.name).replace(/[_\-]/g, '').toLowerCase();
      let state: FieldTrail['verdict'] = 'cleartext';
      let via: string | null = null;
      if (f.encryption?.is_encrypted || f.protected === true || PROTECTED_NAME.test(f.name)) {
        state = 'protected';
        via = f.encryption?.is_encrypted ? `field-level encryption${f.encryption.algorithm ? ` (${f.encryption.algorithm})` : ''}` : 'stored or sent in a protected form';
      } else if (h.categories?.includes('crypto')) {
        via = 'sent to a crypto service to be protected';
      } else if (h.protected_by?.length) {
        const always = h.protected_by.find((p) => !p.condition?.length);
        state = always ? 'likely_protected' : 'conditional';
        via = always ? always.label : h.protected_by.map((p) => `${condText(p.condition)} (${p.label})`).join(' or ');
      }
      const t = trails.get(id) ?? trails.set(id, { field: f.name, sensitivity: f.sensitivity, steps: [], verdict: 'protected' }).get(id)!;
      if (!t.steps.some((s) => s.hop === h.id && s.carried === carried)) t.steps.push({ hop: h.id, service: h.service, title: h.title, carried, state, via, ...(state === 'cleartext' && h.categories?.includes('crypto') ? { to_crypto: true } : {}) });
    }
  };
  for (const h of hops) {
    if (h.upstream || h.kind === 'origin') continue;
    if (h.kind === 'datastore') { if (!isRead(h.operation)) visit(h, h.response_fields, 'stored'); }
    else visit(h, h.request_fields, 'request');
  }
  for (const t of trails.values()) {
    // The entry receiving cleartext from its caller is expected; judge where the field goes next.
    // Cleartext sent to a crypto service is how it gets protected, not a leak.
    const onward = t.steps.filter((s) => s.hop !== hops[0]?.id && !s.to_crypto);
    const judged = onward.length ? onward : t.steps;
    t.verdict = judged.reduce<FieldTrail['verdict']>((w, s) => (STATE_RANK[s.state] > STATE_RANK[w] ? s.state : w), 'protected');
  }
  return [...trails.values()].sort((a, b) => STATE_RANK[b.verdict] - STATE_RANK[a.verdict] || a.field.localeCompare(b.field));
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
      } else if (origin && !inbound.some((e) => !e.from_endpoint && e.from_service === viaApp(ep))) link(origin, to); // else the user comes in through the app below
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
        const app = clientApp(svc) && m.calls.get(e.call_key)?.runs_on !== 'server';
        const [h, created] = node(`svc|${e.from_service}`, () => mk('service', e.from_service, app ? `${svc!.data.runtime.platform.toLowerCase()} app` : 'caller (source endpoint not identified)', {
          passport: { ...NO_PASSPORT, transport: transportOf(e), identity: e.auth?.identity_propagation ?? 'Unknown' },
          request_fields: m.calls.get(e.call_key)?.request_fields ?? [],
          warnings: app ? [] : ['Which code in this service makes the call is not in the model'],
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

function cryptoLine(m: Model, key: string | null | undefined): string[] {
  const xs = key ? endpointCrypto(m, key) : [];
  return xs.length ? [`- Cryptography: ${xs.map((x) => `${x.name}${x.purpose !== 'Unknown' ? ` (${PURPOSE[x.purpose]?.label.toLowerCase() ?? x.purpose})` : ''}${x.worst ? ` **${x.worst} finding**` : ''}${x.quantum_safe === false ? ', not quantum-safe' : ''}`).join('; ')}`] : [];
}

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
    ...(flow.summary.leaves_map ? [`- **Leaves the map:** ${flow.summary.leaves_map} call(s) go to services not uploaded: ${[...new Set(flow.hops.filter((h) => h.kind === 'unmapped').map((h) => h.service))].join(', ')}`] : []),
    ...(flow.summary.truncated ? [`- **Cut by depth limit:** ${flow.summary.truncated} step(s) not shown`] : []),
    `- **Generated:** ${new Date().toISOString()} by StrataView`,
    '',
    '## Hops',
    '',
    '| # | Depth | Kind | Service | Operation | Transport | AuthN | Identity | AuthZ | Validation | At rest |',
    '|---|---|---|---|---|---|---|---|---|---|---|',
    ...flow.hops.map((h, i) => `| ${i + 1} | ${h.depth} | ${h.kind} | ${h.service}${h.categories?.length ? ` [${h.categories.join(', ')}]` : ''} | ${h.title.replace(/\|/g, '\\|')}${h.condition?.length ? ` _(${condText(h.condition).replace(/\|/g, '\\|')})_` : ''} | ${h.passport.transport} | ${h.passport.authn} | ${h.passport.identity} | ${h.passport.authz.replace(/\|/g, '\\|')} | ${h.passport.validation} | ${h.passport.at_rest} |`),
    '',
    '## Data carried',
    '',
    ...flow.hops.flatMap((h, i) => [`### ${i + 1}. ${h.service} — ${h.title}`, '', `- Request: ${fieldList(h.request_fields)}`, `- Response / stored: ${fieldList(h.response_fields)}`, ...h.warnings.map((w) => `- ⚠️ ${w}`), ...cryptoLine(m, h.endpoint_key), ...(h.note ? [`- ℹ️ ${h.note}`] : []), ...(h.truncated ? [`- ℹ️ ${h.truncated} further step(s) past the depth limit`] : []), '']),
    ...protectionSection(flow),
    ...conditionSection(flow),
    ...handoffSection(flow),
    '## Findings on this flow',
    '',
    ...(findings.length
      ? findings.map((f) => `- **${f.severity} · ${f.rule} · ${f.title}** (${f.status}) — ${f.description}${f.citations[0] ? ` _(${f.citations[0].file_path}:${f.citations[0].line_start})_` : ''}`)
      : ['- None']),
    '',
  ];
  return lines.join('\n');
}

const STATE_LABEL = { protected: 'protected', likely_protected: 'likely protected', conditional: 'conditional', cleartext: 'cleartext' } as const;

function protectionSection(flow: Flow): string[] {
  if (!flow.data_protection.length) return [];
  const num = new Map(flow.hops.map((h, i) => [h.id, i + 1]));
  return [
    '## Data protection',
    '',
    'Each sensitive field, at every hop that carries or stores it. _Likely protected_: a crypto step runs earlier on the path, but the scanner cannot prove the field passes through it. _Conditional_: the protection runs only when a header, flag or setting says so.',
    '',
    '| Field | Sensitivity | Verdict | Hops |',
    '|---|---|---|---|',
    ...flow.data_protection.map((t) => `| ${t.field} | ${t.sensitivity} | ${t.verdict === 'cleartext' || t.verdict === 'conditional' ? `**${STATE_LABEL[t.verdict]}**` : STATE_LABEL[t.verdict]} | ${t.steps.map((s) => `#${num.get(s.hop)} ${s.carried} ${STATE_LABEL[s.state]}${s.via ? ` (${s.via})` : ''}`).join('; ').replace(/\|/g, '\\|')} |`),
    '',
  ];
}

function conditionSection(flow: Flow): string[] {
  const hs = flow.hops.map((h, i) => [h, i + 1] as const).filter(([h]) => h.condition?.length);
  if (!hs.length) return [];
  return ['## Conditional steps', '', ...hs.map(([h, i]) => `- #${i} ${h.service} — ${h.title}: ${h.condition!.map((c) => `${c.label} (\`${c.text}\`)`).join(' and ')}`), ''];
}

function handoffSection(flow: Flow): string[] {
  const hs = flow.hops.map((h, i) => [h, i + 1] as const).filter(([h]) => h.handoff?.length);
  if (!hs.length) return [];
  return [
    '## Data handed off through tables',
    '',
    ...hs.map(([h, i]) => `- #${i} ${h.title} is ${h.handoff![0].direction === 'read_by' ? 'read by' : 'written by'} ${h.handoff!.map((x) => `${x.endpoint} (${x.operation})`).join(', ')}`),
    '',
  ];
}
