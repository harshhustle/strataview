/**
 * The threat model in other tools' formats: OWASP Threat Dragon (v2 JSON) and Threagile (YAML).
 *
 * Neither format has a word for "we don't know". An unknown threat goes to Threat Dragon as Open with severity TBD and
 * says so; Threagile fields it requires but StrataView has no fact for are filled with a neutral value and marked.
 */
import { createHash } from 'node:crypto';
import YAML from 'yaml';
import type { Model } from './model.ts';
import type { DfdElement, Threat, ThreatModel } from './threats.ts';
import { DECISION_LABEL } from './threat-review.ts';

/** Stable across exports, so re-importing keeps the same cells. */
const uuid = (s: string) => {
  const h = createHash('sha256').update(s).digest('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-5${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`;
};
const heading = (t: ThreatModel) => `${t.scope === 'flow' ? 'Request flow' : t.scope === 'service' ? 'Service' : 'Estate'}: ${t.title}`;
const cite = (c: any) => `${c.path_prefix ? `${c.path_prefix}/` : ''}${c.file_path}:${c.line_start}`;

// ---------------------------------------------------------------- Threat Dragon

const W = 160, H = 80, GAP_X = 120, GAP_Y = 50, PAD = 50, ROWS = 6;

function tdThreat(x: Threat, number: number) {
  const d = x.decision && !x.decision.revisit ? x.decision : null;
  const notes = [
    x.status === 'unknown' ? `StrataView could not tell: ${x.reason}. What would settle it: ${x.needs}.` : x.reason,
    x.decision && `Decision: ${DECISION_LABEL[x.decision.status]}. ${x.decision.rationale} (${x.decision.by}, ${x.decision.at.slice(0, 10)})${x.decision.revisit ? `. Needs another look: ${x.decision.revisit}` : ''}`,
    x.citations.length ? `Evidence: ${x.citations.map(cite).join(', ')}` : null,
    x.findings.length ? `Findings: ${x.findings.map((f) => f.ref || f.rule).join(', ')}` : null,
    `StrataView id: ${x.id}`,
  ].filter(Boolean);
  return {
    id: uuid(`threat|${x.id}`), number, title: `${x.title} (${x.target.label})`, type: x.stride, modelType: 'STRIDE', severity: x.severity ?? 'TBD', score: '',
    status: x.status === 'mitigated' || d?.status === 'Mitigated_Elsewhere' ? 'Mitigated' : d?.status === 'Not_Applicable' ? 'NotApplicable' : 'Open',
    description: `${x.threat}\n\n${notes.join('\n\n')}`, mitigation: x.mitigation,
  };
}

export function toThreatDragon(t: ThreatModel) {
  const byElement = new Map<string, any[]>();
  let number = 0;
  for (const x of t.threats) if (x.confirmed) byElement.set(x.element, [...(byElement.get(x.element) ?? []), tdThreat(x, ++number)]);
  // Columns left to right: outside callers, then one box per trust boundary, then what sits in no boundary.
  const known = new Set(t.boundaries.map((b) => b.id));
  const loose = t.elements.filter((e) => !e.boundary || !known.has(e.boundary));
  const calls = new Set(t.flows.map((f) => f.from));
  const groups: { box: string | null; items: DfdElement[] }[] = [
    { box: null, items: loose.filter((e) => calls.has(e.id)) },
    ...t.boundaries.map((b) => ({ box: b.label, items: t.elements.filter((e) => e.boundary === b.id) })),
    { box: null, items: loose.filter((e) => !calls.has(e.id)) },
  ].filter((g) => g.items.length);
  const cells: any[] = [];
  const line = (threats: any[]) => (threats.some((x) => x.status === 'Open') ? { stroke: 'red', strokeWidth: 3, strokeDasharray: null } : { stroke: '#333333', strokeWidth: 1, strokeDasharray: null });
  let x = PAD, z = 1;
  for (const g of groups) {
    // Data stores get their own columns, half a row down, so arrows do not run through them.
    const kinds = [g.items.filter((e) => e.type !== 'datastore'), g.items.filter((e) => e.type === 'datastore')];
    const first = Math.ceil(kinds[0].length / ROWS);
    const cols = first + Math.ceil(kinds[1].length / ROWS);
    const place = new Map(kinds.flatMap((xs, k) => xs.map((e, i) => [e.id, { col: (k ? first : 0) + Math.floor(i / ROWS), row: (i % ROWS) + (k && first ? 0.5 : 0) }] as const)));
    const width = cols * W + (cols - 1) * GAP_X;
    if (g.box) cells.push({
      id: uuid(`boundary|${g.box}`), shape: 'trust-boundary-box', zIndex: -1, position: { x: x - PAD / 2, y: PAD / 2 }, size: { width: width + PAD, height: (1 + Math.max(...[...place.values()].map((c) => c.row))) * (H + GAP_Y) + PAD },
      attrs: { label: { text: g.box } }, data: { type: 'tm.BoundaryBox', name: g.box, description: '', isTrustBoundary: true, hasOpenThreats: false },
    });
    g.items.forEach((e) => {
      const at = place.get(e.id)!;
      const threats = byElement.get(e.id) ?? [];
      const position = { x: x + at.col * (W + GAP_X), y: PAD + 20 + at.row * (H + GAP_Y) };
      const s = line(threats);
      const name = e.note ? `${e.name}\n(${e.note})` : e.name;
      const data: any = {
        name, description: e.members?.length ? `Includes: ${e.members.join(', ')}` : '', isTrustBoundary: false, outOfScope: !e.in_scope,
        reasonOutOfScope: e.in_scope ? '' : 'Shown for context; not assessed in this model', threats, hasOpenThreats: threats.some((v) => v.status === 'Open'),
      };
      cells.push(e.type === 'datastore'
        ? { id: uuid(e.id), shape: 'store', zIndex: z++, position, size: { width: W, height: H }, attrs: { text: { text: name }, topLine: s, bottomLine: s }, data: { ...data, type: 'tm.Store' } }
        : { id: uuid(e.id), shape: e.type === 'process' ? 'process' : 'actor', zIndex: z++, position, size: { width: e.type === 'process' ? 100 : W, height: e.type === 'process' ? 100 : H }, attrs: { text: { text: name }, body: s }, data: { ...data, type: e.type === 'process' ? 'tm.Process' : 'tm.Actor' } });
    });
    x += width + GAP_X + PAD;
  }
  for (const f of t.flows) {
    const threats = byElement.get(f.id) ?? [];
    const name = [f.label, f.data.join('/')].filter(Boolean).join(' · ') || 'request';
    cells.push({
      id: uuid(f.id), shape: 'flow', zIndex: z++, connector: 'smooth', source: { cell: uuid(f.from) }, target: { cell: uuid(f.to) }, vertices: [],
      attrs: { line: { ...line(threats), targetMarker: { name: 'block' } } }, labels: [{ position: 0.5, attrs: { label: { text: name } } }],
      data: {
        type: 'tm.Flow', name, description: f.tls === null ? 'StrataView does not know whether this is encrypted.' : '', isTrustBoundary: false, outOfScope: false, reasonOutOfScope: '',
        protocol: f.label, isEncrypted: f.tls === true, isPublicNetwork: f.from.startsWith('external|origin|'), isBidirectional: false, threats, hasOpenThreats: threats.some((v) => v.status === 'Open'),
      },
    });
  }
  return {
    version: '2.0',
    summary: { id: 0, title: heading(t), owner: '', description: `Generated by StrataView on ${t.generated_at.slice(0, 10)}. ${t.gaps.length ? `Not covered: ${t.gaps.join('; ')}.` : ''}`.trim() },
    detail: {
      contributors: [], reviewer: '', diagramTop: 1, threatTop: number,
      diagrams: [{ id: 0, title: 'Data flow', description: '', diagramType: 'STRIDE', placeholder: 'Data-flow diagram', thumbnail: './public/content/images/thumbnail.stride.jpg', version: '2.0', cells }],
    },
  };
}

// ---------------------------------------------------------------- Threagile

const SQL = /postgres|mysql|maria|oracle|sql ?server|mssql|sqlite|h2|cockroach|aurora|db2/i;
const QUEUE = /kafka|rabbit|activemq|sqs|sns|pub.?sub|nats|pulsar/i;
const DATA: Record<string, { confidentiality: string; what: string }> = {
  PII: { confidentiality: 'confidential', what: 'Personal data' },
  PCI: { confidentiality: 'strictly-confidential', what: 'Payment card data' },
  Secret: { confidentiality: 'strictly-confidential', what: 'Credentials and secrets' },
};
const LEVELS = ['internal', 'confidential', 'strictly-confidential'];
const NOT_RATED = 'Confidentiality follows the most sensitive data seen here. Integrity and availability are placeholders: rate them yourself.';

export function toThreagile(m: Model, t: ThreatModel): string {
  const ids = new Map<string, string>();
  const used = new Set<string>();
  const titles = new Map<string, string>();
  for (const e of t.elements) {
    const base = e.name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'asset';
    let id = base, n = 2;
    while (used.has(id)) id = `${base}-${n++}`;
    used.add(id);
    ids.set(e.id, id);
    titles.set(e.id, id === base ? e.name : `${e.name} ${n - 1}`);
  }
  const storesOf = (e: DfdElement) => (e.type !== 'datastore' ? [] : (e.members ?? (e.key ? [e.key] : [])).map((k) => m.datastores.get(k)).filter(Boolean));
  // Fields per tag, from the stores drawn here.
  const fields = new Map<string, Set<string>>();
  const stored = new Map<string, Set<string>>();
  for (const e of t.elements) for (const ds of storesOf(e)) for (const c of ds.containers ?? []) for (const f of c.fields ?? []) if (DATA[f.sensitivity]) {
    fields.set(f.sensitivity, (fields.get(f.sensitivity) ?? new Set()).add(`${c.name}.${f.name}`));
    stored.set(e.id, (stored.get(e.id) ?? new Set()).add(f.sensitivity));
  }
  const moved = new Map<string, Set<string>>();
  for (const f of t.flows) for (const tag of f.data) if (DATA[tag]) for (const id of [f.from, f.to]) moved.set(id, (moved.get(id) ?? new Set()).add(tag));
  const tags = Object.keys(DATA).filter((k) => fields.has(k) || [...moved.values()].some((s) => s.has(k)));
  const asset = (xs: Iterable<string>) => [...xs].filter((x) => tags.includes(x)).map((x) => x.toLowerCase());
  const edges = new Map(m.edges.map((e) => [e.key, e]));
  const tech = (e: DfdElement) => {
    if (e.id === 'external|origin|Internet user') return 'browser';
    if (e.type === 'external_entity') return e.id.startsWith('external|origin|') ? 'client-system' : 'unknown-technology';
    if (e.type === 'process') return m.services.get(e.key ?? '')?.tier === 'Gateway / BFF' ? 'gateway' : 'web-service-rest';
    const engine = storesOf(e).map((d) => d.engine).join(' ');
    return e.id.startsWith('topic|') || (engine && QUEUE.test(engine)) ? 'message-queue' : /elastic|opensearch|solr/i.test(engine) ? 'search-index' : /s3|blob|gcs|object/i.test(engine) ? 'file-server' : 'database';
  };
  const link = (f: ThreatModel['flows'][number]) => {
    const es = f.edge_keys.map((k) => edges.get(k)).filter((e) => !!e);
    const store = t.elements.find((e) => e.id === f.to && e.type === 'datastore' && !e.id.startsWith('topic|'));
    const enc = f.tls === true ? '-encrypted' : '';
    const engine = store ? storesOf(store).map((d) => d.engine).join(' ') : '';
    const protocol = f.tls === null ? 'unknown-protocol' : store ? `${SQL.test(engine) ? 'sql' : 'nosql'}-access-protocol${enc}` : es.length && es.every((e) => /^(REST|HTTP|GraphQL|SOAP)$/i.test(e.protocol)) ? (f.tls ? 'https' : 'http') : `binary${enc}`;
    const id = es.map((e) => e.auth?.identity_propagation).filter(Boolean);
    const known = store ? storesOf(store).some((d) => d.connection?.credential_source && d.connection.credential_source !== 'Unknown') : id.length > 0 && id.length === es.length && !id.some((x) => /unknown/i.test(String(x)));
    const user = known && !store && id.every((x) => !/^(none|service_credential)/i.test(String(x)));
    const none = !known || (!store && id.some((x) => /^none/i.test(String(x))));
    return {
      target: ids.get(f.to), description: [f.label || 'request', f.tls === null && 'encryption not known', !known && 'authentication not known'].filter(Boolean).join('; '),
      protocol, authentication: none ? 'none' : store ? 'credentials' : 'token', authorization: none ? 'none' : user ? 'end-user-identity-propagation' : 'technical-user',
      tags: [], vpn: false, ip_filtered: false, readonly: /^read$/i.test(f.label), usage: 'business', data_assets_sent: asset(f.data), data_assets_received: [],
    };
  };
  const doc = {
    threagile_version: '1.0.0', title: heading(t), date: t.generated_at.slice(0, 10), author: { name: 'StrataView', homepage: '' }, business_criticality: 'important',
    management_summary_comment: 'Generated from the scanned code. Business criticality and the ratings are placeholders.\n',
    business_overview: { description: '', images: [] }, technical_overview: { description: t.gaps.length ? `Not covered: ${t.gaps.join('; ')}` : '', images: [] },
    questions: {}, abuse_cases: {}, security_requirements: {}, tags_available: [],
    data_assets: Object.fromEntries(tags.map((k) => [DATA[k].what, {
      id: k.toLowerCase(), description: fields.has(k) ? `Stored as ${[...fields.get(k)!].slice(0, 20).join(', ')}${fields.get(k)!.size > 20 ? ` and ${fields.get(k)!.size - 20} more` : ''}` : 'Seen in requests', usage: 'business', tags: [], origin: '', owner: '',
      quantity: 'many', confidentiality: DATA[k].confidentiality, integrity: 'important', availability: 'important', justification_cia_rating: NOT_RATED,
    }])),
    technical_assets: Object.fromEntries(t.elements.map((e) => {
      const has = new Set([...(moved.get(e.id) ?? []), ...(stored.get(e.id) ?? [])]);
      const human = e.id === 'external|origin|Internet user';
      const seen = new Set<string>();
      return [titles.get(e.id)!, {
        id: ids.get(e.id), description: [e.note, e.members?.length ? `Includes ${e.members.join(', ')}` : null].filter(Boolean).join('. '),
        type: e.type === 'external_entity' ? 'external-entity' : e.type, usage: 'business', used_as_client_by_human: human,
        out_of_scope: !e.in_scope, justification_out_of_scope: e.in_scope ? '' : 'Shown for context; not assessed in this model', size: e.members && e.members.length > 1 ? 'system' : e.type === 'datastore' ? 'component' : 'service',
        technology: tech(e), tags: [], internet: e.id.startsWith('external|'), machine: 'container', encryption: 'none', owner: '',
        confidentiality: LEVELS[Math.max(0, ...[...has].map((k) => LEVELS.indexOf(DATA[k]?.confidentiality ?? 'internal')))], integrity: 'important', availability: 'important', justification_cia_rating: NOT_RATED,
        multi_tenant: false, redundant: false, custom_developed_parts: e.type === 'process', data_assets_processed: asset(has), data_assets_stored: asset(stored.get(e.id) ?? []), data_formats_accepted: e.type === 'process' ? ['json'] : [],
        communication_links: Object.fromEntries(t.flows.filter((f) => f.from === e.id).map((f) => {
          const name = `To ${titles.get(f.to)}`;
          const title = seen.has(name) ? `${name} (${ids.get(f.to)})` : name;
          seen.add(name);
          return [title, link(f)];
        })),
      }];
    })),
    trust_boundaries: Object.fromEntries(t.boundaries.map((b) => [b.label, {
      id: `boundary-${b.id.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`, description: '', type: 'network-virtual-lan', tags: [], technical_assets_inside: t.elements.filter((e) => e.boundary === b.id).map((e) => ids.get(e.id)), trust_boundaries_nested: [],
    }])),
    shared_runtimes: {}, individual_risk_categories: {}, risk_tracking: {},
  };
  return `# Generated by StrataView. Threagile works out its own risks; StrataView's threats and decisions are in the Markdown report.\n${YAML.stringify(doc, { lineWidth: 0, aliasDuplicateObjects: false })}`;
}
