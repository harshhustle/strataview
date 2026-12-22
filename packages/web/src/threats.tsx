/**
 * Threat model of a flow, a service or the estate: data-flow diagram, STRIDE threats with their evidence, the
 * architect's decisions, and sign-off with what changed since. The status always comes from the code; a decision is
 * shown next to it.
 */
import { useEffect, useMemo, useState } from 'react';
import { Background, Controls, Handle, MarkerType, Position, ReactFlow, type Edge, type Node } from '@xyflow/react';
import ELK from 'elkjs/lib/elk.bundled.js';
import { api, href, q, useApi } from './api.ts';
import { Btn, Card, Chip, Cite, Empty, Loading, Sev, SensTag, Stat, Stats, Table, cx } from './ui.tsx';
import { Header, findingHref } from './pages.tsx';

const elk = new ELK();
const O = (org: string) => `/orgs/${encodeURIComponent(org)}`;
const DECISIONS: Record<string, string> = { Accepted: 'Risk accepted', Mitigated_Elsewhere: 'Mitigated elsewhere', Transferred: 'Risk transferred', Not_Applicable: 'Not applicable' };
const STRIDE = ['Spoofing', 'Tampering', 'Repudiation', 'Information disclosure', 'Denial of service', 'Elevation of privilege'];
const TONE = { open: 'bad', unknown: 'warn', mitigated: 'good' } as const;
const LABEL: Record<string, string> = { open: 'Open', unknown: 'Unknown', mitigated: 'Mitigated' };
const INPUT = 'w-full rounded-md border border-zinc-300 px-2 py-1.5';
const waiting = (t: any) => t.confirmed && t.status !== 'mitigated' && (!t.decision || t.decision.revisit);
const message = (e: any) => { const s = String(e.message ?? e).replace(/^\d+ /, ''); try { return JSON.parse(s).message ?? JSON.parse(s).error ?? s; } catch { return s; } };

export function ThreatLink({ org, scope, k, className = 'px-2.5 py-1' }: { org: string; scope: 'flow' | 'service'; k: string; className?: string }) {
  return <a href={href(org, 'threats', { scope, key: k })} title="Data-flow diagram, STRIDE threats, decisions and sign-off" className={cx('rounded-md border border-zinc-300 bg-surface hover:border-zinc-400 hover:bg-zinc-50', className)}>Threat model</a>;
}

// ---------------------------------------------------------------- Diagram

const W = 180, H = 62;
function DfdNode({ data }: { data: any }) {
  const { e, open, unknown } = data;
  return (
    <div style={{ width: W, height: H }} className={cx('flex flex-col justify-center border bg-surface px-3 py-1.5 text-center shadow-sm',
      e.type === 'process' ? 'rounded-[22px]' : e.type === 'datastore' ? 'rounded-none border-x-0 border-y-2' : 'rounded-[3px]',
      open ? 'border-red-400' : 'border-zinc-400', !e.in_scope && 'border-dashed', data.selected && 'ring-2 ring-zinc-900')}>
      <Handle type="target" position={Position.Left} className="!bg-zinc-400" />
      <div className={cx('truncate text-[12px] font-medium', e.in_scope ? 'text-zinc-900' : 'text-zinc-500')} title={e.name}>{e.name}</div>
      <div className="truncate text-[10.5px] text-zinc-500">
        {e.note && <span>{e.note}{open + unknown > 0 ? ' · ' : ''}</span>}
        {open > 0 && <span className="font-medium text-red-700">{open} open</span>}{open > 0 && unknown > 0 && ' · '}{unknown > 0 && <span className="text-amber-800">{unknown} unknown</span>}
      </div>
      <Handle type="source" position={Position.Right} className="!bg-zinc-400" />
    </div>
  );
}
function BoundaryNode({ data }: { data: any }) {
  return <div className="h-full w-full rounded-md border border-dashed border-amber-600/70 bg-amber-50/30"><div className="px-2 pt-1 text-[11px] font-medium text-amber-800">{data.label}</div></div>;
}
const nodeTypes = { dfd: DfdNode, boundary: BoundaryNode };

function Diagram({ t, sel, onSel }: { t: any; sel: string | null; onSel: (id: string | null) => void }) {
  const [layout, setLayout] = useState<{ nodes: Node[]; edges: Edge[] } | null>(null);
  const counts = useMemo(() => {
    const c = new Map<string, { open: number; unknown: number }>();
    for (const x of t.threats) if (waiting(x)) { const v = c.get(x.element) ?? { open: 0, unknown: 0 }; v[x.status as 'open' | 'unknown']++; c.set(x.element, v); }
    return c;
  }, [t]);
  useEffect(() => {
    let live = true;
    const known = new Set(t.boundaries.map((b: any) => b.id));
    const leaf = (e: any) => ({ id: e.id, width: W, height: H });
    const spacing = { 'elk.spacing.nodeNode': '18', 'elk.layered.spacing.nodeNodeBetweenLayers': t.flows.length <= 30 ? '130' : '90' };
    elk.layout({
      id: 'root',
      layoutOptions: { 'elk.algorithm': 'layered', 'elk.direction': 'RIGHT', 'elk.hierarchyHandling': 'INCLUDE_CHILDREN', ...spacing },
      children: [
        ...t.boundaries.map((b: any) => ({ id: `b|${b.id}`, layoutOptions: { ...spacing, 'elk.padding': '[top=30,left=18,bottom=18,right=18]' }, children: t.elements.filter((e: any) => e.boundary === b.id).map(leaf) })),
        ...t.elements.filter((e: any) => !known.has(e.boundary)).map(leaf),
      ],
      edges: t.flows.map((f: any) => ({ id: f.id, sources: [f.from], targets: [f.to] })),
    }).then((g) => {
      if (!live) return;
      const by = new Map(t.elements.map((e: any) => [e.id, e]));
      const nodes: Node[] = [];
      for (const c of g.children ?? []) {
        if (!c.children) { nodes.push({ id: c.id, type: 'dfd', position: { x: c.x!, y: c.y! }, data: { e: by.get(c.id) } }); continue; }
        nodes.push({ id: c.id, type: 'boundary', position: { x: c.x!, y: c.y! }, width: c.width, height: c.height, style: { width: c.width, height: c.height, pointerEvents: 'none' }, data: { label: t.boundaries.find((b: any) => `b|${b.id}` === c.id)?.label }, selectable: false, draggable: false, zIndex: -1 });
        for (const n of c.children) nodes.push({ id: n.id, type: 'dfd', parentId: c.id, position: { x: n.x!, y: n.y! }, data: { e: by.get(n.id) } });
      }
      const few = t.flows.length <= 30;
      setLayout({ nodes, edges: t.flows.map((f: any) => ({
        id: f.id, source: f.from, target: f.to, type: 'default', markerEnd: { type: MarkerType.ArrowClosed },
        label: few ? [f.label, f.data.join('/')].filter(Boolean).join(' · ') || undefined : undefined, labelStyle: { fontSize: 10 }, labelBgStyle: { fillOpacity: 0.85 },
        style: { stroke: f.tls === false ? '#dc2626' : '#71717a', strokeWidth: 1.4, ...(f.tls === null ? { strokeDasharray: '5 4' } : {}) },
      })) });
    });
    return () => { live = false; };
  }, [t.scope, t.key, t.elements.length, t.flows.length]);
  if (!layout) return <Loading />;
  return (
    <div>
      <div className={t.elements.length > 25 ? 'h-[600px]' : 'h-[420px]'}>
        <ReactFlow
          nodes={layout.nodes.map((n) => (n.type === 'boundary' ? n : { ...n, data: { ...n.data, open: 0, unknown: 0, ...counts.get(n.id), selected: n.id === sel } }))}
          edges={layout.edges.map((e) => (e.id === sel ? { ...e, style: { ...e.style, strokeWidth: 3.5 } } : e))}
          nodeTypes={nodeTypes} fitView minZoom={0.1} nodesConnectable={false} proOptions={{ hideAttribution: true }}
          onNodeClick={(_e, n) => n.type === 'dfd' && onSel(n.id === sel ? null : n.id)} onEdgeClick={(_e, e) => onSel(e.id === sel ? null : e.id)} onPaneClick={() => onSel(null)}>
          <Background gap={20} color="#e4e4e7" />
          <Controls showInteractive={false} />
        </ReactFlow>
      </div>
      <div className="flex flex-wrap gap-x-5 gap-y-1 border-t border-zinc-200 px-4 py-2 text-[11.5px] text-zinc-500">
        <span><span className="mr-1.5 inline-block w-6 border-t-2 border-red-600 align-middle" />not encrypted</span>
        <span><span className="mr-1.5 inline-block w-6 border-t-2 border-dashed border-zinc-500 align-middle" />encryption not known</span>
        <span><span className="mr-1.5 inline-block h-3 w-5 rounded-sm border border-dashed border-amber-600 align-middle" />trust boundary</span>
        <span><span className="mr-1.5 inline-block h-3 w-5 rounded-sm border border-dashed border-zinc-400 align-middle" />context only, not assessed</span>
        <span className="ml-auto">Click a box or an arrow to filter the threats.</span>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- One threat

function Detail({ org, x, editable, done }: { org: string; x: any; editable: boolean; done: () => void }) {
  const [f, setF] = useState({ status: x.decision?.status ?? 'Accepted', rationale: x.decision?.rationale ?? '', owner: x.decision?.owner ?? '', due: x.decision?.due ?? '' });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const run = async (path: string, init: RequestInit) => {
    setBusy(true); setError(null);
    try { await api(`${O(org)}/threats/${path}`, init); done(); } catch (e) { setError(message(e)); } finally { setBusy(false); }
  };
  const customNo = /^TM-C-(\d+)\|/.exec(x.id)?.[1];
  return (
    <div className="grid gap-6 bg-zinc-50/70 px-4 py-4 lg:grid-cols-2">
      <div className="min-w-0 space-y-3">
        <p>{x.threat}</p>
        <p><span className="font-medium text-zinc-900">Control. </span>{x.mitigation}</p>
        {x.needs && <p><span className="font-medium text-zinc-900">What would settle it. </span>{x.needs}</p>}
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] text-zinc-500">
          <span className="mono">{x.template}</span><span>{x.stride}</span>{[...x.cwe, x.capec].filter(Boolean).map((c: string) => <span key={c} className="mono">{c}</span>)}
          {x.source !== 'catalogue' && <span>added by {x.source === 'llm' ? 'an agent' : 'a person'}</span>}
          {x.findings.map((n: any) => (n.ref ? <a key={n.id} className="text-ray-700 hover:underline" href={findingHref(org, n)}>{n.ref}{n.status !== 'Open' ? ` (${n.status.replace(/_/g, ' ').toLowerCase()})` : ''}</a> : <span key={n.id}>{n.rule}</span>))}
        </div>
        {(x.citations.length ? x.citations : x.at).map((c: any, i: number) => <Cite key={i} c={c} />)}
      </div>
      <div className="min-w-0 space-y-3">
        {x.decision && (
          <div className="rounded-md border border-zinc-200 bg-surface px-3 py-2">
            <div className="font-medium text-zinc-900">{DECISIONS[x.decision.status]}</div>
            <div className="mt-0.5">{x.decision.rationale}</div>
            <div className="mt-1 text-[12px] text-zinc-500">{[x.decision.by, x.decision.at.slice(0, 10), x.decision.owner && `owner ${x.decision.owner}`, x.decision.due && `due ${x.decision.due}`].filter(Boolean).join(' · ')}</div>
            {x.decision.revisit && <div className="mt-1 text-[12px] font-medium text-amber-800">Needs another look: {x.decision.revisit}</div>}
          </div>
        )}
        {editable && !x.confirmed && (
          <div className="flex flex-wrap items-center gap-2">
            <span>An agent suggested this. It is not counted until you confirm it.</span>
            <Btn primary disabled={busy} onClick={() => run(`custom/${customNo}/confirm`, { method: 'POST', body: '{}' })}>Confirm threat</Btn>
            <Btn disabled={busy} onClick={() => run(`custom/${customNo}`, { method: 'DELETE', body: '{}' })}>Reject</Btn>
          </div>
        )}
        {editable && x.confirmed && x.status !== 'mitigated' && (
          <form className="space-y-2" onSubmit={(e) => { e.preventDefault(); run('decision', { method: 'PUT', body: JSON.stringify({ threat_id: x.id, ...f }) }); }}>
            <label className="block"><span className="mb-1 block text-[12px] text-zinc-500">Decision</span>
              <select className={INPUT} value={f.status} onChange={(e) => setF({ ...f, status: e.target.value })}>{Object.entries(DECISIONS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>
            <label className="block"><span className="mb-1 block text-[12px] text-zinc-500">Why (required)</span>
              <textarea required rows={3} maxLength={2000} className={INPUT} value={f.rationale} onChange={(e) => setF({ ...f, rationale: e.target.value })} /></label>
            <div className="grid grid-cols-2 gap-2">
              <label className="block"><span className="mb-1 block text-[12px] text-zinc-500">Owner</span><input className={INPUT} maxLength={200} value={f.owner} onChange={(e) => setF({ ...f, owner: e.target.value })} /></label>
              <label className="block"><span className="mb-1 block text-[12px] text-zinc-500">Review by</span><input type="date" className={INPUT} value={f.due} onChange={(e) => setF({ ...f, due: e.target.value })} /></label>
            </div>
            <div className="flex flex-wrap gap-2">
              <Btn primary disabled={busy || !f.rationale.trim()}>Save decision</Btn>
              {x.decision && <Btn type="button" disabled={busy} onClick={() => run(`decision?${q({ threat_id: x.id })}`, { method: 'DELETE', body: '{}' })}>Remove decision</Btn>}
              {customNo && <Btn type="button" disabled={busy} onClick={() => run(`custom/${customNo}`, { method: 'DELETE', body: '{}' })}>Delete threat</Btn>}
            </div>
          </form>
        )}
        {error && <div className="text-red-800">{error}</div>}
      </div>
    </div>
  );
}

function AddThreat({ org, t, close, done }: { org: string; t: any; close: () => void; done: () => void }) {
  // Targets come from the threats already on the page, so each one exists in the model.
  const targets = useMemo(() => {
    const m = new Map<string, any>();
    for (const x of t.threats) m.set(`${x.target.kind}|${x.target.key}`, x.target);
    for (const e of t.elements) if (e.in_scope && e.type === 'process') for (const s of e.members ?? [e.key]) m.set(`service|${s}`, { kind: 'service', key: s, label: s });
    return [...m.entries()].sort((a, b) => a[1].kind.localeCompare(b[1].kind) || a[1].label.localeCompare(b[1].label));
  }, [t]);
  const [f, setF] = useState({ target: targets.find(([k]) => k.startsWith('service|'))?.[0] ?? targets[0]?.[0] ?? '', stride: STRIDE[0], severity: 'Medium', title: '', threat: '', mitigation: '' });
  const [error, setError] = useState<string | null>(null);
  const set = (k: string) => (e: any) => setF({ ...f, [k]: e.target.value });
  const save = async (e: any) => {
    e.preventDefault();
    const at = targets.find(([k]) => k === f.target)![1];
    try { await api(`${O(org)}/threats/custom`, { method: 'POST', body: JSON.stringify({ ...f, target_kind: at.kind, target_key: at.key }) }); done(); close(); } catch (x) { setError(message(x)); }
  };
  return (
    <Card title="Add a threat">
      <form onSubmit={save} className="grid gap-3 lg:grid-cols-4">
        <label className="lg:col-span-2"><span className="mb-1 block text-[12px] text-zinc-500">About</span><select className={INPUT} value={f.target} onChange={set('target')}>{targets.map(([k, v]) => <option key={k} value={k}>{v.kind.replace('_', ' ')}: {v.label}</option>)}</select></label>
        <label><span className="mb-1 block text-[12px] text-zinc-500">STRIDE</span><select className={INPUT} value={f.stride} onChange={set('stride')}>{STRIDE.map((s) => <option key={s}>{s}</option>)}</select></label>
        <label><span className="mb-1 block text-[12px] text-zinc-500">Severity</span><select className={INPUT} value={f.severity} onChange={set('severity')}>{['Critical', 'High', 'Medium', 'Low'].map((s) => <option key={s}>{s}</option>)}</select></label>
        <label className="lg:col-span-4"><span className="mb-1 block text-[12px] text-zinc-500">Title</span><input required maxLength={200} className={INPUT} value={f.title} onChange={set('title')} /></label>
        <label className="lg:col-span-2"><span className="mb-1 block text-[12px] text-zinc-500">What can happen</span><textarea required rows={2} maxLength={2000} className={INPUT} value={f.threat} onChange={set('threat')} /></label>
        <label className="lg:col-span-2"><span className="mb-1 block text-[12px] text-zinc-500">Control that would stop it</span><textarea required rows={2} maxLength={2000} className={INPUT} value={f.mitigation} onChange={set('mitigation')} /></label>
        <div className="flex items-center gap-2 lg:col-span-4"><Btn primary>Add threat</Btn><Btn type="button" onClick={close}>Cancel</Btn>{error && <span className="text-red-800">{error}</span>}</div>
      </form>
    </Card>
  );
}

// ---------------------------------------------------------------- Sign-off

function SignOff({ org, t, editable, since, setSince, done }: { org: string; t: any; editable: boolean; since: number | null; setSince: (n: number | null) => void; done: () => void }) {
  const [note, setNote] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [all, setAll] = useState(false);
  const sign = async () => {
    setError(null);
    try { await api(`${O(org)}/threats/signoff`, { method: 'POST', body: JSON.stringify({ scope: t.scope, key: t.key, note }) }); setNote(''); setSince(null); done(); } catch (e) { setError(message(e)); }
  };
  const changes: any[] = t.diff?.changes ?? [];
  return (
    <Card title="Sign-off">
      {t.signoffs.length === 0 && <p className="text-zinc-500">Not signed off yet. Signing off keeps a copy of this model, so later scans can show what changed.</p>}
      {t.signoffs.length > 0 && (
        <div className="grid gap-5 lg:grid-cols-[280px_1fr]">
          <ul className="space-y-1">
            {t.signoffs.map((s: any) => (
              <li key={s.id}><button onClick={() => setSince(s.id)} aria-pressed={t.diff?.signoff === s.id} className={cx('w-full rounded-md border px-3 py-2 text-left', t.diff?.signoff === s.id ? 'border-zinc-400 bg-zinc-50' : 'border-transparent hover:bg-zinc-50')}>
                <div className="font-medium text-zinc-900">{s.at.slice(0, 10)} · {s.reviewer}</div>
                <div className="text-[12px] text-zinc-500">{s.summary.open} open, {s.summary.unknown} unknown, {s.summary.needs_decision} undecided</div>
                {s.note && <div className="mt-0.5 text-[12px] text-zinc-600">{s.note}</div>}
              </button></li>
            ))}
          </ul>
          <div className="min-w-0">
            <div className="mb-1 font-medium text-zinc-900">{changes.length ? `${changes.length} ${changes.length === 1 ? 'change' : 'changes'} since ${t.signoffs.find((s: any) => s.id === t.diff.signoff)?.at.slice(0, 10)}` : 'Nothing has changed since this sign-off'}</div>
            {changes.length > 0 && <Table dense head={['Change', 'Threat', 'Where', 'Detail']}>
              {(all ? changes : changes.slice(0, 10)).map((c, i) => <tr key={i}><td className="font-medium">{c.change}</td><td>{c.title}</td><td className="mono break-all text-[12px]">{c.where}</td><td>{c.detail}</td></tr>)}
            </Table>}
            {changes.length > 10 && !all && <Btn className="mt-2" onClick={() => setAll(true)}>Show all {changes.length}</Btn>}
          </div>
        </div>
      )}
      {editable && (
        <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-zinc-200 pt-4">
          <input className="min-w-64 flex-1 rounded-md border border-zinc-300 px-2 py-1.5" maxLength={2000} placeholder="Note (optional)" aria-label="Sign-off note" value={note} onChange={(e) => setNote(e.target.value)} />
          <Btn primary onClick={sign}>Sign off this model</Btn>
          {t.summary.needs_decision > 0 && <span className="text-amber-800">{t.summary.needs_decision} threats still have no decision.</span>}
          {error && <span className="text-red-800">{error}</span>}
        </div>
      )}
    </Card>
  );
}

// ---------------------------------------------------------------- Page

const PAGE = 100;
const VIEWS: [string, string, (x: any) => boolean][] = [
  ['todo', 'Needs a decision', waiting], ['open', 'Open', (x) => x.confirmed && x.status === 'open'], ['unknown', 'Unknown', (x) => x.confirmed && x.status === 'unknown'],
  ['mitigated', 'Mitigated', (x) => x.confirmed && x.status === 'mitigated'], ['decided', 'Decided', (x) => x.decision && !x.decision.revisit], ['suggested', 'Suggested by an agent', (x) => !x.confirmed], ['all', 'All', () => true],
];

export function ThreatsPage({ org, scope, k, editable }: { org: string; scope: 'flow' | 'service' | 'estate'; k: string; editable: boolean }) {
  const [since, setSince] = useState<number | null>(null);
  const r = useApi(`${O(org)}/threats?${q({ scope, key: k, since })}`);
  const [picked, setView] = useState('todo');
  const [stride, setStride] = useState('');
  const [text, setText] = useState('');
  const [sel, setSel] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [limit, setLimit] = useState(PAGE);
  const [adding, setAdding] = useState(false);
  const t = r.data;
  if (!t) return <Loading error={r.error} />;
  // The suggestions tab goes away with the last suggestion.
  const view = picked === 'suggested' && !t.summary.unconfirmed ? 'todo' : picked;
  const base = t.threats.filter((x: any) => (!sel || x.element === sel) && (!stride || x.stride === stride) && (!text || `${x.id} ${x.title} ${x.target.label} ${x.reason}`.toLowerCase().includes(text.toLowerCase())));
  const rows = base.filter(VIEWS.find(([v]) => v === view)![2]);
  const el = sel && (t.elements.find((e: any) => e.id === sel)?.name ?? (() => { const f = t.flows.find((x: any) => x.id === sel); const n = (id: string) => t.elements.find((e: any) => e.id === id)?.name; return f && `${n(f.from)} → ${n(f.to)}`; })());
  const file = (name: string) => `/api/v1${O(org)}/threats/${name}?${q({ scope, key: k })}`;
  const back = scope === 'flow' ? { to: href(org, 'flow', { key: k }), label: 'Flow' } : scope === 'service' ? { to: href(org, 'service', { name: k }), label: 'Service' } : null;
  return (
    <div>
      <Header title={scope === 'estate' ? 'Threat model' : <>Threat model: <span className="mono text-[19px]">{t.title}</span></>}
        sub={<>{back && <><a className="text-ray-700 hover:underline" href={back.to}>{back.label}</a> · <a className="text-ray-700 hover:underline" href={href(org, 'threats')}>Whole estate</a> · </>}Computed from the scanned code. It covers the catalogue and threats you add, not business logic.</>}
        right={<span className="flex shrink-0 items-center gap-2 text-[12.5px]">Download
          {[['report.md', 'Report', 'Markdown, with diagram, decisions and sign-off'], ['threat-dragon.json', 'Threat Dragon', 'OWASP Threat Dragon v2 JSON'], ['threagile.yaml', 'Threagile', 'Threagile YAML']].map(([f, l, h]) => <a key={f} href={file(f)} title={h} className="rounded-md border border-zinc-300 bg-surface px-2.5 py-1 hover:border-zinc-400 hover:bg-zinc-50">{l}</a>)}</span>} />
      <div className="space-y-5 p-6">
        <Stats cols={5}>
          <Stat label="Open" value={t.summary.open} t={t.summary.open ? 'bad' : undefined} sub="the control is missing" />
          <Stat label="Unknown" value={t.summary.unknown} t={t.summary.unknown ? 'warn' : undefined} sub="a fact is missing" />
          <Stat label="Mitigated" value={t.summary.mitigated} sub="shown in the code" />
          <Stat label="Needs a decision" value={t.summary.needs_decision} sub={`${t.summary.decided} decided`} />
          <Stat label="Last sign-off" value={<span className="text-[17px]">{t.signoffs[0]?.at.slice(0, 10) ?? 'None'}</span>} sub={t.signoffs[0]?.reviewer ?? 'not signed off'} />
        </Stats>
        <section className="overflow-hidden rounded-[var(--radius-panel)] border border-zinc-200 bg-surface"><Diagram t={t} sel={sel} onSel={(s) => { setSel(s); setLimit(PAGE); }} /></section>
        {adding && <AddThreat org={org} t={t} close={() => setAdding(false)} done={r.reload} />}
        <section className="overflow-hidden rounded-[var(--radius-panel)] border border-zinc-200 bg-surface">
          <div className="flex flex-wrap items-center gap-2 border-b border-zinc-200 px-4 py-3">
            {VIEWS.filter(([v]) => v !== 'suggested' || t.summary.unconfirmed > 0).map(([v, l, f]) => <button key={v} onClick={() => { setView(v); setLimit(PAGE); }} aria-pressed={view === v} className={cx('rounded-md px-2.5 py-1', view === v ? 'bg-zinc-900 text-white' : 'text-zinc-600 hover:bg-zinc-100')}>{l} <span className="tabular-nums opacity-70">{base.filter(f).length}</span></button>)}
            <span className="ml-auto flex items-center gap-2">
              {sel && <button onClick={() => setSel(null)} className="max-w-56 truncate rounded-full border border-zinc-300 px-2.5 py-0.5 text-[12px]" title="Clear this filter">{el} ✕</button>}
              <select aria-label="STRIDE category" className="rounded-md border border-zinc-300 px-2 py-1" value={stride} onChange={(e) => setStride(e.target.value)}><option value="">All STRIDE</option>{STRIDE.map((s) => <option key={s}>{s}</option>)}</select>
              <input aria-label="Filter threats" placeholder="Filter…" className="w-40 rounded-md border border-zinc-300 px-2 py-1" value={text} onChange={(e) => { setText(e.target.value); setLimit(PAGE); }} />
              {editable && <Btn onClick={() => setAdding(true)}>Add threat</Btn>}
            </span>
          </div>
          {rows.length === 0 ? <Empty>No threats in this view</Empty> : (
            <Table head={['Status', 'Severity', 'Threat', 'Where', 'Why', 'Decision']}>
              {rows.slice(0, limit).flatMap((x: any) => [
                <tr key={x.id} onClick={() => setOpen(open === x.id ? null : x.id)} className="cursor-pointer align-top">
                  <td><Chip t={x.confirmed ? TONE[x.status as keyof typeof TONE] : 'na'}>{x.confirmed ? LABEL[x.status] : 'Suggested'}</Chip></td>
                  <td><Sev s={x.severity} /></td>
                  <td className="min-w-48"><button aria-expanded={open === x.id} className="text-left font-medium text-zinc-900">{x.title}</button><div className="text-[11.5px] text-zinc-500">{x.stride}</div></td>
                  <td className="mono max-w-72 break-words text-[12px]">{x.target.label}</td>
                  <td className="max-w-96">{x.reason}</td>
                  <td>{x.decision ? <span className={cx('text-[12px]', x.decision.revisit ? 'text-amber-800' : 'text-zinc-700')}>{DECISIONS[x.decision.status]}{x.decision.revisit && ' · look again'}</span> : <span className="text-zinc-400">—</span>}</td>
                </tr>,
                ...(open === x.id ? [<tr key={`${x.id}|d`} className="hover:!bg-transparent"><td colSpan={6} className="!p-0"><Detail key={`${x.id}|${x.decision?.at ?? ''}`} org={org} x={x} editable={editable} done={() => { setOpen(null); r.reload(); }} /></td></tr>] : []),
              ])}
            </Table>
          )}
          {rows.length > limit && <div className="border-t border-zinc-200 px-4 py-3"><Btn onClick={() => setLimit(limit + PAGE)}>Show {Math.min(PAGE, rows.length - limit)} more of {rows.length}</Btn></div>}
        </section>
        <SignOff org={org} t={t} editable={editable} since={since} setSince={setSince} done={r.reload} />
        {t.gaps.length > 0 && <Card title={`Not covered (${t.gaps.length})`}><ul className="max-h-64 list-disc space-y-1 overflow-auto pl-5 text-zinc-600">{t.gaps.map((g: string) => <li key={g}>{g}</li>)}</ul></Card>}
      </div>
    </div>
  );
}
