import { useEffect, useMemo, useRef, useState } from 'react';
import { cameFromMap, flowEntry, flowStep, forgetTrip, landFlow, leaveFlow, leavesTo, takeFlowData } from './transition.ts';
import { ReactFlow, Background, Controls, Handle, Position, getNodesBounds, getViewportForBounds, type Node, type Edge, type ReactFlowInstance } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import ELK from 'elkjs/lib/elk.bundled.js';
import { go, href, useApi } from './api.ts';
import { CryptoCard } from './crypto.tsx';
import { ThreatLink } from './threats.tsx';
import { Btn, Chip, Ctl, Fields, LinkBtn, Loading, Method, Pick, Section, Sev, cx, human, tone } from './ui.tsx';

const elk = new ELK();
const W = 250;
const H = 74;

const KIND_STYLE: Record<string, string> = {
  endpoint: 'border-zinc-200 bg-white',
  datastore: 'border-fuchsia-300 bg-fuchsia-50',
  external: 'border-sky-300 bg-sky-50',
  unmapped: 'border-dashed border-zinc-400 bg-zinc-50',
  unresolved: 'border-dashed border-amber-400 bg-amber-50',
  service: 'border-zinc-300 bg-zinc-50',
  origin: 'border-emerald-400 bg-emerald-50',
  gateway: 'border-indigo-300 bg-indigo-50',
  event: 'border-amber-300 bg-amber-50',
};

/** Bottom line of a card where the trace stops: why it stops. Null for hops that are in the map. */
function stopReason(h: any): string | null {
  if (leavesTo(h) === 'clients') return 'Pushed to connected clients';
  if (leavesTo(h) === 'topic') return 'No consumer in the map';
  switch (h.kind) {
    case 'unmapped': return 'Receiving side unknown · upload to trace';
    case 'unresolved': return (h.note ?? 'Target could not be worked out').replace(/^Unresolved call: /, '');
    case 'service': return 'No endpoint matches this call';
    case 'external': return 'Third party';
    default: return null;
  }
}

/** A hop's service, or what stands in for it when the target is not known. */
const placeOf = (h: any) => (h.service !== '?' ? h.service : leavesTo(h) === 'topic' ? 'Topic' : 'Unknown target');

function HopNode({ data }: { data: any }) {
  const h = data.hop;
  const p = h.passport;
  const stop = stopReason(h);
  const topic = leavesTo(h) === 'topic';
  const dots = [tone('authn', p.authn), tone('authz', p.authz?.split(':')[0]), tone('validation', p.validation), tone('transport', p.transport)];
  return (
    <div className={cx('relative rounded-lg border px-2.5 py-1.5 shadow-sm', topic ? 'border-dashed border-violet-300 bg-white' : KIND_STYLE[h.kind], data.selected && 'ring-2 ring-zinc-900', data.entry && !data.selected && 'ring-2 ring-sky-400', h.warnings.length && h.kind !== 'origin' && 'border-red-300')} style={{ width: W, height: H }}>
      <Handle type="target" position={Position.Left} className="!bg-zinc-400" />
      <div className="flex items-center gap-1.5 text-[10px] text-zinc-500">
        {h.kind === 'origin' && <span className="rounded bg-emerald-600 px-1 font-medium text-white">START</span>}
        {h.kind === 'unmapped' && <span className="rounded bg-zinc-500 px-1 font-medium text-white" title="This service was not uploaded">NOT IN MAP</span>}
        {topic && <span className="rounded bg-violet-600 px-1 font-medium text-white" title={h.note}>TOPIC</span>}
        {h.kind === 'unresolved' && !topic && <span className="rounded bg-amber-600 px-1 font-medium text-white" title={h.note}>UNRESOLVED</span>}
        {data.entry && <span className="rounded bg-sky-600 px-1 font-medium text-white">ENTRY</span>}
        {h.step_order != null && <span className="mono rounded bg-zinc-100 px-1">#{h.step_order}</span>}
        <span className="truncate">{placeOf(h)}</span>
        {h.repeat && <span className="text-zinc-400">(repeat)</span>}
        {h.categories?.length > 0 && <span className="ml-auto shrink-0 rounded bg-violet-100 px-1 text-violet-800" title="Kind of service">{h.categories.join(' · ')}</span>}
      </div>
      <div className="mono mt-0.5 line-clamp-2 text-[11px] leading-tight">{h.title}</div>
      {h.kind === 'endpoint' && (
        <div className="mt-1 flex items-center gap-1">
          {dots.map((t, i) => <span key={i} className={cx('h-1.5 w-1.5 rounded-full', t === 'good' ? 'bg-emerald-500' : t === 'warn' ? 'bg-amber-400' : t === 'bad' ? 'bg-red-500' : 'bg-zinc-300')} />)}
          {h.warnings.length > 0 && <span className="ml-auto text-[10px] font-medium text-red-600">⚠ {h.warnings.length}</span>}
        </div>
      )}
      {stop ? (
        <div className="mt-1 flex items-center gap-1 text-[10px]">
          {h.condition?.length > 0
            ? <span className="truncate font-medium text-amber-700" title={h.condition.map((c: any) => c.text).join(' and ')}>⎇ {condLabel(h.condition)}</span>
            : <span className={cx('truncate', h.kind === 'unresolved' && !topic ? 'text-amber-800' : 'text-zinc-500')} title={h.note}>{stop}</span>}
          {h.warnings.length > 0 && <span className="ml-auto shrink-0 font-medium text-red-600">⚠ {h.warnings.length}</span>}
        </div>
      ) : h.condition?.length > 0 ? (
        <div className="mt-1 truncate text-[10px] font-medium text-amber-700" title={h.condition.map((c: any) => c.text).join(' and ')}>⎇ {condLabel(h.condition)}</div>
      ) : h.kind === 'datastore' && <div className="mt-1 text-[10px] text-fuchsia-700">{h.operation} · at rest: {p.at_rest}</div>}
      {h.kind === 'origin' && h.warnings.length > 0 && <div className="mt-1 line-clamp-1 text-[10px] text-amber-700">{h.warnings[0]}</div>}
      {h.truncated > 0 && (
        data.more
          ? <button onClick={(e) => { e.stopPropagation(); data.more(); }} title="Show deeper steps" className="absolute -bottom-2.5 right-2 rounded-full border border-zinc-300 bg-white px-1.5 text-[10px] text-zinc-600 shadow-sm hover:bg-zinc-100">+{h.truncated} more · go deeper</button>
          : <span className="absolute -bottom-2.5 right-2 rounded-full border border-zinc-300 bg-white px-1.5 text-[10px] text-zinc-500">+{h.truncated} past max depth</span>
      )}
      <Handle type="source" position={Position.Right} className="!bg-zinc-400" />
    </div>
  );
}
const nodeTypes = { hop: HopNode };
const condLabel = (c: any[]) => c.map((x) => x.label).join(' and ');

const DEPTHS = [1, 2, 3, 4, 6, 10];
const nextDepth = (d: number) => DEPTHS.find((x) => x > d) ?? null;

/**
 * A hop's identity across depths. Hop ids are handed out in walk order, so the same step gets another id once deeper
 * steps are listed before it; the chain of calls that leads to it does not change.
 */
function hopPath(h: any, byId: Map<string, any>): string {
  const own = [h.upstream ? h.depth : '', h.step_order ?? '', h.edge_key ?? '', h.datastore_key ?? '', h.container ?? '', h.service, h.title].join('|');
  const up = h.parent ? byId.get(h.parent) : null;
  return up ? `${hopPath(up, byId)} > ${own}` : own;
}

/** The hop in `next` that is `id` in `prev`, or its nearest ancestor still shown. */
function sameHop(id: string, prev: any[], next: any[]): string | null {
  const was = new Map(prev.map((h) => [h.id, h]));
  const now = new Map(next.map((h) => [h.id, h]));
  const byPath = new Map(next.map((h) => [hopPath(h, now), h.id]));
  for (let h = was.get(id); h; h = h.parent ? was.get(h.parent) : null) {
    const hit = byPath.get(hopPath(h, was));
    if (hit) return hit;
  }
  return null;
}

/** How many hops the first view fits: enough to show where the flow starts at a readable size. */
const FIRST_VIEW = 14;
/** Smallest zoom at which card text can still be read. */
const MIN_READABLE = 0.35;

export function FlowPage({ org, k }: { org: string; k: string }) {
  const [depth, setDepth] = useState(2);
  // Arriving from a map line: the data is preloaded and the cards glide in from the map (see transition.ts).
  const hand = useMemo(() => takeFlowData(k), [k]);
  const fromMap = useRef(!!hand);
  const [landed, setLanded] = useState(!hand);
  const canvas = useRef<HTMLDivElement>(null);
  const fromMapTrip = useMemo(() => cameFromMap(k), [k]);
  // Leaving for the map (browser back, sidebar link): hand the cards to the map before this page unmounts. popstate
  // fires before hashchange, and the router renders on hashchange, so the flow is still on screen here.
  useEffect(() => {
    if (!fromMapTrip) return;
    const onHash = () => {
      const [o, page] = location.hash.replace(/^#\/?/, '').split('?')[0].split('/').map(decodeURIComponent);
      if (o === org && page === 'map') leaveFlow(org, canvas.current);
      else if (page !== 'flow') forgetTrip();
    };
    addEventListener('popstate', onHash);
    addEventListener('hashchange', onHash);
    return () => { removeEventListener('popstate', onHash); removeEventListener('hashchange', onHash); };
  }, [fromMapTrip, org]);
  // The trip in was a single hash change, so going back is history.back() (the map is the previous entry).
  const backToMap = () => {
    const entry = flowEntry();
    leaveFlow(org, canvas.current);
    if (entry === location.hash) history.back();
    else go(org, 'map');
  };
  const api = useApi(hand && depth === 2 ? null : `/orgs/${encodeURIComponent(org)}/flow?key=${encodeURIComponent(k)}&depth=${depth}`);
  const f = { data: hand && depth === 2 ? hand : api.data, error: api.error };
  const [sel, setSel] = useState<string>('h0');
  const [layout, setLayout] = useState<{ nodes: Node[]; edges: Edge[] } | null>(null);
  const rf = useRef<ReactFlowInstance | null>(null);
  const shown = useRef<{ view: string; entry: string; hops: any[] } | null>(null); // what is laid out now
  const refit = useRef<{ at: string; card: boolean } | null>(null); // hop to bring into view once the next layout is on screen
  const opened = useRef(false); // "go deeper" was clicked on a card: show that card and what it calls
  const selNow = useRef(sel);
  selNow.current = sel;
  const deepen = (to: number, card?: string) => {
    opened.current = !!card;
    if (card) setSel(card);
    setDepth(to);
  };

  useEffect(() => {
    if (!f.data) return;
    const hops: any[] = f.data.hops;
    const byId = new Map(hops.map((h) => [h.id, h]));
    const before = shown.current;
    const view = `${k}|${depth}`;
    shown.current = { view, entry: f.data.entry, hops };
    // Opened from one call in the map's panel: start on the step that is that call.
    const step = before ? null : flowStep(k);
    const asked = step && hops.find((h) => h.edge_key === step && byId.get(h.parent)?.endpoint_key === k);
    if (asked) setSel(asked.id);
    if (before && before.view !== view) {
      const kept = before.entry === f.data.entry ? sameHop(selNow.current, before.hops, hops) : null;
      setSel(kept ?? f.data.entry_id);
      refit.current = { at: kept ?? f.data.entry_id, card: opened.current && !!kept };
      opened.current = false;
    }
    const conns: { id: string; from: string; to: string; target: any }[] = [
      ...(f.data.links ?? []).map((l: any) => ({ id: `${l.from}-${l.to}`, from: l.from, to: l.to, target: byId.get(l.to) })),
      ...hops.filter((h) => h.parent).map((h) => ({ id: `${h.parent}-${h.id}`, from: h.parent, to: h.id, target: h })),
    ];
    elk
      .layout({
        id: 'root',
        layoutOptions: { 'elk.algorithm': 'layered', 'elk.direction': 'RIGHT', 'elk.spacing.nodeNode': '14', 'elk.layered.spacing.nodeNodeBetweenLayers': '60', 'elk.layered.considerModelOrder.strategy': 'NODES_AND_EDGES' },
        children: hops.map((h) => ({ id: h.id, width: W, height: H })),
        edges: conns.map((c) => ({ id: c.id, sources: [c.from], targets: [c.to] })),
      })
      .then((g) => {
        performance.mark('sv:elk');
        const pos = new Map(g.children!.map((c) => [c.id, c]));
        setLayout({
          nodes: hops.map((h) => ({ id: h.id, type: 'hop', position: { x: pos.get(h.id)!.x!, y: pos.get(h.id)!.y! }, data: { hop: h, entry: h.id === f.data.entry_id } })),
          edges: conns.map(({ id, from, to, target: h }) => ({
            id, source: from, target: to, type: 'smoothstep',
            animated: h.passport.identity === 'none',
            style: {
              stroke: h.kind === 'datastore' ? '#c026d3' : byId.get(from)?.upstream ? '#71717a' : h.warnings.length && !h.upstream ? '#dc2626' : '#a1a1aa', strokeWidth: 1.4,
              // A call that leaves the map: dashed, like the card it ends at.
              ...(h.kind === 'unmapped' ? { strokeDasharray: '5 4' } : {}),
            },
          })),
        });
      });
  }, [f.data]);

  // A new depth moves every card, so bring the selected one back into view. Opened from a card: fit it and what it
  // calls. Otherwise: fit all columns while cards stay readable, level with the selected card.
  useEffect(() => {
    const to = refit.current;
    const box = canvas.current?.getBoundingClientRect();
    if (!layout || !to || !rf.current || !box?.width) return;
    refit.current = null;
    const sized = layout.nodes.map((n) => ({ ...n, width: W, height: H }));
    const at = sized.find((n) => n.id === to.at)!;
    if (to.card) {
      const near = sized.filter((n) => n === at || (n.data.hop as any).parent === at.id);
      rf.current.setViewport(getViewportForBounds(getNodesBounds(near), box.width, box.height, MIN_READABLE, 1, '5%'), { duration: 250 });
      return;
    }
    const all = getNodesBounds(sized);
    const fit = (box.width * 0.92) / all.width;
    const zoom = Math.min(1, Math.max(MIN_READABLE, fit));
    const midX = fit >= MIN_READABLE ? all.x + all.width / 2 : at.position.x + W / 2;
    rf.current.setViewport({ x: box.width / 2 - midX * zoom, y: box.height / 2 - (at.position.y + H / 2) * zoom, zoom }, { duration: 250 });
  }, [layout]);

  // Once laid out and fitted (the viewport stops changing), glide the map cards into place. Timers, not animation
  // frames, so a background tab still finishes; and the cards always show within 1.5 s whatever happens.
  useEffect(() => {
    if (landed) return;
    const safety = setTimeout(() => setLanded(true), 1500);
    if (!layout || !fromMap.current) return () => clearTimeout(safety);
    const t0 = performance.now();
    let last = '', still = 0, timer = 0;
    const tick = () => {
      const vp = canvas.current?.querySelector('.react-flow__viewport') as HTMLElement | null;
      const sized = canvas.current?.querySelector('.react-flow__node')?.getBoundingClientRect().width;
      const t = vp?.style.transform ?? '';
      still = t && t === last && sized ? still + 1 : 0;
      last = t;
      if (still >= 1 || performance.now() - t0 > 200) { fromMap.current = false; landFlow(k, canvas.current!, () => setLanded(true)); return; }
      timer = window.setTimeout(tick, 16);
    };
    timer = window.setTimeout(tick, 16);
    return () => { clearTimeout(timer); clearTimeout(safety); };
  }, [layout, landed, k]);

  const deeper = nextDepth(depth);
  const nodes = useMemo<Node[]>(() => layout?.nodes.map((n) => ({ ...n, data: { ...n.data, selected: n.id === sel, more: deeper ? () => deepen(deeper, n.id) : null } })) ?? [], [layout, sel, deeper]);
  if (!f.data) return <Loading error={f.error} />;
  const hops: any[] = f.data.hops;
  const hop = hops.find((h) => h.id === sel) ?? hops[0];
  const entry = hops.find((h) => h.id === f.data.entry_id) ?? hops[0];
  const origins = hops.filter((h) => h.kind === 'origin');
  const s = f.data.summary;
  const ordered = hops; // DFS order = execution order
  const idx = ordered.findIndex((h) => h.id === hop.id);

  return (
    <div className="flex h-full flex-col">
      <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3 border-b border-zinc-200 px-5 pb-4 pt-6 md:px-8">
        <div className="min-w-0 flex-1 basis-96">
          <nav aria-label="Breadcrumb" className="mb-1.5 flex items-center gap-1.5 text-[12.5px] text-zinc-500">
            {fromMapTrip && <button onClick={backToMap} title="Back to the map, where you were" className="mr-1 rounded-md border border-zinc-200 px-1.5 py-px text-zinc-700 hover:bg-zinc-100">← Map</button>}
            <a className="hover:text-zinc-900 hover:underline" href={href(org, 'endpoints')}>Endpoints</a><span className="text-zinc-300">/</span>
            <a className="hover:text-zinc-900 hover:underline" href={href(org, 'service', { name: entry.service })}>{entry.service}</a><span className="text-zinc-300">/</span><span>Request flow</span>
          </nav>
          <h1 className="mono truncate text-[19px] font-semibold tracking-[-0.01em] text-zinc-950"><a className="hover:underline" href={href(org, 'endpoint', { key: k })}>{entry.title}</a></h1>
          <div className="mt-1.5 flex flex-wrap items-center gap-x-4 gap-y-1 text-[13px] text-zinc-500">
            <span><b className="font-medium text-zinc-900">{s.hops}</b> steps through <b className="font-medium text-zinc-900">{s.services}</b> services and <b className="font-medium text-zinc-900">{s.datastores}</b> data stores</span>
            {s.upstream > 0 && <span>{s.upstream} upstream</span>}
            {s.warnings > 0 && <span className="text-red-700">{s.warnings} warnings</span>}
            {f.data.findings.length > 0 && <span>{f.data.findings.length} findings on the path</span>}
            {s.leaves_map > 0 && <button onClick={() => setSel(hops.find((h) => h.kind === 'unmapped')!.id)} title={`Services not uploaded: ${[...new Set(hops.filter((h) => h.kind === 'unmapped').map((h) => h.service))].join(', ')}`} className="underline decoration-dashed underline-offset-2 hover:text-zinc-900">{s.leaves_map} {s.leaves_map === 1 ? 'call leaves' : 'calls leave'} the map</button>}
            {s.unresolved > 0 && <span className="text-amber-800">{s.unresolved} unresolved</span>}
            {s.truncated > 0 && (deeper ? <button onClick={() => deepen(deeper)} className="underline decoration-dashed underline-offset-2 hover:text-zinc-900">{s.truncated} more steps below depth {depth}</button> : <span>{s.truncated} more steps below depth {depth}</span>)}
          </div>
          {origins.length > 0 && <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[13px] text-zinc-500">Starts from{origins.map((o) => <button key={o.id} onClick={() => setSel(o.id)} className="rounded-md bg-emerald-50 px-1.5 py-px text-emerald-800 hover:underline">{o.title}{o.title === 'No known caller' ? ` (${o.service})` : ''}</button>)}</div>}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Pick label="Depth" options={DEPTHS.map(String)} value={String(depth)} onPick={(v) => v && deepen(Number(v))} fmt={(d) => `Depth ${d}`} />
          <ThreatLink org={org} scope="flow" k={k} />
          <LinkBtn primary href={`/api/v1/orgs/${encodeURIComponent(org)}/flow/dossier.md?key=${encodeURIComponent(k)}`} title="Markdown security dossier of this flow">Download dossier</LinkBtn>
        </div>
      </div>
      <div className="flex min-h-0 flex-1">
        <div ref={canvas} className={cx('flow-canvas min-w-0 flex-1', !landed && 'flow-landing')}>
          {layout && (
            <ReactFlow nodes={nodes} edges={layout.edges} nodeTypes={nodeTypes} onInit={(i) => { rf.current = i; }} onNodeClick={(_, n) => setSel(n.id)} fitView fitViewOptions={hand ? { padding: '5%', maxZoom: 1 } : { nodes: layout.nodes.slice(0, FIRST_VIEW).map((n) => ({ id: n.id })), maxZoom: 1 }} minZoom={0.15} proOptions={{ hideAttribution: true }} nodesConnectable={false} nodesDraggable={false}>
              <Background gap={16} color="#e4e4e7" />
              <Controls showInteractive={false} />
            </ReactFlow>
          )}
        </div>
        <aside className="w-[400px] shrink-0 overflow-auto border-l border-zinc-200 bg-surface max-lg:w-[320px]">
          <div className="flex items-center justify-between border-b border-zinc-100 px-4 py-2">
            <Btn quiet disabled={idx <= 0} onClick={() => setSel(ordered[idx - 1].id)}>Previous</Btn>
            <span className="text-[13px] tabular-nums text-zinc-500">Step {idx + 1} of {ordered.length}</span>
            <Btn quiet disabled={idx >= ordered.length - 1} onClick={() => setSel(ordered[idx + 1].id)}>Next</Btn>
          </div>
          <div className="space-y-6 px-5 py-5">
            <div>
              <div className="text-[12.5px] text-zinc-500">{hop.id === f.data.entry_id ? 'Entry · ' : hop.upstream ? 'Upstream · ' : ''}{{ topic: 'Topic, no consumer in the map', clients: 'Connected clients', unknown: 'Unknown target', unmapped: `${hop.service}, not in map`, external: `${hop.service}, third party` }[leavesTo(hop) as string] ?? `${human(hop.kind)} in ${hop.service}`}</div>
              <div className="mono mt-1 break-words text-[14px] font-medium text-zinc-950">{hop.title}</div>
              {hop.endpoint_key && <a href={href(org, 'endpoint', { key: hop.endpoint_key })} className="mt-1 inline-block text-[13px] text-ray-700 hover:underline">Open endpoint</a>}
              {hop.datastore_key && <a href={href(org, 'datastore', { key: hop.datastore_key })} className="mt-1 inline-block text-[13px] text-ray-700 hover:underline">Open data store</a>}
            </div>
            {(hop.note || hop.truncated > 0) && (
              <div className="rounded-lg bg-zinc-50 px-3 py-2.5 text-[13px] text-zinc-700">
                {hop.note && <div>{hop.note}</div>}
                {hop.kind === 'unmapped' && <a href={href(org, 'coverage')} className="text-ray-700 hover:underline">See every service the map is missing</a>}
                {hop.truncated > 0 && <div>{hop.truncated} further step{hop.truncated === 1 ? '' : 's'} past depth {depth}. {deeper && <button onClick={() => deepen(deeper, hop.id)} className="text-ray-700 hover:underline">Show depth {deeper}</button>}</div>}
              </div>
            )}
            {hop.warnings.length > 0 && (
              <div className="space-y-1 rounded-lg bg-red-50 px-3 py-2.5 text-[13px] text-red-900">
                {hop.warnings.map((w: string, i: number) => <div key={i}>{w}</div>)}
              </div>
            )}
            {(hop.condition?.length > 0 || hop.categories?.length > 0) && (
              <div className="grid gap-1.5 text-[13px]">
                {hop.categories?.length > 0 && <div><span className="text-zinc-500">Kind of service: </span>{hop.categories.map((c: string) => <span key={c} className="mr-1 rounded bg-violet-100 px-1.5 text-violet-800">{c}</span>)}</div>}
                {hop.condition?.map((c: any, i: number) => (
                  <div key={i} className="rounded-lg bg-amber-50 px-3 py-2 text-amber-900">
                    Runs {c.negated ? 'unless' : 'only if'} {c.kind} <span className="mono">{c.name ?? ''}</span> <span className="mono text-amber-700">({c.text})</span>
                  </div>
                ))}
              </div>
            )}
            {hop.handoff?.length > 0 && (
              <Section title={hop.handoff[0].direction === 'read_by' ? 'Read next by' : 'Written by'}>
                <div className="grid gap-0.5 text-[12px]">
                  {hop.handoff.map((x: any) => (
                    <div key={x.endpoint + x.operation} className="flex items-center gap-2">
                      <span className="text-zinc-500">{x.service}</span>
                      <a href={href(org, 'flow', { key: x.endpoint })} className="mono truncate text-ray-700 hover:underline">{x.endpoint.split('|').slice(1).join(' ')}</a>
                      <span className="ml-auto text-zinc-400">{x.operation}</span>
                    </div>
                  ))}
                  <div className="mt-1 text-[11px] text-zinc-500">The same table in another flow: open it to follow the data on.</div>
                </div>
              </Section>
            )}
            <Section title="Control passport">
              <div className="grid grid-cols-[120px_1fr] items-center gap-y-2">
                <span className="text-zinc-500">Transport</span><Ctl kind="transport" v={hop.passport.transport} />
                <span className="text-zinc-500">Authentication</span><Ctl kind="authn" v={hop.passport.authn} />
                <span className="text-zinc-500">Identity</span><Ctl kind="identity" v={hop.passport.identity} />
                <span className="text-zinc-500">Authorization</span><Ctl kind="authz" v={hop.passport.authz} />
                <span className="text-zinc-500">Validation</span><Ctl kind="validation" v={hop.passport.validation} />
                <span className="text-zinc-500">At rest</span><Chip t={hop.passport.at_rest === '—' ? 'na' : /Unknown|None/.test(hop.passport.at_rest) ? 'warn' : 'good'}>{hop.passport.at_rest}</Chip>
              </div>
            </Section>
            {hop.endpoint_key && <CryptoCard org={org} rows={f.data.crypto?.[hop.endpoint_key] ?? []} />}
            <Section title={hop.kind === 'datastore' ? 'Columns touched' : 'Data sent'}><Fields fields={hop.kind === 'datastore' ? hop.response_fields : hop.request_fields} /></Section>
            {hop.kind !== 'datastore' && <Section title="Data returned"><Fields fields={hop.response_fields} empty="Not extracted" /></Section>}
          </div>
          <div className="border-t border-zinc-100 px-5 py-5">
            <h2 className="mb-2 text-[15px] font-semibold text-zinc-950">Findings on this path</h2>
            {f.data.findings.length ? f.data.findings.slice(0, 30).map((x: any) => (
              <a key={x.id} href={href(org, 'finding', { ref: x.ref })} title={x.explanation?.scenario?.replace(/`/g, '') ?? x.description} className="-mx-2 flex items-start gap-2.5 rounded-lg px-2 py-1.5 hover:bg-zinc-50"><span className="pt-0.5"><Sev s={x.severity} icon /></span><span className="text-[13px]"><span className="text-zinc-900">{x.title}</span><span className="block text-[12.5px] text-zinc-500">{x.service} · <span className="mono">{x.ref}</span></span></span></a>
            )) : <div className="text-zinc-400">None</div>}
          </div>
        </aside>
      </div>
      <ProtectionTable trails={f.data.data_protection ?? []} hops={hops} onSel={setSel} />
      <PassportTable hops={hops} sel={hop.id} onSel={setSel} />
    </div>
  );
}

function PassportTable({ hops, sel, onSel }: { hops: any[]; sel: string; onSel: (id: string) => void }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="border-t border-zinc-200 bg-surface">
      <button aria-expanded={open} onClick={() => setOpen(!open)} className="w-full px-5 py-2 text-left text-[13px] text-zinc-600 hover:bg-zinc-50 md:px-8">{open ? '▾' : '▸'} Controls at every step</button>
      {open && (
        <div className="max-h-64 overflow-auto px-5 pb-3 md:px-8">
          <table className="w-full text-left text-[12.5px]">
            <thead><tr className="text-[12.5px] font-medium text-zinc-500">{['#', 'Step', 'Transport', 'Sign-in', 'Identity', 'Permissions', 'Input checks', 'At rest'].map((h) => <th key={h} className="px-1 py-1">{h}</th>)}</tr></thead>
            <tbody>
              {hops.map((h) => (
                <tr key={h.id} onClick={() => onSel(h.id)} className={cx('cursor-pointer border-t border-zinc-100', h.id === sel && 'bg-ray-50')}>
                  <td className="px-1 text-zinc-400" style={{ paddingLeft: 4 + Math.max(0, h.depth) * 10 }}>{h.step_order ?? '·'}</td>
                  <td className="mono max-w-80 truncate px-1">{h.kind === 'endpoint' ? <><Method m={h.title.split(' ')[0]} /> {h.title.split(' ').slice(1).join(' ')}</> : h.title}</td>
                  <td className="px-1"><Ctl kind="transport" v={h.passport.transport} /></td>
                  <td className="px-1"><Ctl kind="authn" v={h.passport.authn} /></td>
                  <td className="px-1"><Ctl kind="identity" v={h.passport.identity} /></td>
                  <td className="max-w-48 px-1"><Ctl kind="authz" v={h.passport.authz} /></td>
                  <td className="px-1"><Ctl kind="validation" v={h.passport.validation} /></td>
                  <td className="px-1 text-zinc-500">{h.passport.at_rest}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

const STATE: Record<string, { label: string; t: 'good' | 'warn' | 'bad' | 'na' }> = {
  protected: { label: 'protected', t: 'good' },
  likely_protected: { label: 'likely protected', t: 'warn' },
  conditional: { label: 'conditional', t: 'bad' },
  cleartext: { label: 'cleartext', t: 'bad' },
};

/** Each sensitive field, cleartext or protected at every hop that carries or stores it. */
function ProtectionTable({ trails, hops, onSel }: { trails: any[]; hops: any[]; onSel: (id: string) => void }) {
  const [open, setOpen] = useState(true);
  if (!trails.length) return null;
  const num = new Map(hops.map((h, i) => [h.id, i + 1]));
  const bad = trails.filter((t) => t.verdict === 'cleartext' || t.verdict === 'conditional').length;
  return (
    <div className="border-t border-zinc-200 bg-surface">
      <button aria-expanded={open} onClick={() => setOpen(!open)} className="w-full px-5 py-2 text-left text-[13px] text-zinc-600 hover:bg-zinc-50 md:px-8">
        {open ? '▾' : '▸'} Data protection: {trails.length} sensitive field{trails.length === 1 ? '' : 's'}{bad ? <span className="text-red-700"> · {bad} not always protected</span> : ''}
      </button>
      {open && (
        <div className="max-h-56 overflow-auto px-5 pb-3 md:px-8">
          <table className="w-full text-left text-[12.5px]">
            <thead><tr className="text-[12.5px] font-medium text-zinc-500">{['Field', 'Tag', 'Verdict', 'At each hop'].map((h) => <th key={h} className="px-1 py-1">{h}</th>)}</tr></thead>
            <tbody>
              {trails.map((t) => (
                <tr key={t.field} className="border-t border-zinc-100 align-top">
                  <td className="mono px-1 py-1">{t.field}</td>
                  <td className="px-1 py-1 text-zinc-500">{t.sensitivity}</td>
                  <td className="px-1 py-1"><Chip t={STATE[t.verdict].t}>{STATE[t.verdict].label}</Chip></td>
                  <td className="px-1 py-1">
                    <div className="flex flex-wrap gap-1">
                      {t.steps.map((s: any) => (
                        <button key={s.hop + s.carried} onClick={() => onSel(s.hop)} title={s.via ?? ''} className="rounded-md border border-zinc-200 px-1.5 py-px hover:bg-zinc-50">
                          #{num.get(s.hop)} {s.carried} <span className={s.state === 'protected' ? 'text-emerald-700' : s.to_crypto ? 'text-zinc-500' : s.state === 'likely_protected' ? 'text-amber-700' : 'text-red-700'}>{s.to_crypto ? 'to crypto' : STATE[s.state].label}</span>
                        </button>
                      ))}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
