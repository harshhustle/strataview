/**
 * Zoomable security map: one infinite canvas with semantic zoom and organized links.
 *
 *   Tiers     columns left to right: Frontend → Gateway / BFF → Backend → Data
 *   Domains   groups inside a tier (Admin, Order, Station, Train …; data stores grouped by their owner's domain)
 *   Services  cards inside a domain
 *   Endpoints rows inside a service, then their controls and fields
 *
 * After Data comes "Outside the map": where calls go when they leave the services we have (a service not uploaded, a
 * third party, an unknown target). It is laid out as one more tier with a group per kind, so its lines bundle, route
 * and fade like all others, but it is drawn as gaps (gray, dashed) and never counted as services.
 *
 * Links never fan out all at once. Between domains, calls are bundled into one line per domain pair and routed
 * orthogonally by ELK. Inside a domain, service-to-service lines are routed by that domain's layout. Lines between
 * services in different domains, and between endpoints, are drawn only for the service or endpoint you hover or
 * click. Every line is clickable: it lists the calls it stands for, each opening its flow.
 *
 * Level of detail is pure CSS (a `--z` custom property updated on every viewport move), so zooming never
 * re-renders React.
 */
import { homecomingView, landHome, openFlowFromMap, outsideCardOf } from './transition.ts';

/** Last laid-out map, reused when the atlas has not changed (coming back from a flow redraws at once). */
let atlasCache: { org: string; text: string; outside: boolean; L: Layout } | null = null;
import { createContext, memo, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { ReactFlow, ReactFlowProvider, Background, Controls, MiniMap, Handle, Position, BaseEdge, MarkerType, getSmoothStepPath, useReactFlow, useViewportStore, type Node, type Edge, type Viewport, type EdgeProps } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import ELK from 'elkjs/lib/elk.bundled.js';
import { api, go, href, useApi } from './api.ts';
import { Cite, cx, tone } from './ui.tsx';

const elk = new ELK();
const SW = 340; // service card width (world units)
const HEAD = 76;
const ROW = 46;
const PAD = 12;
const STW = 300; // store width
const STH = 54;
const OUT = '__outside'; // tier id of the placeholders; not a name a person can give a tier by accident
const OUT_LABEL = 'Outside the map';

const svcHeight = (s: any) => Math.max(150, HEAD + s.endpoint_rows.length * ROW + PAD);
const lodOf = (z: number) => (z < 0.12 ? 0 : z < 0.52 ? 1 : z < 1.4 ? 2 : 3);

const KIND: Record<string, { stroke: string; dash?: string; label: string }> = {
  call: { stroke: '#52525b', label: 'calls' },
  async: { stroke: '#7c3aed', dash: '10 6', label: 'async' },
  route: { stroke: '#0284c7', dash: '2 6', label: 'ingress routes' },
  db: { stroke: '#c026d3', dash: '6 4', label: 'data access' },
};
/** Lines that leave the map share one quiet style: they show where our knowledge ends, not a kind of traffic. */
const LEAVES = { stroke: '#71717a', dash: '4 4', label: 'leaves the map' };
/** Placeholder kinds, in reading order. `card` tells them apart: dashed = should be in the map, solid = a real third party, dotted = unknown. */
const OUTSIDE: Record<string, { group: string; one: string; many: string; tag: string; card: string; hint: string }> = {
  unmapped: { group: 'Not in map', one: 'host', many: 'hosts', tag: 'not in map', card: 'border-2 border-dashed border-zinc-400 bg-white', hint: 'An internal service that was not uploaded. Upload it to trace these calls further.' },
  external: { group: 'Third parties', one: 'host', many: 'hosts', tag: 'third party', card: 'border border-solid border-zinc-300 bg-zinc-100', hint: 'A service on a public domain, run by someone else.' },
  topic: { group: 'Topics', one: 'topic', many: 'topics', tag: 'topic, no consumer in map', card: 'border-2 border-dashed border-violet-300 bg-white', hint: 'Nothing in the map consumes this topic. Its consumer is probably a service that was not uploaded.' },
  clients: { group: 'Connected clients', one: 'group', many: 'groups', tag: 'connected clients', card: 'border border-solid border-violet-200 bg-zinc-50', hint: 'Messages pushed to WebSocket clients that connected to this service. No app in the map listens for them.' },
  unknown: { group: 'Unknown targets', one: 'caller', many: 'callers', tag: 'unknown target', card: 'border-2 border-dotted border-zinc-400 bg-zinc-50', hint: 'The target could not be worked out from the code. The reason is under each call.' },
};
const outsideTitle = (t: any) => (t.folded ? `${t.name} (${OUTSIDE[t.kind].group.toLowerCase()})` : t.kind === 'unknown' ? `Unknown target of ${t.name}` : t.kind === 'clients' ? `Clients of ${t.name}` : t.name);
/** Second line of a placeholder card. A message to connected clients is pushed, not called. */
const outsideSub = (t: any) => `${OUTSIDE[t.kind].tag} · ${t.kind === 'clients' ? plural(t.calls, 'push', 'pushes') : plural(t.calls, 'call')}${t.kind === 'unknown' || t.kind === 'clients' ? '' : ` from ${plural(t.services, 'service')}`}`;
const outsideName = (l: any) => (l.target_kind === 'unknown' ? 'unknown target' : l.target_kind === 'clients' ? 'connected clients' : l.rest?.hosts ? `${l.to_name} (${OUTSIDE[l.target_kind].group.toLowerCase()})` : l.to_name);
/** Calls a set of links stands for: a placeholder link can stand for several. */
const callCount = (ls: any[]) => ls.reduce((n, l) => n + (l.calls ?? 1), 0);
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const SENSITIVE = new Set(['PII', 'PCI', 'Secret', 'PHI']);
const SEV_RING: Record<string, string> = { critical: 'border-red-500', high: 'border-orange-400', none: 'border-zinc-300' };
/** Domain identity colours: even lightness and chroma, hues spread round the wheel. Red, orange and amber are left
 * out because they mean severity, and cobalt because it is the UI accent. The border and swatch use these; the fill is
 * a light tint mixed from them (see .f-dom-fill in index.css), so zoomed-out groups read as soft blocks, not heavy ones. */
/** The 15 colours a person can pick for a group in Edit mode (keys match DOMAIN_COLORS in the schema). */
export const DOMAIN_PALETTE: { key: string; label: string; color: string }[] = [
  { key: 'sky', label: 'Sky', color: 'oklch(0.62 0.11 235)' },
  { key: 'cyan', label: 'Cyan', color: 'oklch(0.66 0.1 205)' },
  { key: 'teal', label: 'Teal', color: 'oklch(0.64 0.1 180)' },
  { key: 'mint', label: 'Mint', color: 'oklch(0.72 0.1 160)' },
  { key: 'green', label: 'Green', color: 'oklch(0.63 0.12 145)' },
  { key: 'forest', label: 'Forest', color: 'oklch(0.5 0.1 150)' },
  { key: 'lime', label: 'Lime', color: 'oklch(0.66 0.1 115)' },
  { key: 'olive', label: 'Olive', color: 'oklch(0.68 0.1 88)' },
  { key: 'brown', label: 'Brown', color: 'oklch(0.55 0.06 60)' },
  { key: 'pink', label: 'Pink', color: 'oklch(0.63 0.12 345)' },
  { key: 'magenta', label: 'Magenta', color: 'oklch(0.58 0.16 325)' },
  { key: 'purple', label: 'Purple', color: 'oklch(0.55 0.14 310)' },
  { key: 'violet', label: 'Violet', color: 'oklch(0.58 0.12 295)' },
  { key: 'indigo', label: 'Indigo', color: 'oklch(0.52 0.13 275)' },
  { key: 'slate', label: 'Slate', color: 'oklch(0.58 0.03 250)' },
];
const PALETTE_OF = new Map(DOMAIN_PALETTE.map((p) => [p.key, p.color] as const));
/** Automatic colours: a spread subset of the palette. */
const DOMAIN_HUES = ['sky', 'teal', 'green', 'olive', 'pink', 'violet', 'lime'].map((k) => PALETTE_OF.get(k)!);
const dot = (t: string) => (t === 'good' ? 'bg-emerald-500' : t === 'warn' ? 'bg-amber-400' : t === 'bad' ? 'bg-red-500' : 'bg-zinc-300');
const HIDDEN = '!h-1 !min-h-0 !w-1 !min-w-0 !border-0 !bg-transparent';

/** Where a link's flow starts: the calling endpoint, or for an ingress route the exposed endpoint. */
const flowKey = (l: any): string | null => (l.kind === 'route' ? l.to_ep : l.from_ep ?? l.to_ep);

// ------------------------------------------------------------------ nodes

const Handles = () => (
  <>
    <Handle type="target" position={Position.Left} className={HIDDEN} />
    <Handle type="source" position={Position.Right} className={HIDDEN} />
  </>
);

const BandNode = memo(({ data }: { data: any }) => (
  <div className="relative h-full w-full f-band rounded-[60px]" style={{ ['--bw' as any]: `${data.w}px` }}>
    <div className="f-band-label pointer-events-none absolute bottom-full left-[0.4em] whitespace-nowrap pb-[0.3em] font-bold leading-none tracking-tight text-zinc-700">
      {data.label}
      <div className="pt-[0.15em] text-[0.45em] font-normal text-zinc-400">{data.sub}</div>
    </div>
  </div>
));

/** What the map colours by: every finding, or cryptography only. Kept while you visit other pages. */
type Lens = 'all' | 'crypto';
let lastLens: Lens = 'all';
/** Whether the "Outside the map" column is drawn. Kept the same way. */
let lastOutside = true;
const NO_OUTSIDE = { targets: [], links: [] };
const LensMode = createContext<Lens>('all');
/** Crypto lens: colour, word and swatch for a service's worst open crypto finding. */
const CRYPTO_LENS: Record<string, { ring: string; text: string; swatch: string; label: string }> = {
  Critical: { ring: 'border-red-500 bg-red-50', text: 'text-red-700', swatch: 'bg-red-500', label: 'Critical' },
  High: { ring: 'border-orange-400 bg-orange-50', text: 'text-orange-700', swatch: 'bg-orange-400', label: 'High' },
  Medium: { ring: 'border-amber-400 bg-amber-50', text: 'text-amber-800', swatch: 'bg-amber-400', label: 'Medium' },
  Low: { ring: 'border-zinc-400 bg-zinc-100', text: 'text-zinc-700', swatch: 'bg-zinc-400', label: 'Low' },
  clean: { ring: 'border-emerald-400 bg-white', text: 'text-emerald-700', swatch: 'bg-emerald-400', label: 'Crypto, no findings' },
  none: { ring: 'border-dashed border-zinc-300 bg-white', text: 'text-zinc-500', swatch: 'border border-dashed border-zinc-400', label: 'No crypto found' },
};
const cryptoState = (c: any) => c?.worst ?? (c?.assets ? 'clean' : 'none');
const cryptoText = (c: any) => (!c?.assets && !c?.findings ? 'no crypto found' : c.findings ? `${c.findings} crypto finding${c.findings === 1 ? '' : 's'}, worst ${String(c.worst).toLowerCase()}` : `${c.assets} crypto asset${c.assets === 1 ? '' : 's'}, no findings`);

/** Edit mode: long-press cards to regroup; groups show an opening-depth stepper, and their label opens the group editor. */
const GroupMode = createContext<{ on: boolean; setDepth?: (domain: string, depth: number) => void; editGroup?: (domain: string, at: { x: number; y: number }) => void }>({ on: false });

/** Zoom at which a group of each depth opens into its services (depth 1 = the normal service level). */
export const DEPTH_Z = [0, 0, 0.2, 0.32, 0.45];

const DomainNode = memo(({ data }: { data: any }) => {
  const g = useContext(GroupMode);
  const crit = useContext(LensMode) === 'crypto' ? data.cryptoBad : data.crit;
  const depth = data.depth ?? 1;
  const step = (e: React.MouseEvent, d: number) => { e.stopPropagation(); g.setDepth?.(data.domain, Math.min(4, Math.max(1, d))); };
  return (
    <div className={cx('f-dom relative h-full w-full rounded-[28px] bg-white', data.data && 'f-dom-data')} style={{ ['--hue' as any]: data.color }}>
      <Handles />
      {/* tint: strong at far zoom so a domain reads as one coloured block, light up close so cards stay readable */}
      <div className="f-dom-fill pointer-events-none absolute inset-0 rounded-[28px]" />
      {/* collapsed (opening depth not reached yet): a summary instead of the cards */}
      <div className="f-dom-sum pointer-events-none absolute inset-0 flex-col items-center justify-center text-center font-semibold text-zinc-900">
        <div>{data.count} {data.unit}</div>
        <div className="text-[0.7em] font-normal text-zinc-700">zoom in to open</div>
      </div>
      {/* opening-depth stepper (grouping mode): constant on-screen size, top-right of the group */}
      {g.on && !data.data && (
        <div className={cx('f-dom-step nopan absolute bottom-full right-[0.6em] mb-[0.25em] z-10 flex items-center rounded-[0.35em] border border-zinc-300 bg-white/95 text-zinc-700 shadow-sm', depth > 1 && 'f-dom-step-set')} title="Opening depth: how far you zoom in before this group shows its services (1 = normal)">
          <button className="px-[0.5em] py-[0.1em] hover:bg-zinc-100 disabled:opacity-30" disabled={depth <= 1} onClick={(e) => step(e, depth - 1)}>−</button>
          <span className="whitespace-nowrap px-[0.2em]">depth {depth}</span>
          <button className="px-[0.5em] py-[0.1em] hover:bg-zinc-100 disabled:opacity-30" disabled={depth >= 4} onClick={(e) => step(e, depth + 1)}>+</button>
        </div>
      )}
      <div
        className={cx('f-dom-label absolute bottom-full left-1 mb-[0.1em] flex items-center gap-[0.25em] whitespace-nowrap rounded-[0.3em] px-[0.25em] py-[0.12em] font-semibold leading-none text-zinc-800', g.on && !data.data && 'f-dom-label-edit nopan cursor-pointer')}
        title={g.on && !data.data ? 'Edit group name and colour' : undefined}
        onClick={g.on && !data.data ? (e) => { e.stopPropagation(); g.editGroup?.(data.domain, { x: e.clientX, y: e.clientY }); } : undefined}
      >
        <span className="pointer-events-none inline-block h-[0.7em] w-[0.7em] rounded-[0.15em]" style={{ background: data.color }} />
        <span className="pointer-events-none">{data.label}</span>
        {crit > 0 && <span className="pointer-events-none ml-[0.3em] rounded bg-red-600 px-[0.25em] align-middle text-[0.6em] text-white">{crit}</span>}
        {g.on && !data.data && <span className="pointer-events-none ml-[0.15em] text-[0.7em] font-normal text-zinc-500">✎</span>}
      </div>
    </div>
  );
});

const ServiceNode = memo(({ data }: { data: any }) => {
  const grouping = useContext(GroupMode).on;
  const s = data.s;
  const sev = s.findings.critical ? 'critical' : s.findings.high ? 'high' : 'none';
  const lens = useContext(LensMode) === 'crypto' ? CRYPTO_LENS[cryptoState(s.crypto)] : null;
  const fsMax = Math.min(56, (SW * 3) / s.name.length);
  return (
    <div className={cx('relative h-full w-full rounded-2xl shadow-sm', lens ? `border-4 ${lens.ring}` : `border-2 bg-white ${SEV_RING[sev]}`, grouping && 'nopan cursor-grab')}>
      <Handles />
      <div className="f-svc-big pointer-events-none absolute inset-0 flex flex-col items-center justify-center px-4 text-center" style={{ ['--fsmax' as any]: `${fsMax}px` }}>
        <div className="f-svc-name font-semibold leading-tight break-all">{s.name}</div>
        <div className="f-svc-stats mt-2 text-zinc-500">{s.endpoints} endpoints · {s.public_endpoints} public</div>
        {lens ? <div className={cx('f-svc-stats whitespace-nowrap', lens.text)}>{cryptoText(s.crypto).split(',')[0]}</div> : s.findings.total > 0 && <div className="f-svc-stats text-red-600">{s.findings.critical} critical · {s.findings.high} high</div>}
      </div>
      <div className="f-svc-head absolute inset-x-0 top-0 px-3 pt-2" style={{ height: HEAD }}>
        <div className="truncate text-[15px] font-semibold">{s.name}</div>
        <div className="truncate text-[10px] text-zinc-500">{s.language} · {s.framework} · {s.trust_boundary} · in {s.inbound} / out {s.outbound}</div>
        <div className="text-[10px]">
          {lens ? <a className={cx('hover:underline', lens.text)} href={href(data.org, 'crypto', { service: s.name })} onClick={(e) => e.stopPropagation()}>{cryptoText(s.crypto)}{s.crypto?.migrate_first ? ` · ${s.crypto.migrate_first} to migrate first` : ''}</a> : s.findings.total > 0 ? <span className="text-red-600">{s.findings.critical} critical · {s.findings.high} high · {s.findings.total} open</span> : <span className="text-emerald-700">no open findings</span>}
          <a className="ml-2 text-sky-700 hover:underline" href={href(data.org, 'service', { name: s.name })} onClick={(e) => e.stopPropagation()}>open ↗</a>
        </div>
      </div>
    </div>
  );
});

const EndpointNode = memo(({ data }: { data: any }) => {
  const grouping = useContext(GroupMode).on;
  const e = data.e;
  const own = String(e.ownership);
  const fl = (fs: any[]) => (fs.length ? fs.map((f: any) => <span key={f.name} className={f.sensitivity ? 'font-semibold text-fuchsia-700' : ''}>{f.name}{f.sensitivity ? `[${f.sensitivity}]` : ''} </span>) : '—');
  return (
    <div className={cx('h-full w-full rounded-md border bg-white px-1.5 py-1', grouping && 'nopan', data.hl ? 'border-sky-500 ring-2 ring-sky-300' : e.worst === 'Critical' ? 'border-red-300' : 'border-zinc-200')}>
      <Handles />
      <div className="flex items-center gap-1 text-[10px] leading-tight">
        <span className="mono w-9 shrink-0 font-semibold text-zinc-600">{e.method}</span>
        <span className="mono truncate" title={e.path}>{e.path}</span>
        <span className="ml-auto flex shrink-0 items-center gap-0.5">
          {e.visibility === 'Public_Internet' && <span className="rounded bg-amber-100 px-0.5 text-[7px] text-amber-800">PUB</span>}
          {[tone('authn', e.authn), tone('authz', e.authz), tone('validation', e.validation)].map((t, i) => <span key={i} className={cx('h-1.5 w-1.5 rounded-full', dot(t))} />)}
          {e.worst && <span className={cx('rounded px-0.5 text-[7px] text-white', e.worst === 'Critical' ? 'bg-red-600' : e.worst === 'High' ? 'bg-orange-500' : 'bg-amber-400')}>{e.gaps}</span>}
        </span>
      </div>
      <div className="f-ep-detail mt-0.5 text-[5.5px] leading-[1.35] text-zinc-600">
        <div className="truncate">
          authn <b className={tone('authn', e.authn) === 'bad' ? 'text-red-600' : ''}>{e.authn}</b> · authz <b className={tone('authz', e.authz) === 'bad' ? 'text-red-600' : ''}>{e.authz}</b> · validation <b>{e.validation}</b> · ownership <b className={own === 'false' ? 'text-red-600' : ''}>{own}</b>
          {e.exposure && <> · {e.exposure}</>}
        </div>
        <div className="truncate">
          in: {fl(e.request)} · out: {fl(e.response)} ·{' '}
          <a className="text-sky-700 hover:underline" href={href(data.org, 'endpoint', { key: e.key })} onClick={(x) => x.stopPropagation()}>inspect ↗</a>{' '}
          <a className="text-sky-700 hover:underline" href={href(data.org, 'flow', { key: e.key })} onClick={(x) => x.stopPropagation()}>flow ↗</a>
        </div>
      </div>
    </div>
  );
});

const StoreNode = memo(({ data }: { data: any }) => {
  const d = data.d;
  return (
    <div className={cx('h-full w-full rounded-lg border-2 bg-white px-2 py-1.5', data.hl ? 'border-sky-500' : 'border-fuchsia-300')}>
      <Handles />
      <div className="flex items-center gap-1 text-[12px]">
        <span className="font-semibold text-fuchsia-800">{d.engine}</span>
        <span className="truncate text-zinc-500">{d.service}</span>
        <span className="ml-auto flex shrink-0 gap-0.5 text-[8px]">
          <span className={cx('rounded px-1', d.tls === false ? 'bg-red-600 text-white' : d.tls ? 'bg-emerald-100 text-emerald-800' : 'bg-amber-100 text-amber-800')}>TLS {d.tls === false ? 'off' : d.tls ? 'on' : '?'}</span>
          {d.literal_pw && <span className="rounded bg-red-600 px-1 text-white">default pw</span>}
        </span>
      </div>
      <div className="mono truncate text-[9px] text-fuchsia-900">{d.containers.join(' · ') || 'no tables extracted'}</div>
    </div>
  );
});

/** A place calls go that the map does not hold. The name comes from scanned code: rendered as text only. */
const OutsideNode = memo(({ data }: { data: any }) => {
  const grouping = useContext(GroupMode).on;
  const t = data.t;
  const k = OUTSIDE[t.kind];
  const title = outsideTitle(t);
  return (
    <div className={cx('f-out flex h-full w-full cursor-pointer flex-col justify-center rounded-lg px-2.5 text-zinc-600', k.card, grouping && 'nopan')} title={`${title}: ${k.hint}`}>
      <Handles />
      <div className="f-out-name truncate font-semibold leading-tight" style={{ ['--fsmax' as any]: `${Math.max(12, Math.min(22, (STW - 24) / (title.length * 0.6)))}px` }}>{title}</div>
      <div className="f-out-sub truncate text-[10px] text-zinc-500">{outsideSub(t)}</div>
    </div>
  );
});

const nodeTypes = { band: BandNode, domain: DomainNode, svc: ServiceNode, ep: EndpointNode, store: StoreNode, out: OutsideNode };

// ------------------------------------------------------------------ edges

/** Polyline through ELK's orthogonal route, with rounded corners. */
function roundedPath(pts: { x: number; y: number }[], r: number) {
  if (pts.length < 2) return '';
  let d = `M ${pts[0].x} ${pts[0].y}`;
  for (let i = 1; i < pts.length - 1; i++) {
    const p = pts[i - 1], c = pts[i], n = pts[i + 1];
    const d1 = Math.hypot(c.x - p.x, c.y - p.y) || 1, d2 = Math.hypot(n.x - c.x, n.y - c.y) || 1;
    const k = Math.min(r, d1 / 2, d2 / 2);
    const a = { x: c.x - ((c.x - p.x) / d1) * k, y: c.y - ((c.y - p.y) / d1) * k };
    const b = { x: c.x + ((n.x - c.x) / d2) * k, y: c.y + ((n.y - c.y) / d2) * k };
    d += ` L ${a.x} ${a.y} Q ${c.x} ${c.y} ${b.x} ${b.y}`;
  }
  const l = pts[pts.length - 1];
  return `${d} L ${l.x} ${l.y}`;
}

type Pt = { x: number; y: number };
/**
 * For lines that share a trunk: the parts of each that no earlier line has drawn. Two dotted lines on the same path
 * fill each other's gaps and read as one solid line, so a shared stretch is drawn once.
 */
function drawnOnce(lines: Pt[][]): Pt[][][] {
  const covered = new Map<string, [number, number][]>();
  return lines.map((pts) => {
    const out: Pt[][] = [];
    let cur: Pt[] = [pts[0]];
    const flush = (next: Pt) => { if (cur.length > 1) out.push(cur); cur = [next]; };
    for (let i = 1; i < pts.length; i++) {
      const a = pts[i - 1], b = pts[i];
      const v = Math.abs(a.x - b.x) < 0.5;
      const at = (n: number): Pt => (v ? { x: a.x, y: n } : { x: n, y: a.y });
      const [s, e] = v ? [a.y, b.y] : [a.x, b.x];
      const dir = e < s ? -1 : 1;
      const k = v ? `v${a.x.toFixed(1)}` : `h${a.y.toFixed(1)}`;
      const done = covered.get(k) ?? covered.set(k, []).get(k)!;
      // Walk from a to b, stepping over what is drawn already.
      let pos = s;
      for (const [lo, hi] of [...done].sort((p, q) => (dir > 0 ? p[0] - q[0] : q[1] - p[1]))) {
        const [enter, leave] = dir > 0 ? [lo, hi] : [hi, lo];
        if ((leave - pos) * dir <= 0.5 || (e - enter) * dir <= 0.5) continue;
        if ((enter - pos) * dir > 0.5) cur.push(at(enter));
        pos = (e - leave) * dir > 0 ? leave : e;
        flush(at(pos));
      }
      if ((e - pos) * dir > 0.5) cur.push(b);
      done.push([Math.min(s, e), Math.max(s, e)]);
    }
    flush(pts[0]);
    return out;
  });
}

/** Corner radius that stays ~12px on screen: zoomed out, a fixed radius in map units shrinks to a sharp corner.
 * Zoom is read in half-octave steps so edges re-render only a few times across the whole zoom range. */
const zoomStep = (s: { transform: [number, number, number] }) => Math.round(Math.log2(s.transform[2]) * 2);
function RoutedEdge({ id, data, style }: EdgeProps) {
  const z = 2 ** (useViewportStore(zoomStep) / 2);
  const r = Math.max(24, 12 / z);
  const pts = (data as any).points as Pt[];
  const pieces = (data as any).pieces as Pt[][] | undefined; // drawn part, when another line draws the rest
  const end = pts[pts.length - 1], prev = pts[pts.length - 2] ?? pts[0];
  // Label on the last leg: merged lines share their trunk, but each has its own final approach.
  const at = { x: (end.x + prev.x) / 2, y: (end.y + prev.y) / 2 };
  const ang = (Math.atan2(end.y - prev.y, end.x - prev.x) * 180) / Math.PI;
  const text = (data as any).text as string;
  return (
    <>
      <BaseEdge id={id} path={pieces ? pieces.map((p) => roundedPath(p, r)).join(' ') : roundedPath(pts, r)} style={style} interactionWidth={0} />
      {/* own hit area so the line carries a native tooltip; sized in screen pixels by CSS */}
      <path d={roundedPath(pts, r)} className="react-flow__edge-interaction" fill="none" stroke="transparent" strokeOpacity={0}>
        <title>{(data as any).tip}</title>
      </path>
      {/* arrowhead in screen pixels: scaled by 1/zoom in CSS */}
      <g transform={`translate(${end.x} ${end.y}) rotate(${ang})`} className="pointer-events-none">
        <path className="f-arrow" d="M0,0 L-9,-4.5 L-9,4.5 z" fill={(style as any)?.stroke} />
      </g>
      {text && (
        <text x={at.x} y={at.y} dy="0.35em" textAnchor="middle" className={cx('f-edge-label pointer-events-none', (data as any).small && 'small')}>
          {text}
        </text>
      )}
    </>
  );
}
/** The deepest opening depth that shows at this zoom: same steps as data-open. */
const openDepth = (zoom: number) => [4, 3, 2].find((d) => zoom >= DEPTH_Z[d]) ?? 1;
const openStep = (s: { transform: [number, number, number] }) => openDepth(s.transform[2]);
/** How a line that leaves the map is drawn next to the others on screen: its own parts, and an arrowhead unless another line draws the end they share. */
type Drawn = { pieces: Pt[][]; arrow: boolean };
/** A line of the selected card. Lines that leave the map have a route worked out for each opening depth, because the
 * lines they share it with change as groups open. */
function FocusEdge({ id, data, sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition, style, markerEnd, label, labelStyle, labelBgStyle }: EdgeProps) {
  const depth = useViewportStore(openStep);
  const [whole, labelX, labelY] = getSmoothStepPath({ sourceX, sourceY, sourcePosition, targetX, targetY, targetPosition, borderRadius: 18, offset: 30 });
  const drawn = (data as any).drawn?.[depth] as Drawn | undefined;
  const at: Pt = (data as any).labelAt ?? { x: labelX, y: labelY };
  const path = drawn ? drawn.pieces.map((p) => roundedPath(p, 18)).join(' ') : whole;
  return <BaseEdge id={id} path={path} labelX={at.x} labelY={at.y} label={label} labelStyle={labelStyle} labelBgStyle={labelBgStyle} style={style} markerEnd={drawn && !drawn.arrow ? undefined : markerEnd} />;
}
const edgeTypes = { routed: RoutedEdge, focus: FocusEdge };

const sectionPoints = (e: any, dx: number, dy: number) => {
  const s = e.sections?.[0];
  if (!s) return null;
  return [s.startPoint, ...(s.bendPoints ?? []), s.endPoint].map((p: any) => ({ x: p.x + dx, y: p.y + dy }));
};

/** One drawn line = a bundle of links; summarize them for its style and label. Widths are screen pixels. */
function bundleStyle(links: any[], base: number) {
  const kinds = new Set(links.map((l) => l.kind));
  const kind = kinds.size === 1 ? [...kinds][0] : kinds.has('call') ? 'call' : [...kinds][0];
  const k = links.every((l) => l.target_kind) ? LEAVES : KIND[kind];
  const total = callCount(links);
  const sens = links.some((l) => SENSITIVE.has(l.sensitivity));
  const b0 = kind === 'route' ? base * 0.6 : base; // ingress is context, calls are the story
  const w = b0 + Math.log2(total + 1) * b0 * 0.6;
  const about = `${plural(total, 'connection')}${[...kinds].map((x) => ` · ${KIND[x].label}`).join('')}${k === LEAVES ? ' · leaves the map' : ''}${sens ? ' · carries PII' : ''}`;
  return {
    style: { stroke: k.stroke, strokeWidth: w, strokeDasharray: k.dash },
    markerEnd: { type: MarkerType.ArrowClosed, color: k.stroke, width: 14, height: 14, markerUnits: 'userSpaceOnUse' } as any,
    text: `${total}${sens ? ' · PII' : ''}`,
    about,
    tip: `${about} (click for details)`,
  };
}

// ------------------------------------------------------------------ layout

type Box = { x: number; y: number; w: number; h: number };
/** `home`: the domain block a card or endpoint row sits in, and the depth at which that block opens. */
type Layout = { nodes: Node[]; edges: Edge[]; abs: Map<string, Box>; home: Map<string, { dom: string; depth: number }> };

async function layoutAtlas(a: any, org: string, withOutside: boolean): Promise<Layout> {
  const services: any[] = a.services;
  const targets: any[] = withOutside ? a.outside?.targets ?? [] : [];
  const tiers: string[] = [...a.tiers, OUT];
  const domOf = new Map<string, string>(); // service name or `store:key` -> domain id
  const domains = new Map<string, { id: string; tier: string; label: string; svcs: any[]; stores: any[]; outs: any[] }>();
  const dom = (tier: string, label: string) => {
    const id = `d:${tier}:${label}`;
    if (!domains.has(id)) domains.set(id, { id, tier, label, svcs: [], stores: [], outs: [] });
    return domains.get(id)!;
  };
  for (const s of services) { const d = dom(s.tier, s.domain_cluster); d.svcs.push(s); domOf.set(s.name, d.id); }
  for (const st of a.stores) { const d = dom('Data', st.domain); d.stores.push(st); domOf.set(`store:${st.key}`, d.id); }
  for (const t of targets) { const d = dom(OUT, t.kind); d.outs.push(t); domOf.set(t.id, d.id); }
  const links: any[] = [...a.links, ...(targets.length ? a.outside.links : [])].filter((l: any) => domOf.has(l.from) && domOf.has(l.to));
  // Both ends are kept as fields: names come from code and from people and can hold any character, so a joined key is never split again.
  type Pair = { key: string; from: string; to: string; links: any[] };
  const pair = (m: Map<string, Pair>, from: string, to: string, l: any) => { const key = `${from}>${to}`; (m.get(key) ?? m.set(key, { key, from, to, links: [] }).get(key)!).links.push(l); };

  // Pass 1: each domain on its own. Services left-to-right by the calls between them (orthogonal routes);
  // domains without internal calls are packed into a compact grid instead of a long column.
  const inner = new Map<string, { res: any; pairs: Pair[] }>();
  const svcPair = new Map<string, Pair>();
  for (const l of links) if (domOf.get(l.from) === domOf.get(l.to) && l.from !== l.to) pair(svcPair, l.from, l.to, l);
  await Promise.all(
    [...domains.values()].map(async (d) => {
      const pairs = [...svcPair.values()].filter((k) => domOf.get(k.from) === d.id);
      const res = await elk.layout({
        id: d.id,
        layoutOptions: pairs.length
          ? { 'elk.algorithm': 'layered', 'elk.direction': 'RIGHT', 'elk.edgeRouting': 'ORTHOGONAL', 'elk.padding': '[top=40,left=40,bottom=40,right=40]', 'elk.spacing.nodeNode': '50', 'elk.layered.spacing.nodeNodeBetweenLayers': '110', 'elk.spacing.edgeNode': '30', 'elk.spacing.edgeEdge': '16' }
          : { 'elk.algorithm': 'rectpacking', 'elk.aspectRatio': d.stores.length ? '0.5' : '1.3', 'elk.padding': '[top=40,left=40,bottom=40,right=40]', 'elk.spacing.nodeNode': d.svcs.length ? '50' : '20' },
        children: [
          ...d.svcs.map((s) => ({ id: s.name, width: SW, height: svcHeight(s) })),
          ...d.stores.map((s) => ({ id: `store:${s.key}`, width: STW, height: STH })),
          ...d.outs.map((t) => ({ id: t.id, width: STW, height: STH })),
        ],
        edges: pairs.map((k, i) => ({ id: `${d.id}#${i}`, sources: [k.from], targets: [k.to] })),
      });
      inner.set(d.id, { res, pairs });
    }),
  );

  // Pass 2: domains as blocks in fixed tier columns (partitions), one bundled line per domain pair.
  const domPair = new Map<string, Pair>();
  for (const l of links) { const f = domOf.get(l.from)!, t = domOf.get(l.to)!; if (f !== t) pair(domPair, f, t, l); }
  const dpairs = [...domPair.values()];
  // A tier with one or two domains would be a sliver at far zoom; give it room for its label.
  const perTier = new Map<string, number>();
  for (const d of domains.values()) perTier.set(d.tier, (perTier.get(d.tier) ?? 0) + 1);
  const minW = (d: { tier: string }) => (d.tier === OUT ? 1100 : (perTier.get(d.tier) ?? 0) <= 2 ? 1800 : 0);
  // Lines that leave the map get a port of their own: merged into the block's other lines, a dotted one would hide
  // under a solid one until they split.
  const leaves = (k: Pair) => domains.get(k.to)!.tier === OUT;
  const leavers = new Set(dpairs.filter(leaves).map((k) => k.from));
  const root = await elk.layout({
    id: 'root',
    layoutOptions: {
      'elk.algorithm': 'layered', 'elk.direction': 'RIGHT', 'elk.edgeRouting': 'ORTHOGONAL', 'elk.partitioning.activate': 'true',
      // keep isolated domains in their tier column, and let lines from one domain share a trunk
      'elk.separateConnectedComponents': 'false', 'elk.layered.mergeEdges': 'true',
      'elk.spacing.nodeNode': '170', 'elk.layered.spacing.nodeNodeBetweenLayers': '380', 'elk.spacing.edgeNode': '60', 'elk.spacing.edgeEdge': '28',
      'elk.layered.spacing.edgeNodeBetweenLayers': '60', 'elk.layered.spacing.edgeEdgeBetweenLayers': '28', 'elk.layered.nodePlacement.strategy': 'NETWORK_SIMPLEX',
      'elk.layered.thoroughness': '30',
    },
    children: [...domains.values()].map((d) => {
      const r = inner.get(d.id)!.res;
      return { id: d.id, width: Math.max(r.width, minW(d)), height: r.height, ...(leavers.has(d.id) ? { ports: [{ id: `${d.id}#leaves`, width: 0, height: 0 }] } : {}), layoutOptions: { 'elk.partitioning.partition': String(Math.max(0, tiers.indexOf(d.tier))) } };
    }),
    edges: dpairs.map((k, i) => ({ id: `dd${i}`, sources: [leaves(k) ? `${k.from}#leaves` : k.from], targets: [k.to] })),
  });

  const nodes: Node[] = [];
  const edges: Edge[] = [];
  const abs = new Map<string, Box>();
  const home: Layout['home'] = new Map();
  const domPos = new Map<string, Box>();
  for (const c of root.children ?? []) domPos.set(c.id, { x: c.x!, y: c.y!, w: c.width!, h: c.height! });

  // Tier bands behind everything.
  const all = [...domPos.values()];
  const minY = Math.min(...all.map((p) => p.y)) - 140;
  const maxY = Math.max(...all.map((p) => p.y + p.h)) + 140;
  for (const t of tiers) {
    const nd = [...domains.values()].filter((d) => d.tier === t);
    if (!nd.length) continue;
    const ps = nd.map((d) => domPos.get(d.id)!);
    const x = Math.min(...ps.map((p) => p.x)) - 110, w = Math.max(...ps.map((p) => p.x + p.w)) + 110 - x;
    const sub = t === OUT ? `${plural(targets.reduce((n, x) => n + (x.folded ?? 1), 0), 'target')}, not services` : t === 'Data' ? plural(nd.reduce((n, d) => n + d.stores.length, 0), 'store') : `${plural(nd.reduce((n, d) => n + d.svcs.length, 0), 'service')} · ${plural(nd.length, 'domain')}`;
    nodes.push({ id: `t:${t}`, type: 'band', ariaRole: 'button', ariaLabel: `${t === OUT ? OUT_LABEL : t}: ${sub}`, position: { x, y: minY }, style: { width: w, height: maxY - minY }, data: { label: t === OUT ? OUT_LABEL : t, sub, w }, zIndex: -20 });
    abs.set(`t:${t}`, { x, y: minY, w, h: maxY - minY });
  }

  // Colour follows the domain's name, not its position: each name hashes to a preferred hue, so regrouping or
  // relayout does not repaint other domains. Only when a nearby domain already has that hue does it step to the next
  // free one. One name keeps one hue across tiers, and "Order data" takes Order's hue.
  const hueOf = new Map<string, string>();
  const near = (a: Box, b: Box, m = 500) => a.x - m < b.x + b.w && b.x - m < a.x + a.w && a.y - m < b.y + b.h && b.y - m < a.y + a.h;
  const apps = [...domains.values()].filter((d) => d.tier !== 'Data' && d.tier !== OUT);
  const boxesOf = new Map<string, Box[]>();
  for (const d of apps) (boxesOf.get(d.label) ?? boxesOf.set(d.label, []).get(d.label)!).push(domPos.get(d.id)!);
  const hash = (t: string) => [...t].reduce((h, c) => (h * 31 + c.charCodeAt(0)) >>> 0, 7);
  const labelHue = new Map<string, string>();
  // A colour a person picked is fixed; automatic colours steer around it.
  for (const [label, key] of Object.entries(a.domain_color ?? {})) { const c = PALETTE_OF.get(key as string); if (c) labelHue.set(label, c); }
  // Bigger domains pick first, so a new or small group adapts instead of repainting established ones.
  const size = new Map<string, number>();
  for (const d of apps) size.set(d.label, (size.get(d.label) ?? 0) + d.svcs.length);
  for (const label of [...boxesOf.keys()].filter((l) => !labelHue.has(l)).sort((x, y) => (size.get(y)! - size.get(x)!) || x.localeCompare(y))) {
    const mine = boxesOf.get(label)!;
    const taken = new Set([...labelHue].filter(([o]) => (boxesOf.get(o) ?? []).some((ob) => mine.some((mb) => near(mb, ob)))).map(([, h]) => h));
    const start = hash(label) % DOMAIN_HUES.length;
    let pick = DOMAIN_HUES[start];
    for (let i = 0; i < DOMAIN_HUES.length; i++) {
      const h = DOMAIN_HUES[(start + i) % DOMAIN_HUES.length];
      if (!taken.has(h)) { pick = h; break; }
    }
    labelHue.set(label, pick);
  }
  for (const d of domains.values()) hueOf.set(d.id, (d.tier === OUT ? null : labelHue.get(d.label)) ?? 'oklch(0.6 0.015 255)');

  const nameOf = (d: { tier: string; label: string }) => (d.tier === OUT ? OUTSIDE[d.label].group : d.tier === 'Data' ? `${d.label} data` : d.label);
  const depthOf = (label: string) => Math.min(4, Math.max(1, Number(a.domain_depth?.[label] ?? 1)));
  for (const d of domains.values()) {
    const p = domPos.get(d.id)!;
    abs.set(d.id, p);
    const crit = d.svcs.reduce((n, s) => n + s.findings.critical, 0);
    const cryptoBad = d.svcs.reduce((n, s) => n + (s.crypto?.critical ?? 0) + (s.crypto?.high ?? 0), 0);
    const out = d.tier === OUT ? OUTSIDE[d.label] : null;
    const depth = out ? 1 : depthOf(d.label);
    const dz = depth > 1 ? `f-dz-${depth}` : '';
    const count = out ? d.outs.length : d.tier === 'Data' ? d.stores.length : d.svcs.length;
    const unit = out ? (count === 1 ? out.one : out.many) : `${d.tier === 'Data' ? 'store' : 'service'}${count === 1 ? '' : 's'}`;
    nodes.push({ id: d.id, type: 'domain', ariaLabel: `${nameOf(d)}, group in ${out ? OUT_LABEL : d.tier}: ${count} ${unit}`, className: depth > 1 ? `f-dzd-${depth}` : undefined, position: { x: p.x, y: p.y }, style: { width: p.w, height: p.h }, data: { label: nameOf(d), domain: d.label, depth, count, unit, crit, cryptoBad, data: d.tier === 'Data' || !!out, color: hueOf.get(d.id) }, zIndex: -10 });
    const { res, pairs } = inner.get(d.id)!;
    const dx = (p.w - res.width) / 2; // centered when the block was widened
    for (const c of res.children ?? []) {
      const x = p.x + dx + c.x, y = p.y + c.y;
      abs.set(c.id, { x, y, w: c.width, h: c.height });
      home.set(c.id, { dom: d.id, depth });
      if (c.id.startsWith('store:')) {
        const st = d.stores.find((s) => `store:${s.key}` === c.id)!;
        nodes.push({ id: c.id, type: 'store', ariaLabel: `${st.engine} data store of ${st.service}`, className: dz || undefined, position: { x, y }, style: { width: c.width, height: c.height }, data: { d: st }, zIndex: 1 });
        continue;
      }
      const t = out && d.outs.find((o) => o.id === c.id);
      if (t) {
        nodes.push({ id: c.id, type: 'out', ariaRole: 'button', ariaLabel: `${outsideTitle(t)}, ${outsideSub(t)}`, position: { x, y }, style: { width: c.width, height: c.height }, data: { t }, zIndex: 1 });
        continue;
      }
      const s = d.svcs.find((x2) => x2.name === c.id);
      nodes.push({ id: c.id, type: 'svc', ariaLabel: `${s.name}, service: ${plural(s.endpoints, 'endpoint')}, ${s.findings.critical} critical and ${s.findings.high} high findings`, className: dz || undefined, position: { x, y }, style: { width: c.width, height: c.height }, data: { s, org }, zIndex: 1 });
      s.endpoint_rows.forEach((e: any, i: number) => {
        const b = { x: x + PAD, y: y + HEAD + i * ROW, w: SW - 2 * PAD, h: ROW - 6 };
        abs.set(`e:${e.key}`, b);
        home.set(`e:${e.key}`, { dom: d.id, depth });
        nodes.push({ id: `e:${e.key}`, type: 'ep', ariaLabel: `${e.method} ${e.path}, endpoint of ${s.name}`, className: cx('f-ep', dz), position: { x: b.x, y: b.y }, style: { width: b.w, height: b.h }, data: { e, org }, zIndex: 1000 });
      });
    }
    // Intra-domain service lines, routed by pass 1.
    (res.edges ?? []).forEach((e: any, i: number) => {
      const pts = sectionPoints(e, p.x + dx, p.y);
      if (!pts) return;
      const { key, from: fa, to: fb, links: ls } = pairs[i];
      const b = bundleStyle(ls, 1.4);
      edges.push({ id: `ss:${key}`, type: 'routed', ariaLabel: `${fa} to ${fb}: ${b.about}`, source: fa, target: fb, className: cx('f-svc-edge', dz), zIndex: 5, style: b.style, data: { points: pts, text: b.text, tip: `${fa} → ${fb}: ${b.tip}`, small: true, links: ls, title: `${fa} → ${fb}` } });
    });
  }

  // Domain-to-domain bundles, routed by pass 2.
  (root.edges ?? []).forEach((e: any, i: number) => {
    const pts = sectionPoints(e, 0, 0);
    if (!pts) return;
    const { key, from: fa, to: fb, links: ls } = dpairs[i];
    const b = bundleStyle(ls, 1.8);
    const name = (id: string) => nameOf(domains.get(id)!);
    edges.push({ id: `dd:${key}`, type: 'routed', ariaLabel: `${name(fa)} to ${name(fb)}: ${b.about}`, source: fa, target: fb, className: 'f-dom-edge', zIndex: -15, style: b.style, data: { points: pts, text: '', tip: `${name(fa)} → ${name(fb)}: ${b.tip}`, links: ls, title: `${name(fa)} → ${name(fb)}` } });
  });
  const leaving = edges.filter((e) => e.id.startsWith('dd:') && domains.get(e.target)!.tier === OUT).sort((x, y) => Number(y.style!.strokeWidth) - Number(x.style!.strokeWidth));
  drawnOnce(leaving.map((e) => (e.data as any).points)).forEach((pieces, i) => { (leaving[i].data as any).pieces = pieces; });
  return { nodes, edges, abs, home };
}

// ------------------------------------------------------------------ page

/** Read out for every focused card and line, in place of React Flow's text about selecting and moving. */
const KEY_HELP = { 'node.a11yDescription.default': 'Press Enter to open it.', 'edge.a11yDescription.default': 'Press Enter to see the calls on this line.' };
const HOVERS = new Set(['svc', 'ep', 'out']);

export function MapPage({ org, focus }: { org: string; focus?: string | null }) {
  return (
    <ReactFlowProvider>
      <AtlasCanvas org={org} focus={focus} />
    </ReactFlowProvider>
  );
}

function AtlasCanvas({ org, focus }: { org: string; focus?: string | null }) {
  const a = useApi(`/orgs/${encodeURIComponent(org)}/atlas`);
  const [showOut, setShowOut] = useState(lastOutside);
  const outside: { targets: any[]; links: any[] } = a.data?.outside ?? NO_OUTSIDE;
  const [L, setL] = useState<Layout | null>(() => (atlasCache?.org === org && atlasCache.outside === lastOutside ? atlasCache.L : null));
  // Back from a flow: draw at the view you left, hidden, while the flow's cards glide home; then fade in.
  const homeView = useMemo(() => homecomingView(org), [org]);
  const [homing, setHoming] = useState(!!homeView);
  const [revealing, setRevealing] = useState(false);
  const fitted = useRef(!!homeView);
  const [pinned, setPinned] = useState<string | null>(null); // node id: service name or `e:key`
  const [hover, setHover] = useState<string | null>(null);
  const [panel, setPanel] = useState<{ title: string; links: any[] } | null>(null);
  const wrap = useRef<HTMLDivElement>(null);
  const rf = useReactFlow();
  const sel = hover ?? pinned;

  // ---- grouping mode: long-press a service, drop it on a domain, a tier, or another service (new group)
  const [lens, setLens] = useState<Lens>(lastLens);
  const [grouping, setGrouping] = useState(false);
  const [drag, setDrag] = useState<null | { svc: string; x: number; y: number; target: DropTarget | null }>(null);
  const [prompt, setPrompt] = useState<null | { svc: string; other: string; x: number; y: number; suggestion: string }>(null);
  const [toast, setToast] = useState<null | { text: string; warn?: string[]; undo?: any; error?: boolean }>(null);
  const [editing, setEditing] = useState<null | { domain: string; x: number; y: number }>(null);
  const press = useRef<{ timer: number; x: number; y: number; svc: string } | null>(null);
  const keepView = useRef<string | null>(null);
  const swallowClick = useRef(false);
  const refused = useRef(false); // a long press on a placeholder: letting go is not a click on it
  const anchor = useRef<{ id: string; x: number; y: number } | null>(null);
  const svcOf = useMemo(() => {
    const m = new Map<string, any>();
    for (const s of a.data?.services ?? []) m.set(s.name, s);
    return m;
  }, [a.data]);
  const nodeType = useMemo(() => new Map((L?.nodes ?? []).map((n) => [n.id, n] as const)), [L]);
  const serviceAt = (id: string | null | undefined) => {
    if (!id) return null;
    const n = nodeType.get(id);
    if (n?.type === 'svc') return id;
    if (n?.type === 'ep') return (n.data as any).e.service as string;
    return null;
  };
  const targetAt = (x: number, y: number, svc: string): DropTarget | null => {
    for (const el of document.elementsFromPoint(x, y)) {
      const id = (el as HTMLElement).closest?.('.react-flow__node')?.getAttribute('data-id');
      if (!id) continue;
      const other = serviceAt(id);
      if (other && other !== svc) return { kind: 'svc', id: other, nodeId: other };
      if (other === svc) continue;
      const n = nodeType.get(id);
      if (n?.type === 'domain') {
        const rest = id.slice(2);
        const tier = rest.slice(0, rest.indexOf(':'));
        if (tier === OUT) return { kind: 'invalid', nodeId: id, why: NOT_OURS };
        if (tier === 'Data') return { kind: 'invalid', nodeId: id, why: 'Data holds data stores only' };
        return { kind: 'domain', tier, domain: rest.slice(rest.indexOf(':') + 1), nodeId: id };
      }
      if (n?.type === 'band') {
        const tier = id.slice(2);
        if (tier === OUT) return { kind: 'invalid', nodeId: id, why: NOT_OURS };
        if (tier === 'Data') return { kind: 'invalid', nodeId: id, why: 'Data holds data stores only' };
        return { kind: 'tier', tier, nodeId: id };
      }
    }
    return null;
  };

  const saveGrouping = useCallback(async (assignments: any[], text: string, focusSvc: string) => {
    try {
      const r = await api<any>(`/orgs/${encodeURIComponent(org)}/grouping`, { method: 'PUT', body: JSON.stringify({ assignments }) });
      if (r.errors?.length) return setToast({ text: r.errors.join('; '), error: true });
      keepView.current = focusSvc;
      setToast({ text, warn: r.warnings, undo: r.undo });
      a.reload();
    } catch (e: any) {
      setToast({ text: String(e.message ?? e), error: true });
    }
  }, [org, a]);

  const setDepth = useCallback(async (domain: string, depth: number) => {
    try {
      const r = await api<any>(`/orgs/${encodeURIComponent(org)}/grouping/domain`, { method: 'PUT', body: JSON.stringify({ domain, depth }) });
      if (r.error) return setToast({ text: r.error, error: true });
      keepView.current = '__stay';
      setToast({ text: depth > 1 ? `${domain} opens at depth ${depth}` : `${domain} opens at the normal service level` });
      a.reload();
    } catch (e: any) { setToast({ text: String(e.message ?? e), error: true }); }
  }, [org, a]);
  const editGroup = useCallback((domain: string, at: { x: number; y: number }) => setEditing({ domain, ...at }), []);
  const groupCtx = useMemo(() => ({ on: grouping, setDepth, editGroup }), [grouping, setDepth, editGroup]);

  /** Group editor save: rename first (the server carries depth and colour to the new name), then the colour. */
  const saveGroup = useCallback(async (from: string, name: string, color: string | null, colorChanged: boolean) => {
    const base = `/orgs/${encodeURIComponent(org)}/grouping`;
    const parts: string[] = [];
    let undo: any;
    try {
      if (name !== from) {
        const r = await api<any>(base, { method: 'PUT', body: JSON.stringify({ renames: [{ from, to: name }] }) });
        if (r.errors?.length) return setToast({ text: r.errors.join('; '), error: true });
        undo = r.undo;
        parts.push(`Renamed ${from} to ${name}`);
      }
      if (colorChanged) {
        const r = await api<any>(`${base}/domain`, { method: 'PUT', body: JSON.stringify({ domain: name, color }) });
        if (r.error) return setToast({ text: r.error, error: true });
        parts.push(color ? `${name} is now ${DOMAIN_PALETTE.find((p) => p.key === color)?.label.toLowerCase()}` : `${name} uses an automatic colour`);
      }
      if (!parts.length) return;
      keepView.current = '__stay';
      setToast({ text: parts.join('; '), undo });
      a.reload();
    } catch (e: any) { setToast({ text: String(e.message ?? e), error: true }); }
  }, [org, a]);

  const drop = useCallback((svc: string, t: DropTarget | null, x: number, y: number) => {
    const s = svcOf.get(svc);
    if (!t || !s || t.kind === 'invalid') return;
    if (t.kind === 'svc') {
      const o = svcOf.get(t.id);
      setPrompt({ svc, other: t.id, x, y, suggestion: suggestGroup(svc, t.id, o?.domain_cluster) });
    } else if (t.kind === 'domain') {
      if (t.domain === s.domain_cluster && t.tier === s.tier) return;
      saveGrouping([{ service: svc, domain: t.domain, tier: t.tier }], `Moved ${svc} to ${t.domain}${t.tier !== s.tier ? ` (${t.tier})` : ''}`, svc);
    } else if (t.kind === 'tier') {
      if (t.tier === s.tier) return;
      saveGrouping([{ service: svc, tier: t.tier }], `Moved ${svc} to the ${t.tier} tier`, svc);
    }
  }, [svcOf, saveGrouping]);

  const onPointerDown = (ev: React.PointerEvent) => {
    if (!grouping || ev.button !== 0) return;
    const id = (ev.target as HTMLElement).closest('.react-flow__node')?.getAttribute('data-id');
    const x = ev.clientX, y = ev.clientY;
    if (id && nodeType.get(id)?.type === 'out') {
      press.current = { x, y, svc: id, timer: window.setTimeout(() => { press.current = null; refused.current = swallowClick.current = true; setToast({ text: 'This is not a service: it marks calls that leave the map, so it cannot be moved' }); }, 420) };
      return;
    }
    const svc = serviceAt(id);
    if (!svc) return;
    press.current = { x, y, svc, timer: window.setTimeout(() => { press.current = null; point(null); setDrag({ svc, x, y, target: null }); }, 420) };
  };
  useEffect(() => {
    const cancel = () => { if (press.current) { clearTimeout(press.current.timer); press.current = null; } };
    const move = (ev: PointerEvent) => {
      if (press.current && Math.hypot(ev.clientX - press.current.x, ev.clientY - press.current.y) > 6) cancel();
    };
    const up = () => {
      cancel();
      if (!refused.current) return;
      refused.current = false;
      setTimeout(() => { swallowClick.current = false; }, 80);
    };
    addEventListener('pointermove', move);
    addEventListener('pointerup', up);
    addEventListener('pointercancel', up);
    return () => { removeEventListener('pointermove', move); removeEventListener('pointerup', up); removeEventListener('pointercancel', up); };
  }, []);
  useEffect(() => {
    if (!drag) return;
    const svc = drag.svc;
    const move = (ev: PointerEvent) => setDrag({ svc, x: ev.clientX, y: ev.clientY, target: targetAt(ev.clientX, ev.clientY, svc) });
    const up = (ev: PointerEvent) => {
      const t = targetAt(ev.clientX, ev.clientY, svc);
      setDrag(null);
      swallowClick.current = true;
      setTimeout(() => { swallowClick.current = false; }, 80);
      drop(svc, t, ev.clientX, ev.clientY);
    };
    const key = (ev: KeyboardEvent) => ev.key === 'Escape' && setDrag(null);
    addEventListener('pointermove', move);
    addEventListener('pointerup', up);
    addEventListener('keydown', key);
    return () => { removeEventListener('pointermove', move); removeEventListener('pointerup', up); removeEventListener('keydown', key); };
  }, [drag?.svc, drop]);

  const setZoom = useCallback((vp: Viewport) => {
    const el = wrap.current;
    if (!el) return;
    el.style.setProperty('--z', vp.zoom.toFixed(4));
    const lod = String(lodOf(vp.zoom));
    if (el.dataset.lod !== lod) el.dataset.lod = lod;
    const open = [2, 3, 4].filter((d) => vp.zoom >= DEPTH_Z[d]).map((d) => `d${d}`).join(' ');
    if (el.dataset.open !== open) el.dataset.open = open;
  }, []);

  useEffect(() => {
    if (!a.data) return;
    const text = JSON.stringify(a.data);
    if (atlasCache && atlasCache.org === org && atlasCache.outside === showOut && atlasCache.text === text) return setL(atlasCache.L);
    let live = true;
    layoutAtlas(a.data, org, showOut).then((l) => {
      atlasCache = { org, text, outside: showOut, L: l };
      if (live) setL(l);
    });
    return () => { live = false; };
  }, [a.data, org, showOut]);

  useEffect(() => {
    if (!L || !homing) return;
    const t = setTimeout(() => landHome(() => {
      setHoming(false);
      setRevealing(true);
      setTimeout(() => setRevealing(false), 220);
    }), 30);
    return () => clearTimeout(t);
  }, [L, homing]);

  const flyTo = useCallback(
    (id: string, zoom?: number, minZ = 0) => {
      const p = L?.abs.get(id);
      const el = wrap.current;
      if (!p || !el) return;
      const z = Math.max(minZ, zoom ?? Math.min(el.clientWidth / (p.w * 1.1), el.clientHeight / (p.h * 1.2)));
      rf.setCenter(p.x + p.w / 2, p.y + Math.min(p.h, (el.clientHeight * 0.9) / z) / 2, { zoom: z, duration: 800 });
    },
    [L, rf],
  );

  // Fit from layout bounds: off-screen nodes are never rendered, so React Flow's own fitView cannot see them.
  const fitAll = useCallback(
    (duration = 700) => {
      if (!L) return;
      const bs = [...L.abs.entries()].filter(([k]) => k.startsWith('t:')).map(([, b]) => b);
      const x = Math.min(...bs.map((b) => b.x)), y = Math.min(...bs.map((b) => b.y - Math.max(400, b.w * 0.24))); // a tier's name stands above it and grows with its width
      rf.fitBounds({ x, y, width: Math.max(...bs.map((b) => b.x + b.w)) - x, height: Math.max(...bs.map((b) => b.y + b.h)) - y }, { padding: '2%', duration });
    },
    [L, rf],
  );
  useEffect(() => {
    if (!L) return;
    // The column came or went and blocks moved: put the group you were looking at back where it was on screen.
    const hold = anchor.current;
    anchor.current = null;
    const held = hold && L.abs.get(hold.id);
    if (held) { const { zoom } = rf.getViewport(); rf.setViewport({ x: hold.x - held.x * zoom, y: hold.y - held.y * zoom, zoom }); }
    const keep = keepView.current;
    if (keep === '__stay') keepView.current = null;
    else if (keep) {
      keepView.current = null;
      setPinned(keep);
      setTimeout(() => flyTo(keep, Math.max(0.12, Math.min(rf.getViewport().zoom, 0.9))), 50);
    } else if (!focus && !fitted.current) {
      // Fit once per visit; later relayouts (data refresh) keep the view.
      fitted.current = true;
      setTimeout(() => fitAll(0), 50);
    }
  }, [L, focus, fitAll]);

  // Once per focus: a later layout (the column toggled, data refreshed) must not take the view or the selection back.
  const focused = useRef<string | null>(null);
  useEffect(() => {
    if (!L || !focus || focused.current === focus) return;
    const id = L.abs.has(`e:${focus}`) ? `e:${focus}` : focus;
    if (L.abs.has(id)) focused.current = focus;
    setTimeout(() => flyTo(id, id.startsWith('e:') ? 1.9 : 0.9), 250);
    setPinned(id);
  }, [L, focus, flyTo]);

  const toggleOutside = () => {
    const el = wrap.current;
    if (L && el) {
      const { x, y, zoom } = rf.getViewport();
      const cx0 = (el.clientWidth / 2 - x) / zoom, cy0 = (el.clientHeight / 2 - y) / zoom;
      const off = (b: Box) => Math.hypot(Math.max(b.x - cx0, 0, cx0 - b.x - b.w), Math.max(b.y - cy0, 0, cy0 - b.y - b.h));
      const near = [...L.abs].filter(([id]) => id.startsWith('d:') && !id.startsWith(`d:${OUT}:`)).sort((p, q) => off(p[1]) - off(q[1]))[0];
      if (near) anchor.current = { id: near[0], x: near[1].x * zoom + x, y: near[1].y * zoom + y };
    }
    lastOutside = !showOut;
    setShowOut(lastOutside);
    setPanel(null);
    setHover(null);
    if (pinned?.startsWith('x:')) setPinned(null);
  };

  // Lines for the selected service / endpoint only: never the whole mesh at once.
  const focusEdges = useMemo<Edge[]>(() => {
    if (!L || !sel || !a.data) return [];
    const isEp = sel.startsWith('e:');
    const key = isEp ? sel.slice(2) : sel;
    // Calls without a row of their own still name their endpoint: cut that link down to this endpoint's share.
    const mine = [...a.data.links, ...(showOut ? outside.links : [])].flatMap((l: any) => {
      if (!isEp) return l.from === key || l.to === key ? [l] : [];
      const own = l.rest?.eps.find((x: any) => x[0] === key);
      if (own) return [{ ...l, from_ep: key, calls: own[1], sensitivity: own[2], rest: { eps: [own], hosts: 0, names: [] } }];
      return l.from_ep === key || l.to_ep === key ? [l] : [];
    });
    // A group with a deeper opening depth hides its cards until you zoom in. Until then the line ends at the group,
    // so each line comes in a version per state and the zoom (data-open, in CSS) shows the right one.
    const groups = new Map<string, { s: string; t: string; opened: number[]; closed?: number; ls: any[] }>();
    for (const l of mine) {
      const src = isEp && l.from_ep && L.abs.has(`e:${l.from_ep}`) ? `e:${l.from_ep}` : l.from;
      const dst = l.kind !== 'db' && isEp && l.to_ep && L.abs.has(`e:${l.to_ep}`) ? `e:${l.to_ep}` : l.to;
      if (!L.abs.has(src) || !L.abs.has(dst) || src === dst) continue;
      const from = L.home.get(src)!, to = L.home.get(dst)!;
      const levels = [...new Set([from.depth, to.depth])].filter((d) => d > 1).sort();
      for (let open = 0; open <= levels.length; open++) {
        const at = (id: string, h: { dom: string; depth: number }) => (h.depth > 1 && levels.indexOf(h.depth) >= open ? h.dom : id);
        const s = at(src, from), t = at(dst, to);
        if (s === t) continue;
        const opened = levels.slice(0, open), closed = levels[open];
        const k = [s, t, ...opened.map((d) => `f-dz-${d}`), ...(closed ? [`f-dzc-${closed}`] : [])].join('>');
        (groups.get(k) ?? groups.set(k, { s, t, opened, closed, ls: [] }).get(k)!).ls.push(l);
      }
    }
    const nameOf = (id: string, own: string) => (L.home.has(id) ? own : (nodeType.get(id)!.data as any).label);
    const lines = [...groups.entries()].map(([k, { s, t, opened, closed, ls }]) => {
      const b = bundleStyle(ls, isEp ? 1.6 : 2);
      const folded = outside.targets.find((x) => x.id === t && x.folded); // stands for many targets: name it, not one of them
      const title = `${nameOf(s, ls[0].from)} → ${folded ? outsideTitle(folded) : ls[0].target_kind ? outsideName(ls[0]) : nameOf(t, String(ls[0].to).replace(/^store:/, ''))}`;
      const drop = ls.every((l) => l.target_kind) ? Math.min(28, L.abs.get(s)!.h * 0.22) : 0;
      return {
        id: `f:${k}`, source: s, target: t, type: 'focus', className: cx('f-focus-edge', ...opened.map((d) => `f-dz-${d}`), closed ? `f-dzc-${closed}` : null), zIndex: drop ? 0 : 2000, // the column is a grid: a line to its third card passes behind the first two
        ariaLabel: `${title.replace(' → ', ' to ')}: ${b.about}`,
        style: { ...b.style, stroke: '#0284c7' }, markerEnd: { ...b.markerEnd, color: '#0284c7' }, label: callCount(ls) > 1 ? b.text : undefined,
        labelStyle: { fontSize: 12, fill: '#0369a1' }, labelBgStyle: { fill: '#f0f9ff' },
        data: { links: ls, title, drop, shows: (depth: number) => opened.every((d) => d <= depth) && (!closed || closed > depth) },
      } as Edge;
    });
    // The column is right of everything, so these run left to right with two corners. They start a little lower on the
    // card than its other lines, so they are not hidden under those on the stretch all of them share.
    const toCard = sel.startsWith('x:');
    const out = lines.filter((e) => (e.data as any).drop).map((e) => {
      const s = L.abs.get(e.source)!, t = L.abs.get(e.target)!;
      const x1 = s.x + s.w, y1 = s.y + s.h / 2 + (e.data as any).drop, x2 = t.x, y2 = t.y + t.h / 2;
      // Turn before the group, not between its cards; lines of many callers then share one upright.
      const mid = Math.max(x1 + 30, Math.min((x1 + x2) / 2, L.abs.get(L.home.get(e.target)!.dom)!.x - 70));
      const d = e.data as any;
      // The count goes where lines part: next to the caller when all of them end at this card, else past the last turn.
      d.labelAt = toCard ? { x: Math.min(x1 + 30, (x1 + mid) / 2), y: y1 } : { x: Math.min(mid + 35, (mid + x2) / 2), y: y2 };
      d.drawn = {};
      return { d, pts: [{ x: x1, y: y1 }, { x: mid, y: y1 }, { x: mid, y: y2 }, { x: x2, y: y2 }] };
    // Shortest first: the line to the nearest card, or from the nearest caller, draws what the longer ones share with it, so none is left without a part of its own.
    }).sort((p, q) => (p.pts[3].x - p.pts[0].x) - (q.pts[3].x - q.pts[0].x));
    let last: typeof out = [], cut: Pt[][][] = [];
    for (const depth of [1, 2, 3, 4]) {
      const on = out.filter((o) => o.d.shows(depth));
      if (on.length !== last.length || on.some((o, i) => o !== last[i])) { last = on; cut = drawnOnce(on.map((o) => o.pts)); }
      on.forEach((o, i) => {
        const end = cut[i].at(-1)?.at(-1), to = o.pts[3];
        o.d.drawn[depth] = { pieces: cut[i], arrow: !!end && Math.hypot(end.x - to.x, end.y - to.y) < 1 } satisfies Drawn;
      });
    }
    return lines;
  }, [L, sel, a.data, showOut, nodeType]);

  // Highlight by CSS, never by replacing node objects (that drops React Flow's measurements and hides the node).
  const selCss = sel ? `.atlas .react-flow__node[data-id="${CSS.escape(sel)}"] > div { box-shadow: 0 0 0 calc(3px / var(--z)) #38bdf8; }` : '';
  const edges = useMemo(() => (L ? [...L.edges, ...focusEdges] : []), [L, focusEdges]);

  const onNodeClick = useCallback(
    (_: any, n: Node) => {
      if (swallowClick.current) return;
      const z = rf.getViewport().zoom;
      setPanel(null);
      if (n.type === 'band') { setPinned(null); flyTo(n.id); }
      else if (n.type === 'domain') { setPinned(null); flyTo(n.id, undefined, DEPTH_Z[(n.data as any).depth ?? 1] * 1.15); }
      else if (n.type === 'svc') { setPinned(n.id); if (z < 0.55) flyTo(n.id, 0.9); }
      else if (n.type === 'ep') { setPinned(n.id); if (z < 1.4) flyTo(n.id, 1.9); }
      else if (n.type === 'out') {
        const t = (n.data as any).t;
        setPinned(n.id);
        setPanel({ title: outsideTitle(t), links: outside.links.filter((l) => l.to === n.id) });
        // This column is at the right edge, where the panel opens: bring the card to the middle of what stays free.
        const zoom = Math.max(z, 0.6);
        const b = L?.abs.get(n.id);
        if (b) rf.setCenter(b.x + b.w / 2 + 206 / zoom, b.y + b.h / 2, { zoom, duration: 800 });
      }
      else setPinned(null);
    },
    [rf, flyTo, L, outside],
  );

  /** Where the hops of a flow opened from here come from when their card is a placeholder, or is out of view. */
  const trip = useMemo(() => ({
    cardOf: (h: any, parent?: string) => (showOut ? outsideCardOf(outside.links, h, parent) : null),
    boxOf: (id: string) => {
      const b = L?.abs.get(id), o = wrap.current?.getBoundingClientRect();
      if (!b || !o) return null;
      const { x, y, zoom } = rf.getViewport();
      return { x: o.left + x + b.x * zoom, y: o.top + y + b.y * zoom, w: b.w * zoom, h: b.h * zoom };
    },
  }), [L, outside, showOut, rf]);
  const onEdgeClick = useCallback(
    (ev: any, e: Edge) => {
      ev.stopPropagation();
      const ls: any[] = (e.data as any)?.links ?? [];
      const keys = [...new Set(ls.map(flowKey).filter(Boolean))];
      // A line that leaves the map says why in the panel; a flow alone would not.
      if (keys.length === 1 && !ls.some((l) => l.target_kind)) {
        const k = keys[0]!;
        if (wrap.current) openFlowFromMap(wrap.current, org, k, { x: ev.clientX, y: ev.clientY }, e.id, rf.getViewport(), () => go(org, 'flow', { key: k }), trip);
        else go(org, 'flow', { key: k });
      }
      else setPanel({ title: (e.data as any)?.title ?? '', links: ls });
    },
    [org, trip],
  );

  // Drawing a card's lines takes a moment on a large map: only for a card the pointer rests on, not each one it crosses
  // while you pan or move over a grid of them.
  const resting = useRef(0);
  const point = (id: string | null) => {
    clearTimeout(resting.current);
    if (id) resting.current = window.setTimeout(() => setHover(id), 60);
    else setHover(null);
  };
  useEffect(() => () => clearTimeout(resting.current), []);

  /** Enter or Space on a focused card or line does what a click does. Links and buttons inside a card keep their own keys. */
  const onKeyDown = (ev: React.KeyboardEvent) => {
    const el = ev.target as HTMLElement;
    if ((ev.key !== 'Enter' && ev.key !== ' ') || ev.repeat || ev.ctrlKey || ev.metaKey || ev.altKey || !el.matches('.react-flow__node, .react-flow__edge')) return;
    ev.preventDefault();
    if (el.matches('.react-flow__node')) { const n = nodeType.get(el.dataset.id!); if (n) onNodeClick(null, n); return; }
    const e = edges.find((x) => x.id === el.dataset.id);
    const r = el.getBoundingClientRect();
    if (e) onEdgeClick({ stopPropagation() {}, clientX: r.x + r.width / 2, clientY: r.y + r.height / 2 }, e);
  };
  // Opening the panel moves focus into it; closing it puts focus back on the card or line it was opened from.
  const opener = useRef<string | null>(null);
  const closePanel = useCallback(() => {
    setPanel(null);
    // Closed with Esc from the header: focus is somewhere useful already.
    const on = document.activeElement;
    if (opener.current && (!on || on === document.body || wrap.current?.contains(on))) wrap.current?.querySelector<HTMLElement>(`[data-id="${CSS.escape(opener.current)}"]`)?.focus({ preventScroll: true });
    opener.current = null;
  }, []);
  useEffect(() => {
    if (!panel) return;
    const f = (e: KeyboardEvent) => e.key === 'Escape' && !drag && !prompt && !editing && !(e.target as HTMLElement).matches?.('textarea, input:not([type=checkbox])') && closePanel();
    addEventListener('keydown', f);
    return () => removeEventListener('keydown', f);
  }, [panel, drag, prompt, editing, closePanel]);

  return (
    <div className="flex h-full flex-col">
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-zinc-200 bg-white px-6 py-3">
        <div className="min-w-0 flex-1 basis-80">
          <h1 className="text-lg font-semibold tracking-tight">Map</h1>
          <div className="text-zinc-500">Scroll to zoom from tiers to domains, services, endpoints and controls. Hover or click a service or endpoint to see its connections. Click any line to open its flow.</div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <label className="flex items-center gap-1.5 text-zinc-600">Colour by
            <select value={lens} onChange={(e) => { lastLens = e.target.value as Lens; setLens(lastLens); }} className="rounded-md border bg-white px-2 py-1 text-zinc-900">
              <option value="all">All findings</option>
              <option value="crypto">Cryptography</option>
            </select>
          </label>
          {outside.targets.length > 0 && (
            <label className="flex items-center gap-1.5 text-zinc-600" title="Calls to services that were not uploaded, to third parties and to unknown targets">
              <input type="checkbox" checked={showOut} onChange={toggleOutside} />
              Outside the map
            </label>
          )}
          {pinned && <button onClick={() => setPinned(null)} className="rounded-md border px-2 py-1">Clear selection</button>}
          <button
            role="switch"
            aria-checked={grouping}
            onClick={() => { setGrouping((g) => !g); setPrompt(null); setEditing(null); }}
            title="Long-press a service and drop it on a domain, a tier, or another service. Click a group's name to rename it or change its colour."
            className={cx('flex items-center gap-2 rounded border px-2 py-1', grouping ? 'border-sky-400 bg-sky-50 text-sky-900' : 'border-zinc-200')}
          >
            <span className={cx('relative h-4 w-7 rounded-full transition-colors', grouping ? 'bg-sky-500' : 'bg-zinc-300')}>
              <span className={cx('absolute top-0.5 h-3 w-3 rounded-full bg-white shadow transition-all', grouping ? 'left-3.5' : 'left-0.5')} />
            </span>
            Edit
          </button>
          <a href={href(org, 'grouping')} className="rounded-md border px-2 py-1">Grouping table</a>
          <button onClick={() => fitAll()} className="rounded-md border px-2 py-1">Zoom to fit</button>
        </div>
      </div>
      <div ref={wrap} onPointerDown={onPointerDown} onKeyDown={onKeyDown} className={cx('atlas relative min-h-0 flex-1', sel && 'has-sel', drag && 'is-dragging select-none', homing && 'flow-homing', revealing && 'flow-revealing')} data-lod="0" style={{ ['--z' as any]: 0.05 }}>
        {grouping && !drag && (
          <div className="pointer-events-none absolute left-1/2 top-3 z-20 -translate-x-1/2 rounded-full bg-sky-900/90 px-3 py-1 text-[12px] text-white shadow">
            Long-press a service, then drop it on a domain or tier, or on another service for a new group. Click a group's name to rename it or change its colour. Use − depth + to choose how far in a group opens.
          </div>
        )}
        {L ? (
          <LensMode.Provider value={lens}>
          <GroupMode.Provider value={groupCtx}>
          <ReactFlow
            nodes={L.nodes}
            edges={edges}
            nodeTypes={nodeTypes}
            edgeTypes={edgeTypes}
            minZoom={0.02}
            maxZoom={8}
            onlyRenderVisibleElements
            nodesDraggable={false}
            nodesConnectable={false}
            elementsSelectable={false}
            zoomOnDoubleClick={false}
            onNodeClick={onNodeClick}
            onEdgeClick={onEdgeClick}
            onPaneClick={() => { if (swallowClick.current) return; setPinned(null); setPanel(null); }}
            onNodeMouseEnter={(ev, n) => !drag && !ev.buttons && HOVERS.has(n.type!) && point(n.id)}
            onNodeMouseLeave={(_, n) => HOVERS.has(n.type!) && point(null)}
            defaultViewport={homeView ?? undefined}
            onInit={(inst) => setZoom(inst.getViewport())}
            onMove={(_, vp) => setZoom(vp)}
            proOptions={{ hideAttribution: true }}
            ariaLabelConfig={KEY_HELP}
          >
            <Background gap={60} color="#c4c4cc" />
            <Controls showInteractive={false} />
            {/* in a narrow window it would cover the legend or the map's last column */}
            <MiniMap className="max-xl:!hidden" pannable zoomable nodeColor={(n) => (n.type === 'band' ? 'oklch(0.93 0.008 250)' : n.type === 'domain' ? `color-mix(in oklch, ${(n.data as any).color} 40%, white)` : 'transparent')} nodeStrokeWidth={0} />
          </ReactFlow>
          </GroupMode.Provider>
          </LensMode.Provider>
        ) : <div className="p-6 text-zinc-400">{a.error ?? 'Laying out…'}</div>}

        {drag && <style>{dragCss(drag.svc, drag.target)}</style>}
        {drag && <DragGhost drag={drag} from={svcOf.get(drag.svc)} />}
        {prompt && (
          <NewGroupPrompt
            p={prompt}
            domains={[...new Set((a.data?.services ?? []).map((s: any) => s.domain_cluster))] as string[]}
            onCancel={() => setPrompt(null)}
            onSave={(name) => {
              const o = svcOf.get(prompt.other);
              setPrompt(null);
              saveGrouping(
                [{ service: prompt.svc, domain: name, tier: o?.tier }, { service: prompt.other, domain: name }],
                `Grouped ${prompt.svc} and ${prompt.other} as ${name}`,
                prompt.svc,
              );
            }}
          />
        )}
        {editing && (
          <GroupEditor
            key={editing.domain}
            p={editing}
            color={a.data?.domain_color?.[editing.domain] ?? null}
            current={L?.nodes.find((n) => n.type === 'domain' && (n.data as any).domain === editing.domain && !(n.data as any).data)?.data as any}
            domains={[...new Set((a.data?.services ?? []).map((s: any) => s.domain_cluster))] as string[]}
            onCancel={() => setEditing(null)}
            onSave={(name, color) => {
              const was = a.data?.domain_color?.[editing.domain] ?? null;
              setEditing(null);
              saveGroup(editing.domain, name, color, color !== was);
            }}
          />
        )}
        {toast && (
          <div className={cx('absolute bottom-3 right-3 z-30 max-w-md rounded-md px-3 py-2 text-[13px] shadow-lg', toast.error ? 'bg-red-700 text-white' : 'bg-zinc-900 text-white')}>
            <div className="flex items-start gap-3">
              <div className="min-w-0 flex-1">{toast.text}</div>
              {toast.undo && (
                <button
                  className="font-semibold text-sky-300 hover:text-sky-200"
                  onClick={() => {
                    const u = toast.undo;
                    setToast(null);
                    saveGrouping(u.assignments, 'Undone', u.assignments[0]?.service).then(() => setToast({ text: 'Undone' }));
                  }}
                >Undo</button>
              )}
              <button className="text-zinc-400 hover:text-white" onClick={() => setToast(null)}>✕</button>
            </div>
            {toast.warn?.map((w) => <div key={w} className="mt-1 text-[12px] text-amber-300">{w}</div>)}
          </div>
        )}

        <div className="pointer-events-none absolute bottom-3 left-14 flex max-w-[calc(100%-4.25rem)] flex-col gap-1 rounded-md border border-zinc-200 bg-white/90 px-2 py-1 text-[11px] text-zinc-500 shadow-sm">
          <div><span className="lod-tag lod-0">Tiers</span> → <span className="lod-tag lod-1">Domains &amp; services</span> → <span className="lod-tag lod-2">Endpoints</span> → <span className="lod-tag lod-3">Controls &amp; fields</span></div>
          <div className="flex flex-wrap gap-x-3">
            {Object.entries({ ...KIND, ...(showOut && outside.targets.length ? { leaves: LEAVES } : {}) }).map(([k, v]) => (
              <span key={k} className="flex items-center gap-1">
                <svg width="22" height="6"><line x1="0" y1="3" x2="22" y2="3" stroke={v.stroke} strokeWidth="2.5" strokeDasharray={v.dash ? v.dash.split(' ').map((x) => Number(x) / 2).join(' ') : undefined} /></svg>
                {v.label}
              </span>
            ))}
          </div>
          {showOut && outside.targets.length > 0 && (
            <div className="flex flex-wrap gap-x-3 border-t border-zinc-200 pt-1">
              <span className="text-zinc-700">{OUT_LABEL}:</span>
              {Object.entries(OUTSIDE).filter(([k]) => outside.targets.some((t) => t.kind === k)).map(([k, v]) => <span key={k} className="flex items-center gap-1"><span className={cx('inline-block h-2.5 w-4 rounded-sm', v.card)} />{v.tag}</span>)}
            </div>
          )}
          {lens === 'crypto' && (
            <div className="flex flex-wrap gap-x-3 border-t border-zinc-200 pt-1" title="The number on a group counts its critical and high crypto findings">
              <span className="text-zinc-700">Worst crypto finding:</span>
              {Object.values(CRYPTO_LENS).map((l) => <span key={l.label} className="flex items-center gap-1"><span className={cx('inline-block size-2 rounded-sm', l.swatch)} />{l.label}</span>)}
            </div>
          )}
        </div>

        {selCss && <style>{selCss}</style>}
        {panel && <LinksPanel org={org} panel={panel} onOpen={(id) => { opener.current = id; }} onClose={closePanel} onFlow={(k, at, l) => {
          setPanel(null);
          const line = l.target_kind && edges.find((e) => ((e.data as any)?.links ?? []).includes(l) && e.className?.includes('f-focus-edge'));
          if (wrap.current) openFlowFromMap(wrap.current, org, k, at, line ? line.id : null, rf.getViewport(), () => go(org, 'flow', { key: k }), { step: l.edge_key, ...trip });
          else go(org, 'flow', { key: k });
        }} />}
      </div>
    </div>
  );
}

type DropTarget =
  | { kind: 'svc'; id: string; nodeId: string }
  | { kind: 'domain'; tier: string; domain: string; nodeId: string }
  | { kind: 'tier'; tier: string; nodeId: string }
  | { kind: 'invalid'; nodeId: string; why: string };

const NOT_OURS = 'This column holds calls that leave the map';
const nameTok = (n: string) => n.toLowerCase().replace(/^(ts|svc|ms)[-_]/, '').replace(/[-_](service|svc|api|server|app)$/, '').split(/[-_]/).map((t) => t.replace(/\d+$/, '')).filter(Boolean);
const capW = (t: string) => t.charAt(0).toUpperCase() + t.slice(1);
/** Shared name token if any ("ts-food-service" + "ts-train-food-service" -> Food), else "A & B". */
function suggestGroup(a: string, b: string, _otherDomain?: string) {
  const ta = nameTok(a), tb = nameTok(b);
  const common = ta.find((t) => tb.includes(t));
  if (common) return capW(common);
  return `${capW(ta[0] ?? a)} & ${capW(tb[0] ?? b)}`;
}

function dragCss(svc: string, t: DropTarget | null) {
  const lifted = `.atlas .react-flow__node[data-id="${CSS.escape(svc)}"] > div { opacity: 0.35; outline: calc(3px / var(--z)) dashed #0284c7; }`;
  if (!t) return lifted;
  const color = t.kind === 'invalid' ? '#dc2626' : t.kind === 'svc' ? '#16a34a' : '#0284c7';
  return `${lifted} .atlas .react-flow__node[data-id="${CSS.escape(t.nodeId)}"] > div { outline: calc(4px / var(--z)) solid ${color}; outline-offset: calc(4px / var(--z)); }`;
}

function DragGhost({ drag, from }: { drag: { svc: string; x: number; y: number; target: DropTarget | null }; from: any }) {
  const t = drag.target;
  const hint = !t
    ? 'Drop on a domain, a tier, or another service'
    : t.kind === 'svc' ? `New group with ${t.id}`
    : t.kind === 'domain' ? (t.domain === from?.domain_cluster && t.tier === from?.tier ? 'Already here' : `Move to ${t.domain}${t.tier !== from?.tier ? ` · ${t.tier}` : ''}`)
    : t.kind === 'tier' ? (t.tier === from?.tier ? 'Already in this tier' : `Move to the ${t.tier} tier (keeps domain ${from?.domain_cluster})`)
    : t.why;
  return (
    <div className="pointer-events-none fixed z-50" style={{ left: drag.x + 14, top: drag.y + 10 }}>
      <div className="rounded-md border border-sky-300 bg-white px-2.5 py-1.5 text-[12px] shadow-lg">
        <div className="font-semibold">{drag.svc}</div>
        <div className="text-zinc-500">{from?.tier} · {from?.domain_cluster}</div>
        <div className={cx('mt-1 font-medium', t?.kind === 'invalid' ? 'text-red-600' : t?.kind === 'svc' ? 'text-green-700' : 'text-sky-700')}>{hint}</div>
      </div>
    </div>
  );
}

function NewGroupPrompt({ p, domains, onSave, onCancel }: { p: { svc: string; other: string; x: number; y: number; suggestion: string }; domains: string[]; onSave: (n: string) => void; onCancel: () => void }) {
  const [name, setName] = useState(p.suggestion);
  const exists = domains.includes(name.trim());
  return (
    <form
      className="fixed z-50 w-80 rounded-lg border border-zinc-200 bg-white p-3 text-[13px] shadow-xl"
      style={{ left: Math.min(p.x, innerWidth - 340), top: Math.min(p.y, innerHeight - 190) }}
      onSubmit={(e) => { e.preventDefault(); if (name.trim()) onSave(name.trim()); }}
    >
      <div className="font-semibold">New group</div>
      <div className="mt-0.5 text-zinc-500">{p.svc} and {p.other}</div>
      <input autoFocus list="sv-map-domains" value={name} onChange={(e) => setName(e.target.value)} onKeyDown={(e) => e.key === 'Escape' && onCancel()} className="mt-2 w-full rounded border border-zinc-300 px-2 py-1" />
      <datalist id="sv-map-domains">{domains.map((d) => <option key={d} value={d} />)}</datalist>
      {exists && <div className="mt-1 text-[12px] text-zinc-500">{name.trim()} exists: both join it.</div>}
      <div className="mt-3 flex justify-end gap-2">
        <button type="button" onClick={onCancel} className="rounded border border-zinc-200 px-2.5 py-1">Cancel</button>
        <button className="rounded bg-zinc-900 px-2.5 py-1 text-white">Create group</button>
      </div>
    </form>
  );
}

/** Edit a group: its name (renaming moves every service in it; an existing name merges) and its colour. */
function GroupEditor({ p, color, current, domains, onSave, onCancel }: {
  p: { domain: string; x: number; y: number }; color: string | null; current?: { color?: string };
  domains: string[]; onSave: (name: string, color: string | null) => void; onCancel: () => void;
}) {
  const [name, setName] = useState(p.domain);
  const [pick, setPick] = useState<string | null>(color);
  const n = name.trim();
  const merges = n !== p.domain && domains.includes(n);
  const bad = !n || n.length > 40;
  const shown = pick ? PALETTE_OF.get(pick) : current?.color;
  useEffect(() => {
    const k = (e: KeyboardEvent) => e.key === 'Escape' && onCancel();
    addEventListener('keydown', k);
    return () => removeEventListener('keydown', k);
  }, [onCancel]);
  return (
    <form
      className="fixed z-50 w-[300px] rounded-lg border border-zinc-200 bg-white p-3 text-[13px] shadow-xl"
      style={{ left: Math.max(8, Math.min(p.x, innerWidth - 316)), top: Math.max(8, Math.min(p.y + 8, innerHeight - 300)) }}
      onPointerDown={(e) => e.stopPropagation()}
      onSubmit={(e) => { e.preventDefault(); if (!bad) onSave(n, pick); }}
    >
      <div className="flex items-center gap-2 font-semibold">
        <span className="inline-block h-3 w-3 rounded-sm" style={{ background: shown }} />
        Edit group
      </div>
      <label className="mt-2 block text-[12px] text-zinc-500">Name</label>
      <input autoFocus list="sv-map-domains-edit" value={name} onChange={(e) => setName(e.target.value)} maxLength={40} className="mt-0.5 w-full rounded border border-zinc-300 px-2 py-1" />
      <datalist id="sv-map-domains-edit">{domains.filter((d) => d !== p.domain).map((d) => <option key={d} value={d} />)}</datalist>
      {merges && <div className="mt-1 text-[12px] text-amber-700">{n} exists: this group merges into it.</div>}
      <label className="mt-3 block text-[12px] text-zinc-500">Colour</label>
      <div className="mt-1 grid grid-cols-8 gap-1.5" role="radiogroup" aria-label="Group colour">
        <button
          type="button" role="radio" aria-checked={pick == null} title="Automatic" onClick={() => setPick(null)}
          className={cx('flex h-6 w-6 items-center justify-center rounded border text-[10px] text-zinc-500', pick == null ? 'border-zinc-900 ring-2 ring-zinc-900/20' : 'border-zinc-300')}
        >A</button>
        {DOMAIN_PALETTE.map((c) => (
          <button
            key={c.key} type="button" role="radio" aria-checked={pick === c.key} title={c.label} aria-label={c.label} onClick={() => setPick(c.key)}
            className={cx('h-6 w-6 rounded border-2', pick === c.key ? 'border-zinc-900 ring-2 ring-zinc-900/20' : 'border-white')}
            style={{ background: c.color }}
          />
        ))}
      </div>
      <div className="mt-3 flex justify-end gap-2">
        <button type="button" onClick={onCancel} className="rounded border border-zinc-200 px-2.5 py-1">Cancel</button>
        <button disabled={bad} className="rounded bg-zinc-900 px-2.5 py-1 text-white disabled:opacity-40">Save</button>
      </div>
    </form>
  );
}

/** What a bundled line stands for: every call in it, each opening its flow. */
function LinksPanel({ org, panel, onOpen, onClose, onFlow }: { org: string; panel: { title: string; links: any[] }; onOpen: (from: string | null) => void; onClose: () => void; onFlow: (key: string, at: { x: number; y: number }, link: any) => void }) {
  const box = useRef<HTMLElement>(null);
  useEffect(() => {
    onOpen((document.activeElement as HTMLElement | null)?.closest<HTMLElement>('.react-flow__node, .react-flow__edge')?.dataset.id ?? null);
    box.current?.focus({ preventScroll: true });
  }, [panel]);
  // A bundle over a large estate can hold thousands of rows; draw them in steps.
  const [shown, setShown] = useState(200);
  useEffect(() => setShown(200), [panel]);
  const kinds = new Set(panel.links.map((l) => l.target_kind));
  const hint = kinds.size === 1 ? OUTSIDE[[...kinds][0]]?.hint : null;
  const total = callCount(panel.links);
  const push = kinds.size === 1 && kinds.has('clients');
  const byPair = new Map<string, any[]>();
  for (const l of panel.links.slice(0, shown)) {
    const k = `${l.from} → ${l.target_kind ? outsideName(l) : String(l.to).replace(/^store:([^|]*)\|.*$/, '$1 store')}`;
    (byPair.get(k) ?? byPair.set(k, []).get(k)!).push(l);
  }
  return (
    <aside ref={box} tabIndex={-1} aria-label={`Calls: ${panel.title}`} className="absolute bottom-3 right-3 top-3 z-10 flex w-[400px] max-w-[calc(100%-1.5rem)] flex-col !outline-none rounded-lg border border-zinc-200 bg-white shadow-lg">
      <div className="flex items-start justify-between gap-2 border-b border-zinc-100 px-4 py-3">
        <div className="min-w-0">
          <div className="break-words font-semibold">{panel.title}</div>
          <div className="text-[12px] text-zinc-500">{push ? plural(total, 'push', 'pushes') : plural(total, 'connection')} · click one to open its flow</div>
          {hint && <div className="mt-1 text-[12px] text-zinc-600">{hint}</div>}
        </div>
        <button onClick={onClose} aria-label="Close" className="text-zinc-500 hover:text-zinc-800">✕</button>
      </div>
      <div className="min-h-0 flex-1 overflow-auto px-2 py-2">
        {[...byPair.entries()].map(([pair, ls]) => (
          <div key={pair} className="mb-3">
            <div className="px-2 pb-1 text-[11px] font-semibold uppercase tracking-wide text-zinc-400">{pair}</div>
            {ls.map((l, i) => {
              if (l.rest) return <RestNote key={i} org={org} l={l} alone={ls.length === 1} />;
              const k = flowKey(l);
              return (
                <div key={i}>
                <a href={k ? href(org, 'flow', { key: k }) : href(org, 'service', { name: l.from })} onClick={(ev) => {
                  if (!k || ev.ctrlKey || ev.metaKey) return;
                  ev.preventDefault();
                  const r = ev.currentTarget.getBoundingClientRect(); // a key press has no position
                  onFlow(k, ev.detail ? { x: ev.clientX, y: ev.clientY } : { x: r.x + r.width / 2, y: r.y + r.height / 2 }, l);
                }} className="block rounded px-2 py-1.5 hover:bg-sky-50">
                  <div className="flex items-center gap-1.5">
                    <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: KIND[l.kind].stroke }} />
                    <span className="mono truncate text-[11px]">{l.from_label ?? '(background job)'}</span>
                  </div>
                  <div className="mono truncate pl-3.5 text-[11px] text-zinc-500">→ {l.to_label ?? l.to}</div>
                  <div className="flex flex-wrap gap-1 pl-3.5 pt-0.5 text-[10px]">
                    <span className="rounded bg-zinc-100 px-1">{KIND[l.kind].label}</span>
                    {l.kind !== 'route' && l.kind !== 'db' && <span className={cx('rounded px-1', l.identity === 'none' ? 'bg-amber-100 text-amber-800' : 'bg-zinc-100')}>identity: {l.identity}</span>}
                    {l.tls === false && <span className="rounded bg-red-100 px-1 text-red-700">plain</span>}
                    {SENSITIVE.has(l.sensitivity) && <span className="rounded bg-fuchsia-100 px-1 text-fuchsia-800">{l.sensitivity}</span>}
                    {l.target_kind ? <span className="rounded bg-zinc-100 px-1">{OUTSIDE[l.target_kind].tag}</span> : l.status !== 'linked' && <span className="rounded bg-zinc-100 px-1">{l.status}</span>}
                    {l.calls > 1 && <span className="rounded bg-zinc-100 px-1">{l.calls} {l.target_kind === 'clients' ? 'pushes' : 'calls'}</span>}
                  </div>
                </a>
                {l.target_kind && (
                  <div className="pb-1.5 pl-[22px] pr-2 text-[11px] text-zinc-500">
                    {l.reason && <div className="break-words">{l.reason}</div>}
                    {l.citations.map((c: any, j: number) => <Cite key={j} c={c} />)}
                    {l.calls > l.citations.length && l.citations.length > 0 && <div className="pt-1">and {l.calls - l.citations.length} more in the code</div>}
                  </div>
                )}
                </div>
              );
            })}
          </div>
        ))}
        {panel.links.length > shown && <button onClick={() => setShown(shown + 200)} className="mx-2 mb-2 rounded border border-zinc-200 px-2.5 py-1 text-[12px]">Show more ({panel.links.length - shown} rows left)</button>}
      </div>
    </aside>
  );
}

/** Calls the map counts but does not list one by one. A folded target names the hosts that have no row. */
function RestNote({ org, l, alone }: { org: string; l: any; alone: boolean }) {
  const { hosts, names } = l.rest;
  const o = OUTSIDE[l.target_kind];
  return (
    <div className="break-words px-2 py-1.5 pl-[22px] text-[11px] text-zinc-500">
      {l.reason && <div>{l.reason}</div>}
      {plural(l.calls, alone ? 'call' : 'more call')}{hosts > 0 && `, to ${plural(hosts, o.one, o.many)} with no row here`}.{' '}
      {l.from_ep && <><a className="text-sky-700 hover:underline" href={href(org, 'endpoint', { key: l.from_ep })}>Open the endpoint</a> or </>}
      <a className="text-sky-700 hover:underline" href={href(org, 'service', { name: l.from, tab: 'calls' })}>{l.from_ep ? 'see' : 'See'} every call of {l.from}</a>
      {names.length > 0 && <div className="pt-1">{names.join(', ')}{hosts > names.length && ` and ${hosts - names.length} more`}</div>}
    </div>
  );
}
