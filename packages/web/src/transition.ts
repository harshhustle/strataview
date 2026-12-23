/**
 * Map -> flow transition (~0.5 s: 120 ms fade while the flow loads, ~60 ms layout, 250 ms glide). On the map, every node not on the flow fades out while the flow loads. Then each
 * hop gets a "ghost" card at its spot on the map (endpoint row, else service card, else data store, else the clicked
 * point). A hop where the trace leaves the map starts from its card in the "Outside the map" column. The route changes underneath; the flow page lays out, fits the whole flow, and the ghosts glide to where
 * the real cards are. The real cards fade in as the ghosts fade out.
 */
import { api } from './api.ts';

type Rect = { x: number; y: number; w: number; h: number };
type Viewport = { x: number; y: number; zoom: number };
/** Remembered while a flow opened from the map is on screen: where to go back to, and where each card came from. */
type Ticket = { org: string; key: string; viewport: Viewport; sources: Map<string, Rect>; hops: any[]; hash?: string; step?: string | null };
let ticket: Ticket | null = null;
/** Set when leaving a flow for the map: ghosts at the flow's card spots, waiting for the map to draw. */
let homecoming: { org: string; ticket: Ticket; layer: HTMLDivElement; ghosts: Map<string, HTMLDivElement> } | null = null;
type Handoff = { key: string; data: any; layer: HTMLDivElement; ghosts: Map<string, HTMLDivElement>; backdrop: HTMLDivElement; done: boolean };

const FADE_MS = 120;
const MOVE_MS = 250;
const EASE = 'cubic-bezier(.2,.8,.2,1)';
let pending: Handoff | null = null;

const reduced = () => matchMedia('(prefers-reduced-motion: reduce)').matches;

/** A node's on-screen box, or null when it is hidden at this zoom or off screen. */
function visibleRect(el: Element | null, opaque?: Set<string>): Rect | null {
  if (!el) return null;
  const cs = getComputedStyle(el);
  const id = (el as HTMLElement).dataset.id ?? '';
  const faint = Number(cs.opacity) < 0.3;
  // Endpoint rows only count when you can see them; a service card or data store counts by position even when
  // faint (far zoom, collapsed group), so cards still start from where that service sits.
  if (cs.visibility === 'hidden' || (faint && id.startsWith('e:'))) return null;
  if (!faint) opaque?.add(id);
  const r = el.getBoundingClientRect();
  if (r.width < 2 || r.right < 0 || r.bottom < 0 || r.left > innerWidth || r.top > innerHeight) return null;
  return { x: r.left, y: r.top, w: r.width, h: r.height };
}


/** Most specific visible spot for a hop: its endpoint row, else its data store or outside card, else its service card. */
function sourceId(seen: Map<string, Rect>, h: any, card?: string | null): string | null {
  for (const id of [h.endpoint_key && `e:${h.endpoint_key}`, h.datastore_key && `store:${h.datastore_key}`, card, h.service]) if (id && seen.has(id)) return id;
  return null;
}

/** What the map calls the place a hop leaves for (see atlas-targets.ts). Null for a hop that is in the map. */
export function leavesTo(h: any): 'unmapped' | 'external' | 'topic' | 'clients' | 'unknown' | null {
  if (h.push) return h.kind === 'external' ? 'clients' : null;
  if (h.kind === 'unmapped' || h.kind === 'external') return h.kind;
  return h.kind !== 'unresolved' ? null : h.topic ? 'topic' : 'unknown';
}

/** The placeholder card of a hop, from the atlas links of the endpoint that makes the call. */
export function outsideCardOf(links: any[], h: any, parent: string | undefined): string | null {
  const kind = leavesTo(h);
  if (!kind || !parent) return null;
  const mine = links.filter((l) => l.target_kind === kind && (l.from_ep === parent || l.rest?.eps.some((x: any) => x[0] === parent)));
  const cards = new Set(mine.map((l) => l.to));
  // A row stands for several identical calls and holds the key of the first; the others are found by name.
  return (mine.find((l) => l.edge_key === h.edge_key) ?? mine.find((l) => !l.rest && (kind === 'topic' ? l.to_name === h.title : l.to_name === h.service)))?.to ?? (cards.size === 1 ? [...cards][0] : null);
}

function ghost(h: any, r: Rect): HTMLDivElement {
  const g = document.createElement('div');
  const tone = h.kind === 'datastore' ? '#f0abfc' : h.kind === 'external' ? '#7dd3fc' : h.kind === 'unmapped' ? '#a1a1aa' : h.warnings?.length ? '#fca5a5' : '#d4d4d8';
  g.style.cssText = `position:fixed;left:${r.x}px;top:${r.y}px;width:${r.w}px;height:${r.h}px;box-sizing:border-box;overflow:hidden;border:1px solid ${tone};border-radius:8px;background:#fff;box-shadow:0 1px 2px rgb(0 0 0/.08);padding:6px 10px;font-size:11px;line-height:1.25;color:#18181b;will-change:left,top,width,height,opacity`;
  const s = document.createElement('div');
  s.style.cssText = 'font-size:10px;color:#71717a;white-space:nowrap;overflow:hidden;text-overflow:ellipsis';
  s.textContent = h.service === '?' ? 'Unknown target' : h.service ?? '';
  const t = document.createElement('div');
  t.style.cssText = 'font-family:ui-monospace,Consolas,monospace;margin-top:2px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis';
  t.textContent = h.title ?? '';
  g.append(s, t);
  return g;
}

/**
 * Start the transition from the map. root is the map wrapper (.atlas); keep lists node ids to keep visible while the
 * rest fades. outside.step is the call that was clicked, for the flow to show; outside.cardOf finds the placeholder
 * card of a hop that leaves the map, outside.boxOf the place on screen of a card that is not drawn. Navigates when the flow data has loaded (or falls back to plain navigation on error).
 */
export async function openFlowFromMap(root: HTMLElement, org: string, key: string, click: { x: number; y: number }, keepEdge: string | null, viewport: Viewport, navigate: () => void, outside: { step?: string | null; cardOf?: (hop: any, parent: string | undefined) => string | null; boxOf?: (id: string) => Rect | null } = {}) {
  const step = outside.step ?? null;
  ticket = { org, key, viewport, sources: new Map(), hops: [], step };
  if (reduced()) return enter(navigate);
  const t0 = performance.now();
  performance.mark('sv:click');
  // Snapshot what is on screen now, before anything fades (collapsed groups and zoom-hidden rows stay excluded).
  const seen = new Map<string, Rect>();
  const opaque = new Set<string>();
  root.querySelectorAll('.react-flow__node').forEach((el) => {
    const r = visibleRect(el, opaque);
    if (r) seen.set((el as HTMLElement).dataset.id!, r);
  });
  const load = api<any>(`/orgs/${encodeURIComponent(org)}/flow?key=${encodeURIComponent(key)}&depth=2`).catch(() => null);

  // Phase 1: fade everything except the endpoint/service cards on this flow and the clicked line.
  const style = document.createElement('style');
  const fadeAll = `.atlas.flow-leaving .react-flow__node, .atlas.flow-leaving .react-flow__edge, .atlas.flow-leaving .f-dom-label { transition: opacity ${FADE_MS}ms ease-out; opacity: 0 !important; }`;
  style.textContent = fadeAll;
  document.head.append(style);
  root.classList.add('flow-leaving');

  const data = await load;
  performance.mark('sv:data');
  if (!data?.hops?.length) { root.classList.remove('flow-leaving'); style.remove(); return enter(navigate); }
  const epOf = new Map<string, string | undefined>(data.hops.map((h: any) => [h.id, h.endpoint_key]));
  const src = new Map<string, string | null>(data.hops.map((h: any) => [h.id, sourceId(seen, h, outside.cardOf?.(h, epOf.get(h.parent)))]));
  const ids = new Set([...src.values()].filter((id): id is string => !!id && opaque.has(id)));
  const keepSel = [...ids].map((id) => `.atlas.flow-leaving .react-flow__node[data-id="${CSS.escape(id)}"]`);
  if (keepEdge) keepSel.push(`.atlas.flow-leaving .react-flow__edge[data-id="${CSS.escape(keepEdge)}"]`);
  // Keeping relevant nodes visible: an !important rule with higher specificity beats the fade rule.
  style.textContent = `${fadeAll}\nhtml body ${keepSel.join(',\nhtml body ')} { opacity: 1 !important; }`;

  const dot = { x: click.x - 6, y: click.y - 4, w: 12, h: 8 };
  // A card that is out of view still has a place: its hop comes in from that side, not from the click.
  const away = (h: any) => [outside.cardOf?.(h, epOf.get(h.parent)), h.datastore_key && `store:${h.datastore_key}`, h.service].map((id) => (id && outside.boxOf?.(id)) || null).find(Boolean);
  const sources = new Map<string, Rect>(data.hops.map((h: any) => [h.id, src.get(h.id) ? seen.get(src.get(h.id)!)! : away(h) ?? dot]));
  ticket = { org, key, viewport, sources, hops: data.hops, step };

  const wait = FADE_MS - (performance.now() - t0);
  if (wait > 0) await new Promise((r) => setTimeout(r, wait));

  // Ghost layer above the app: a backdrop in the map's colour hides the page swap, then fades.
  const layer = document.createElement('div');
  layer.style.cssText = 'position:fixed;inset:0;z-index:60;pointer-events:none';
  const canvas = root.querySelector('.react-flow')?.getBoundingClientRect();
  if (canvas) layer.style.clipPath = `inset(0 0 0 ${canvas.left}px)`; // cards from out of view do not cross the sidebar
  const backdrop = document.createElement('div');
  backdrop.style.cssText = canvas
    ? `position:fixed;left:${canvas.left}px;top:${canvas.top}px;width:${canvas.width}px;height:${canvas.height}px;background:#d4d4d8`
    : 'position:fixed;inset:0;background:#d4d4d8';
  layer.append(backdrop);
  const ghosts = new Map<string, HTMLDivElement>();
  for (const h of data.hops) {
    const g = ghost(h, sources.get(h.id)!);
    ghosts.set(h.id, g);
    layer.append(g);
  }
  document.body.append(layer);
  pending = { key, data, layer, ghosts, backdrop, done: false };
  // Safety net: if the flow page never takes over, clean up.
  const mine = pending;
  setTimeout(() => { if (pending === mine && !mine.done) finish(mine); }, 2500);
  style.remove();
  performance.mark('sv:navigate');
  enter(navigate);
}

/** Navigate, and note the flow's history entry so its Map button can step back to the map instead of adding one. */
function enter(navigate: () => void) {
  navigate();
  if (ticket) ticket.hash = location.hash;
}

export const flowEntry = () => ticket?.hash;
/** The call (edge key) this flow was opened for, when it was opened from one: the flow page selects that step. */
export const flowStep = (key: string) => (ticket?.key === key ? ticket.step ?? null : null);
/** Leaving the flow for anywhere but the map ends the trip: no back button if you return to it later. */
export const forgetTrip = () => { ticket = null; };

function finish(h: Handoff) {
  h.done = true;
  h.layer.remove();
  if (pending === h) pending = null;
}

/** The flow page asks for preloaded data for this key (consumes it once). */
export function takeFlowData(key: string): any | null {
  return pending && pending.key === key && !pending.done ? pending.data : null;
}

export const flowTransitionPending = (key: string) => !!pending && pending.key === key && !pending.done;

/**
 * Called by the flow page once its cards are laid out and fitted. Glides each ghost to its card, then reveals the
 * real cards. reveal() is called when the real cards should fade in.
 */
export function landFlow(key: string, container: HTMLElement, reveal: () => void) {
  performance.mark('sv:land');
  const h = pending;
  if (!h || h.key !== key || h.done) return reveal();
  const anims: Animation[] = [];
  const pane = container.getBoundingClientRect();
  h.backdrop.animate([{ opacity: 1 }, { opacity: 0 }], { duration: MOVE_MS * 0.8, easing: 'ease-out', fill: 'forwards' });
  for (const [id, g] of h.ghosts) {
    const el = container.querySelector(`.react-flow__node[data-id="${CSS.escape(id)}"]`);
    const r = el?.getBoundingClientRect();
    const from = { left: g.style.left, top: g.style.top, width: g.style.width, height: g.style.height };
    // Cards outside the fitted pane (should be none) just fade.
    const to = r && r.width > 0
      ? { left: `${r.left}px`, top: `${r.top}px`, width: `${r.width}px`, height: `${r.height}px` }
      : { left: `${pane.left + pane.width / 2}px`, top: `${pane.top + pane.height / 2}px`, width: '0px', height: '0px' };
    anims.push(g.animate([from, to], { duration: MOVE_MS, easing: EASE, fill: 'forwards' }));
  }
  // Animations do not advance in a background tab, so a timer backs up each step.
  let arrived = false;
  const arrive = () => {
    if (arrived) return;
    arrived = true;
    performance.mark('sv:arrived');
    reveal();
    const outs = [...h.ghosts.values()].map((g) => g.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 90, fill: 'forwards' }).finished);
    Promise.race([Promise.all(outs), new Promise((r) => setTimeout(r, 150))]).then(() => finish(h));
  };
  Promise.all(anims.map((a) => a.finished)).then(arrive);
  setTimeout(arrive, MOVE_MS + 80);
}

// ------------------------------------------------------------------ flow -> map (the same trip in reverse)

/** The flow page shows a "Map" back button when this flow was opened from the map. */
export const cameFromMap = (key: string) => !!ticket && ticket.key === key;

/**
 * Called by the flow page when the route is about to change to the map (before the flow unmounts): put a ghost on
 * every card at its flow position. The map, when it draws, sends them home and fades in around them.
 */
export function leaveFlow(org: string, container: HTMLElement | null) {
  const t = ticket;
  ticket = null;
  if (!t || t.org !== org) return;
  // Reduced motion: no ghosts, but the map still comes back to the same view.
  const layer = document.createElement('div');
  layer.style.cssText = 'position:fixed;inset:0;z-index:60;pointer-events:none';
  const ghosts = new Map<string, HTMLDivElement>();
  const pane = container?.getBoundingClientRect() ?? new DOMRect();
  for (const h of container && !reduced() ? t.hops : []) {
    const r = container!.querySelector(`.react-flow__node[data-id="${CSS.escape(h.id)}"]`)?.getBoundingClientRect();
    if (!r || r.width < 1 || r.bottom < pane.top || r.top > pane.bottom || r.right < pane.left || r.left > pane.right) continue;
    const g = ghost(h, { x: r.left, y: r.top, w: r.width, h: r.height });
    ghosts.set(h.id, g);
    layer.append(g);
  }
  if (container) layer.style.clipPath = `inset(0 0 0 ${pane.left}px)`;
  document.body.append(layer);
  homecoming = { org, ticket: t, layer, ghosts };
  setTimeout(() => { if (homecoming?.layer === layer) { layer.remove(); homecoming = null; } }, 2500);
}

/** The map asks on mount whether it is the end of a trip back from a flow; returns the view to restore. */
export const homecomingView = (org: string): Viewport | null => (homecoming && homecoming.org === org ? homecoming.ticket.viewport : null);

/**
 * Called by the map once it has drawn at the restored view, with every node hidden. Glides the ghosts back to where
 * each card started, then reveal() fades the map in.
 */
export function landHome(reveal: () => void) {
  const h = homecoming;
  homecoming = null;
  if (!h) return reveal();
  performance.mark('sv:home');
  const anims = [...h.ghosts].map(([id, g]) => {
    const r = h.ticket.sources.get(id);
    const to = r ? { left: `${r.x}px`, top: `${r.y}px`, width: `${r.w}px`, height: `${r.h}px` } : { opacity: 0 };
    return g.animate([{ left: g.style.left, top: g.style.top, width: g.style.width, height: g.style.height }, to], { duration: MOVE_MS, easing: EASE, fill: 'forwards' });
  });
  let done = false;
  const arrive = () => {
    if (done) return;
    done = true;
    performance.mark('sv:home-arrived');
    reveal();
    const outs = [...h.ghosts.values()].map((g) => g.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 150, fill: 'forwards' }).finished);
    Promise.race([Promise.all(outs), new Promise((r) => setTimeout(r, 200))]).then(() => h.layer.remove());
  };
  Promise.all(anims.map((a) => a.finished)).then(arrive);
  setTimeout(arrive, MOVE_MS + 80);
}
