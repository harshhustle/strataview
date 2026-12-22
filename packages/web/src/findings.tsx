/**
 * Findings: grouped by problem (one rule) or by service, with the selected occurrence explained beside the list; a flat
 * sortable table for people who want one; and a page per finding.
 * SV-12 is the issue (one rule in one service); SV-12-3 is one place it occurs.
 */
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import {
  createPaginatedRowModel,
  createSortedRowModel,
  rowPaginationFeature,
  rowSortingFeature,
  sortFn_text,
  tableFeatures,
  useTable,
  type ColumnDef,
} from '@tanstack/react-table';
import { api, go, href, keepParams, useApi } from './api.ts';
import {
  Body, Btn, Cite, Code, Confidence, Empty, Facts, Fold, Header, Icon, LinkBtn, Loading, Panel, PathChain, Pick, Search, Section, Segmented, SevBar, SevFilter, Sev, SEV_ORDER, SEV_RANK,
  SidePanel, Split, confidenceLabel, countSev, cx, human, plural,
} from './ui.tsx';
import { findingHref } from './pages.tsx';

const O = (org: string) => `/orgs/${encodeURIComponent(org)}`;
const CONF_ORDER = ['confirmed', 'agent', 'scanner', 'unassessed'];
const TRIAGE = ['Open', 'Accepted_Risk', 'False_Positive', 'Fixed'];
const EMPTY: any[] = [];

export const findingPage = (org: string, ref: string) => href(org, 'finding', { ref });

/** Inline `code` in explanation text. */
export function Md({ t }: { t: string }) {
  return <>{(t ?? '').split(/(`[^`]+`)/g).map((p, i) => (p.startsWith('`') && p.endsWith('`') ? <code key={i} className="mono break-words rounded bg-zinc-100 px-1 text-[0.9em] text-zinc-900">{p.slice(1, -1)}</code> : p))}</>;
}

/** What a finding is about, in a few words: the endpoint, call or data store. */
export function targetLabel(f: any) {
  if (f.target_type === 'endpoint') { const [, m, ...p] = f.target_key.split('|'); return `${m} ${p.join('|')}`; }
  return f.explanation?.path?.at(-1) ?? f.target_key;
}

const refNum = (r: string) => (r ?? '').replace(/^SV-/, '').split('-').map(Number);
const byRef = (a: any, b: any) => { const x = refNum(a.ref), y = refNum(b.ref); return x[0] - y[0] || (x[1] ?? 0) - (y[1] ?? 0); };
const bySev = (a: any, b: any) => SEV_RANK[a.severity] - SEV_RANK[b.severity] || byRef(a, b);
async function setStatus(org: string, items: any[], status: string, note?: string) {
  for (const x of items) await api(`${O(org)}/triage`, { method: 'PUT', body: JSON.stringify({ finding_id: x.id, status, note: note ?? x.note ?? '' }) });
}

// ---------------------------------------------------------------- Grouping

export interface Group { key: string; label: string; items: any[]; worst: string; fix?: string; subs: { ref: string; label: string; items: any[] }[] }
/** Groups by problem or by service. Inside a group, each sub-group is one issue (the same rule in the same service). */
export function groupFindings(items: any[], by: 'problem' | 'service'): Group[] {
  const m = new Map<string, any[]>();
  for (const f of items) { const k = by === 'problem' ? f.title : f.service; m.set(k, [...(m.get(k) ?? []), f]); }
  return [...m].map(([key, list]) => {
    list.sort(bySev);
    const subs = new Map<string, any[]>();
    for (const f of list) subs.set(f.group_ref, [...(subs.get(f.group_ref) ?? []), f]);
    return { key, label: key, items: list, worst: list[0].severity, fix: by === 'problem' ? list[0].remediation : undefined, subs: [...subs].map(([ref, xs]) => ({ ref, label: by === 'problem' ? xs[0].service : xs[0].title, items: xs })) };
  }).sort((a, b) => {
    // Worst first, then whichever has more at that severity.
    const n = (g: Group) => g.items.filter((x) => x.severity === g.worst).length;
    return SEV_RANK[a.worst] - SEV_RANK[b.worst] || n(b) - n(a) || b.items.length - a.items.length;
  });
}

/** A short list of findings for the page of the thing they are about. */
export function FindingList({ org, items, empty = 'No findings', brief }: { org: string; items: any[]; empty?: string; brief?: boolean }) {
  if (!items.length) return <p className="text-zinc-500">{empty}</p>;
  return (
    <Panel>
      {[...items].sort((a, b) => Number(a.status !== 'Open') - Number(b.status !== 'Open') || bySev(a, b)).map((f) => (
        <a key={f.id} href={findingPage(org, f.ref)} className={cx('group block border-b border-zinc-100 px-4 py-3 last:border-0 hover:bg-zinc-50', f.status !== 'Open' && 'opacity-65')}>
          <div className="flex items-center gap-2.5"><Sev s={f.severity} icon /><span className="min-w-0 flex-1 font-medium text-zinc-950">{f.title}</span>{f.status !== 'Open' && <span className="text-[12px] text-zinc-500">{human(f.status)}</span>}<span className="mono text-[12px] text-zinc-400 group-hover:text-ray-700">{f.ref}</span></div>
          {!brief && <p className="mt-0.5 line-clamp-2 pl-[24px] text-[13px] text-zinc-600"><Md t={f.explanation?.scenario || f.description} /></p>}
        </a>
      ))}
    </Panel>
  );
}

// ---------------------------------------------------------------- Flat table (module scope: stable inputs)

const features = tableFeatures({ rowSortingFeature, rowPaginationFeature, sortedRowModel: createSortedRowModel(), paginatedRowModel: createPaginatedRowModel(), sortFns: { text: sortFn_text } });
const columns: ColumnDef<typeof features, any>[] = [
  { id: 'severity', accessorKey: 'severity', header: 'Severity', sortFn: (a, b) => SEV_RANK[a.original.severity] - SEV_RANK[b.original.severity], cell: ({ row }) => <Sev s={row.original.severity} /> },
  {
    id: 'title', accessorFn: (f: any) => `${f.title} ${targetLabel(f)}`, header: 'Finding', sortFn: 'text',
    cell: ({ row }) => <><div className="truncate font-medium text-zinc-950">{row.original.title}</div><div className="mono truncate text-[12px] text-zinc-500">{targetLabel(row.original)}</div></>,
  },
  { id: 'service', accessorKey: 'service', header: 'Service', sortFn: 'text', cell: ({ row }) => <span className="block truncate" title={row.original.service}>{row.original.service}</span> },
  { id: 'confidence', accessorKey: 'confidence', header: 'Confidence', sortFn: (a, b) => CONF_ORDER.indexOf(a.original.confidence) - CONF_ORDER.indexOf(b.original.confidence), cell: ({ row }) => <span className="text-zinc-600">{confidenceLabel(row.original.confidence)}</span> },
  { id: 'ref', accessorKey: 'ref', header: 'ID', sortFn: (a, b) => byRef(a.original, b.original), cell: ({ row }) => <span className="mono whitespace-nowrap text-[12px] text-zinc-500">{row.original.ref}</span> },
];

function FlatTable({ data, sel, onSel, picked, onPick, editable }: { data: any[]; sel: string | null; onSel: (id: string) => void; picked: Set<string>; onPick: (ids: string[], on: boolean) => void; editable: boolean }) {
  const table = useTable({ features, columns, data, getRowId: (r: any) => r.id, initialState: { sorting: [{ id: 'severity', desc: false }, { id: 'ref', desc: false }], pagination: { pageIndex: 0, pageSize: 50 } } });
  const { pageIndex, pageSize } = table.state.pagination;
  const rows = table.getRowModel().rows;
  const ids = rows.map((r) => r.id);
  const all = ids.length > 0 && ids.every((i) => picked.has(i));
  return (
    <>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[680px] table-fixed border-separate border-spacing-0">
          <colgroup>{editable && <col className="w-10" />}<col className="w-28" /><col /><col className="w-52" /><col className="w-36" /><col className="w-24" /></colgroup>
          <thead>
            {table.getHeaderGroups().map((g) => (
              <tr key={g.id}>
                {editable && <th className="border-b border-zinc-200 pl-2 text-left"><input type="checkbox" aria-label="Select all on this page" checked={all} onChange={() => onPick(ids, !all)} /></th>}
                {g.headers.map((h) => {
                  const sorted = h.column.getIsSorted();
                  return (
                    <th key={h.id} aria-sort={sorted === 'asc' ? 'ascending' : sorted === 'desc' ? 'descending' : undefined} className="border-b border-zinc-200 px-2 py-2 text-left text-[12.5px] font-medium text-zinc-500">
                      <button onClick={h.column.getToggleSortingHandler()} className="inline-flex items-center gap-1 rounded hover:text-zinc-900"><table.FlexRender header={h} />{sorted && <Icon n={sorted === 'asc' ? 'up' : 'down'} size={12} />}</button>
                    </th>
                  );
                })}
              </tr>
            ))}
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id} onClick={() => onSel(r.id)} className={cx('cursor-pointer', sel === r.id ? 'bg-ray-50' : 'hover:bg-zinc-50')}>
                {editable && <td className="border-b border-zinc-100 pl-2" onClick={(e) => e.stopPropagation()}><input type="checkbox" aria-label={`Select ${r.original.ref}`} checked={picked.has(r.id)} onChange={(e) => onPick([r.id], e.target.checked)} /></td>}
                {r.getAllCells().map((c) => <td key={c.id} className="border-b border-zinc-100 px-2 py-2.5"><table.FlexRender cell={c} /></td>)}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="flex flex-wrap items-center gap-3 py-3 text-[13px] text-zinc-500">
        <span>{data.length ? `${pageIndex * pageSize + 1} to ${Math.min(data.length, (pageIndex + 1) * pageSize)} of ${data.length}` : ''}</span>
        <select aria-label="Rows per page" value={pageSize} onChange={(e) => table.setPageSize(Number(e.target.value))} className="h-8 rounded-lg border px-2">
          {[25, 50, 100, 250].map((n) => <option key={n} value={n}>{n} per page</option>)}
        </select>
        <span className="ml-auto flex gap-2"><Btn disabled={!table.getCanPreviousPage()} onClick={() => table.previousPage()}>Previous</Btn><Btn disabled={!table.getCanNextPage()} onClick={() => table.nextPage()}>Next</Btn></span>
      </div>
    </>
  );
}

// ---------------------------------------------------------------- Grouped list

const CAP = 30;
function GroupRow({ org, g, by, open, onOpen, sel, onSel, picked, onPick, editable }: {
  org: string; g: Group; by: 'problem' | 'service'; open: boolean; onOpen: () => void; sel: string | null; onSel: (id: string) => void; picked: Set<string>; onPick: (ids: string[], on: boolean) => void; editable: boolean;
}) {
  const [all, setAll] = useState(false);
  const ids = g.items.map((x) => x.id);
  const n = ids.filter((i) => picked.has(i)).length;
  const box = useRef<HTMLInputElement>(null);
  useEffect(() => { if (box.current) box.current.indeterminate = n > 0 && n < ids.length; });
  // A selected row past the cap (from a link, or stepping with the keyboard) must still be visible.
  const showAll = all || (sel != null && ids.indexOf(sel) >= 0 && g.subs.flatMap((s) => s.items).findIndex((x) => x.id === sel) >= CAP);
  let left = showAll ? Infinity : CAP;
  return (
    <section className={cx('border-b border-zinc-200 last:border-0', open && 'bg-paper/60')}>
      <div className={cx('group flex items-center gap-1 pr-4', !open && 'hover:bg-zinc-50')}>
        {editable && <span className={cx('pl-4', !n && 'opacity-0 focus-within:opacity-100 group-hover:opacity-100 [@media(hover:none)]:opacity-100')}><input ref={box} type="checkbox" aria-label={`Select all ${ids.length}: ${g.label}`} checked={n === ids.length} onChange={() => onPick(ids, n !== ids.length)} /></span>}
        <button aria-expanded={open} onClick={onOpen} className={cx('flex min-w-0 flex-1 items-center gap-3 py-3.5 text-left', !editable && 'pl-4')}>
          <Icon n="chevron" size={13} className={cx('text-zinc-400 transition-transform', open && 'rotate-90')} />
          <Sev s={g.worst} icon />
          <span className="min-w-0 flex-1">
            <span className={cx('block truncate text-[14px] font-medium text-zinc-950', by === 'service' && 'mono text-[13px]')}>{g.label}</span>
            <span className="block truncate text-[13px] text-zinc-500">{g.fix ?? g.subs.map((s) => s.label).join(', ')}</span>
          </span>
          <span className="hidden w-24 shrink-0 text-right text-[13px] text-zinc-500 md:block">{by === 'problem' ? plural(g.subs.length, 'service') : plural(g.subs.length, 'problem')}</span>
          <span className="flex shrink-0 items-center justify-end gap-3 sm:w-36"><SevBar counts={countSev(g.items)} className="h-1.5 w-20 max-sm:hidden" /><b className="w-9 text-right text-[14px] font-semibold tabular-nums text-zinc-900">{g.items.length}</b></span>
        </button>
      </div>
      {open && (
        <div className="pb-4 pl-4 pr-4 sm:pl-12">
          {g.subs.map((s) => {
            if (left <= 0) return null;
            const rows = s.items.slice(0, left);
            left -= rows.length;
            return (
              <div key={s.ref} className="mt-2 first:mt-0">
                <a href={findingPage(org, s.ref)} title={`Open issue ${s.ref}`} className="inline-flex items-baseline gap-2 py-1 text-[13px] text-zinc-600 hover:underline"><span className={by === 'problem' ? 'font-medium' : ''}>{s.label}</span><span className="tabular-nums text-zinc-400">{s.items.length}</span></a>
                <Panel className="!rounded-lg">
                  {rows.map((f) => {
                    const t = targetLabel(f), sp = f.target_type === 'endpoint' ? t.indexOf(' ') : -1;
                    return (
                      <div key={f.id} id={`f-${f.id}`} className={cx('group/row flex items-center border-b border-zinc-100 last:border-0', sel === f.id ? 'bg-ray-50' : 'hover:bg-zinc-50')}>
                        {editable && <span className={cx('pl-3', !picked.size && 'opacity-0 focus-within:opacity-100 group-hover/row:opacity-100 [@media(hover:none)]:opacity-100')}><input type="checkbox" aria-label={`Select ${f.ref}`} checked={picked.has(f.id)} onChange={(e) => onPick([f.id], e.target.checked)} /></span>}
                        <button onClick={() => onSel(f.id)} aria-current={sel === f.id || undefined} className="flex min-w-0 flex-1 items-center gap-3 px-3 py-2 text-left">
                          <Sev s={f.severity} icon />
                          <span className="mono min-w-0 flex-1 truncate text-[12.5px] text-zinc-800" title={t}>{sp > 0 ? <><span className="inline-block w-14 text-[11.5px] text-zinc-500">{t.slice(0, sp)}</span>{t.slice(sp + 1)}</> : t}</span>
                          {f.confidence !== 'scanner' && <span className="hidden sm:block"><Confidence c={f.confidence} /></span>}
                          <span className="mono w-16 shrink-0 text-right text-[12px] text-zinc-400">{f.ref}</span>
                        </button>
                      </div>
                    );
                  })}
                </Panel>
              </div>
            );
          })}
          {!showAll && ids.length > CAP && <Btn className="mt-3" onClick={() => setAll(true)}>Show all {ids.length}</Btn>}
        </div>
      )}
    </section>
  );
}

// ---------------------------------------------------------------- Findings page

const FILTERS = ['severity', 'category', 'service', 'confidence', 'title'] as const;
type View = 'problem' | 'service' | 'list';

export function Findings({ org, params, editable }: { org: string; params: URLSearchParams; editable: boolean }) {
  const [status, setSt] = useState(params.get('status') === 'any' ? '' : params.get('status') ?? 'Open');
  const [view, setView] = useState<View>((params.get('view') as View) || 'problem');
  const [filter, setFilter] = useState<Record<string, string>>(() => Object.fromEntries(FILTERS.flatMap((k) => (params.get(k) ? [[k, params.get(k)!]] : []))));
  const [text, setText] = useState(params.get('q') ?? '');
  const [sel, setSel] = useState<string | null>(params.get('sel'));
  const [open, setOpen] = useState<Set<string>>(new Set(params.get('open')?.split('~') ?? []));
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const r = useApi<any[]>(`${O(org)}/findings?status=${status}`);
  const data = r.data ?? EMPTY;

  // The address always describes the current view, so Back from a finding, reload and shared links all land here again.
  useEffect(() => {
    keepParams(org, 'findings', { ...filter, status: status === 'Open' ? undefined : status || 'any', view: view === 'problem' ? undefined : view, q: text || undefined, sel: sel ?? undefined, open: [...open].join('~') || undefined });
  }, [org, filter, status, view, text, sel, open]);

  const match = (f: any, skip?: string) => FILTERS.every((k) => k === skip || !filter[k] || f[k] === filter[k]) && (!text || `${f.ref} ${f.title} ${f.service} ${f.category} ${targetLabel(f)}`.toLowerCase().includes(text.toLowerCase()));
  const rows = useMemo(() => data.filter((f) => match(f)), [data, filter, text]);
  const sevs = useMemo(() => countSev(data.filter((f) => match(f, 'severity'))), [data, filter, text]);
  const groups = useMemo(() => (view === 'list' ? [] : groupFindings([...rows], view)), [rows, view]);
  const uniq = (k: string) => [...new Set(data.map((x) => x[k]))].sort();
  const set = (k: string, v: string) => setFilter((o) => { const n = { ...o }; if (v) n[k] = v; else delete n[k]; return n; });
  const filtered = Object.keys(filter).length > 0 || !!text;
  // One group left (after filtering or following a link): no reason to make people open it.
  const isOpen = (k: string) => open.has(k) || (groups.length === 1 && !open.has(`-${k}`));
  const toggle = (k: string) => setOpen((o) => { const n = new Set(o); if (isOpen(k)) { n.delete(k); if (groups.length === 1) n.add(`-${k}`); } else { n.add(k); n.delete(`-${k}`); } return n; });

  const cur = sel ? data.find((x) => x.id === sel) ?? null : null;
  const order = useMemo(() => (view === 'list' ? [...rows].sort(bySev) : groups.flatMap((g) => (isOpen(g.key) ? g.subs.flatMap((s) => s.items) : []))), [rows, groups, open, view]);
  const at = order.findIndex((x) => x.id === sel);
  const step = (d: number) => {
    const next = order[at + d];
    if (!next || at < 0) return;
    setSel(next.id);
    requestAnimationFrame(() => document.getElementById(`f-${next.id}`)?.scrollIntoView({ block: 'nearest' }));
  };
  useEffect(() => {
    if (!cur) return;
    const f = (e: KeyboardEvent) => {
      if (/^(INPUT|TEXTAREA|SELECT)$/.test((e.target as HTMLElement).tagName) || e.metaKey || e.ctrlKey) return;
      if (e.key === 'j' || e.key === 'ArrowDown') { e.preventDefault(); step(1); }
      if (e.key === 'k' || e.key === 'ArrowUp') { e.preventDefault(); step(-1); }
    };
    addEventListener('keydown', f);
    return () => removeEventListener('keydown', f);
  });
  const pick = (ids: string[], on: boolean) => setPicked((o) => { const n = new Set(o); for (const i of ids) if (on) n.add(i); else n.delete(i); return n; });
  // Only what the current filters show can be changed in bulk, so a hidden row is never triaged by accident.
  const chosen = rows.filter((x) => picked.has(x.id));
  const mark = async (s: string) => {
    setBusy(true); setError(null);
    try { await setStatus(org, chosen, s); setPicked(new Set()); } catch (e: any) { setError(String(e.message ?? e)); }
    setBusy(false); r.reload();
  };
  const problems = new Set(data.map((x) => x.title)).size, services = new Set(data.map((x) => x.service)).size;
  const name = status ? human(status).toLowerCase() : '';

  return (
    <div className="relative flex h-full">
      <div className="min-w-0 flex-1 overflow-auto">
        <Header
          title="Findings"
          sub={r.data ? (data.length ? <>{plural(data.length, `${name} finding`.trim())}, but only <b className="font-medium text-zinc-900">{plural(problems, 'kind')} of problem</b>, across {plural(services, 'service')}.</> : `No ${name} findings.`) : ' '}
          right={<Pick label="Any status" options={TRIAGE} value={status} onPick={(v) => { setSt(v); setSel(null); setPicked(new Set()); }} />}
        />
        <div className="space-y-5 px-5 pb-24 md:px-8">
          {!r.data ? <Loading error={r.error} /> : (
            <>
              {data.length > 0 && <SevFilter counts={sevs} value={filter.severity} onPick={(s) => set('severity', s)} />}
              <div className="flex flex-wrap items-center gap-2">
                <Segmented label="Group findings" value={view} onChange={(v) => { setView(v); setOpen(new Set()); }} options={[['problem', 'By problem'], ['service', 'By service'], ['list', 'List']]} />
                <Search value={text} onChange={(e) => setText(e.target.value)} placeholder="Search endpoint, service or ID" className="w-64" />
                <Pick label="Category" options={uniq('category')} value={filter.category ?? ''} onPick={(v) => set('category', v)} />
                <Pick label="Service" options={uniq('service')} value={filter.service ?? ''} onPick={(v) => set('service', v)} fmt={(v) => v} />
                <Pick label="Confidence" options={CONF_ORDER.filter((c) => data.some((x) => x.confidence === c))} value={filter.confidence ?? ''} onPick={(v) => set('confidence', v)} fmt={confidenceLabel} />
                {filter.title && <button onClick={() => set('title', '')} title="Remove this filter" className="inline-flex h-8 max-w-72 items-center gap-1.5 rounded-lg border border-ray-400 bg-ray-50 px-2.5 text-[13px] text-ray-800"><span className="truncate">{filter.title}</span><Icon n="close" size={12} /></button>}
                {filtered && <Btn quiet onClick={() => { setFilter({}); setText(''); }}>Clear</Btn>}
                {filtered && <span className="ml-auto text-[13px] tabular-nums text-zinc-500">{rows.length} of {data.length}</span>}
              </div>
              {!rows.length ? <Panel><Empty>{data.length ? 'No findings match these filters.' : 'Nothing here.'}</Empty></Panel>
                : view === 'list' ? <FlatTable data={rows} sel={sel} onSel={(id) => setSel(sel === id ? null : id)} picked={picked} onPick={pick} editable={editable} />
                : <Panel>{groups.map((g) => <GroupRow key={g.key} org={org} g={g} by={view} open={isOpen(g.key)} onOpen={() => toggle(g.key)} sel={sel} onSel={(id) => setSel(sel === id ? null : id)} picked={picked} onPick={pick} editable={editable} />)}</Panel>}
              <p className="text-[13px] text-zinc-500">Places the scanner could not look at are listed under <a className="underline underline-offset-2 hover:text-zinc-900" href={href(org, 'coverage')}>Coverage</a>, not here.</p>
            </>
          )}
        </div>
        {(chosen.length > 0 || error) && (
          <div className="sticky bottom-5 z-10 mx-5 flex justify-center md:mx-8">
            <div className="sv-rise flex flex-wrap items-center gap-1 rounded-xl bg-zinc-900 py-1.5 pl-4 pr-1.5 text-[13px] text-white shadow-[0_12px_32px_-8px_oklch(0.2_0.02_260/0.5)]">
              {error ? <span role="alert" className="text-red-200">{error}</span> : <><b className="mr-2 font-medium tabular-nums">{busy ? 'Saving…' : `${chosen.length} selected`}</b>
                {TRIAGE.filter((s) => s !== status).map((s) => <button key={s} disabled={busy} onClick={() => mark(s)} className="h-8 rounded-lg px-2.5 hover:bg-white/15 disabled:opacity-50">{human(s)}</button>)}</>}
              <button aria-label="Clear selection" onClick={() => { setPicked(new Set()); setError(null); }} className="flex size-8 items-center justify-center rounded-lg text-zinc-400 hover:bg-white/15 hover:text-white"><Icon n="close" size={14} /></button>
            </div>
          </div>
        )}
      </div>
      {cur && (
        <SidePanel label={`Finding ${cur.ref}`} onClose={() => setSel(null)} bar={
          <>
            <button aria-label="Previous finding" title="Previous (K)" disabled={at <= 0} onClick={() => step(-1)} className="flex size-8 items-center justify-center rounded-lg text-zinc-500 hover:bg-zinc-100 disabled:opacity-30"><Icon n="up" /></button>
            <button aria-label="Next finding" title="Next (J)" disabled={at < 0 || at >= order.length - 1} onClick={() => step(1)} className="flex size-8 items-center justify-center rounded-lg text-zinc-500 hover:bg-zinc-100 disabled:opacity-30"><Icon n="down" /></button>
            <LinkBtn quiet href={findingPage(org, cur.ref)}>Open full page</LinkBtn>
          </>
        }>
          <FindingDetail key={cur.id} org={org} f={cur} editable={editable} onChange={() => { r.reload(); }} />
        </SidePanel>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- One finding, explained

/** In reading order: what could happen, how it is reached, how to fix it, and the evidence that says so. */
function Story({ f, compact }: { f: any; compact?: boolean }) {
  const ex = f.explanation ?? { facts: [], path: [], impact: [], scenario: f.description, fix: { summary: f.remediation } };
  const shown = new Set(ex.facts.filter((x: any) => x.citation).map((x: any) => `${x.citation.file_path}:${x.citation.line_start}`));
  const more = (f.citations ?? []).filter((c: any) => !shown.has(`${c.file_path}:${c.line_start}`));
  const H = ({ children }: { children: ReactNode }) => <h2 className={cx('mb-2 font-semibold text-zinc-950', compact ? 'text-[13.5px]' : 'text-[15px]')}>{children}</h2>;
  return (
    <div className={compact ? 'space-y-6' : 'max-w-[82ch] space-y-9'}>
      <section>
        {!compact && <H>What could go wrong</H>}
        <p className={cx('leading-relaxed text-zinc-900', compact ? 'text-[14px]' : 'text-[15.5px]')}><Md t={ex.scenario || f.description} /></p>
        {ex.impact?.map((t: string, i: number) => <p key={i} className="mt-3 rounded-lg bg-red-50 px-3.5 py-2.5 leading-relaxed text-red-900"><Md t={t} /></p>)}
      </section>
      {ex.path?.length > 0 && <section><H>How it is reached</H><PathChain nodes={ex.path} /></section>}
      <section>
        <H>How to fix it</H>
        <p className="leading-relaxed text-zinc-700"><Md t={ex.fix?.summary ?? f.remediation} /></p>
        {ex.fix?.snippet && <div className="mt-3"><Code>{ex.fix.snippet}</Code></div>}
      </section>
      {(ex.facts.length > 0 || more.length > 0) && (
        <section>
          <H>Evidence</H>
          <ol className="space-y-4">
            {ex.facts.map((x: any, i: number) => (
              <li key={i} className="grid grid-cols-[18px_minmax(0,1fr)] text-zinc-700"><span className="tabular-nums text-zinc-400">{i + 1}</span><div><Md t={x.text} />{x.citation && <Cite c={x.citation} />}</div></li>
            ))}
          </ol>
          {more.map((c: any, i: number) => <Cite key={i} c={c} />)}
        </section>
      )}
    </div>
  );
}

function Triage({ org, f, editable, onChange }: { org: string; f: any; editable: boolean; onChange: () => void }) {
  const [note, setNote] = useState(f.note ?? '');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const save = async (s: string) => {
    setBusy(true); setError(null);
    try { await setStatus(org, [f], s, note); onChange(); } catch (e: any) { setError(String(e.message ?? e)); }
    setBusy(false);
  };
  if (!editable) return <div><div className="font-medium text-zinc-900">{human(f.status)}</div>{f.note && <p className="mt-1 text-zinc-600">{f.note}</p>}</div>;
  return (
    <div>
      <div role="group" aria-label="Status" className="grid grid-cols-2 gap-1.5">
        {TRIAGE.map((s) => (
          <button key={s} aria-pressed={f.status === s} disabled={busy} onClick={() => f.status !== s && save(s)}
            className={cx('flex h-8 items-center justify-center gap-1.5 rounded-lg border text-[13px]', f.status === s ? 'border-zinc-900 bg-zinc-900 font-medium text-white' : 'border-zinc-200 text-zinc-700 hover:border-zinc-300 hover:bg-zinc-50')}>
            {f.status === s && <Icon n="check" size={13} />}{human(s)}
          </button>
        ))}
      </div>
      <textarea aria-label="Note" value={note} onChange={(e) => setNote(e.target.value)} placeholder="Add a note, for example why the risk is accepted" rows={2} className="mt-2 w-full rounded-lg border !border-zinc-200 px-2.5 py-2 text-[13px]" />
      {note !== (f.note ?? '') && <Btn disabled={busy} onClick={() => save(f.status)}>Save note</Btn>}
      {error && <p role="alert" className="mt-1 text-red-700">{error}</p>}
    </div>
  );
}

/** Compact version for side panels. */
export function FindingDetail({ org, f, editable, onChange }: { org: string; f: any; editable: boolean; onChange: () => void }) {
  return (
    <div className="space-y-6">
      <div>
        <div className="flex flex-wrap items-center gap-2.5"><Sev s={f.severity} /><span className="mono text-[12px] text-zinc-500">{f.ref}</span>{f.confidence !== 'scanner' && <Confidence c={f.confidence} />}</div>
        <h2 className="mt-1.5 text-[18px] font-semibold leading-snug tracking-[-0.015em] text-zinc-950">{f.title}</h2>
        <div className="mt-1.5 text-[13px] text-zinc-500"><a className="mono break-all text-ray-700 hover:underline" href={findingHref(org, f)}>{targetLabel(f)}</a><br />in <a className="hover:underline" href={href(org, 'service', { name: f.service })}>{f.service}</a></div>
      </div>
      <Triage key={f.id + f.status} org={org} f={f} editable={editable} onChange={onChange} />
      <Story f={f} compact />
    </div>
  );
}

/** Occurrences of one issue (SV-12), each linking to its own page. */
function Occurrences({ org, items, current, editable, onChange }: { org: string; items: any[]; current?: string; editable: boolean; onChange: () => void }) {
  const [all, setAll] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const open = items.filter((x) => x.status === 'Open');
  const list = [...items].sort(byRef);
  const mark = async (s: string) => { setError(null); try { await setStatus(org, open, s); } catch (e: any) { setError(String(e.message ?? e)); } onChange(); };
  return (
    <Section title={current ? `Same problem in this service (${items.length})` : `Where it happens (${items.length})`} right={editable && open.length > 1 ? (
      <span className="flex flex-wrap items-center gap-1 text-[13px] text-zinc-500">Mark all {open.length} open as{TRIAGE.filter((s) => s !== 'Open').map((s) => <Btn key={s} quiet className="!px-2" onClick={() => mark(s)}>{human(s)}</Btn>)}</span>
    ) : undefined}>
      {error && <p role="alert" className="mb-2 text-red-700">{error}</p>}
      <Panel>
        {(all ? list : list.slice(0, 10)).map((x) => (
          <a key={x.id} href={findingPage(org, x.ref)} aria-current={x.ref === current ? 'true' : undefined} className={cx('flex items-center gap-3 border-b border-zinc-100 px-4 py-2.5 last:border-0', x.ref === current ? 'bg-ray-50' : 'hover:bg-zinc-50')}>
            <Sev s={x.severity} icon /><span className="mono min-w-0 flex-1 truncate text-[12.5px] text-zinc-800">{targetLabel(x)}</span>
            {x.status !== 'Open' && <span className="text-[12px] text-zinc-500">{human(x.status)}</span>}<span className="mono text-[12px] text-zinc-400">{x.ref}</span>
          </a>
        ))}
      </Panel>
      {!all && list.length > 10 && <Btn className="mt-3" onClick={() => setAll(true)}>Show all {list.length}</Btn>}
    </Section>
  );
}

export function FindingPage({ org, refId, editable }: { org: string; refId: string; editable: boolean }) {
  const r = useApi<any>(`${O(org)}/finding?ref=${encodeURIComponent(refId)}`);
  if (!r.data) return <Loading error={r.error} />;
  const { finding: f, items, group_ref } = r.data;
  const head = f ?? items[0];
  const service = <a className="text-zinc-700 hover:underline" href={href(org, 'service', { name: head.service })}>{head.service}</a>;
  return (
    <div>
      <Header
        crumbs={[['Findings', href(org, 'findings')], ...(f ? [[<span className="mono">{group_ref}</span>, findingPage(org, group_ref)], [<span className="mono">{f.ref}</span>]] : [[<span className="mono">{group_ref}</span>]]) as any]}
        title={head.title}
        sub={<span className="flex flex-wrap items-center gap-x-3 gap-y-1"><Sev s={f ? f.severity : [...items].sort(bySev)[0].severity} />{f ? <span><a className="mono break-all text-[13px] text-ray-700 hover:underline" href={findingHref(org, f)}>{targetLabel(f)}</a> in {service}</span> : <span>{plural(items.length, 'place')} in {service}</span>}</span>}
        right={f?.target_type === 'endpoint' && <LinkBtn href={href(org, 'flow', { key: f.target_key })}>Trace the request</LinkBtn>}
      />
      <Body className="border-t border-zinc-100">
        <Split rail={
          <>
            {f && <Section title="Status"><Triage key={f.id + f.status} org={org} f={f} editable={editable} onChange={r.reload} /></Section>}
            {f && <Section title="How sure we are"><Confidence c={f.confidence} /><p className="mt-2 text-[13px] text-zinc-600">{f.explanation?.confidence_reason}</p></Section>}
            <Section title="Classification">
              <Facts rows={[
                ['Category', head.category],
                ['OWASP API', head.owasp],
                ['CWE', head.cwe?.length > 0 && head.cwe.map((c: string) => <a key={c} className="mr-2 text-ray-700 hover:underline" target="_blank" rel="noreferrer" href={`https://cwe.mitre.org/data/definitions/${c.slice(4)}.html`}>{c}</a>)],
                ['Rule', <span className="mono text-[12.5px]">{head.rule}</span>],
              ]} />
            </Section>
          </>
        }>
          {f ? <Story f={f} /> : (
            <Section title="How to fix it"><p className="max-w-[82ch] text-[15px] leading-relaxed text-zinc-800"><Md t={head.explanation?.fix?.summary ?? head.remediation} /></p><p className="mt-2 text-zinc-500">The fix is usually the same everywhere it happens. Open one below for its evidence and code.</p></Section>
          )}
          {(!f || items.length > 1) && <Occurrences org={org} items={items} current={f?.ref} editable={editable} onChange={r.reload} />}
        </Split>
      </Body>
    </div>
  );
}
