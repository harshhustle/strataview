/**
 * Findings: a datatable with one row per occurrence (SV-12-3), and a page per finding.
 * SV-12 is the issue (one rule in one service); SV-12-3 is one place it occurs.
 */
import { useMemo, useState } from 'react';
import {
  columnFilteringFeature,
  createFilteredRowModel,
  createPaginatedRowModel,
  createSortedRowModel,
  filterFn_equalsString,
  filterFn_includesString,
  globalFilteringFeature,
  rowPaginationFeature,
  rowSelectionFeature,
  rowSortingFeature,
  sortFn_text,
  tableFeatures,
  useTable,
  type ColumnDef,
} from '@tanstack/react-table';
import { api, go, href, useApi } from './api.ts';
import { Card, Cite, Confidence, Empty, Loading, PathChain, Sev, SEV_ORDER, cx } from './ui.tsx';
import { Header, findingHref } from './pages.tsx';

const O = (org: string) => `/orgs/${encodeURIComponent(org)}`;
const SEV_RANK: Record<string, number> = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 };
const CONF_ORDER = ['confirmed', 'agent', 'scanner', 'unassessed'];
const CONF_LABEL: Record<string, string> = { confirmed: 'Confirmed', agent: 'Agent-judged', scanner: 'Scanner-detected', unassessed: 'Not yet assessed' };
const TRIAGE = ['Open', 'Accepted_Risk', 'False_Positive', 'Fixed'];
const EMPTY: any[] = [];

export const findingPage = (org: string, ref: string) => href(org, 'finding', { ref });

/** Inline `code` in explanation text. */
export function Md({ t }: { t: string }) {
  return <>{t.split(/(`[^`]+`)/g).map((p, i) => (p.startsWith('`') && p.endsWith('`') ? <code key={i} className="mono rounded bg-zinc-100 px-1 text-[0.92em] text-zinc-800">{p.slice(1, -1)}</code> : p))}</>;
}

/** What a finding is about, in a few words: the endpoint, call or data store. */
export function targetLabel(f: any) {
  if (f.target_type === 'endpoint') { const [, m, ...p] = f.target_key.split('|'); return `${m} ${p.join('|')}`; }
  return f.explanation?.path?.at(-1) ?? f.target_key;
}

const refNum = (r: string) => (r ?? '').replace(/^SV-/, '').split('-').map(Number);
async function setStatus(org: string, items: any[], status: string, note?: string) {
  for (const x of items) await api(`${O(org)}/triage`, { method: 'PUT', body: JSON.stringify({ finding_id: x.id, status, note: note ?? x.note ?? '' }) });
}

// ---------------------------------------------------------------- table setup (module scope: stable inputs)

const features = tableFeatures({
  rowSortingFeature,
  columnFilteringFeature,
  globalFilteringFeature,
  rowPaginationFeature,
  rowSelectionFeature,
  sortedRowModel: createSortedRowModel(),
  filteredRowModel: createFilteredRowModel(),
  paginatedRowModel: createPaginatedRowModel(),
  sortFns: { text: sortFn_text },
  filterFns: { includesString: filterFn_includesString, equalsString: filterFn_equalsString },
});

const columns: ColumnDef<typeof features, any>[] = [
  {
    id: 'select',
    enableSorting: false,
    header: ({ table }) => (
      <input type="checkbox" aria-label="Select all on this page" checked={table.getIsAllPageRowsSelected()} onChange={() => table.toggleAllPageRowsSelected()} onClick={(e) => e.stopPropagation()} />
    ),
    cell: ({ row }) => <input type="checkbox" aria-label="Select row" checked={row.getIsSelected()} onClick={(e) => e.stopPropagation()} onChange={row.getToggleSelectedHandler()} />,
  },
  {
    id: 'ref', accessorKey: 'ref', header: 'ID',
    sortFn: (a, b) => { const x = refNum(a.original.ref), y = refNum(b.original.ref); return x[0] - y[0] || (x[1] ?? 0) - (y[1] ?? 0); },
    cell: ({ row }) => <span className="mono whitespace-nowrap text-[12px] font-medium text-ray-700">{row.original.ref}</span>,
  },
  {
    id: 'severity', accessorKey: 'severity', header: 'Severity', filterFn: 'equalsString',
    sortFn: (a, b) => SEV_RANK[a.original.severity] - SEV_RANK[b.original.severity],
    cell: ({ row }) => <Sev s={row.original.severity} />,
  },
  {
    id: 'title', accessorFn: (f: any) => `${f.title} ${targetLabel(f)}`, header: 'Finding', sortFn: 'text',
    cell: ({ row }) => (
      <div className="min-w-0">
        <div className="line-clamp-2 font-medium leading-snug text-zinc-900">{row.original.title}</div>
        <div className="mono truncate text-[11.5px] text-zinc-500">{targetLabel(row.original)}</div>
      </div>
    ),
  },
  { id: 'category', accessorKey: 'category', header: 'Category', filterFn: 'equalsString', sortFn: 'text', cell: ({ row }) => <span className="text-[12px] text-zinc-700">{row.original.category}</span> },
  { id: 'service', accessorKey: 'service', header: 'Service', filterFn: 'equalsString', sortFn: 'text', cell: ({ row }) => <span className="text-[12px]">{row.original.service}</span> },
  {
    id: 'confidence', accessorKey: 'confidence', header: 'Confidence', filterFn: 'equalsString',
    sortFn: (a, b) => CONF_ORDER.indexOf(a.original.confidence) - CONF_ORDER.indexOf(b.original.confidence),
    cell: ({ row }) => <Confidence c={row.original.confidence} />,
  },
  { id: 'status', accessorKey: 'status', header: 'Status', sortFn: 'text', cell: ({ row }) => <span className="text-[12px] text-zinc-600">{row.original.status.replace('_', ' ')}</span> },
];

// ---------------------------------------------------------------- Findings list

export function Findings({ org, params }: { org: string; params: URLSearchParams }) {
  const status = params.get('status') ?? 'Open';
  const f = useApi<any[]>(`${O(org)}/findings?status=${status}`);
  const data = f.data ?? EMPTY;
  const initialFilters = useMemo(
    () => (['category', 'severity', 'service', 'confidence'] as const).flatMap((k) => (params.get(k) ? [{ id: k, value: params.get(k)! }] : [])),
    // Filters come from the link only when the page opens.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [],
  );
  const table = useTable({
    features,
    columns,
    data,
    getRowId: (r: any) => r.id,
    globalFilterFn: 'includesString',
    getColumnCanGlobalFilter: (c: any) => ['ref', 'title', 'service', 'category'].includes(c.id),
    initialState: {
      sorting: [{ id: 'severity', desc: false }, { id: 'ref', desc: false }],
      pagination: { pageIndex: 0, pageSize: 50 },
      columnFilters: initialFilters,
    },
  });
  const options = useMemo(() => {
    const uniq = (k: string) => [...new Set(data.map((x) => x[k]))].sort();
    return {
      category: uniq('category'),
      severity: SEV_ORDER.filter((s) => data.some((x) => x.severity === s)),
      service: uniq('service'),
      confidence: CONF_ORDER.filter((c) => data.some((x) => x.confidence === c)),
    };
  }, [data]);
  const filterVal = (id: string) => (table.getColumn(id)?.getFilterValue() as string) ?? '';
  const setFilter = (id: string, v: string) => table.getColumn(id)?.setFilterValue(v || undefined);
  const selected = table.getSelectedRowModel().rows.map((r: any) => r.original);
  const rows = table.getRowModel().rows;
  const total = table.getFilteredRowModel().rows.length;
  const { pageIndex, pageSize } = table.state.pagination;
  const activeFilters = table.state.columnFilters.length + (table.state.globalFilter ? 1 : 0);
  const byCategory = useMemo(() => data.reduce((a: Record<string, number>, x) => ((a[x.category] = (a[x.category] ?? 0) + 1), a), {}), [data]);

  const Select = ({ id, label, opts, fmt }: { id: string; label: string; opts: string[]; fmt?: (v: string) => string }) => (
    <select aria-label={label} value={filterVal(id)} onChange={(e) => setFilter(id, e.target.value)} className={cx('h-8 rounded-md border bg-surface px-2 text-[12.5px]', filterVal(id) ? 'border-ray-400 text-ray-800' : 'border-zinc-300')}>
      <option value="">{label}: all</option>
      {opts.map((o) => <option key={o} value={o}>{fmt ? fmt(o) : o}</option>)}
    </select>
  );

  return (
    <div className="flex h-full flex-col">
      <Header
        title="Findings"
        sub={f.data ? `${data.length} ${status ? status.replace('_', ' ').toLowerCase() : ''} findings in ${new Set(data.map((x) => x.group_ref)).size} issues · IDs read SV-issue-occurrence` : ''}
        right={<a href={href(org, 'coverage')} className="text-[12px] text-zinc-500 hover:underline">Coverage gaps are on the Coverage page →</a>}
      />

      <div className="flex flex-wrap gap-2 border-b border-zinc-200 px-6 py-3">
        {Object.entries(byCategory).sort((a, b) => b[1] - a[1]).map(([c, n]) => (
          <button key={c} onClick={() => setFilter('category', filterVal('category') === c ? '' : c)}
            className={cx('rounded-md border px-3 py-1.5 text-left', filterVal('category') === c ? 'border-ray-500 bg-ray-50' : 'border-zinc-200 bg-surface hover:border-zinc-300')}>
            <div className="text-[18px] font-semibold tabular-nums leading-tight text-zinc-900">{n}</div>
            <div className="text-[11.5px] text-zinc-600">{c}</div>
          </button>
        ))}
      </div>

      <div className="flex flex-wrap items-center gap-2 px-6 py-3">
        <input
          value={(table.state.globalFilter as string) ?? ''} onChange={(e) => table.setGlobalFilter(e.target.value)}
          placeholder="Search ID, finding, endpoint, service…" className="h-8 w-72 rounded-md border border-zinc-300 bg-surface px-2.5 text-[12.5px]"
        />
        <Select id="severity" label="Severity" opts={options.severity} />
        <Select id="category" label="Category" opts={options.category} />
        <Select id="service" label="Service" opts={options.service} />
        <Select id="confidence" label="Confidence" opts={options.confidence} fmt={(c) => CONF_LABEL[c] ?? c} />
        <select aria-label="Status" value={status} onChange={(e) => go(org, 'findings', { status: e.target.value })} className="h-8 rounded-md border border-zinc-300 bg-surface px-2 text-[12.5px]">
          {[...TRIAGE, ''].map((s) => <option key={s} value={s}>Status: {s ? s.replace('_', ' ') : 'any'}</option>)}
        </select>
        {activeFilters > 0 && <button onClick={() => { table.resetColumnFilters(true); table.setGlobalFilter(''); }} className="text-[12px] text-zinc-500 hover:underline">Clear filters</button>}
        {selected.length > 0 ? (
          <span className="ml-auto flex items-center gap-1.5 rounded-md bg-ray-50 px-2 py-1 text-[12.5px]">
            <b>{selected.length} selected</b> · Mark as
            {TRIAGE.filter((s) => s !== status).map((s) => (
              <button key={s} onClick={async () => { await setStatus(org, selected, s); table.resetRowSelection(true); f.reload(); }} className="rounded-md border border-zinc-300 bg-surface px-2 py-0.5 hover:bg-zinc-50">{s.replace('_', ' ')}</button>
            ))}
            <button onClick={() => table.resetRowSelection(true)} className="ml-1 text-zinc-500 hover:underline">Clear</button>
          </span>
        ) : <span className="ml-auto text-[12px] text-zinc-500">{total} shown</span>}
      </div>

      <div className="min-h-0 flex-1 overflow-auto px-6">
        {!f.data ? <Loading error={f.error} /> : (
          <table className="w-full min-w-[960px] table-fixed border-separate border-spacing-0 text-[13px]">
            <colgroup>
              <col className="w-9" /><col className="w-20" /><col className="w-24" /><col /><col className="w-40" /><col className="w-44" /><col className="w-32" /><col className="w-24" />
            </colgroup>
            <thead className="sticky top-0 z-10 bg-surface">
              {table.getHeaderGroups().map((g) => (
                <tr key={g.id}>
                  {g.headers.map((h) => {
                    const sorted = h.column.getIsSorted();
                    return (
                      <th key={h.id} className="border-b border-zinc-200 px-2 py-2 text-left text-[11.5px] font-medium uppercase tracking-wide text-zinc-500">
                        {h.column.getCanSort() ? (
                          <button onClick={h.column.getToggleSortingHandler()} className="inline-flex items-center gap-1 hover:text-zinc-900">
                            <table.FlexRender header={h} />
                            <span aria-hidden className="text-zinc-400">{sorted === 'asc' ? '▲' : sorted === 'desc' ? '▼' : '↕'}</span>
                          </button>
                        ) : <table.FlexRender header={h} />}
                      </th>
                    );
                  })}
                </tr>
              ))}
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id} onClick={() => go(org, 'finding', { ref: r.original.ref })} className={cx('cursor-pointer hover:bg-ray-50/60', r.getIsSelected() && 'bg-ray-50')}>
                  {r.getAllCells().map((c) => (
                    <td key={c.id} className="border-b border-zinc-100 px-2 py-2 align-middle" onClick={c.column.id === 'select' ? (e) => { e.stopPropagation(); r.toggleSelected(); } : undefined}>
                      <table.FlexRender cell={c} />
                    </td>
                  ))}
                </tr>
              ))}
              {!rows.length && <tr><td colSpan={8}><Empty>No findings match these filters</Empty></td></tr>}
            </tbody>
          </table>
        )}
      </div>

      <div className="flex items-center gap-3 border-t border-zinc-200 px-6 py-2 text-[12.5px] text-zinc-600">
        <span>{total ? `${pageIndex * pageSize + 1}–${Math.min(total, (pageIndex + 1) * pageSize)} of ${total}` : '0'}</span>
        <select aria-label="Rows per page" value={pageSize} onChange={(e) => table.setPageSize(Number(e.target.value))} className="rounded-md border border-zinc-300 bg-surface px-1.5 py-0.5">
          {[25, 50, 100, 250].map((n) => <option key={n} value={n}>{n} per page</option>)}
        </select>
        <span className="ml-auto flex items-center gap-1">
          <button disabled={!table.getCanPreviousPage()} onClick={() => table.previousPage()} className="rounded-md border px-2 py-0.5 disabled:opacity-40">← Prev</button>
          <span className="px-2">Page {pageIndex + 1} of {Math.max(1, table.getPageCount())}</span>
          <button disabled={!table.getCanNextPage()} onClick={() => table.nextPage()} className="rounded-md border px-2 py-0.5 disabled:opacity-40">Next →</button>
        </span>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- Finding page

/** The explanation body: risk, impact, reach, facts with evidence, fix. */
function Narrative({ f }: { f: any }) {
  const ex = f.explanation ?? { facts: [], path: [], impact: [], scenario: f.description, fix: { summary: f.remediation } };
  const shown = new Set(ex.facts.filter((x: any) => x.citation).map((x: any) => `${x.citation.file_path}:${x.citation.line_start}`));
  const more = (f.citations ?? []).filter((c: any) => !shown.has(`${c.file_path}:${c.line_start}`));
  const H = ({ children }: { children: React.ReactNode }) => <h3 className="mb-2 text-[13px] font-semibold text-zinc-900">{children}</h3>;
  return (
    <div className="grid gap-4">
      <Card>
        <H>What could go wrong</H>
        <p className="text-[14px] leading-relaxed text-zinc-800"><Md t={ex.scenario || f.description} /></p>
        {ex.impact?.length > 0 && (
          <ul className="mt-3 space-y-1.5">
            {ex.impact.map((t: string, i: number) => <li key={i} className="rounded-md border-l-2 border-red-500 bg-red-50 px-3 py-2 text-[13px] text-red-900"><Md t={t} /></li>)}
          </ul>
        )}
      </Card>
      {ex.path?.length > 0 && <Card><H>How it is reached</H><PathChain nodes={ex.path} /></Card>}
      <Card>
        <H>What we found</H>
        <ol className="space-y-3">
          {ex.facts.map((x: any, i: number) => (
            <li key={i} className="text-zinc-700">
              <div className="flex gap-2"><span className="mt-0.5 flex size-5 shrink-0 items-center justify-center rounded-full bg-zinc-100 text-[11px] font-medium text-zinc-600">{i + 1}</span><span className="pt-0.5"><Md t={x.text} /></span></div>
              {x.citation && <div className="pl-7"><Cite c={x.citation} /></div>}
            </li>
          ))}
        </ol>
        {more.length > 0 && <div className="mt-3">{more.map((c: any, i: number) => <Cite key={i} c={c} />)}</div>}
      </Card>
      <Card>
        <H>How to fix</H>
        <p className="text-zinc-700"><Md t={ex.fix?.summary ?? f.remediation} /></p>
        {ex.fix?.snippet && <pre className="mono mt-2 overflow-x-auto rounded-md border border-zinc-200 bg-zinc-50 px-3 py-2 text-[12px] leading-relaxed text-zinc-800">{ex.fix.snippet}</pre>}
      </Card>
    </div>
  );
}

function Triage({ org, f, onChange }: { org: string; f: any; onChange: () => void }) {
  const [note, setNote] = useState(f.note ?? '');
  return (
    <div>
      <div className="mb-1 text-[12px] text-zinc-500">Status: <b className="text-zinc-800">{f.status.replace('_', ' ')}</b></div>
      <textarea value={note} onChange={(e) => setNote(e.target.value)} placeholder="Note (why accepted / false positive)…" className="h-16 w-full rounded-md border p-2" />
      <div className="mt-2 flex flex-wrap gap-2">
        {TRIAGE.filter((s) => s !== f.status).map((s) => (
          <button key={s} onClick={async () => { await setStatus(org, [f], s, note); onChange(); }} className="rounded-md border px-2 py-1 hover:bg-zinc-50">{s.replace('_', ' ')}</button>
        ))}
      </div>
    </div>
  );
}

function Meta({ k, children }: { k: string; children: React.ReactNode }) {
  return <><dt className="text-zinc-500">{k}</dt><dd className="min-w-0 text-zinc-800">{children}</dd></>;
}

/** Occurrences of one issue (SV-12), each linking to its own page. */
function Occurrences({ org, items, current, onChange }: { org: string; items: any[]; current?: string; onChange: () => void }) {
  const open = items.filter((x) => x.status === 'Open');
  return (
    <Card title={`Occurrences (${items.length})`} right={open.length > 1 ? (
      <span className="flex items-center gap-1 text-[12px] text-zinc-500">Mark all open as
        {TRIAGE.filter((s) => s !== 'Open').map((s) => <button key={s} onClick={async () => { await setStatus(org, open, s); onChange(); }} className="rounded-md border px-1.5 py-0.5 hover:bg-zinc-50">{s.replace('_', ' ')}</button>)}
      </span>
    ) : undefined}>
      <table className="w-full text-[13px]">
        <tbody>
          {[...items].sort((a, b) => refNum(a.ref)[1] - refNum(b.ref)[1]).map((x) => (
            <tr key={x.id} onClick={() => go(org, 'finding', { ref: x.ref })} className={cx('cursor-pointer border-b border-zinc-100 last:border-0 hover:bg-ray-50/60', x.ref === current && 'bg-ray-50')}>
              <td className="mono w-24 py-1.5 text-[12px] text-ray-700">{x.ref}</td>
              <td className="w-24"><Sev s={x.severity} /></td>
              <td className="mono truncate text-[12px]">{targetLabel(x)}</td>
              <td className="w-36"><Confidence c={x.confidence} /></td>
              <td className="w-28 text-[12px] text-zinc-500">{x.status.replace('_', ' ')}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Card>
  );
}

export function FindingPage({ org, refId }: { org: string; refId: string }) {
  const r = useApi<any>(`${O(org)}/finding?ref=${encodeURIComponent(refId)}`);
  if (!r.data) return <Loading error={r.error} />;
  const { finding: f, items, group_ref } = r.data;
  const head = f ?? items[0];
  const crumbs = (
    <div className="flex items-center gap-1.5 text-[12px] text-zinc-500">
      <a href={href(org, 'findings')} className="hover:underline">Findings</a> /
      {f ? <><a href={findingPage(org, group_ref)} className="mono hover:underline">{group_ref}</a> / <span className="mono text-zinc-800">{f.ref}</span></> : <span className="mono text-zinc-800">{group_ref}</span>}
    </div>
  );
  return (
    <div>
      <div className="border-b border-zinc-200 px-6 pb-4 pt-5">
        {crumbs}
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <span className="mono rounded-md bg-ray-50 px-2 py-0.5 text-[13px] font-semibold text-ray-800">{f ? f.ref : group_ref}</span>
          <Sev s={f ? f.severity : [...items].sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity])[0].severity} />
          <span className="rounded-md bg-zinc-100 px-1.5 py-0.5 text-[11.5px] font-medium text-zinc-700">{head.category}</span>
          {f && <span className="text-[12px] text-zinc-500">{f.status.replace('_', ' ')}</span>}
        </div>
        <h1 className="mt-2 text-[22px] font-semibold leading-tight tracking-[-0.015em] text-zinc-950">{head.title}</h1>
        <div className="mt-1 text-zinc-600">
          {f ? <><span className="mono">{targetLabel(f)}</span> in <a className="hover:underline" href={href(org, 'service', { name: f.service })}>{f.service}</a></>
            : <>{items.length} occurrence(s) in <a className="hover:underline" href={href(org, 'service', { name: head.service })}>{head.service}</a></>}
        </div>
      </div>

      <div className="grid grid-cols-[minmax(0,1fr)_320px] gap-4 p-6">
        <div className="grid content-start gap-4">
          {f ? <Narrative f={f} /> : (
            <Card title="About this issue">
              <p className="text-zinc-700">{items.length} place(s) in <b>{head.service}</b> where this rule fires. Open one to see its evidence and fix; the fix is usually the same for all of them.</p>
              <p className="mt-2 text-zinc-700"><Md t={head.explanation?.fix?.summary ?? head.remediation} /></p>
            </Card>
          )}
          <Occurrences org={org} items={items} current={f?.ref} onChange={r.reload} />
        </div>
        <div className="grid content-start gap-4">
          <Card title="Details">
            <dl className="grid grid-cols-[92px_minmax(0,1fr)] gap-x-2 gap-y-2 text-[12.5px]">
              <Meta k="ID"><span className="mono">{f ? f.ref : group_ref}</span></Meta>
              {f && <Meta k="Issue"><a className="mono text-ray-700 hover:underline" href={findingPage(org, group_ref)}>{group_ref}</a> · {items.length} occurrence(s)</Meta>}
              <Meta k="Category">{head.category}</Meta>
              <Meta k="Rule"><span className="mono">{head.rule}</span></Meta>
              {head.owasp && <Meta k="OWASP API">{head.owasp}</Meta>}
              {head.cwe?.length > 0 && <Meta k="CWE">{head.cwe.map((c: string) => <a key={c} className="mr-2 hover:underline" target="_blank" rel="noreferrer" href={`https://cwe.mitre.org/data/definitions/${c.slice(4)}.html`}>{c}</a>)}</Meta>}
              <Meta k="Service"><a className="hover:underline" href={href(org, 'service', { name: head.service })}>{head.service}</a></Meta>
              {f && <Meta k="Target"><a className="mono break-all text-ray-700 hover:underline" href={findingHref(org, f)}>{targetLabel(f)}</a></Meta>}
              {f?.target_type === 'endpoint' && <Meta k="Flow"><a className="text-ray-700 hover:underline" href={href(org, 'flow', { key: f.target_key })}>View request flow →</a></Meta>}
            </dl>
          </Card>
          {f && (
            <>
              <Card title="How sure we are">
                <Confidence c={f.confidence} />
                <p className="mt-2 text-[12.5px] text-zinc-600">{f.explanation?.confidence_reason}</p>
              </Card>
              <Card title="Triage"><Triage key={f.id + f.status} org={org} f={f} onChange={r.reload} /></Card>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

/** Compact version for side panels (Coverage page). */
export function FindingDetail({ org, f, onChange }: { org: string; f: any; onChange: () => void }) {
  return (
    <div>
      <div className="flex flex-wrap items-center gap-1.5">
        <a href={findingPage(org, f.ref)} className="mono rounded-md bg-ray-50 px-1.5 py-0.5 text-[12px] font-semibold text-ray-800 hover:underline">{f.ref}</a>
        <Sev s={f.severity} />
        <span className="text-[11.5px] text-zinc-500">{f.category}</span>
      </div>
      <h2 className="mt-2 text-[15px] font-semibold text-zinc-950">{f.title}</h2>
      <p className="mt-2 text-zinc-700"><Md t={f.explanation?.scenario || f.description} /></p>
      <ul className="mt-3 space-y-2">
        {(f.explanation?.facts ?? []).map((x: any, i: number) => <li key={i} className="text-zinc-700"><Md t={x.text} />{x.citation && <Cite c={x.citation} />}</li>)}
      </ul>
      <p className="mt-3 text-zinc-700"><Md t={f.explanation?.fix?.summary ?? f.remediation} /></p>
      <div className="mt-4"><Triage key={f.id + f.status} org={org} f={f} onChange={onChange} /></div>
    </div>
  );
}
