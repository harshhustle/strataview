/**
 * Grouping editor: people move services between tiers and domains, rename or merge domains,
 * and save. Saved choices are 'human' and an agent never overwrites them; "Hand back" clears one.
 * Edits are staged locally, then reviewed with a server dry run before anything is written.
 */
import { useMemo, useState } from 'react';
import { api, href, useApi } from './api.ts';
import { Btn, cx, Header, LinkBtn, Loading, Search } from './ui.tsx';

type Row = {
  name: string; repo: string | null; framework: string | null; tier: string; domain: string; src: string;
  paths: string[]; calls: string[]; calledBy: string[]; stores: string[]; consumer: boolean; rationale: string | null;
};
type Edit = { tier?: string; domain?: string; clear?: boolean; why?: string };

const SRC: Record<string, [string, string, string]> = {
  H: ['You', 'Set by a person here; agents never change it', 'bg-ray-100 text-ray-800'],
  L: ['Agent', 'Set by an LLM agent with strataview_set_grouping', 'bg-violet-100 text-violet-800'],
  B: ['Repo', 'Set in a repo bundle (domain_cluster / tier)', 'bg-zinc-200 text-zinc-700'],
  R: ['Rule', 'From a taxonomy assignment rule', 'bg-zinc-200 text-zinc-700'],
  '~': ['Guess', 'Guessed from the service name; nobody has decided yet', 'bg-amber-100 text-amber-800'],
};
const Src = ({ s }: { s: string }) => {
  const [l, t, c] = SRC[s] ?? SRC['~'];
  return <span title={t} className={cx('rounded-md px-1.5 py-px text-[11px] font-medium', c)}>{l}</span>;
};

export function GroupingPage({ org }: { org: string }) {
  const base = `/orgs/${encodeURIComponent(org)}/grouping`;
  const { data, error, reload } = useApi<any>(base);
  const [edits, setEdits] = useState<Map<string, Edit>>(new Map());
  const [filter, setFilter] = useState<{ tier?: string; domain?: string; guessed?: boolean; text?: string }>({});
  const [renaming, setRenaming] = useState<string | null>(null);
  const [review, setReview] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  // Opening depth is a map setting, not a staged grouping edit: it saves at once.
  const setDepth = async (domain: string, depth: number) => {
    const r = await api<any>(`${base}/domain`, { method: 'PUT', body: JSON.stringify({ domain, depth }) });
    setMsg(r.error ?? (depth === 0 ? `${domain}: depth handed back to the agent` : depth > 1 ? `${domain} opens on the map at depth ${depth}` : `${domain} opens at the normal level`));
    reload();
  };

  const rows: Row[] = useMemo(() => {
    if (!data) return [];
    const c = data.services_columns as string[];
    const i = (k: string) => c.indexOf(k);
    return data.services.map((r: any[]) => ({
      name: r[i('name')], repo: r[i('repo')], framework: r[i('framework')], tier: r[i('tier')], domain: r[i('domain')], src: r[i('src')],
      paths: r[i('path_prefixes')], calls: r[i('calls')], calledBy: r[i('called_by')], stores: r[i('stores')], consumer: r[i('async_consumer')], rationale: r[i('rationale')],
    }));
  }, [data]);

  // Effective values after staged edits.
  const eff = (r: Row) => {
    const e = edits.get(r.name);
    return { tier: e?.tier ?? r.tier, domain: e?.domain ?? r.domain, e };
  };
  const tiers: string[] = useMemo(() => {
    const known = (data?.tiers ?? []).map((t: any) => t[0]);
    return [...new Set([...known, ...rows.map((r) => eff(r).tier)])];
  }, [data, rows, edits]);
  const domains = useMemo(() => {
    const m = new Map<string, { n: number; tiers: Set<string> }>();
    for (const r of rows) {
      const v = eff(r);
      const x = m.get(v.domain) ?? { n: 0, tiers: new Set() };
      x.n++;
      x.tiers.add(v.tier);
      m.set(v.domain, x);
    }
    return [...m].sort((a, b) => b[1].n - a[1].n || a[0].localeCompare(b[0]));
  }, [rows, edits]);

  const stage = (name: string, patch: Edit) =>
    setEdits((old) => {
      const m = new Map(old);
      const r = rows.find((x) => x.name === name)!;
      const next: Edit = { ...m.get(name), ...patch };
      if (!patch.clear) delete next.clear;
      if (next.tier === r.tier) delete next.tier;
      if (next.domain === r.domain) delete next.domain;
      if (next.tier || next.domain || next.clear) m.set(name, next);
      else m.delete(name);
      return m;
    });
  const renameDomain = (from: string, to: string) => {
    to = to.trim();
    if (!to || to === from) return setRenaming(null);
    for (const r of rows) if (eff(r).domain === from) stage(r.name, { domain: to, why: `renamed ${from} to ${to}` });
    setRenaming(null);
    if (filter.domain === from) setFilter({ ...filter, domain: to });
  };

  const payload = () => ({
    assignments: [...edits].map(([service, e]) =>
      e.clear ? { service, clear: true } : { service, tier: e.tier, domain: e.domain, rationale: e.why ?? null }),
  });
  const doReview = async () => {
    setBusy(true);
    try { setReview(await api(base, { method: 'PUT', body: JSON.stringify({ ...payload(), dry_run: true }) })); }
    catch (e: any) { setMsg(String(e.message ?? e)); }
    setBusy(false);
  };
  const save = async () => {
    setBusy(true);
    try {
      const r = await api<any>(base, { method: 'PUT', body: JSON.stringify(payload()) });
      setMsg(r.errors?.length ? `Not saved: ${r.errors.join('; ')}` : `Saved ${r.written} service${r.written === 1 ? '' : 's'}. The map uses the new grouping now.`);
      if (!r.errors?.length) { setEdits(new Map()); setReview(null); reload(); }
    } catch (e: any) { setMsg(String(e.message ?? e)); }
    setBusy(false);
  };

  if (!data) return <Loading error={error} />;
  const t = filter.text?.toLowerCase();
  const shown = rows.filter((r) => {
    const v = eff(r);
    return (!filter.tier || v.tier === filter.tier) && (!filter.domain || v.domain === filter.domain) && (!filter.guessed || r.src.includes('~')) && (!t || r.name.toLowerCase().includes(t));
  });
  const guessed = rows.filter((r) => r.src.includes('~')).length;
  const tierCount = (x: string) => rows.filter((r) => eff(r).tier === x).length;

  return (
    <div className="flex h-full flex-col">
      <div className="border-b border-zinc-200">
        <Header
          title="Grouping"
          sub={<>The tiers and domains the map groups services by. What you save here is marked <Src s="H" /> and agents never change it.{guessed > 0 && <> {guessed} service{guessed === 1 ? ' is' : 's are'} still a <Src s="~" />.</>}</>}
          right={<>
            <LinkBtn href={href(org, 'map')}>Open the map</LinkBtn>
            {edits.size > 0 && <Btn onClick={() => { setEdits(new Map()); setMsg(null); }}>Discard</Btn>}
            <Btn primary disabled={!edits.size || busy} onClick={doReview}>Review {edits.size || ''} change{edits.size === 1 ? '' : 's'}</Btn>
          </>}
        />
      </div>
      {msg && <div role="status" className="flex justify-between gap-4 border-b border-ray-200 bg-ray-50 px-5 py-2 text-ray-900 md:px-8">{msg}<button onClick={() => setMsg(null)} className="text-ray-700 hover:underline">Dismiss</button></div>}

      <div className="flex min-h-0 flex-1">
        {/* Left: tiers and domains */}
        <aside className="w-44 shrink-0 overflow-auto border-r border-zinc-200 bg-paper p-3 text-[13px] lg:w-60">
          <button onClick={() => setFilter({ text: filter.text })} className={cx('mb-1 w-full rounded-lg px-2.5 py-1.5 text-left', !filter.tier && !filter.domain && !filter.guessed ? 'bg-ray-100/70 font-medium text-ray-800' : 'hover:bg-zinc-100')}>
            All services <span className="float-right opacity-60">{rows.length}</span>
          </button>
          {guessed > 0 && (
            <button onClick={() => setFilter({ guessed: !filter.guessed })} className={cx('mb-3 w-full rounded-lg px-2.5 py-1.5 text-left', filter.guessed ? 'bg-amber-100 font-medium text-amber-900' : 'hover:bg-zinc-100')}>
              Still guessed <span className="float-right opacity-60">{guessed}</span>
            </button>
          )}
          <div className="px-2.5 pb-1 pt-2 text-[12px] text-zinc-500">Tiers</div>
          {tiers.map((x) => (
            <button key={x} onClick={() => setFilter({ tier: filter.tier === x ? undefined : x })} className={cx('w-full rounded-lg px-2.5 py-1.5 text-left', filter.tier === x ? 'bg-ray-100/70 font-medium text-ray-800' : 'hover:bg-zinc-100')}>
              {x} <span className="float-right text-zinc-400">{tierCount(x)}</span>
            </button>
          ))}
          <div className="mt-3 px-2.5 pb-1 text-[12px] text-zinc-500">Domains ({domains.length})</div>
          {domains.map(([d, x]) =>
            renaming === d ? (
              <form key={d} onSubmit={(e) => { e.preventDefault(); renameDomain(d, (e.currentTarget.elements.namedItem('n') as HTMLInputElement).value); }} className="px-1 py-0.5">
                <input name="n" autoFocus defaultValue={d} list="sv-domains" onBlur={(e) => renameDomain(d, e.target.value)} onKeyDown={(e) => e.key === 'Escape' && setRenaming(null)} className="w-full rounded-lg border !border-ray-400 px-2 py-1" />
                <div className="px-0.5 pt-0.5 text-[11px] text-zinc-500">Type an existing name to merge. Enter to apply.</div>
              </form>
            ) : (
              <div key={d} className={cx('group flex items-center rounded-lg', filter.domain === d ? 'bg-ray-100/70 font-medium text-ray-800' : 'hover:bg-zinc-100')}>
                <button onClick={() => setFilter({ domain: filter.domain === d ? undefined : d })} className="min-w-0 flex-1 truncate px-2.5 py-1.5 text-left">
                  {d} {x.tiers.size > 1 && <span title={`Spans tiers: ${[...x.tiers].join(', ')}`} className="text-[10px] text-zinc-400">· {x.tiers.size} tiers</span>}
                </button>
                <select
                  value={data?.domain_depth?.[d] ?? 1}
                  onChange={(e) => setDepth(d, Number(e.target.value))}
                  title="Opening depth on the map: how far you zoom in before this group shows its services (1 = normal)"
                  className={cx('mr-1 rounded border-0 bg-transparent py-0 text-[11px] text-zinc-500', !(data?.domain_depth?.[d] > 1) && 'hidden focus:inline-block group-hover:inline-block')}
                >
                  {[1, 2, 3, 4].map((n) => <option key={n} value={n}>depth {n}</option>)}
                  <option value={0}>let agent decide</option>
                </select>
                <button onClick={() => setRenaming(d)} title="Rename or merge this domain" className="hidden px-1 text-[12px] font-normal text-zinc-500 hover:text-zinc-900 group-hover:inline group-focus-within:inline">Rename</button>
                <span className="w-7 pr-2 text-right text-zinc-400">{x.n}</span>
              </div>
            ),
          )}
        </aside>

        {/* Right: services */}
        <section className="min-w-0 flex-1 overflow-auto">
          <div className="sticky top-0 z-10 flex items-center gap-3 border-b border-zinc-100 bg-surface px-5 py-3">
            <Search value={filter.text ?? ''} onChange={(e) => setFilter({ ...filter, text: e.target.value })} placeholder="Search services" />
            <span className="text-[13px] tabular-nums text-zinc-500">{shown.length} of {rows.length}</span>
          </div>
          <datalist id="sv-domains">{domains.map(([d]) => <option key={d} value={d} />)}</datalist>
          <div>
            {shown.map((r) => {
              const v = eff(r);
              const e = v.e;
              return (
                <div key={r.name} className={cx('border-b border-zinc-100 px-5 py-3.5 text-[12.5px] text-zinc-600', e && (e.clear ? 'bg-zinc-100' : 'bg-amber-50'))}>
                  <div className="flex flex-wrap items-start gap-x-4 gap-y-1.5">
                    <div className="min-w-[13rem] flex-1">
                      <a href={href(org, 'service', { name: r.name })} className="text-[14px] font-medium text-zinc-950 hover:underline">{r.name}</a>
                      <div className="text-[12.5px] text-zinc-500">{[r.framework, r.repo].filter(Boolean).join(' · ')}</div>
                    </div>
                    <label className="flex flex-col">
                      <span className="flex items-center gap-1.5 pb-1 text-[12px] text-zinc-500">Tier {!e?.tier && <Src s={r.src[1]} />}</span>
                      <select value={v.tier} onChange={(x) => stage(r.name, { tier: x.target.value })} className={cx('h-8 w-36 rounded-lg border px-2 text-[13px] text-zinc-900', e?.tier ? '!border-amber-400' : '!border-zinc-200')}>
                        {tiers.map((x) => <option key={x}>{x}</option>)}
                      </select>
                      {e?.tier && <span className="pt-0.5 text-[11px] text-zinc-400 line-through">{r.tier}</span>}
                    </label>
                    <label className="flex flex-col">
                      <span className="flex items-center gap-1.5 pb-1 text-[12px] text-zinc-500">Domain {!e?.domain && <Src s={r.src[0]} />}</span>
                      <input
                        key={v.domain}
                        defaultValue={v.domain}
                        list="sv-domains"
                        onBlur={(x) => x.target.value.trim() && stage(r.name, { domain: x.target.value.trim() })}
                        onKeyDown={(x) => x.key === 'Enter' && (x.target as HTMLInputElement).blur()}
                        className={cx('h-8 w-40 rounded-lg border px-2 text-[13px] text-zinc-900', e?.domain ? '!border-amber-400' : '!border-zinc-200')}
                      />
                      {e?.domain && <span className="pt-0.5 text-[11px] text-zinc-400 line-through">{r.domain}</span>}
                    </label>
                    <div className="ml-auto w-24 self-center text-right">
                      {e ? (
                        <button onClick={() => setEdits((o) => { const m = new Map(o); m.delete(r.name); return m; })} className="text-zinc-500 hover:text-zinc-900">Undo</button>
                      ) : r.src.includes('H') ? (
                        <button onClick={() => stage(r.name, { clear: true })} title="Remove your choice; the agent's grouping, repo value or guess applies again" className="text-zinc-500 hover:text-zinc-900">Hand back</button>
                      ) : null}
                      {e?.clear && <div className="text-[11px] text-zinc-500">will be handed back</div>}
                    </div>
                  </div>
                  <div className="mt-1.5 space-y-0.5">
                    {r.rationale && <div className="truncate text-zinc-800" title={r.rationale}>“{r.rationale}”</div>}
                    {r.paths.length > 0 && <div className="truncate" title={r.paths.join(' ')}><span className="text-zinc-500">Paths </span><code>{r.paths.join(' ')}</code></div>}
                    {r.calls.length > 0 && <div className="truncate" title={r.calls.join(', ')}><span className="text-zinc-500">Calls </span>{r.calls.join(', ')}</div>}
                    {r.calledBy.length > 0 && <div className="truncate" title={r.calledBy.join(', ')}><span className="text-zinc-500">Called by </span>{r.calledBy.join(', ')}</div>}
                    {(r.stores.length > 0 || r.consumer) && <div className="truncate"><span className="text-zinc-500">{r.stores.length ? 'Stores ' : ''}</span>{r.stores.join(', ')}{r.consumer && <span className="ml-1 rounded bg-zinc-100 px-1">queue consumer</span>}</div>}
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      </div>

      {review && (
        <div className="sv-fade fixed inset-0 z-50 flex items-center justify-center bg-zinc-950/20 p-4" onClick={() => setReview(null)}>
          <div role="dialog" aria-label="Review changes" className="sv-rise max-h-[80vh] w-[40rem] max-w-full overflow-auto rounded-2xl bg-surface p-6 shadow-[0_24px_60px_-12px_oklch(0.2_0.02_260/0.3)] ring-1 ring-zinc-950/10" onClick={(e) => e.stopPropagation()}>
            <h2 className="text-[17px] font-semibold text-zinc-950">Review changes</h2>
            {review.errors?.length > 0 && <ul className="mt-3 list-disc rounded bg-red-50 py-2 pl-6 pr-3 text-red-800">{review.errors.map((x: string) => <li key={x}>{x}</li>)}</ul>}
            {review.warnings?.length > 0 && <ul className="mt-3 list-disc rounded bg-amber-50 py-2 pl-6 pr-3 text-amber-900">{review.warnings.map((x: string) => <li key={x}>{x}</li>)}</ul>}
            <table className="mt-3 w-full text-[13px]">
              <tbody>
                {review.changes.map(([s, f, a, b]: string[]) => (
                  <tr key={s + f} className="border-b border-zinc-100">
                    <td className="py-1 pr-3 font-medium">{s}</td>
                    <td className="py-1 pr-3 text-zinc-400">{f}</td>
                    <td className="py-1 pr-2 text-zinc-500 line-through">{a}</td>
                    <td className="py-1">{b}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!review.changes.length && <div className="mt-3 text-zinc-500">Nothing would change on the map, but your choices will be locked against agent changes.</div>}
            <div className="mt-3 text-zinc-500">
              After saving: {Object.entries(review.result.tiers).map(([k, n]) => `${k} ${n}`).join(' · ')} · {review.result.domains.length} domains
            </div>
            <div className="mt-4 flex justify-end gap-2">
              <Btn onClick={() => setReview(null)}>Keep editing</Btn>
              <Btn primary disabled={busy || review.errors?.length > 0} onClick={save}>Save</Btn>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
