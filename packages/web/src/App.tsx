import { useEffect, useState } from 'react';
import { Command } from 'cmdk';
import { api, go, href, useApi, useRoute } from './api.ts';
import { Icon, Logo, cx, human } from './ui.tsx';
import { Findings, FindingPage } from './findings.tsx';
import { Overview, Services, ServicePage, Endpoints, EndpointPage, DatastorePage, Coverage, Settings } from './pages.tsx';
import { FlowPage } from './flow.tsx';
import { MapPage } from './map.tsx';
import { ThreatsPage } from './threats.tsx';
import { GroupingPage } from './grouping.tsx';
import { CryptoPage, CryptoAssetPage } from './crypto.tsx';
import { MembersPage, SignIn, TokensPage, isAdmin, signOut, type Me } from './auth.tsx';

/** Grouped by the question each page answers: what is at risk, what is built, how good the model is. */
const NAV: { title?: string; items: [page: string, label: string][] }[] = [
  { items: [['overview', 'Overview']] },
  { title: 'Risk', items: [['findings', 'Findings'], ['threats', 'Threat model'], ['crypto', 'Cryptography']] },
  { title: 'Architecture', items: [['map', 'Map'], ['services', 'Services'], ['endpoints', 'Endpoints']] },
  { title: 'Model', items: [['coverage', 'Coverage'], ['grouping', 'Grouping']] },
  { title: 'Admin', items: [['settings', 'Settings'], ['tokens', 'Tokens'], ['members', 'Members']] },
];

/** Signed in? Then the app; otherwise sign-in (or first-run setup). */
export function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  useEffect(() => {
    const load = () => api<Me>('/me').then(setMe).catch(() => setMe(null));
    load();
    const out = () => setMe(null);
    addEventListener('sv:signed-out', out);
    return () => removeEventListener('sv:signed-out', out);
  }, []);
  if (me === undefined) return null;
  if (me === null) return <SignIn />;
  return <Shell me={me} />;
}

function Shell({ me }: { me: Me }) {
  const r = useRoute();
  const orgs = useApi<{ id: string; name: string; role: string }[]>('/orgs');
  const [palette, setPalette] = useState(false);

  useEffect(() => {
    if (!r.org && orgs.data?.length) location.hash = href(orgs.data[0].id, ['tokens', 'members'].includes(r.page) ? r.page : 'overview');
  }, [r.org, orgs.data]);
  useEffect(() => {
    const f = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPalette((p) => !p);
      }
    };
    addEventListener('keydown', f);
    return () => removeEventListener('keydown', f);
  }, []);

  const org = r.org;
  const section = ['service'].includes(r.page) ? 'services' : ['endpoint', 'flow'].includes(r.page) ? 'endpoints' : r.page === 'datastore' ? 'services' : r.page === 'finding' ? 'findings' : r.page === 'crypto-asset' ? 'crypto' : r.page;
  return (
    <div className="flex h-full">
      <aside className="flex w-14 shrink-0 flex-col border-r border-zinc-200 bg-paper lg:w-56">
        <div className="flex items-center gap-2.5 px-4 pb-4 pt-5 max-lg:justify-center max-lg:px-0">
          <Logo />
          <span className="text-[15.5px] font-semibold tracking-[-0.015em] text-zinc-950 max-lg:hidden">Strata<span className="font-normal text-zinc-500">View</span></span>
        </div>
        <div className="px-3 pb-2 max-lg:hidden">
          <select aria-label="Organization" className="h-8 w-full rounded-lg border !border-zinc-200 px-2 text-[13px] font-medium text-zinc-900" value={org} onChange={(e) => go(e.target.value, r.page === 'overview' ? 'overview' : section)}>
            {!org && <option value="">Select org…</option>}
            {orgs.data?.map((o) => <option key={o.id} value={o.id}>{o.name || o.id}</option>)}
          </select>
        </div>
        <button onClick={() => setPalette(true)} aria-label="Search" className="mx-3 mb-2 flex h-8 items-center gap-2 rounded-lg border border-zinc-200 bg-surface px-2 text-[13px] text-zinc-500 hover:border-zinc-300 hover:text-zinc-800 max-lg:justify-center">
          <Icon n="search" size={14} />
          <span className="max-lg:hidden">Search</span>
          <kbd className="ml-auto text-[11px] text-zinc-400 max-lg:hidden">Ctrl K</kbd>
        </button>
        <nav className="min-h-0 flex-1 overflow-y-auto px-2 pb-3" aria-label="Sections">
          {NAV.map((g, i) => (
            <div key={i} className="mt-3 first:mt-1">
              {g.title && <div className="px-2.5 pb-1 text-[12px] text-zinc-500 max-lg:hidden">{g.title}</div>}
              {g.items.filter(([p]) => p !== 'members' || isAdmin(me)).map(([p, label]) => (
                <a key={p} href={href(org, p)} title={label} aria-current={section === p ? 'page' : undefined}
                  className={cx('flex h-8 items-center gap-2.5 rounded-lg px-2.5 text-[13.5px] max-lg:justify-center max-lg:px-0',
                    section === p ? 'bg-ray-100/70 font-medium text-ray-800' : 'text-zinc-700 hover:bg-zinc-100 hover:text-zinc-950')}>
                  <Icon n={p} className={section === p ? 'text-ray-600' : 'text-zinc-500'} />
                  <span className="max-lg:sr-only">{label}</span>
                </a>
              ))}
            </div>
          ))}
        </nav>
        <div className="border-t border-zinc-200 px-4 py-3 text-[12.5px] max-lg:hidden">
          <div className="truncate font-medium text-zinc-900" title={me.email}>{me.name}</div>
          <div className="flex items-center justify-between text-zinc-500">
            <span>{human(orgs.data?.find((o) => o.id === org)?.role ?? '')}</span>
            {me.via === 'session' && <button onClick={signOut} className="hover:text-zinc-900 hover:underline">Sign out</button>}
            {me.off && <span title="STRATAVIEW_AUTH=off">auth off</span>}
          </div>
          <div className="mt-1 text-[11.5px] text-zinc-500">v0.4.2, self-hosted</div>
        </div>
      </aside>
      <main className="min-w-0 flex-1 overflow-auto">
        {r.page === 'tokens' ? (
          <TokensPage org={org || 'default'} me={me} />
        ) : r.page === 'members' ? (
          <MembersPage me={me} />
        ) : !org ? (
          <div className="p-8 text-zinc-500">
            {orgs.data && !orgs.data.length
              ? isAdmin(me)
                ? 'No data yet. Connect an agent over MCP (see Tokens), or run `npm run scan -- <repoDir>` then `npm run push -- <file> --org <org>`.'
                : 'You have no orgs yet. Ask a StrataView admin to add you to one.'
              : 'Loading…'}
          </div>
        ) : (
          <Page key={`${org}/${r.page}`} org={org} page={r.page} params={r.params} n={r.n} editable={orgs.data?.find((o) => o.id === org)?.role !== 'viewer'} />
        )}
      </main>
      {palette && org && <Palette org={org} onClose={() => setPalette(false)} />}
    </div>
  );
}

function Page({ org, page, params, n, editable }: { org: string; page: string; params: URLSearchParams; n: number; editable: boolean }) {
  // Pages that keep view state are keyed by navigation or by what they show, so state never leaks from one to the next.
  const key = params.get('key') ?? '';
  const name = params.get('name') ?? '';
  switch (page) {
    case 'overview': return <Overview org={org} />;
    case 'findings': return <Findings key={n} org={org} params={params} editable={editable} />;
    case 'finding': return <FindingPage key={params.get('ref')} org={org} refId={params.get('ref')!} editable={editable} />;
    case 'services': return <Services org={org} />;
    case 'service': return <ServicePage key={name} org={org} name={name} />;
    case 'endpoints': return <Endpoints key={n} org={org} params={params} />;
    case 'endpoint': return <EndpointPage key={key} org={org} k={key} editable={editable} />;
    case 'datastore': return <DatastorePage key={key} org={org} k={key} />;
    case 'crypto': return <CryptoPage key={n} org={org} params={params} />;
    case 'crypto-asset': return <CryptoAssetPage org={org} k={params.get('key')!} />;
    case 'flow': return <FlowPage org={org} k={params.get('key')!} />;
    case 'threats': {
      const scope = params.get('scope');
      return <ThreatsPage key={n} org={org} scope={scope === 'flow' || scope === 'service' ? scope : 'estate'} k={params.get('key') ?? ''} editable={editable} />;
    }
    case 'map': return <MapPage org={org} focus={params.get('focus')} />;
    case 'grouping': return <GroupingPage org={org} />;
    case 'coverage': return <Coverage key={n} org={org} editable={editable} />;
    case 'settings': return <Settings org={org} />;
    default: return <div className="p-6">Unknown page</div>;
  }
}

function Palette({ org, onClose }: { org: string; onClose: () => void }) {
  const [text, setText] = useState('');
  const [hits, setHits] = useState<any[]>([]);
  useEffect(() => {
    const t = setTimeout(() => {
      if (!text.trim()) return setHits([]);
      api<any[]>(`/orgs/${encodeURIComponent(org)}/search?q=${encodeURIComponent(text)}`).then(setHits).catch(() => setHits([]));
    }, 120);
    return () => clearTimeout(t);
  }, [text, org]);
  const open = (h: any) => {
    onClose();
    if (h.type === 'service') go(org, 'service', { name: h.key });
    else if (h.type === 'container' || h.type === 'column' || h.type === 'datastore') go(org, 'datastore', { key: h.key });
    else go(org, 'endpoint', { key: h.key });
  };
  return (
    <div className="sv-fade fixed inset-0 z-50 flex items-start justify-center bg-zinc-950/20 px-4 pt-[14vh]" onClick={onClose}>
      <Command shouldFilter={false} className="sv-rise w-[640px] max-w-full overflow-hidden rounded-2xl bg-surface shadow-[0_24px_60px_-12px_oklch(0.2_0.02_260/0.3)] ring-1 ring-zinc-950/10" onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.key === 'Escape' && onClose()}>
        <Command.Input autoFocus value={text} onValueChange={setText} placeholder="Search services, endpoints, fields, tables…" className="w-full !rounded-none !border-x-0 !border-t-0 border-b !border-zinc-200 bg-transparent px-4 py-3.5 text-[14px] outline-none" />
        <Command.List className="max-h-[50vh] overflow-auto p-1">
          {text && !hits.length && <Command.Empty className="p-4 text-zinc-500">No matches</Command.Empty>}
          {hits.map((h, i) => (
            <Command.Item key={i} value={`${i}`} onSelect={() => open(h)} className="flex cursor-pointer items-center gap-3 rounded-md px-3 py-2">
              <span className="w-20 shrink-0 text-[12px] text-zinc-500">{human(h.type)}</span>
              <span className="mono truncate text-[13px]">{h.label}</span>
              <span className="ml-auto truncate text-[12px] text-zinc-500">{h.sub}</span>
            </Command.Item>
          ))}
        </Command.List>
      </Command>
    </div>
  );
}
