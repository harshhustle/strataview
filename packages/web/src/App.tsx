import { useEffect, useState } from 'react';
import { Command } from 'cmdk';
import { api, go, href, useApi, useRoute } from './api.ts';
import { Logo, cx } from './ui.tsx';
import { Findings, FindingPage } from './findings.tsx';
import { Overview, Services, ServicePage, Endpoints, EndpointPage, DatastorePage, Coverage, Settings } from './pages.tsx';
import { FlowPage } from './flow.tsx';
import { MapPage } from './map.tsx';
import { ThreatsPage } from './threats.tsx';
import { GroupingPage } from './grouping.tsx';
import { CryptoPage, CryptoAssetPage } from './crypto.tsx';
import { MembersPage, SignIn, TokensPage, isAdmin, signOut, type Me } from './auth.tsx';

const NAV = [
  ['overview', 'Overview'],
  ['findings', 'Findings'],
  ['services', 'Services'],
  ['endpoints', 'Endpoints'],
  ['crypto', 'Cryptography'],
  ['threats', 'Threat model'],
  ['map', 'Map'],
  ['grouping', 'Grouping'],
  ['coverage', 'Coverage'],
  ['settings', 'Settings'],
  ['tokens', 'Tokens'],
  ['members', 'Members'],
] as const;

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
      <aside className="flex w-56 shrink-0 flex-col bg-bedrock text-zinc-300">
        <div className="flex items-center gap-2.5 px-4 pb-4 pt-4">
          <Logo onDark />
          <span className="text-[15px] font-semibold tracking-[-0.01em] text-white">Strata<span className="font-normal text-zinc-400">View</span></span>
        </div>
        <div className="px-3 pb-2">
          <select className="w-full !rounded-md !border-bedrock-3 !bg-bedrock-2 px-2 py-1.5 text-zinc-100 hover:!border-zinc-600" value={org} onChange={(e) => go(e.target.value, r.page === 'overview' ? 'overview' : section)}>
            {!org && <option value="">Select org…</option>}
            {orgs.data?.map((o) => <option key={o.id} value={o.id}>{o.name || o.id}</option>)}
          </select>
        </div>
        <button onClick={() => setPalette(true)} className="mx-3 mb-3 flex items-center gap-2 rounded-md border border-bedrock-3 px-2 py-1.5 text-zinc-400 hover:border-zinc-600 hover:text-zinc-200">
          <svg width="13" height="13" viewBox="0 0 16 16" aria-hidden fill="none" stroke="currentColor" strokeWidth="1.6"><circle cx="7" cy="7" r="4.5" /><path d="m10.5 10.5 3.5 3.5" strokeLinecap="round" /></svg>
          <span>Search</span>
          <kbd className="mono ml-auto rounded border border-bedrock-3 px-1 text-[10px] text-zinc-500">Ctrl K</kbd>
        </button>
        <nav className="flex flex-col gap-px px-2" aria-label="Sections">
          {NAV.filter(([p]) => p !== 'members' || isAdmin(me)).map(([p, label]) => (
            <a key={p} href={href(org, p)} aria-current={section === p ? 'page' : undefined}
              className={cx('group flex items-center gap-2.5 rounded-md px-2.5 py-[7px]', (p === 'grouping' || p === 'settings') && 'mt-3',
                section === p ? 'bg-bedrock-3 font-medium text-white' : 'text-zinc-400 hover:bg-bedrock-2 hover:text-zinc-100')}>
              <span aria-hidden className={cx('h-3 w-[3px] rounded-full', section === p ? 'bg-ray-400' : 'bg-transparent group-hover:bg-zinc-600')} />
              {label}
            </a>
          ))}
        </nav>
        <div className="mt-auto border-t border-bedrock-3 px-4 py-3 text-[12px]">
          <div className="truncate font-medium text-zinc-100" title={me.email}>{me.name}</div>
          <div className="flex items-center justify-between text-zinc-500">
            <span>{orgs.data?.find((o) => o.id === org)?.role ?? ''}</span>
            {me.via === 'session' && <button onClick={signOut} className="hover:text-zinc-200">Sign out</button>}
            {me.off && <span title="STRATAVIEW_AUTH=off">auth off</span>}
          </div>
          <div className="mono mt-1.5 text-[10.5px] text-zinc-600">v0.4.0 · self-hosted</div>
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
          <Page key={`${org}/${r.page}`} org={org} page={r.page} params={r.params} editable={orgs.data?.find((o) => o.id === org)?.role !== 'viewer'} />
        )}
      </main>
      {palette && org && <Palette org={org} onClose={() => setPalette(false)} />}
    </div>
  );
}

function Page({ org, page, params, editable }: { org: string; page: string; params: URLSearchParams; editable: boolean }) {
  switch (page) {
    case 'overview': return <Overview org={org} />;
    case 'findings': return <Findings key={params.toString()} org={org} params={params} />;
    case 'finding': return <FindingPage org={org} refId={params.get('ref')!} />;
    case 'services': return <Services org={org} />;
    case 'service': return <ServicePage org={org} name={params.get('name')!} />;
    case 'endpoints': return <Endpoints org={org} params={params} />;
    case 'endpoint': return <EndpointPage org={org} k={params.get('key')!} />;
    case 'datastore': return <DatastorePage org={org} k={params.get('key')!} />;
    case 'crypto': return <CryptoPage key={params.toString()} org={org} params={params} />;
    case 'crypto-asset': return <CryptoAssetPage org={org} k={params.get('key')!} />;
    case 'flow': return <FlowPage org={org} k={params.get('key')!} />;
    case 'threats': {
      const scope = params.get('scope');
      return <ThreatsPage key={params.toString()} org={org} scope={scope === 'flow' || scope === 'service' ? scope : 'estate'} k={params.get('key') ?? ''} editable={editable} />;
    }
    case 'map': return <MapPage org={org} focus={params.get('focus')} />;
    case 'grouping': return <GroupingPage org={org} />;
    case 'coverage': return <Coverage org={org} />;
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
    <div className="sv-fade fixed inset-0 z-50 flex items-start justify-center bg-zinc-950/30 pt-[15vh]" onClick={onClose}>
      <Command shouldFilter={false} className="sv-rise w-[640px] overflow-hidden rounded-xl border border-zinc-300 bg-surface shadow-[0_24px_48px_-12px_oklch(0.2_0.02_260/0.35)]" onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.key === 'Escape' && onClose()}>
        <Command.Input autoFocus value={text} onValueChange={setText} placeholder="Search services, endpoints, fields, tables…" className="w-full !rounded-none !border-x-0 !border-t-0 border-b !border-zinc-200 bg-transparent px-4 py-3.5 text-[14px] outline-none" />
        <Command.List className="max-h-[50vh] overflow-auto p-1">
          {text && !hits.length && <Command.Empty className="p-4 text-zinc-400">No matches</Command.Empty>}
          {hits.map((h, i) => (
            <Command.Item key={i} value={`${i}`} onSelect={() => open(h)} className="flex cursor-pointer items-center gap-3 rounded-md px-3 py-2">
              <span className="mono w-20 shrink-0 text-[10.5px] text-zinc-400">{h.type}</span>
              <span className="mono truncate">{h.label}</span>
              <span className="ml-auto truncate text-[11px] text-zinc-500">{h.sub}</span>
            </Command.Item>
          ))}
        </Command.List>
      </Command>
    </div>
  );
}
