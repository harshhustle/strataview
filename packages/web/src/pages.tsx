import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { api, go, href, keepParams, useApi, useTab } from './api.ts';
import {
  Body, Btn, Chip, Cite, Code, Ctl, Empty, Facts, Fields, Fold, Header, LinkBtn, Loading, Method, Panel, Pick, Question, RoutePath, Search, Section, Segmented, SensTag, Sev, SevBar, SevFilter,
  SidePanel, Source, Split, Stat, Stats, Table, Tabs, Tag, Toggle, countSensitive, countSev, cx, human, plural, sharedPrefix, tone, type Tone,
} from './ui.tsx';
import { FindingDetail, FindingList, groupFindings } from './findings.tsx';
import { ThreatLink } from './threats.tsx';
import { CryptoCard } from './crypto.tsx';

export { Header } from './ui.tsx';

const O = (org: string) => `/orgs/${encodeURIComponent(org)}`;

/** Where a finding should take you. */
export function findingHref(org: string, f: any) {
  if (f.target_type === 'endpoint') return href(org, 'endpoint', { key: f.target_key });
  if (f.target_type === 'edge') {
    const ep = /@(.+?)->/.exec(f.target_key)?.[1];
    if (ep) return href(org, 'endpoint', { key: ep });
  }
  if (f.target_type === 'crypto_asset') return href(org, 'crypto-asset', { key: f.target_key });
  if (f.target_type === 'datastore' || f.target_type === 'container') return href(org, 'datastore', { key: f.target_key.split('#')[0] });
  return href(org, 'service', { name: f.service });
}
const epLabel = (key: string | null | undefined) => (key ?? '').split('|').slice(1).join(' ');

// ---------------------------------------------------------------- Overview

/** A ranked row: what, how many, how bad. */
function RankRow({ to, label, sub, items, mono }: { to: string; label: string; sub: string; items: any[]; mono?: boolean }) {
  return (
    <a href={to} className="flex items-center gap-3 border-b border-zinc-100 px-4 py-3 last:border-0 hover:bg-zinc-50">
      <Sev s={items[0].severity} icon />
      <span className="min-w-0 flex-1">
        <span className={cx('block truncate font-medium text-zinc-950', mono && 'mono text-[13px]')}>{label}</span>
        <span className="block truncate text-[13px] text-zinc-500">{sub}</span>
      </span>
      <SevBar counts={countSev(items)} className="h-1.5 w-20 max-sm:hidden" />
      <b className="w-9 text-right font-semibold tabular-nums text-zinc-900">{items.length}</b>
    </a>
  );
}

export function Overview({ org }: { org: string }) {
  const o = useApi(`${O(org)}/overview`);
  const f = useApi<any[]>(`${O(org)}/findings?status=Open`);
  const buckets = useApi<any[]>('/buckets');
  const open = f.data ?? [];
  const problems = useMemo(() => groupFindings([...open], 'problem'), [f.data]);
  const services = useMemo(() => groupFindings([...open], 'service'), [f.data]);
  if (!o.data) return <Loading error={o.error} />;
  const d = o.data;
  const total = Object.values(d.findings_by_severity as Record<string, number>).reduce((a, b) => a + b, 0);
  const loose = (d.edges_by_status.unresolved ?? 0) + (d.edges_by_status.unmapped ?? 0);
  const cats = (buckets.data ?? []).filter((b) => b.key !== 'coverage' && d.findings_by_bucket?.[b.key]).sort((a, b) => d.findings_by_bucket[b.key] - d.findings_by_bucket[a.key]);
  const most = Math.max(1, ...cats.map((b) => d.findings_by_bucket[b.key]));
  return (
    <div>
      <Header title="Security posture" sub={`${org}, as of the model built ${new Date(d.built_at).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })}`} right={<LinkBtn href={href(org, 'map')}>Open the map</LinkBtn>} />
      <Body className="space-y-9 !pt-1">
        <div className="grid items-stretch gap-5 xl:grid-cols-[minmax(0,5fr)_minmax(0,6fr)]">
          <Panel className="px-6 py-5">
            <div className="flex items-baseline gap-3">
              <span className="text-[40px] font-semibold leading-none tracking-[-0.03em] tabular-nums text-zinc-950">{total.toLocaleString()}</span>
              <span className="text-[15px] text-zinc-600">open findings</span>
              <a href={href(org, 'findings')} className="ml-auto text-[13px] text-ray-700 hover:underline">See all</a>
            </div>
            <p className="mb-4 mt-1.5 text-zinc-500">{total ? <>{plural(problems.length, 'kind')} of problem across {plural(services.length, 'service')}. Fixing one kind usually clears many findings.</> : 'Nothing open right now.'}</p>
            {total > 0 && <SevFilter counts={d.findings_by_severity} onPick={(s) => go(org, 'findings', { severity: s })} />}
          </Panel>
          <Stats cols={3}>
            <a href={href(org, 'services')} className="hover:!bg-zinc-50"><Stat label="Services" value={d.services} /></a>
            <a href={href(org, 'endpoints')} className="hover:!bg-zinc-50"><Stat label="Endpoints" value={d.endpoints} sub={`${d.public_endpoints} reachable from the internet`} /></a>
            <a href={href(org, 'endpoints', { show: 'public~noauth' })} className="hover:!bg-zinc-50"><Stat label="Public, no sign-in" value={d.unauthenticated_public} t={d.unauthenticated_public ? 'bad' : undefined} sub="internet-facing and anonymous" /></a>
            <Stat label="Data stores" value={d.datastores} />
            <a href={href(org, 'coverage')} className="hover:!bg-zinc-50"><Stat label="Service calls" value={d.edges} sub={loose ? `${loose} could not be followed` : 'all followed'} /></a>
            <a href={href(org, 'coverage')} className="hover:!bg-zinc-50"><Stat label="Coverage gaps" value={d.coverage_gaps} sub="places no rule could look" /></a>
          </Stats>
        </div>
        {total > 0 && (
          <Split rail={
            <Section title="By category">
              <div className="space-y-1">
                {cats.map((b) => (
                  <a key={b.key} href={href(org, 'findings', { category: b.label })} title={b.description} className="-mx-2 block rounded-lg px-2 py-1.5 hover:bg-zinc-50">
                    <span className="flex justify-between gap-3 text-[13px]"><span className="truncate text-zinc-800">{b.label}</span><span className="tabular-nums text-zinc-500">{d.findings_by_bucket[b.key]}</span></span>
                    <span className="mt-1.5 block h-1 rounded-full bg-zinc-100"><span className="block h-full rounded-full bg-zinc-400" style={{ width: `${(d.findings_by_bucket[b.key] / most) * 100}%` }} /></span>
                  </a>
                ))}
              </div>
            </Section>
          }>
            <Section title="Biggest problems" sub="Each row is one kind of problem and every place it occurs." right={<a className="text-[13px] text-ray-700 hover:underline" href={href(org, 'findings')}>All problems</a>}>
              <Panel>{problems.slice(0, 6).map((g) => <RankRow key={g.key} to={href(org, 'findings', { title: g.key })} label={g.label} sub={`${plural(g.subs.length, 'service')} · ${g.fix ?? ''}`} items={g.items} />)}</Panel>
            </Section>
            <Section title="Most affected services" right={<a className="text-[13px] text-ray-700 hover:underline" href={href(org, 'findings', { view: 'service' })}>All services</a>}>
              <Panel>{services.slice(0, 6).map((g) => <RankRow key={g.key} mono to={href(org, 'findings', { service: g.key, view: 'service' })} label={g.label} sub={g.subs.map((s) => s.label).join(', ')} items={g.items} />)}</Panel>
            </Section>
          </Split>
        )}
      </Body>
    </div>
  );
}

// ---------------------------------------------------------------- Services

export function Services({ org }: { org: string }) {
  const s = useApi<any[]>(`${O(org)}/services`);
  const [text, setText] = useState('');
  const [domain, setDomain] = useState('');
  const [sort, setSort] = useState<'risk' | 'name'>('risk');
  const data = s.data ?? [];
  const rows = data
    .filter((x) => (!domain || x.domain_cluster === domain) && (!text || `${x.name} ${x.domain_cluster ?? ''}`.toLowerCase().includes(text.toLowerCase())))
    .sort((a, b) => (sort === 'name' ? 0 : b.findings.critical - a.findings.critical || b.findings.high - a.findings.high || b.findings.total - a.findings.total) || a.name.localeCompare(b.name));
  return (
    <div>
      <Header title="Services" sub={s.data ? `${plural(data.length, 'service')} in ${plural(new Set(data.map((x) => x.domain_cluster)).size, 'domain')}` : ' '} />
      <Body className="space-y-4 !pt-0">
        <div className="flex flex-wrap items-center gap-2">
          <Segmented label="Sort" value={sort} onChange={setSort} options={[['risk', 'Most at risk'], ['name', 'A to Z']]} />
          <Search value={text} onChange={(e) => setText(e.target.value)} placeholder="Search services" />
          <Pick label="Domain" options={[...new Set(data.map((x) => x.domain_cluster).filter(Boolean))].sort()} value={domain} onPick={setDomain} fmt={(v) => v} />
        </div>
        {!s.data ? <Loading error={s.error} /> : !rows.length ? <Panel><Empty>No services match.</Empty></Panel> : (
          <Panel>
            <Table head={['Service', 'Domain', 'Endpoints', 'Data stores', 'Calls', 'Open findings']}>
              {rows.map((x) => (
                <tr key={x.name} className="cursor-pointer" onClick={() => go(org, 'service', { name: x.name })}>
                  <td><a href={href(org, 'service', { name: x.name })} onClick={(e) => e.stopPropagation()} className="font-medium text-zinc-950 hover:underline">{x.name}</a><div className="text-[12.5px] text-zinc-500">{[x.language, x.framework].filter(Boolean).join(' · ')}</div></td>
                  <td>{x.domain_cluster}<div className="text-[12.5px] text-zinc-500">{human(x.trust_boundary)}</div></td>
                  <td><span className="tabular-nums">{x.endpoints}</span><div className="text-[12.5px] text-zinc-500">{!x.public_endpoints ? 'none public' : x.public_endpoints === x.endpoints ? 'all public' : `${x.public_endpoints} public`}</div></td>
                  <td className="text-zinc-600">{x.datastores.join(', ') || <span className="text-zinc-400">—</span>}</td>
                  <td className="whitespace-nowrap tabular-nums text-zinc-600">{x.inbound} in · {x.outbound} out</td>
                  <td>
                    {x.findings.total ? (
                      <span className="flex items-center gap-2.5"><Sev s={x.findings.critical ? 'Critical' : x.findings.high ? 'High' : 'Medium'} icon /><b className="font-semibold tabular-nums text-zinc-900">{x.findings.total}</b>
                        <span className="whitespace-nowrap text-[12.5px] text-zinc-500">{[x.findings.critical && `${x.findings.critical} critical`, x.findings.high && `${x.findings.high} high`].filter(Boolean).join(', ')}</span></span>
                    ) : <span className="text-zinc-400">None</span>}
                  </td>
                </tr>
              ))}
            </Table>
          </Panel>
        )}
      </Body>
    </div>
  );
}

export function ServicePage({ org, name }: { org: string; name: string }) {
  const s = useApi(`${O(org)}/service?name=${encodeURIComponent(name)}`);
  const [tab, setTab] = useTab(org, 'service', { name }, 'endpoints');
  if (!s.data) return <Loading error={s.error} />;
  const { summary: sm, data, endpoints, datastores, inbound, outbound, findings } = s.data;
  const open = findings.filter((f: any) => f.status === 'Open' && f.bucket !== 'coverage');
  const secrets: any[] = data.secret_management ?? [];
  return (
    <div>
      <Header
        crumbs={[['Services', href(org, 'services')], [sm.domain_cluster]]}
        title={name}
        sub={<>{[data.language, data.framework].filter(Boolean).join(' ')} service in the {human(sm.trust_boundary).toLowerCase()} zone{data.repo && <> · <span className="mono text-[12.5px]">{[data.repo, data.repo_path].filter(Boolean).join('/')}</span></>}</>}
        right={<><LinkBtn href={href(org, 'map', { focus: name })}>Show on map</LinkBtn><ThreatLink org={org} scope="service" k={name} /></>}
      />
      <div className="px-5 pb-6 md:px-8">
        <Stats cols={5}>
          <Stat label="Open findings" value={open.length} sub={open.length ? <SevBar counts={countSev(open)} className="mt-1 h-1.5 w-24" /> : 'nothing open'} />
          <Stat label="Endpoints" value={sm.endpoints} sub={`${sm.public_endpoints} reachable from the internet`} />
          <Stat label="Called by" value={sm.inbound} sub="calls from other services" />
          <Stat label="Calls out" value={sm.outbound} sub="calls to other services" />
          <Stat label="Coverage" value={sm.coverage?.status === 'unknown' ? 'Unknown' : sm.coverage ? `${sm.coverage.extracted_endpoints}/${sm.coverage.expected_endpoints}` : '—'} sub={sm.coverage?.status === 'unknown' ? `${sm.endpoints} described; ${sm.coverage.notes ?? 'part of the code could not be read'}` : sm.coverage ? (sm.coverage.estimated ? 'endpoints, estimated' : 'endpoints described') : 'not measured'} />
        </Stats>
      </div>
      <Tabs value={tab} onChange={setTab} tabs={[
        { k: 'endpoints', label: 'Endpoints', n: endpoints.length }, { k: 'findings', label: 'Findings', n: open.length, bad: true },
        { k: 'calls', label: 'Calls', n: inbound.length + outbound.length }, { k: 'data', label: 'Data and secrets', n: datastores.length + secrets.length },
      ]} />
      <Body className="space-y-8">
        {tab === 'endpoints' && (endpoints.length ? <Panel><EndpointTable org={org} rows={endpoints} /></Panel> : <Panel><Empty>No endpoints extracted for this service.</Empty></Panel>)}
        {tab === 'findings' && (
          <div className="max-w-[900px] space-y-3">
            <FindingList org={org} items={open} empty="No open findings in this service." />
            {open.length > 0 && <a className="inline-block text-[13px] text-ray-700 hover:underline" href={href(org, 'findings', { service: name, view: 'service' })}>Triage these in Findings</a>}
          </div>
        )}
        {tab === 'calls' && (
          <>
            <Section title={`Called by (${inbound.length})`}><EdgeList org={org} edges={inbound} dir="in" /></Section>
            <Section title={`Calls out (${outbound.length})`}><EdgeList org={org} edges={outbound} dir="out" /></Section>
          </>
        )}
        {tab === 'data' && (
          <div className="max-w-[900px] space-y-8">
            <Section title={`Data stores (${datastores.length})`}>
              {datastores.length ? (
                <Panel>
                  {datastores.map((d: any) => (
                    <a key={d.key} href={href(org, 'datastore', { key: d.key })} className="flex flex-wrap items-center gap-x-5 gap-y-1 border-b border-zinc-100 px-4 py-3 last:border-0 hover:bg-zinc-50">
                      <span className="min-w-40 flex-1 font-medium text-zinc-950">{d.engine} <span className="font-normal text-zinc-500">{d.instance_name ?? 'default'}</span></span>
                      <Chip t={d.connection?.tls === false ? 'bad' : d.connection?.tls ? 'good' : 'warn'}>{d.connection?.tls === false ? 'Not encrypted in transit' : d.connection?.tls ? 'TLS' : 'TLS not known'}</Chip>
                      {d.connection?.has_literal_default_password && <Chip t="bad">Password in config</Chip>}
                      <span className="text-[13px] text-zinc-500">{plural((d.containers ?? []).length, d.engine === 'MongoDB' ? 'collection' : 'table')}</span>
                    </a>
                  ))}
                </Panel>
              ) : <p className="text-zinc-500">This service has no data store of its own.</p>}
            </Section>
            <Section title={`Secrets (${secrets.length})`}>
              {secrets.length ? (
                <Panel>
                  {secrets.map((x: any, i: number) => (
                    <Question key={i} q={x.name} a={x.has_literal_default ? 'Written in the code or config' : human(x.provider)} t={x.has_literal_default ? 'bad' : 'good'} note={x.has_literal_default ? human(x.provider) : undefined}>
                      {x.citations?.[0] && <Cite c={x.citations[0]} />}
                    </Question>
                  ))}
                </Panel>
              ) : <p className="text-zinc-500">No secrets found in this service's configuration.</p>}
            </Section>
            {data.security_summary?.notes && <Section title="Security configuration"><p className="max-w-[80ch] text-zinc-700">{data.security_summary.notes}</p></Section>}
          </div>
        )}
      </Body>
    </div>
  );
}

function EdgeList({ org, edges, dir }: { org: string; edges: any[]; dir: 'in' | 'out' }) {
  if (!edges.length) return <p className="text-zinc-500">{dir === 'in' ? 'No other service in the map calls this one.' : 'This service calls no other service.'}</p>;
  return (
    <Panel>
      <Table head={[dir === 'in' ? 'From' : 'To', 'Call', 'Caller identity', '']} dense>
        {edges.map((e) => (
          <tr key={e.key}>
            <td className="whitespace-nowrap">
              {dir === 'in' ? <a className="hover:underline" href={href(org, 'endpoint', { key: e.from_endpoint ?? '' })}>{e.from_service}</a>
                : e.to_service ? <a className="hover:underline" href={e.to_endpoint ? href(org, 'endpoint', { key: e.to_endpoint }) : href(org, 'service', { name: e.to_service })}>{e.to_service}</a>
                : <span className="text-zinc-500">{e.target_host ?? e.external_name ?? 'Unknown target'}</span>}
            </td>
            <td className="max-w-[420px] truncate" title={e.path ?? e.topic}><Method m={e.method ?? e.protocol} /> <span className="mono text-[12.5px]">{e.path ?? e.topic}</span></td>
            <td><Ctl kind="identity" v={e.auth?.identity_propagation} /></td>
            <td className="text-right">{e.status !== 'linked' && <Chip t={e.status === 'external' ? 'na' : 'warn'}>{e.status === 'unmapped' ? 'Not in the map' : human(e.status)}</Chip>}</td>
          </tr>
        ))}
      </Table>
    </Panel>
  );
}

// ---------------------------------------------------------------- Endpoints

const SHOW: Record<string, { label: string; title: string; test: (x: any) => boolean }> = {
  public: { label: 'Internet-facing', title: 'Reachable from the internet', test: (x) => x.visibility === 'Public_Internet' },
  noauth: { label: 'No sign-in', title: 'Callers do not have to authenticate', test: (x) => x.authn === 'None' },
  findings: { label: 'With findings', title: 'Has at least one open finding', test: (x) => x.gaps > 0 },
  sensitive: { label: 'Sensitive data', title: 'Takes or returns PII, PCI or secrets', test: (x) => !!x.sensitivity },
};

export function Endpoints({ org, params }: { org: string; params: URLSearchParams }) {
  const e = useApi<any[]>(`${O(org)}/endpoints`);
  const [text, setText] = useState(params.get('q') ?? '');
  const [service, setService] = useState(params.get('service') ?? '');
  const [on, setOn] = useState<Set<string>>(() => new Set([...(params.get('show')?.split('~') ?? []), ...(params.get('visibility') === 'Public_Internet' ? ['public'] : [])].filter((k) => SHOW[k])));
  useEffect(() => { keepParams(org, 'endpoints', { q: text || undefined, service: service || undefined, show: [...on].join('~') || undefined }); }, [org, text, service, on]);
  const data = e.data ?? [];
  const base = data.filter((x) => (!service || x.service === service) && (!text || x.key.toLowerCase().includes(text.toLowerCase())));
  const rows = base.filter((x) => [...on].every((k) => SHOW[k].test(x)));
  const flip = (k: string) => setOn((o) => { const n = new Set(o); if (n.has(k)) n.delete(k); else n.add(k); return n; });
  const filtered = on.size > 0 || !!text || !!service;
  return (
    <div>
      <Header title="Endpoints" sub={e.data ? `${plural(data.length, 'endpoint')} in ${plural(new Set(data.map((x) => x.service)).size, 'service')}. Coloured values need attention; gray ones are fine.` : ' '} />
      <Body className="space-y-4 !pt-0">
        <div className="flex flex-wrap items-center gap-2">
          {Object.entries(SHOW).map(([k, v]) => <Toggle key={k} on={on.has(k)} onClick={() => flip(k)} title={v.title} n={base.filter(v.test).length}>{v.label}</Toggle>)}
          <span className="mx-1 h-5 w-px bg-zinc-200 max-sm:hidden" />
          <Search value={text} onChange={(x) => setText(x.target.value)} placeholder="Search path or service" />
          <Pick label="Service" options={[...new Set(data.map((x) => x.service))].sort()} value={service} onPick={setService} fmt={(v) => v} />
          {filtered && <Btn quiet onClick={() => { setOn(new Set()); setText(''); setService(''); }}>Clear</Btn>}
          {filtered && <span className="ml-auto text-[13px] tabular-nums text-zinc-500">{rows.length} of {data.length}</span>}
        </div>
        {!e.data ? <Loading error={e.error} /> : !rows.length ? <Panel><Empty>No endpoints match these filters.</Empty></Panel> : <Panel><EndpointTable org={org} rows={rows} grouped /></Panel>}
      </Body>
    </div>
  );
}

/** Endpoints with their controls. `grouped` puts them under their service, with the route prefix they share muted. */
function EndpointTable({ org, rows, grouped }: { org: string; rows: any[]; grouped?: boolean }) {
  const groups = useMemo(() => {
    const m = new Map<string, any[]>();
    for (const x of rows) { const k = grouped ? x.service : ''; m.set(k, [...(m.get(k) ?? []), x]); }
    return [...m].sort((a, b) => a[0].localeCompare(b[0])).map(([svc, list]) => ({ svc, list: list.sort((a, b) => a.path.localeCompare(b.path) || a.method.localeCompare(b.method)), shared: sharedPrefix(list.map((x) => x.path)) }));
  }, [rows, grouped]);
  return (
    <Table head={['Endpoint', 'Reachable from', 'Sign-in', 'Permissions', 'Input checks', 'Data', 'Findings']} dense>
      {groups.flatMap((g) => [
        ...(grouped ? [
          <tr key={`g|${g.svc}`} className="!border-zinc-200 bg-paper hover:!bg-paper">
            <td colSpan={7} className="!py-2"><a href={href(org, 'service', { name: g.svc })} className="font-medium text-zinc-900 hover:underline">{g.svc}</a><span className="ml-2 tabular-nums text-zinc-400">{g.list.length}</span></td>
          </tr>,
        ] : []),
        ...g.list.map((x) => (
          <tr key={x.key} className="cursor-pointer" onClick={() => go(org, 'endpoint', { key: x.key })}>
            <td className="max-w-[440px] truncate"><a href={href(org, 'endpoint', { key: x.key })} onClick={(e) => e.stopPropagation()}><Method m={x.method} /> <RoutePath path={x.path} shared={g.shared} /></a></td>
            <td className={cx('whitespace-nowrap text-[12.5px]', x.visibility === 'Public_Internet' ? 'text-zinc-800' : 'text-zinc-400')} title={x.exposure ?? ''}>{human(x.visibility)}</td>
            <td><Ctl kind="authn" v={x.authn} /></td>
            <td><Ctl kind="authz" v={x.authz} /></td>
            <td><Ctl kind="validation" v={x.validation} /></td>
            <td><SensTag s={x.sensitivity} /></td>
            <td className="whitespace-nowrap">{x.worst ? <span className="inline-flex items-center gap-2"><Sev s={x.worst} icon /><span className="tabular-nums text-zinc-700">{x.gaps}</span></span> : null}</td>
          </tr>
        )),
      ])}
    </Table>
  );
}

const EDITABLE = [
  { path: '/visibility', label: 'Reachable from', options: ['Public_Internet', 'Partner', 'Internal', 'Unknown'] },
  { path: '/authn/mechanism', label: 'Sign-in', options: ['None', 'JWT_Custom', 'OAuth2_Bearer_JWT', 'Bearer_Header_Custom', 'Session_Cookie', 'HTTP_Basic', 'HTTP_Digest', 'API_Key', 'HMAC_Signature', 'mTLS_Client_Cert', 'Custom_Middleware', 'Custom_Filter', 'Unknown'] },
  { path: '/authz/model', label: 'Permissions', options: ['None', 'Authenticated_Only', 'RBAC', 'ABAC', 'Ownership', 'Deny_All', 'Unknown'] },
  { path: '/authz/ownership_check', label: 'Ownership check', options: ['true', 'false', 'Unknown'] },
  { path: '/input_validation/library', label: 'Input checks', options: ['None', 'Bean_Validation', 'joi', 'zod', 'Manual', 'N/A', 'Unknown'] },
];
const getPtr = (o: any, p: string) => p.split('/').slice(1).reduce((a, k) => (a == null ? a : a[k]), o);

/** The evidence behind one control: notes, who decided, and the code. Null when there is nothing to show. */
function why(obj: any, extra?: ReactNode): ReactNode {
  if (!obj?.notes && !obj?.citations?.length && !extra) return null;
  return <>{extra}{obj?.notes && <p>{obj.notes}</p>}{obj?.source && <p><Source s={obj.source} /></p>}{(obj?.citations ?? []).slice(0, 2).map((c: any, i: number) => <Cite key={i} c={c} />)}</>;
}

export function EndpointPage({ org, k, editable }: { org: string; k: string; editable: boolean }) {
  const e = useApi(`${O(org)}/endpoint?key=${encodeURIComponent(k)}`);
  const [editing, setEditing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (!e.data) return <Loading error={e.error} />;
  const { data: d, row, inbound, outbound, access, findings, locked_fields } = e.data;
  const save = async (path: string, raw: string) => {
    const value = raw === 'true' ? true : raw === 'false' ? false : raw;
    const changes = [{ path, value, lock: true }];
    if (path.startsWith('/authn') || path.startsWith('/authz') || path.startsWith('/input_validation')) changes.push({ path: `/${path.split('/')[1]}/source`, value: 'human', lock: true });
    setError(null);
    try { await api(`${O(org)}/entity`, { method: 'PATCH', body: JSON.stringify({ kind: 'endpoint', key: k, changes }) }); } catch (x: any) { setError(String(x.message ?? x)); }
    e.reload();
  };
  const steps: any[] = d.execution_steps ?? [];
  const locked = (base: string) => (locked_fields ?? []).some((p: string) => p.startsWith(base));
  const isPublic = e.data.visibility === 'Public_Internet';
  const own = d.authz?.ownership_check;
  const sens = countSensitive(d.request_schema) + countSensitive(d.response_schema);
  const openF = findings.filter((f: any) => f.status === 'Open');
  // One row per table, with everything this endpoint does to it.
  const tables = [...access.reduce((m: Map<string, any>, a: any) => { const id = `${a.datastore}#${a.container}`; const v = m.get(id) ?? { ...a, ops: [] }; if (!v.ops.includes(a.operation)) v.ops.push(a.operation); return m.set(id, v); }, new Map()).values()];
  return (
    <div>
      <Header
        crumbs={[['Endpoints', href(org, 'endpoints')], [d.service, href(org, 'service', { name: d.service })]]}
        title={<span className="mono text-[20px]"><span className="mr-2 text-zinc-500">{d.method}</span>{d.path}</span>}
        sub={<>{d.handler?.symbol ? <>Handled by <span className="mono text-[13px] text-zinc-700">{d.handler.symbol}</span></> : human(d.protocol)}{openF.length > 0 && <> · <a className="text-red-700 hover:underline" href="#findings">{plural(openF.length, 'open finding')}</a></>}</>}
        right={<>
          {editable && <Btn onClick={() => setEditing(!editing)}>{editing ? 'Done' : 'Correct the model'}</Btn>}
          <LinkBtn href={href(org, 'map', { focus: k })}>Show on map</LinkBtn>
          <LinkBtn primary href={href(org, 'flow', { key: k })}>Trace the request</LinkBtn>
        </>}
      />
      <Body className="border-t border-zinc-100">
        <Split rail={
          <>
            <Section title={`Called by (${inbound.length})`}>
              {inbound.length ? (
                <ul className="space-y-2">
                  {inbound.map((x: any) => <li key={x.key}><a href={href(org, 'endpoint', { key: x.from_endpoint ?? '' })} className="group block"><span className="text-zinc-900 group-hover:underline">{x.from_service}</span><span className="mono block truncate text-[12px] text-zinc-500">{epLabel(x.from_endpoint)}</span></a></li>)}
                </ul>
              ) : <p className="text-zinc-500">{isPublic ? 'No service in the map. Only outside clients call it.' : 'No caller found in the map.'}</p>}
            </Section>
            <Section title={`Data it touches (${tables.length})`}>
              {tables.length ? (
                <ul className="space-y-2">
                  {tables.map((a: any) => <li key={a.datastore + a.container}><a href={href(org, 'datastore', { key: a.datastore })} className="group flex items-baseline justify-between gap-3"><span className="mono text-[12.5px] text-zinc-900 group-hover:underline">{a.container}</span><span className="text-[12.5px] text-zinc-500">{a.ops.join(' and ')} · {a.engine}</span></a></li>)}
                </ul>
              ) : <p className="text-zinc-500">No database access found.</p>}
            </Section>
            <CryptoCard org={org} rows={e.data.crypto} empty="No cryptography found in this endpoint's code." />
          </>
        }>
          {editing && (
            <Panel className="bg-paper p-4">
              <h2 className="font-semibold text-zinc-950">Correct the model</h2>
              <p className="mb-3 mt-0.5 text-[13px] text-zinc-500">A value you set is saved at once and locked: later scans and agents will not change it.</p>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                {EDITABLE.map((f) => {
                  const cur = f.path === '/visibility' ? (d.visibility ?? e.data.visibility) : String(getPtr(d, f.path) ?? 'Unknown');
                  return (
                    <label key={f.path} className="flex flex-col gap-1">
                      <span className="text-[12.5px] text-zinc-600">{f.label}{locked_fields?.includes(f.path) && ' (locked)'}</span>
                      <select className="h-8 rounded-lg border px-2" value={cur} onChange={(x) => save(f.path, x.target.value)}>
                        {[...new Set([cur, ...f.options])].map((o) => <option key={o} value={o}>{o === 'true' ? 'Yes' : o === 'false' ? 'No' : human(o)}</option>)}
                      </select>
                    </label>
                  );
                })}
              </div>
              {error && <p role="alert" className="mt-2 text-red-700">{error}</p>}
            </Panel>
          )}
          <Section title="How it is protected" sub="Open a row to see the code that says so.">
            <Panel>
              <Question q="Who can reach it?" a={isPublic ? 'Anyone on the internet' : human(e.data.visibility)} t={isPublic ? 'warn' : 'good'} note={e.data.exposure} locked={locked('/visibility')} />
              <Question q="Does the caller have to sign in?" a={d.authn?.mechanism === 'None' ? 'No' : d.authn?.mechanism === 'N/A' ? 'Does not apply' : human(d.authn?.mechanism)} t={tone('authn', d.authn?.mechanism)} locked={locked('/authn')}>
                {why(d.authn, d.authn?.issuer_or_verifier && <p>Verified by {d.authn.issuer_or_verifier}</p>)}
              </Question>
              <Question q="What is the caller allowed to do?" a={d.authz?.model === 'None' ? 'No permission check' : d.authz?.model === 'N/A' ? 'Does not apply' : human(d.authz?.model)} t={tone('authz', d.authz?.model)} locked={locked('/authz/model')}>
                {why(d.authz, d.authz?.rules?.length > 0 && <ul>{d.authz.rules.map((r: string, i: number) => <li key={i} className="mono break-words text-[12.5px]">{r}</li>)}</ul>)}
              </Question>
              <Question q="Is each record checked against its owner?" a={own === true ? 'Yes' : own === false ? 'No' : 'Not known yet'} t={own === true ? 'good' : own === false ? 'bad' : 'warn'} note={own == null || own === 'Unknown' ? 'an agent or a person can settle this' : undefined} locked={locked('/authz/ownership_check')} />
              <Question q="Is the input validated?" a={d.input_validation?.library === 'None' ? 'No' : d.input_validation?.library === 'N/A' ? 'Nothing to validate' : human(d.input_validation?.library)} t={tone('validation', d.input_validation?.library)} locked={locked('/input_validation')}>
                {why(d.input_validation, d.input_validation?.constraints_summary && <p>{d.input_validation.constraints_summary}</p>)}
              </Question>
              <Question q="Does it carry sensitive data?" a={row.sensitivity ? `Yes, ${row.sensitivity}` : 'None found'} t={row.sensitivity ? 'warn' : 'good'} note={sens ? plural(sens, 'sensitive field') : undefined} />
            </Panel>
          </Section>
          <Section title={`Findings (${findings.length})`} className="scroll-mt-6">
            <div id="findings"><FindingList org={org} items={findings} empty="No rule fires on this endpoint." /></div>
          </Section>
          <Section title="What it does" sub={steps.length ? 'The calls and queries the handler makes, in order.' : undefined}>
            {steps.length ? (
              <Panel>
                {steps.map((s) => {
                  const edge = outbound.find((x: any) => x.call_key === s.target_ref);
                  const db = s.step_type === 'DB_Query';
                  return (
                    <div key={s.step_order} className="flex items-center gap-3 border-b border-zinc-100 px-4 py-2.5 last:border-0" title={s.citation?.snippet}>
                      <span className="w-4 text-right tabular-nums text-zinc-400">{s.step_order}</span>
                      <span className="w-24 shrink-0 text-[12.5px] text-zinc-500">{db ? (s.operation === 'write' ? 'Writes' : 'Reads') : human(s.step_type)}</span>
                      <span className="mono min-w-0 flex-1 truncate text-[12.5px] text-zinc-900">
                        {db ? <a className="hover:underline" href={href(org, 'datastore', { key: s.target_ref.split('#')[0] })}>{s.target_ref.split('#')[1]}</a> : edge?.to_endpoint ? <a className="hover:underline" href={href(org, 'endpoint', { key: edge.to_endpoint })}>{s.summary}</a> : s.summary}
                        {db && <span className="ml-2 text-zinc-400">{s.summary}</span>}
                      </span>
                      {edge && edge.status !== 'linked' && <Chip t="warn">{edge.status === 'unmapped' ? 'Not in the map' : human(edge.status)}</Chip>}
                    </div>
                  );
                })}
              </Panel>
            ) : <p className="text-zinc-500">No steps were extracted for this handler.</p>}
          </Section>
          <Section title="Data in and out">
            <div className="grid gap-x-8 gap-y-5 md:grid-cols-2">
              <div><h3 className="label mb-1">Request</h3><Fields fields={d.request_schema} empty="No request fields" /></div>
              <div><h3 className="label mb-1">Response{d.response_type ? <span className="mono ml-1.5 font-normal">{d.response_type}</span> : ''}</h3><Fields fields={d.response_schema} empty="Not extracted" /></div>
            </div>
          </Section>
          {d.citations?.length > 0 && <Fold title="Where it is in the code" n={d.citations.length}>{d.citations.map((c: any, i: number) => <Cite key={i} c={c} />)}</Fold>}
        </Split>
      </Body>
    </div>
  );
}

// ---------------------------------------------------------------- Datastore

export function DatastorePage({ org, k }: { org: string; k: string }) {
  const d = useApi(`${O(org)}/datastore?key=${encodeURIComponent(k)}`);
  if (!d.data) return <Loading error={d.error} />;
  const ds = d.data.data;
  const c = ds.connection ?? {};
  const tables: any[] = ds.containers ?? [];
  const rest = ds.encryption_at_rest ?? 'Unknown';
  return (
    <div>
      <Header
        crumbs={[['Services', href(org, 'services')], [ds.service, href(org, 'service', { name: ds.service })]]}
        title={<>{ds.engine} <span className="font-normal text-zinc-500">{ds.instance_name ?? 'default'}</span></>}
        sub={<>Data store of {ds.service}{ds.shared_with?.length ? `, shared with ${ds.shared_with.join(', ')}` : ''} · {plural(tables.length, ds.engine === 'MongoDB' ? 'collection' : 'table')}</>}
      />
      <Body className="border-t border-zinc-100">
        <Split rail={
          <>
            <Section title={`Findings (${d.data.findings.length})`}><FindingList brief org={org} items={d.data.findings} empty="No rule fires on this data store." /></Section>
            <CryptoCard org={org} rows={d.data.crypto} empty="No cryptography found in the endpoints that write here." />
          </>
        }>
          <Section title="How it is protected">
            <Panel>
              <Question q="Is the connection encrypted?" a={c.tls === false ? 'No' : c.tls ? 'Yes, TLS' : 'Not known'} t={c.tls === false ? 'bad' : c.tls ? 'good' : 'warn'} note={c.host?.value && <span className="mono text-[12.5px]">{c.host.value}</span>}>
                {c.citations?.length ? c.citations.map((x: any, i: number) => <Cite key={i} c={x} />) : null}
              </Question>
              <Question q="Where do the credentials come from?" a={c.has_literal_default_password ? 'A password written in the config' : human(c.credential_source)} t={c.has_literal_default_password ? 'bad' : !c.credential_source || c.credential_source === 'Unknown' ? 'warn' : 'good'} note={c.auth_method && c.auth_method !== 'Unknown' ? human(c.auth_method) : undefined} />
              <Question q="Is the data encrypted at rest?" a={/Unknown/.test(rest) ? 'Not known' : human(rest)} t={/Unknown/.test(rest) ? 'warn' : rest === 'None' ? 'bad' : 'good'} />
            </Panel>
          </Section>
          <Section title={ds.engine === 'MongoDB' ? 'Collections' : 'Tables'} sub="Open one to see its columns and which endpoints use it.">
            {tables.length ? (
              <Panel>
                {tables.map((ct: any, i: number) => {
                  const acc = (ds.access ?? []).filter((a: any) => a.container === ct.name);
                  const n = countSensitive(ct.fields);
                  return (
                    <details key={ct.name} open={tables.length === 1 || i === 0} className="border-b border-zinc-100 last:border-0">
                      <summary className="flex items-center gap-3 px-4 py-3 hover:bg-zinc-50">
                        <svg width="13" height="13" viewBox="0 0 16 16" aria-hidden fill="none" stroke="currentColor" strokeWidth="1.4" className="sv-chev shrink-0 text-zinc-400"><path d="m6 3.5 4.5 4.5L6 12.5" strokeLinecap="round" strokeLinejoin="round" /></svg>
                        <span className="mono flex-1 truncate font-medium text-zinc-950">{ct.name}</span>
                        {n > 0 && <span className="text-[12.5px] text-fuchsia-800">{plural(n, 'sensitive field')}</span>}
                        <span className="w-24 text-right text-[12.5px] text-zinc-500">{plural((ct.fields ?? []).length, 'field')}</span>
                        <span className="w-28 text-right text-[12.5px] text-zinc-500 max-sm:hidden">{plural(acc.length, 'use')}</span>
                      </summary>
                      <div className="grid gap-x-8 gap-y-4 px-4 pb-4 pl-[41px] md:grid-cols-2">
                        <div><h3 className="label mb-1">Fields{ct.primary_key ? <span className="ml-1.5 font-normal">key: <span className="mono">{ct.primary_key}</span></span> : ''}</h3><Fields fields={ct.fields} empty="No columns extracted" /></div>
                        <div>
                          <h3 className="label mb-1">Used by</h3>
                          {acc.length ? acc.map((a: any, j: number) => <Use key={j} org={org} op={a.operation} endpoint={a.endpoint} />) : <p className="text-[13px] text-zinc-500">No endpoint found</p>}
                          <OtherServices org={org} t={(d.data.tables ?? []).find((t: any) => t.container.toLowerCase() === String(ct.name).toLowerCase())} self={ds.key} />
                        </div>
                      </div>
                    </details>
                  );
                })}
              </Panel>
            ) : <p className="text-zinc-500">No tables or collections were extracted.</p>}
          </Section>
        </Split>
      </Body>
    </div>
  );
}

function Use({ org, op, endpoint, service }: { org: string; op: string; endpoint: string; service?: string }) {
  return (
    <a href={href(org, 'endpoint', { key: endpoint })} className="group flex items-baseline gap-2 border-b border-zinc-100 py-1.5 last:border-0" title={endpoint}>
      <span className={cx('w-10 shrink-0 text-[12px]', op === 'write' ? 'font-medium text-amber-800' : 'text-zinc-500')}>{op}</span>
      <span className="mono min-w-0 truncate text-[12.5px] text-zinc-800 group-hover:underline">{epLabel(endpoint)}</span>
      {service && <span className="ml-auto shrink-0 text-[12px] text-zinc-500">{service}</span>}
    </a>
  );
}

/** Endpoints of other data stores (other services) that use a table of the same name in the same engine. */
function OtherServices({ org, t, self }: { org: string; t: any; self: string }) {
  const uses = t ? [...t.writers.map((u: any) => ({ ...u, w: true })), ...t.readers].filter((u: any) => u.datastore !== self) : [];
  if (!uses.length) return null;
  return (
    <div className="mt-4">
      <h3 className="label mb-1">Same table in other services</h3>
      {uses.map((u: any, i: number) => <Use key={i} org={org} op={u.operation} endpoint={u.endpoint} service={u.service} />)}
    </div>
  );
}

// ---------------------------------------------------------------- Coverage

/**
 * Public hosts whose calls look like the organisation's own API. Above every tab: until someone decides, these calls
 * count as data going to a third party and the flows stop there.
 */
function OwnHosts({ org, editable, done }: { org: string; editable: boolean; done: () => void }) {
  const r = useApi<any[]>(`${O(org)}/own-hosts`);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const fix = async (h: any, how: 'domain' | 'fact') => {
    setBusy(h.host);
    setError(null);
    try {
      if (how === 'fact') await api(`${O(org)}/ingest`, { method: 'POST', body: JSON.stringify({ source: { connector: 'manual_ui' }, mode: 'partial', routing_facts: [h.fix.manual_fact] }) });
      else {
        const t = await api(`${O(org)}/taxonomy`);
        await api(`${O(org)}/taxonomy`, { method: 'PUT', body: JSON.stringify({ ...t, internal_domains: [...new Set([...(t.internal_domains ?? []), h.fix.internal_domain])] }) });
      }
      r.reload();
      done();
    } catch (e: any) {
      setError(String(e.message ?? e));
    }
    setBusy(null);
  };
  if (!r.data?.length && !r.error && !error) return null;
  return (
    <Panel className="mb-1 border-l-4 !border-l-amber-400">
      {(error ?? r.error) && <p role="alert" className="px-4 pt-3 text-red-700">{error ?? r.error}</p>}
      {(r.data ?? []).map((h) => (
        <div key={h.host} className="border-b border-zinc-100 px-4 py-3.5 last:border-0">
          <h3 className="font-medium text-zinc-950"><span className="mono text-[13px]">{h.host}</span> is probably your own API</h3>
          <p className="mt-0.5 max-w-[80ch] text-zinc-600">
            {h.matched} of {plural(h.calls, 'distinct call')} from {h.apps.join(', ')} match endpoints of <a className="underline underline-offset-2" href={href(org, 'service', { name: h.service })}>{h.service}</a> on method and path. It is on a public domain, so for now it counts as a third party. Link it only if the host is yours.
          </p>
          <Fold title="Evidence">
            <Table dense head={['Call', 'Endpoint', 'From', 'Where']}>
              {h.evidence.map((x: any) => (
                <tr key={x.call_key}>
                  <td className="mono text-[12.5px]">{x.call}</td>
                  <td><a className="mono text-[12.5px] hover:underline" href={href(org, 'endpoint', { key: x.endpoint })}>{x.endpoint}</a></td>
                  <td>{x.app}</td>
                  <td className="min-w-64"><Cite c={x.citations?.[0]} /></td>
                </tr>
              ))}
            </Table>
          </Fold>
          {editable && (
            <div className="mt-2 flex flex-wrap gap-2">
              <Btn primary disabled={busy != null} onClick={() => fix(h, 'fact')}>Link {h.host} to {h.service}</Btn>
              <Btn disabled={busy != null} onClick={() => fix(h, 'domain')}>Add to internal domains</Btn>
            </div>
          )}
        </div>
      ))}
    </Panel>
  );
}

export function Coverage({ org, editable }: { org: string; editable: boolean }) {
  const s = useApi<any[]>(`${O(org)}/services`);
  const e = useApi<any[]>(`${O(org)}/edges?status=unresolved`);
  const um = useApi<any[]>(`${O(org)}/edges?status=unmapped`);
  // One row per service the map calls but nobody uploaded, most-called first.
  const missing = useMemo(() => {
    const by = new Map<string, { name: string; calls: number; callers: Set<string>; sample: any; sensitive: string | null }>();
    const rank: Record<string, number> = { Public: 0, Internal: 1, PII: 2, PCI: 3, Secret: 3 };
    for (const x of um.data ?? []) {
      const r = by.get(x.target_host) ?? { name: x.target_host, calls: 0, callers: new Set<string>(), sample: x, sensitive: null };
      r.calls++;
      r.callers.add(x.from_service);
      if (x.highest_sensitivity && (rank[x.highest_sensitivity] ?? 1) > (r.sensitive ? rank[r.sensitive] ?? 1 : -1)) r.sensitive = x.highest_sensitivity;
      by.set(x.target_host, r);
    }
    return [...by.values()].sort((a, b) => b.calls - a.calls || a.name.localeCompare(b.name));
  }, [um.data]);
  const runs = useApi<any[]>(`${O(org)}/runs`);
  const gaps = useApi<any[]>(`${O(org)}/findings?bucket=coverage&status=Open`);
  const [gapSel, setGapSel] = useState<string | null>(null);
  const low = useMemo(() => (s.data ?? []).filter((x) => x.coverage && (x.coverage.status === 'unknown' || x.coverage.expected_endpoints > x.coverage.extracted_endpoints)), [s.data]);
  const [tab, setTab] = useTab(org, 'coverage', {}, 'gaps');
  const gap = gaps.data?.find((x) => x.id === gapSel);
  const measured = (s.data ?? []).filter((x) => x.coverage);
  const got = measured.reduce((n, x) => n + x.coverage.extracted_endpoints, 0), want = measured.reduce((n, x) => n + x.coverage.expected_endpoints, 0);
  return (
    <div className="relative flex h-full">
      <div className="min-w-0 flex-1 overflow-auto">
        <Header title="Coverage" sub={<>What the model does not know yet. {want > 0 && <>The scanner described <b className="font-medium text-zinc-900">{got} of {want}</b> endpoints it expected. </>}Your coding agent can close most of these gaps over MCP.</>} />
        <Tabs value={tab} onChange={(t) => { setTab(t); setGapSel(null); }} tabs={[
          { k: 'gaps', label: 'Not assessed', n: gaps.data?.length }, { k: 'missing', label: 'Services not uploaded', n: um.data ? missing.length : undefined },
          { k: 'calls', label: 'Unresolved calls', n: e.data?.length }, { k: 'endpoints', label: 'Missing endpoints', n: s.data ? low.length : undefined }, { k: 'runs', label: 'Scan history' },
        ]} />
        <Body className="space-y-3">
          <OwnHosts org={org} editable={editable} done={() => { e.reload(); um.reload(); gaps.reload(); }} />
          {tab === 'gaps' && (
            <>
              <p className="max-w-[80ch] text-zinc-500">These are not vulnerabilities. They are places no rule could look at, so nothing can be said about them either way.</p>
              {!gaps.data ? <Loading error={gaps.error} /> : !gaps.data.length ? <Panel><Empty>Every part of the model could be assessed.</Empty></Panel> : (
                <Panel>
                  {gaps.data.map((x) => (
                    <button key={x.id} onClick={() => setGapSel(gapSel === x.id ? null : x.id)} aria-current={gapSel === x.id || undefined} className={cx('flex w-full items-center gap-3 border-b border-zinc-100 px-4 py-3 text-left last:border-0', gapSel === x.id ? 'bg-ray-50' : 'hover:bg-zinc-50')}>
                      <Sev s={x.severity} icon />
                      <span className="min-w-0 flex-1"><span className="block font-medium text-zinc-950">{x.title}</span><span className="line-clamp-1 text-[13px] text-zinc-500">{x.description}</span></span>
                      <span className="shrink-0 text-[13px] text-zinc-500 max-sm:hidden">{x.service}</span>
                    </button>
                  ))}
                </Panel>
              )}
            </>
          )}
          {tab === 'missing' && (
            <>
              <p className="max-w-[80ch] text-zinc-500">Internal services the map calls but does not contain. Request flows stop at them, so these are the next repositories to scan.</p>
              {!um.data ? <Loading error={um.error} /> : !missing.length ? <Panel><Empty>Every called service is in the map.</Empty></Panel> : (
                <Panel>
                  <Table head={['Service', 'Calls', 'Called by', 'Data sent', 'Example call']}>
                    {missing.map((x) => (
                      <tr key={x.name}>
                        <td className="mono whitespace-nowrap text-[12.5px] font-medium text-zinc-950">{x.name}</td>
                        <td className="tabular-nums">{x.calls}</td>
                        <td>{[...x.callers].map((c, i) => <span key={c}>{i > 0 && ', '}<a className="hover:underline" href={href(org, 'service', { name: c })}>{c}</a></span>)}</td>
                        <td>{!x.sensitive ? <span className="text-zinc-400">—</span> : ['Public', 'Internal'].includes(x.sensitive) ? <span className="text-zinc-500">{x.sensitive}</span> : <SensTag s={x.sensitive} />}</td>
                        <td className="max-w-80 truncate"><a className="hover:underline" href={href(org, 'endpoint', { key: x.sample.from_endpoint ?? '' })}><Method m={x.sample.method ?? x.sample.protocol} /> <span className="mono text-[12.5px]">{x.sample.path ?? ''}</span></a></td>
                      </tr>
                    ))}
                  </Table>
                </Panel>
              )}
            </>
          )}
          {tab === 'calls' && (
            <>
              <p className="max-w-[80ch] text-zinc-500">Outbound calls whose target could not be worked out. An agent can resolve them with <span className="mono text-[12.5px]">strataview_list_unresolved_calls</span>.</p>
              {!e.data ? <Loading error={e.error} /> : !e.data.length ? <Panel><Empty>Every call was resolved.</Empty></Panel> : (
                <Panel>
                  <Table head={['From', 'Call', 'Why it is unresolved']}>
                    {e.data.map((x) => (
                      <tr key={x.key}>
                        <td className="whitespace-nowrap"><a className="hover:underline" href={href(org, 'endpoint', { key: x.from_endpoint ?? '' })}>{x.from_service}</a></td>
                        <td className="max-w-96 truncate"><Method m={x.method ?? x.protocol} /> <span className="mono text-[12.5px]">{x.path ?? x.topic}</span></td>
                        <td className="text-zinc-600">{(x.resolution ?? []).slice(-1)[0]}</td>
                      </tr>
                    ))}
                  </Table>
                </Panel>
              )}
            </>
          )}
          {tab === 'endpoints' && (
            <>
              <p className="max-w-[80ch] text-zinc-500">Services where the scanner counted more routes than it could describe, or found code it cannot read. For those the count is a lower bound.</p>
              {!s.data ? <Loading error={s.error} /> : !low.length ? <Panel><Empty>Every service has all the endpoints the scanner expected.</Empty></Panel> : (
                <Panel>
                  <Table head={['Service', 'Described', 'Missing', 'Why']}>
                    {low.map((x) => (
                      <tr key={x.name}><td><a className="font-medium text-zinc-950 hover:underline" href={href(org, 'service', { name: x.name })}>{x.name}</a></td>
                        <td className="tabular-nums">{x.coverage.extracted_endpoints} of {x.coverage.expected_endpoints}{x.coverage.status === 'unknown' ? <span className="text-zinc-500"> or more</span> : x.coverage.estimated && <span className="text-zinc-500"> (estimated)</span>}</td>
                        <td className="tabular-nums">{x.coverage.status === 'unknown' ? 'Unknown' : x.coverage.expected_endpoints - x.coverage.extracted_endpoints}</td>
                        <td className="max-w-[60ch] text-[13px] text-zinc-600">{x.coverage.notes}</td></tr>
                    ))}
                  </Table>
                </Panel>
              )}
            </>
          )}
          {tab === 'runs' && (!runs.data ? <Loading error={runs.error} /> : !runs.data.length ? <Panel><Empty>Nothing has been uploaded yet.</Empty></Panel> : (
            <Panel>
              <Table head={['Run', 'When', 'Source', 'Repository', 'Commit', 'What changed']}>
                {runs.data.map((r) => (
                  <tr key={r.id}>
                    <td className="tabular-nums text-zinc-500">{r.id}</td>
                    <td className="whitespace-nowrap">{new Date(r.created_at).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })}</td>
                    <td>{[r.agent_name ?? r.connector, r.mode].filter(Boolean).join(' · ')}</td>
                    <td className="mono text-[12.5px]">{r.repo}</td>
                    <td className="mono text-[12.5px] text-zinc-500">{(r.commit_sha ?? '').slice(0, 8)}</td>
                    <td className="text-[13px] text-zinc-600">{r.summary ? Object.entries(r.summary).filter(([, v]: any) => v && (v.added || v.changed || v.removed)).map(([k, v]: any) => `${human(k)}: ${[v.added && `${v.added} added`, v.changed && `${v.changed} changed`, v.removed && `${v.removed} removed`].filter(Boolean).join(', ')}`).join(' · ') : ''}</td>
                  </tr>
                ))}
              </Table>
            </Panel>
          ))}
        </Body>
      </div>
      {gap && <SidePanel label="Coverage gap" onClose={() => setGapSel(null)}><FindingDetail key={gap.id} org={org} f={gap} editable={editable} onChange={gaps.reload} /></SidePanel>}
    </div>
  );
}

// ---------------------------------------------------------------- Settings

export function Settings({ org }: { org: string }) {
  const tax = useApi(`${O(org)}/taxonomy`);
  const [text, setText] = useState<string | null>(null);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const origin = location.origin.replace(':5173', ':4319');
  const mcp = JSON.stringify({ mcpServers: { strataview: { type: 'http', url: `${origin}/mcp/${org}` } } }, null, 2);
  const save = async () => {
    try {
      await api(`${O(org)}/taxonomy`, { method: 'PUT', body: text ?? JSON.stringify(tax.data) });
      setMsg({ ok: true, text: 'Saved. Findings are recomputed the next time you open them.' });
    } catch (e: any) {
      setMsg({ ok: false, text: String(e.message) });
    }
  };
  return (
    <div>
      <Header title="Settings" sub={`Organization ${org}`} />
      <Body className="max-w-[900px] space-y-10 border-t border-zinc-100">
        <Section title="Connect an agent" sub={<>The agent signs in as you through the browser, then fills in what the scanner could not decide. Tokens for CI and the CLI are under <a className="underline underline-offset-2" href={href(org, 'tokens')}>Tokens</a>.</>}>
          <div className="space-y-4">
            <div><p className="mb-1.5 text-zinc-600">With Claude Code, run this in a repository, then ask it to use the <span className="mono text-[12.5px]">strataview-extract</span> skill:</p><Code>{`claude mcp add --transport http strataview ${origin}/mcp/${org}`}</Code></div>
            <Fold title="Other MCP clients: .mcp.json"><Code>{mcp}</Code></Fold>
            <Fold title="Scan from CI without an agent"><Code>{`npm run scan -- <repoDir> --out skeleton.json\nSTRATAVIEW_TOKEN=sv_… npm run push -- skeleton.json --server ${origin} --org ${org}`}</Code></Fold>
          </div>
        </Section>
        <Section title="Taxonomy" sub="Trust boundaries, the sensitivity dictionary and the rules that assign services to them, as JSON." right={<Btn primary disabled={text == null} onClick={save}>Save taxonomy</Btn>}>
          {msg && <p role={msg.ok ? 'status' : 'alert'} className={cx('mb-2', msg.ok ? 'text-zinc-600' : 'text-red-700')}>{msg.text}</p>}
          {tax.data ? <textarea aria-label="Taxonomy JSON" spellCheck={false} className="mono h-[460px] w-full rounded-lg border !border-zinc-200 p-3 text-[12px] leading-relaxed" value={text ?? JSON.stringify(tax.data, null, 2)} onChange={(e) => { setText(e.target.value); setMsg(null); }} /> : <Loading error={tax.error} />}
        </Section>
      </Body>
    </div>
  );
}
