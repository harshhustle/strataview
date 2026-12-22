import { useMemo, useState } from 'react';
import { api, go, href, q, useApi } from './api.ts';
import { Card, Chip, Cite, Confidence, confidenceLabel, Ctl, Empty, Fields, Loading, Method, PathChain, SensTag, Sev, SEV_ORDER, Source, Stat, Table, cx } from './ui.tsx';
import { FindingDetail, Md, findingPage } from './findings.tsx';
import { CryptoCard } from './crypto.tsx';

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

export function Header({ title, sub, right }: { title: React.ReactNode; sub?: React.ReactNode; right?: React.ReactNode }) {
  return (
    <div className="flex items-end justify-between gap-4 border-b border-zinc-200 px-6 pb-4 pt-6">
      <div className="min-w-0">
        <h1 className="truncate text-[22px] font-semibold leading-tight tracking-[-0.015em] text-zinc-950">{title}</h1>
        {sub && <div className="mt-1 text-zinc-500">{sub}</div>}
      </div>
      {right}
    </div>
  );
}

// ---------------------------------------------------------------- Overview

export function Overview({ org }: { org: string }) {
  const o = useApi(`${O(org)}/overview`);
  const f = useApi<any[]>(`${O(org)}/findings?status=Open`);
  const buckets = useApi<any[]>('/buckets');
  if (!o.data) return <Loading error={o.error} />;
  const d = o.data;
  const top = (f.data ?? []).slice(0, 12);
  return (
    <div>
      <Header title="Security posture" sub={`${org} · model built ${new Date(d.built_at).toLocaleString()}`} />
      <div className="grid gap-4 p-6">
        <div className="grid grid-cols-6 divide-x divide-zinc-200 rounded-[var(--radius-panel)] border border-zinc-200 bg-surface">
          <Stat label="Services" value={d.services} />
          <Stat label="Endpoints" value={d.endpoints} sub={`${d.public_endpoints} reachable from internet`} />
          <Stat label="Public, no authn" value={d.unauthenticated_public} t={d.unauthenticated_public ? 'bad' : undefined} />
          <Stat label="Data stores" value={d.datastores} />
          <Stat label="Service calls" value={d.edges} sub={Object.entries(d.edges_by_status).map(([k, v]) => `${v} ${k}`).join(' · ')} />
          <Stat label="Open findings" value={Object.values(d.findings_by_severity as Record<string, number>).reduce((a, b) => a + b, 0)} sub={SEV_ORDER.filter((s) => d.findings_by_severity[s]).map((s) => `${d.findings_by_severity[s]} ${s}`).join(' · ')} t="warn" />
        </div>
        <div className="grid grid-cols-3 gap-4">
          <Card title="Top findings" className="col-span-2" right={<a className="text-[12px] text-zinc-500 hover:underline" href={href(org, 'findings')}>All findings →</a>}>
            {top.length ? (
              <Table head={['ID', 'Severity', 'Finding', 'Service']} dense>
                {top.map((x) => (
                  <tr key={x.id} className="cursor-pointer" onClick={() => (location.hash = findingPage(org, x.ref))}>
                    <td className="mono whitespace-nowrap text-[12px] text-ray-700">{x.ref}</td><td><Sev s={x.severity} /></td>
                    <td><div className="font-medium">{x.title}</div><div className="line-clamp-1 text-[12px] text-zinc-500"><Md t={x.explanation?.scenario || x.description} /></div></td>
                    <td className="mono max-w-72 truncate text-[11px] text-zinc-500">{x.service}</td>
                  </tr>
                ))}
              </Table>
            ) : <Empty>No open findings</Empty>}
          </Card>
          <Card title="Findings by category">
            <div className="flex flex-col gap-1">
              {(buckets.data ?? []).filter((b) => b.key !== 'coverage').map((b) => (
                <a key={b.key} href={href(org, 'findings', { category: b.label })} title={b.description} className={cx('flex items-center gap-2 rounded px-1 py-1 hover:bg-zinc-50', !d.findings_by_bucket?.[b.key] && 'text-zinc-400')}>
                  <span className="flex-1 truncate">{b.label}</span>
                  <span className="tabular-nums text-zinc-600">{d.findings_by_bucket?.[b.key] ?? 0}</span>
                </a>
              ))}
              {d.coverage_gaps > 0 && (
                <a href={href(org, 'coverage')} className="mt-1 flex items-center gap-2 border-t border-zinc-100 px-1 pt-2 text-zinc-500 hover:bg-zinc-50">
                  <span className="flex-1 truncate">Coverage gaps (not findings)</span>
                  <span className="tabular-nums">{d.coverage_gaps}</span>
                </a>
              )}
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- Services

export function Services({ org }: { org: string }) {
  const s = useApi<any[]>(`${O(org)}/services`);
  const [text, setText] = useState('');
  const rows = (s.data ?? []).filter((x) => !text || x.name.includes(text) || (x.domain_cluster ?? '').toLowerCase().includes(text.toLowerCase()));
  return (
    <div>
      <Header title="Services" sub={s.data ? `${s.data.length} services` : ''} right={<input value={text} onChange={(e) => setText(e.target.value)} placeholder="Filter…" className="rounded-md border px-2 py-1" />} />
      {!s.data ? <Loading error={s.error} /> : (
        <Table head={['Service', 'Domain', 'Trust boundary', 'Stack', 'Endpoints', 'Public', 'Data', 'In / out', 'Coverage', 'Findings']}>
          {rows.map((x) => (
            <tr key={x.name} className="cursor-pointer" onClick={() => go(org, 'service', { name: x.name })}>
              <td className="font-medium">{x.name}</td>
              <td>{x.domain_cluster}</td>
              <td><span className="text-[12px]">{x.trust_boundary}</span></td>
              <td className="text-[12px] text-zinc-500">{x.language} · {x.framework}</td>
              <td className="tabular-nums">{x.endpoints}</td>
              <td className="tabular-nums">{x.public_endpoints || ''}</td>
              <td className="text-[12px]">{x.datastores.join(', ')}</td>
              <td className="tabular-nums text-zinc-500">{x.inbound} / {x.outbound}</td>
              <td className="tabular-nums text-[12px] text-zinc-500">{x.coverage ? `${x.coverage.extracted_endpoints}/${x.coverage.expected_endpoints}` : '—'}</td>
              <td>{x.findings.critical ? <Sev s="Critical" /> : x.findings.high ? <Sev s="High" /> : null} <span className="text-zinc-500">{x.findings.total || ''}</span></td>
            </tr>
          ))}
        </Table>
      )}
    </div>
  );
}

export function ServicePage({ org, name }: { org: string; name: string }) {
  const s = useApi(`${O(org)}/service?name=${encodeURIComponent(name)}`);
  if (!s.data) return <Loading error={s.error} />;
  const { summary: sm, data, endpoints, datastores, inbound, outbound, findings } = s.data;
  const open = findings.filter((f: any) => f.status === 'Open' && f.bucket !== 'coverage');
  return (
    <div>
      <Header
        title={name}
        sub={<>{sm.domain_cluster} · {sm.trust_boundary} · {sm.consumer_type} · {data.language} {data.framework} · <span className="mono">{data.repo}/{data.repo_path}</span></>}
        right={<span className="flex gap-2"><a href={`/api/v1/orgs/${encodeURIComponent(org)}/threats/report.md?scope=service&key=${encodeURIComponent(name)}`} title="Data-flow diagram and STRIDE threats for this service" className="rounded-md border border-zinc-300 bg-surface px-2.5 py-1 hover:border-zinc-400 hover:bg-zinc-50">Download threat model (.md)</a><a href={href(org, 'map', { focus: name })} className="rounded-md border border-zinc-300 bg-surface px-2.5 py-1 hover:border-zinc-400 hover:bg-zinc-50">Show on map</a><a href={href(org, 'findings', { service: name })} className="rounded-md border border-zinc-300 bg-surface px-2.5 py-1 hover:border-zinc-400 hover:bg-zinc-50">{open.length} open findings</a></span>}
      />
      <div className="grid gap-4 p-6">
        <div className="grid grid-cols-5 divide-x divide-zinc-200 rounded-[var(--radius-panel)] border border-zinc-200 bg-surface">
          <Stat label="Endpoints" value={sm.endpoints} sub={`${sm.public_endpoints} public`} />
          <Stat label="Inbound calls" value={sm.inbound} />
          <Stat label="Outbound calls" value={sm.outbound} />
          <Stat label="Data stores" value={datastores.length} />
          <Stat label="Coverage" value={sm.coverage ? `${sm.coverage.extracted_endpoints}/${sm.coverage.expected_endpoints}` : '—'} sub={sm.coverage?.estimated ? 'estimated' : 'parser counted'} />
        </div>
        <Card title="Endpoints">
          <EndpointTable org={org} rows={endpoints} hideService />
        </Card>
        <div className="grid grid-cols-2 gap-4">
          <Card title="Data stores">
            {datastores.length ? datastores.map((d: any) => (
              <a key={d.key} href={href(org, 'datastore', { key: d.key })} className="mb-2 block rounded-md border border-zinc-200 p-2.5 hover:border-zinc-300 hover:bg-zinc-50">
                <div className="font-medium">{d.engine} · {d.instance_name ?? 'default'}</div>
                <div className="mt-1 flex flex-wrap gap-1">
                  <Chip t={d.connection?.tls === false ? 'bad' : d.connection?.tls ? 'good' : 'warn'}>TLS {d.connection?.tls === false ? 'off' : d.connection?.tls ? 'on' : 'unknown'}</Chip>
                  <Chip t={d.connection?.has_literal_default_password ? 'bad' : 'na'}>credentials: {d.connection?.credential_source ?? 'Unknown'}{d.connection?.has_literal_default_password ? ' (literal default)' : ''}</Chip>
                  <Chip t="na">{(d.containers ?? []).length} {d.engine === 'MongoDB' ? 'collections' : 'tables'}</Chip>
                </div>
              </a>
            )) : <Empty>No data stores</Empty>}
          </Card>
          <Card title="Security configuration">
            <div className="text-zinc-700">{data.security_summary?.notes ?? '—'}</div>
            {(data.secret_management ?? []).length > 0 && (
              <>
                <h4 className="mt-4 mb-1 label">Secrets</h4>
                {data.secret_management.map((x: any, i: number) => (
                  <div key={i} className="mt-1">
                    <div className="flex gap-2"><span className="mono">{x.name}</span><Chip t={x.has_literal_default ? 'bad' : 'good'}>{x.provider}{x.has_literal_default ? ' · literal value' : ''}</Chip></div>
                    {x.citations?.[0] && <Cite c={x.citations[0]} />}
                  </div>
                ))}
              </>
            )}
          </Card>
        </div>
        <div className="grid grid-cols-2 gap-4">
          <Card title={`Called by (${inbound.length})`}><EdgeList org={org} edges={inbound} dir="in" /></Card>
          <Card title={`Calls (${outbound.length})`}><EdgeList org={org} edges={outbound} dir="out" /></Card>
        </div>
      </div>
    </div>
  );
}

function EdgeList({ org, edges, dir }: { org: string; edges: any[]; dir: 'in' | 'out' }) {
  if (!edges.length) return <Empty>None</Empty>;
  return (
    <Table head={[dir === 'in' ? 'From' : 'To', 'Call', 'Status', 'Identity']} dense>
      {edges.map((e) => (
        <tr key={e.key}>
          <td className="text-[12px]">
            {dir === 'in' ? <a className="hover:underline" href={href(org, 'endpoint', { key: e.from_endpoint ?? '' })}>{e.from_service}</a> : e.to_service ? <a className="hover:underline" href={e.to_endpoint ? href(org, 'endpoint', { key: e.to_endpoint }) : href(org, 'service', { name: e.to_service })}>{e.to_service}</a> : <span className="text-zinc-500">{e.target_host ?? e.external_name ?? '?'}{e.status === 'unmapped' && ' (not in map)'}</span>}
          </td>
          <td className="mono max-w-80 truncate text-[11px]" title={e.path}><Method m={e.method ?? e.protocol} /> {e.path ?? e.topic}</td>
          <td><Chip t={e.status === 'linked' ? 'good' : e.status === 'external' ? 'na' : 'warn'}>{e.status}</Chip></td>
          <td><Ctl kind="identity" v={e.auth?.identity_propagation} /></td>
        </tr>
      ))}
    </Table>
  );
}

// ---------------------------------------------------------------- Endpoints

export function Endpoints({ org, params }: { org: string; params: URLSearchParams }) {
  const vis = params.get('visibility') ?? '';
  const e = useApi<any[]>(`${O(org)}/endpoints${vis ? `?visibility=${vis}` : ''}`);
  const [text, setText] = useState('');
  const [onlyGaps, setOnlyGaps] = useState(false);
  const rows = (e.data ?? []).filter((x) => (!text || x.key.toLowerCase().includes(text.toLowerCase())) && (!onlyGaps || x.gaps));
  return (
    <div>
      <Header
        title="Endpoints"
        sub={e.data ? `${rows.length} of ${e.data.length}` : ''}
        right={
          <div className="flex items-center gap-2">
            <label className="flex items-center gap-1 text-zinc-600"><input type="checkbox" checked={onlyGaps} onChange={(x) => setOnlyGaps(x.target.checked)} /> with findings</label>
            <select className="rounded-md border px-2 py-1" value={vis} onChange={(x) => go(org, 'endpoints', { visibility: x.target.value })}>
              <option value="">All exposure</option>
              <option value="Public_Internet">Public internet</option>
              <option value="Internal">Internal</option>
            </select>
            <input value={text} onChange={(x) => setText(x.target.value)} placeholder="Filter path or service…" className="w-64 rounded-md border px-2 py-1" />
          </div>
        }
      />
      {!e.data ? <Loading error={e.error} /> : <EndpointTable org={org} rows={rows} />}
    </div>
  );
}

function EndpointTable({ org, rows, hideService }: { org: string; rows: any[]; hideService?: boolean }) {
  return (
    <Table head={[...(hideService ? [] : ['Service']), 'Endpoint', 'Exposure', 'AuthN', 'AuthZ', 'Validation', 'Data', 'Findings', '']} dense>
      {rows.map((x) => (
        <tr key={x.key} className="cursor-pointer" onClick={() => go(org, 'endpoint', { key: x.key })}>
          {!hideService && <td className="whitespace-nowrap text-[12px] text-zinc-600">{x.service}</td>}
          <td className="mono max-w-[420px] truncate text-[12px]" title={x.path}><Method m={x.method} /> {x.path}</td>
          <td>{x.visibility === 'Public_Internet' ? <Chip t="warn">public</Chip> : <span className="text-[12px] text-zinc-400">{x.visibility}</span>}</td>
          <td><Ctl kind="authn" v={x.authn} /></td>
          <td><Ctl kind="authz" v={x.authz} /></td>
          <td><Ctl kind="validation" v={x.validation} /></td>
          <td><SensTag s={x.sensitivity} /></td>
          <td className="whitespace-nowrap">{x.worst && <Sev s={x.worst} />} <span className="align-middle text-[12px] tabular-nums text-zinc-500">{x.gaps || ''}</span></td>
          <td><a href={href(org, 'flow', { key: x.key })} onClick={(e) => e.stopPropagation()} className="text-[12px] text-sky-700 hover:underline">flow</a></td>
        </tr>
      ))}
    </Table>
  );
}

const EDITABLE = [
  { path: '/authn/mechanism', label: 'AuthN mechanism', options: ['None', 'JWT_Custom', 'OAuth2_Bearer_JWT', 'Session_Cookie', 'HTTP_Basic', 'API_Key', 'mTLS', 'Custom_Middleware', 'Unknown'] },
  { path: '/authz/model', label: 'AuthZ model', options: ['None', 'Authenticated_Only', 'RBAC', 'ABAC', 'Ownership', 'Deny_All', 'Unknown'] },
  { path: '/authz/ownership_check', label: 'Ownership check (IDOR)', options: ['true', 'false', 'Unknown'] },
  { path: '/input_validation/library', label: 'Input validation', options: ['None', 'Bean_Validation', 'joi', 'zod', 'Manual', 'N/A', 'Unknown'] },
  { path: '/visibility', label: 'Exposure', options: ['Public_Internet', 'Partner', 'Internal', 'Unknown'] },
];
const getPtr = (o: any, p: string) => p.split('/').slice(1).reduce((a, k) => (a == null ? a : a[k]), o);

export function EndpointPage({ org, k }: { org: string; k: string }) {
  const e = useApi(`${O(org)}/endpoint?key=${encodeURIComponent(k)}`);
  const [editing, setEditing] = useState(false);
  if (!e.data) return <Loading error={e.error} />;
  const { data: d, row, inbound, outbound, access, findings, locked_fields } = e.data;
  const save = async (path: string, raw: string) => {
    const value = raw === 'true' ? true : raw === 'false' ? false : raw;
    const changes = [{ path, value, lock: true }];
    if (path.startsWith('/authn') || path.startsWith('/authz') || path.startsWith('/input_validation')) changes.push({ path: `/${path.split('/')[1]}/source`, value: 'human', lock: true });
    await api(`${O(org)}/entity`, { method: 'PATCH', body: JSON.stringify({ kind: 'endpoint', key: k, changes }) });
    e.reload();
  };
  const steps: any[] = d.execution_steps ?? [];
  return (
    <div>
      <Header
        title={<span className="mono"><Method m={d.method} /> {d.path}</span>}
        sub={<><a className="hover:underline" href={href(org, 'service', { name: d.service })}>{d.service}</a> · {d.protocol} · {e.data.visibility === 'Public_Internet' ? `public ${e.data.exposure ? `(${e.data.exposure})` : ''}` : e.data.visibility}{d.handler?.symbol ? ` · ${d.handler.symbol}` : ''}</>}
        right={
          <div className="flex gap-2">
            <button onClick={() => setEditing(!editing)} className="rounded-md border border-zinc-300 bg-surface px-2.5 py-1 hover:border-zinc-400 hover:bg-zinc-50">{editing ? 'Done' : 'Override'}</button>
            <a href={href(org, 'map', { focus: k })} className="mr-2 rounded border border-zinc-200 bg-surface px-3 py-1 hover:bg-zinc-50">Show on map</a>
            <a href={href(org, 'flow', { key: k })} className="rounded-md bg-zinc-900 px-3 py-1.5 font-medium text-white hover:bg-zinc-700">Trace flow →</a>
          </div>
        }
      />
      <div className="grid grid-cols-3 gap-4 p-6">
        <div className="col-span-2 grid grid-cols-1 gap-4">
          {editing && (
            <Card title="Human override (locks the field against future scans)">
              <div className="grid grid-cols-2 gap-3">
                {EDITABLE.map((f) => {
                  const cur = f.path === '/visibility' ? (d.visibility ?? e.data.visibility) : String(getPtr(d, f.path) ?? 'Unknown');
                  return (
                    <label key={f.path} className="flex flex-col gap-1">
                      <span className="text-[11px] text-zinc-500">{f.label} {locked_fields?.includes(f.path) && '🔒'}</span>
                      <select className="rounded-md border px-2 py-1" value={cur} onChange={(x) => save(f.path, x.target.value)}>
                        {[...new Set([cur, ...f.options])].map((o) => <option key={o}>{o}</option>)}
                      </select>
                    </label>
                  );
                })}
              </div>
            </Card>
          )}
          <div className="grid grid-cols-3 gap-4">
            <Control title="Authentication" v={d.authn?.mechanism} kind="authn" obj={d.authn} locked={locked_fields} base="/authn">
              {d.authn?.issuer_or_verifier && <div className="text-[12px] text-zinc-600">Verifier: {d.authn.issuer_or_verifier}</div>}
            </Control>
            <Control title="Authorization" v={d.authz?.model} kind="authz" obj={d.authz} locked={locked_fields} base="/authz">
              {(d.authz?.rules ?? []).map((r: string, i: number) => <div key={i} className="mono text-[11px] text-zinc-600">{r}</div>)}
              <div className="mt-1 text-[12px]">Ownership check: <b>{String(d.authz?.ownership_check ?? 'Unknown')}</b></div>
            </Control>
            <Control title="Input validation" v={d.input_validation?.library} kind="validation" obj={d.input_validation} locked={locked_fields} base="/input_validation">
              {d.input_validation?.constraints_summary && <div className="text-[12px] text-zinc-600">{d.input_validation.constraints_summary}</div>}
            </Control>
          </div>
          <div className="grid grid-cols-2 gap-4">
            <Card title="Request"><Fields fields={d.request_schema} /></Card>
            <Card title={`Response${d.response_type ? ` · ${d.response_type}` : ''}`}><Fields fields={d.response_schema} empty="Not extracted" /></Card>
          </div>
          <Card title={`Execution (${steps.length} steps)`}>
            {steps.length ? (
              <ol className="flex flex-col gap-1">
                {steps.map((s) => {
                  const edge = outbound.find((x: any) => x.call_key === s.target_ref);
                  return (
                    <li key={s.step_order} className="flex items-start gap-2">
                      <span className="mono w-5 shrink-0 text-right text-[11px] text-zinc-400">{s.step_order}</span>
                      <span className="w-28 shrink-0 label">{s.step_type.replace('_', ' ')}</span>
                      <span className="mono min-w-0 flex-1 truncate text-[12px]" title={s.summary}>
                        {s.step_type === 'DB_Query' ? <a className="hover:underline" href={href(org, 'datastore', { key: s.target_ref.split('#')[0] })}>{s.target_ref.split('#')[1]} <span className="text-zinc-400">{s.operation}</span></a> : edge?.to_endpoint ? <a className="hover:underline" href={href(org, 'endpoint', { key: edge.to_endpoint })}>{s.summary}</a> : s.summary}
                      </span>
                      {edge && <Chip t={edge.status === 'linked' ? 'good' : 'warn'}>{edge.status}</Chip>}
                    </li>
                  );
                })}
              </ol>
            ) : <Empty>No steps extracted</Empty>}
          </Card>
          <Card title="Evidence">{(d.citations ?? []).map((c: any, i: number) => <Cite key={i} c={c} />)}</Card>
        </div>
        <div className="grid content-start gap-4">
          <Card title={`Findings (${findings.length})`}>
            {findings.length ? findings.map((f: any) => (
              <a key={f.id} href={findingPage(org, f.ref)} className="mb-2 block rounded-md border border-zinc-200 p-2.5 hover:border-zinc-300 hover:bg-zinc-50">
                <div className="flex items-center gap-2"><span className="mono text-[11.5px] font-medium text-ray-700">{f.ref}</span><Sev s={f.severity} /><span className="text-[11px] text-zinc-500">{f.category}</span>{f.status !== 'Open' && <Chip t="na">{f.status}</Chip>}<span className="ml-auto"><Confidence c={f.confidence} /></span></div>
                <div className="mt-1 font-medium">{f.title}</div>
                <div className="text-[12px] text-zinc-600"><Md t={f.explanation?.scenario || f.description} /></div>
              </a>
            )) : <Empty>No findings</Empty>}
          </Card>
          <CryptoCard org={org} rows={e.data.crypto} empty="No crypto found in this endpoint's code" />
          <Card title={`Callers (${inbound.length})`}>
            {inbound.length ? inbound.map((x: any) => (
              <a key={x.key} href={href(org, 'endpoint', { key: x.from_endpoint ?? '' })} className="block truncate py-0.5 text-[12px] hover:underline">{x.from_service} <span className="mono text-zinc-400">{x.from_endpoint?.split('|').slice(1).join(' ')}</span></a>
            )) : <div className="text-zinc-400">{row.visibility === 'Public_Internet' ? 'Only external clients' : 'None found'}</div>}
          </Card>
          <Card title="Data access">
            {access.length ? access.map((a: any, i: number) => (
              <a key={i} href={href(org, 'datastore', { key: a.datastore })} className="flex gap-2 py-0.5 text-[12px] hover:underline"><span className="mono">{a.container}</span><span className="text-zinc-400">{a.operation} · {a.engine}</span></a>
            )) : <div className="text-zinc-400">None</div>}
          </Card>
        </div>
      </div>
    </div>
  );
}

function Control({ title, v, kind, obj, children, locked, base }: { title: string; v: string; kind: any; obj: any; children?: React.ReactNode; locked?: string[]; base: string }) {
  const isLocked = locked?.some((p) => p.startsWith(base));
  return (
    <Card title={title} right={<span className="flex items-center gap-1">{isLocked && <span title="Locked by human override">🔒</span>}<Source s={obj?.source} /></span>}>
      <Ctl kind={kind} v={v} />
      <div className="mt-2 flex flex-col gap-1">{children}</div>
      {obj?.notes && <div className="mt-1 text-[12px] text-zinc-500">{obj.notes}</div>}
      {obj?.citations?.[0] && <Cite c={obj.citations[0]} />}
    </Card>
  );
}

// ---------------------------------------------------------------- Datastore

export function DatastorePage({ org, k }: { org: string; k: string }) {
  const d = useApi(`${O(org)}/datastore?key=${encodeURIComponent(k)}`);
  if (!d.data) return <Loading error={d.error} />;
  const ds = d.data.data;
  const c = ds.connection ?? {};
  return (
    <div>
      <Header title={`${ds.engine} · ${ds.instance_name ?? 'default'}`} sub={<>owned by <a className="hover:underline" href={href(org, 'service', { name: ds.service })}>{ds.service}</a>{ds.shared_with?.length ? ` · shared with ${ds.shared_with.join(', ')}` : ''}</>} />
      <div className="grid grid-cols-3 gap-4 p-6">
        <div className="col-span-2 grid content-start gap-4">
          {(ds.containers ?? []).map((ct: any) => {
            const acc = (ds.access ?? []).filter((a: any) => a.container === ct.name);
            return (
              <Card key={ct.name} title={`${ct.kind} · ${ct.name}`} right={<span className="text-[11px] text-zinc-400">{ct.schema_source}{ct.primary_key ? ` · pk ${ct.primary_key}` : ''}</span>}>
                <div className="grid grid-cols-2 gap-4">
                  <Fields fields={ct.fields} empty="No columns extracted" />
                  <div>
                    <div className="label">Accessed by</div>
                    {acc.length ? acc.map((a: any, i: number) => (
                      <a key={i} href={href(org, 'endpoint', { key: a.endpoint })} className="mono block truncate text-[11px] hover:underline"><span className={a.operation === 'write' ? 'text-amber-700' : 'text-zinc-400'}>{a.operation}</span> {a.endpoint.split('|').slice(1).join(' ')}</a>
                    )) : <div className="text-zinc-400">No endpoint found</div>}
                    <OtherServices org={org} t={(d.data.tables ?? []).find((t: any) => t.container.toLowerCase() === String(ct.name).toLowerCase())} self={ds.key} />
                  </div>
                </div>
              </Card>
            );
          })}
          {!(ds.containers ?? []).length && <Empty>No tables or collections extracted</Empty>}
        </div>
        <div className="grid content-start gap-4">
          <Card title="Connection">
            <div className="grid gap-1.5">
              <div>Host: <span className="mono text-[12px]">{c.host?.value ?? 'Unknown'}</span></div>
              <div>TLS: <Chip t={c.tls === false ? 'bad' : c.tls ? 'good' : 'warn'}>{c.tls === false ? 'disabled' : c.tls ? 'enabled' : 'unknown'}</Chip></div>
              <div>Auth: {c.auth_method ?? 'Unknown'} · credentials from <b>{c.credential_source ?? 'Unknown'}</b></div>
              {c.has_literal_default_password && <Chip t="bad">literal default password in config</Chip>}
              <div>Encryption at rest: {ds.encryption_at_rest ?? 'Unknown'}</div>
            </div>
            {(c.citations ?? []).map((x: any, i: number) => <Cite key={i} c={x} />)}
          </Card>
          <CryptoCard org={org} rows={d.data.crypto} empty="No crypto found in the endpoints that write here" />
          <Card title={`Findings (${d.data.findings.length})`}>
            {d.data.findings.map((f: any) => (
              <a key={f.id} href={findingPage(org, f.ref)} className="mb-2 block rounded-md border border-zinc-200 p-2.5 hover:border-zinc-300 hover:bg-zinc-50">
                <div className="flex items-center gap-2"><span className="mono text-[11.5px] font-medium text-ray-700">{f.ref}</span><Sev s={f.severity} /><span className="text-[11px] text-zinc-500">{f.category}</span></div>
                <div className="mt-1 font-medium">{f.title}</div>
                <div className="text-[12px] text-zinc-600"><Md t={f.explanation?.scenario || f.description} /></div>
              </a>
            ))}
          </Card>
        </div>
      </div>
    </div>
  );
}

/** Endpoints of other data stores (other services) that use a table of the same name in the same engine. */
function OtherServices({ org, t, self }: { org: string; t: any; self: string }) {
  const uses = t ? [...t.writers.map((u: any) => ({ ...u, w: true })), ...t.readers].filter((u: any) => u.datastore !== self) : [];
  if (!uses.length) return null;
  return (
    <div className="mt-2">
      <div className="label">Same table in other services</div>
      {uses.map((u: any, i: number) => (
        <a key={i} href={href(org, 'endpoint', { key: u.endpoint })} className="mono block truncate text-[11px] hover:underline" title={u.datastore}>
          <span className={u.w ? 'text-amber-700' : 'text-zinc-400'}>{u.operation}</span> <span className="text-zinc-500">{u.service}</span> {u.endpoint.split('|').slice(1).join(' ')}
        </a>
      ))}
    </div>
  );
}

// ---------------------------------------------------------------- Coverage

export function Coverage({ org }: { org: string }) {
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
  const low = useMemo(() => (s.data ?? []).filter((x) => x.coverage && x.coverage.expected_endpoints > x.coverage.extracted_endpoints), [s.data]);
  return (
    <div>
      <Header title="Coverage & gaps" sub="What the model does not know yet. Give these to your agent (strataview_list_unresolved_calls)." />
      <div className="grid gap-4 p-6">
        <Card title={`Referenced but not uploaded (${um.data ? missing.length : '…'})`} right={<span className="text-[12px] text-zinc-500">Internal services the map calls but does not contain. Flows stop at them: upload these next.</span>}>
          {missing.length ? (
            <Table head={['Service', 'Calls', 'Called by', 'Data sent', 'Example call']} dense>
              {missing.map((x) => (
                <tr key={x.name}>
                  <td className="mono whitespace-nowrap text-[12px] font-medium">{x.name}</td>
                  <td className="tabular-nums">{x.calls}</td>
                  <td className="text-[12px]">{[...x.callers].map((c, i) => <span key={c}>{i > 0 && ', '}<a className="hover:underline" href={href(org, 'service', { name: c })}>{c}</a></span>)}</td>
                  <td>{x.sensitive ? <Chip t={['PII', 'PCI', 'Secret'].includes(x.sensitive) ? 'warn' : 'na'}>{x.sensitive}</Chip> : <span className="text-zinc-400">—</span>}</td>
                  <td className="mono max-w-72 truncate text-[11px]"><a className="hover:underline" href={href(org, 'endpoint', { key: x.sample.from_endpoint ?? '' })}><Method m={x.sample.method ?? x.sample.protocol} /> {x.sample.path ?? ''}</a></td>
                </tr>
              ))}
            </Table>
          ) : <Empty>{um.data ? 'Every called service is in the map' : '…'}</Empty>}
        </Card>
        <div className="grid grid-cols-2 gap-4">
          <Card title={`Unresolved calls (${e.data?.length ?? '…'})`}>
            {e.data?.length ? (
              <Table head={['From', 'Call', 'Why']} dense>
                {e.data.map((x) => (
                  <tr key={x.key}>
                    <td className="text-[12px]"><a className="hover:underline" href={href(org, 'endpoint', { key: x.from_endpoint ?? '' })}>{x.from_service}</a></td>
                    <td className="mono max-w-64 truncate text-[11px]"><Method m={x.method ?? x.protocol} /> {x.path ?? x.topic}</td>
                    <td className="text-[11px] text-zinc-500">{(x.resolution ?? []).slice(-1)[0]}</td>
                  </tr>
                ))}
              </Table>
            ) : <Empty>All calls resolved</Empty>}
          </Card>
          <Card title="Services with missing endpoints">
            {low.length ? low.map((x) => <div key={x.name}>{x.name}: {x.coverage.extracted_endpoints}/{x.coverage.expected_endpoints}</div>) : <Empty>Every service: extracted = expected</Empty>}
          </Card>
        </div>
        <Card title={`Coverage gaps (${gaps.data?.length ?? '…'})`} right={<span className="text-[12px] text-zinc-500">Not vulnerabilities: places no rule could look at.</span>}>
          {gaps.data?.length ? (
            <div className="grid grid-cols-[minmax(0,1fr)_440px] gap-4">
              <Table head={['', 'Gap', 'Service']} dense>
                {gaps.data.map((x) => (
                  <tr key={x.id} onClick={() => setGapSel(x.id)} className={cx('cursor-pointer', gapSel === x.id && '!bg-ray-50 shadow-[inset_2px_0_0_var(--color-ray-500)]')}>
                    <td className="w-20"><Sev s={x.severity} /></td>
                    <td><div className="font-medium">{x.title}</div><div className="line-clamp-1 text-[12px] text-zinc-500">{x.description}</div></td>
                    <td className="w-56 text-[12px]">{x.service}</td>
                  </tr>
                ))}
              </Table>
              <div className="rounded-md border border-zinc-200 p-4">
                {gaps.data.find((x) => x.id === gapSel)
                  ? <FindingDetail key={gapSel} org={org} f={gaps.data.find((x) => x.id === gapSel)} onChange={gaps.reload} />
                  : <div className="text-zinc-400">Select a gap to see what is missing and why it matters.</div>}
              </div>
            </div>
          ) : <Empty>No open coverage gaps</Empty>}
        </Card>
        <Card title="Ingest runs">
          <Table head={['Run', 'When', 'Connector', 'Agent', 'Repo', 'Commit', 'Mode', 'Summary']} dense>
            {(runs.data ?? []).map((r) => (
              <tr key={r.id}>
                <td className="tabular-nums">#{r.id}</td>
                <td className="text-[12px]">{new Date(r.created_at).toLocaleString()}</td>
                <td>{r.connector}</td>
                <td>{r.agent_name}</td>
                <td className="mono text-[11px]">{r.repo}</td>
                <td className="mono text-[11px]">{(r.commit_sha ?? '').slice(0, 8)}</td>
                <td>{r.mode}</td>
                <td className="text-[11px] text-zinc-500">{r.summary ? Object.entries(r.summary).filter(([, v]: any) => v && (v.added || v.changed || v.removed)).map(([k, v]: any) => `${k} +${v.added} ~${v.changed} -${v.removed}`).join(' · ') : ''}</td>
              </tr>
            ))}
          </Table>
        </Card>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- Settings

export function Settings({ org }: { org: string }) {
  const tax = useApi(`${O(org)}/taxonomy`);
  const [text, setText] = useState<string | null>(null);
  const [msg, setMsg] = useState('');
  const origin = location.origin.replace(':5173', ':4319');
  const mcp = JSON.stringify({ mcpServers: { strataview: { type: 'http', url: `${origin}/mcp/${org}` } } }, null, 2);
  const save = async () => {
    try {
      await api(`${O(org)}/taxonomy`, { method: 'PUT', body: text ?? JSON.stringify(tax.data) });
      setMsg('Saved. Findings recompute on next view.');
    } catch (e: any) {
      setMsg(String(e.message));
    }
  };
  return (
    <div>
      <Header title="Settings" sub={org} />
      <div className="grid grid-cols-2 gap-4 p-6">
        <Card title="Connect an agent (MCP)">
          <p className="mb-2 text-zinc-600">Add to <span className="mono">.mcp.json</span> in a repo, or run <span className="mono">claude mcp add --transport http strataview {origin}/mcp/{org}</span>. The agent opens a browser to sign in as you. Then ask it to run the <span className="mono">strataview-extract</span> skill. Tokens for CI and the CLI are under <a className="underline" href={href(org, 'tokens')}>Tokens</a>.</p>
          <pre className="mono overflow-auto rounded-md bg-bedrock p-3 text-[11px] leading-relaxed text-zinc-200">{mcp}</pre>
          <p className="mt-3 mb-1 text-zinc-600">Deterministic scan from CI:</p>
          <pre className="mono overflow-auto rounded-md bg-bedrock p-3 text-[11px] leading-relaxed text-zinc-200">{`npm run scan -- <repoDir> --out skeleton.json\nSTRATAVIEW_TOKEN=sv_… npm run push -- skeleton.json --server ${origin} --org ${org}`}</pre>
        </Card>
        <Card title="Taxonomy (trust boundaries, sensitivity dictionary, assignment rules)" className="col-span-2" right={<button onClick={save} className="rounded-md bg-zinc-900 px-3 py-1.5 font-medium text-white hover:bg-zinc-700">Save</button>}>
          {msg && <div className="mb-2 text-[12px] text-zinc-600">{msg}</div>}
          {tax.data ? <textarea className="mono h-[420px] w-full rounded-md border p-2 text-[11px]" value={text ?? JSON.stringify(tax.data, null, 2)} onChange={(e) => setText(e.target.value)} /> : <Loading error={tax.error} />}
        </Card>
      </div>
    </div>
  );
}
