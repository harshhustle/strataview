/**
 * Cryptography: the crypto inventory (CBOM) as a table, the post-quantum migration order, and a page per asset with the algorithm, where its key
 * comes from, what it protects and the findings against it.
 */
import { Fragment, useMemo, useState, type ReactNode } from 'react';
import { go, href, useApi } from './api.ts';
import { Card, Chip, Cite, Empty, Fields, Loading, SensTag, Sev, Source, Stat, Stats, cx } from './ui.tsx';
import { Header } from './pages.tsx';
import { findingPage } from './findings.tsx';

const O = (org: string) => `/orgs/${encodeURIComponent(org)}`;
const SEV_RANK: Record<string, number> = { Critical: 0, High: 1, Medium: 2, Low: 3 };

export const cryptoPage = (org: string, key: string) => href(org, 'crypto-asset', { key });

const TYPE: Record<string, string> = { algorithm: 'Algorithm', protocol: 'Protocol', certificate: 'Certificate', 'related-crypto-material': 'Key material' };
const PRIMITIVE: Record<string, string> = {
  'block-cipher': 'Block cipher', 'stream-cipher': 'Stream cipher', ae: 'Authenticated encryption', pke: 'Public-key encryption', signature: 'Digital signature',
  mac: 'Message authentication code', hash: 'Hash', kdf: 'Key derivation / password hash', 'key-agree': 'Key agreement', kem: 'Key encapsulation', drbg: 'Random number generator', xof: 'Extendable-output hash',
};
const PURPOSE: Record<string, string> = {
  password_hash: 'Password hashing', token_signing: 'Token signing', token_verification: 'Token verification', transport: 'Transport security', field_encryption: 'Data encryption',
  integrity: 'Integrity', secret_generation: 'Secret generation', id_generation: 'ID generation', non_security: 'Not security', Unknown: 'Unknown',
};
const BOUND: Record<string, string> = { endpoint: 'Endpoint', outbound_call: 'Outbound call', datastore: 'Data store' };

/** Key source as a signal: managed outside the code is good, in the code or repository is bad. */
function KeyChip({ label, managed }: { label: string; managed: boolean | null }) {
  if (label === 'No key') return <span className="text-[12px] text-zinc-400">No key</span>;
  const t = label === 'Unknown' ? 'warn' : managed ? 'good' : /Hard-coded|committed/.test(label) ? 'bad' : 'warn';
  return <Chip t={t}>{label}</Chip>;
}
function Quantum({ q }: { q: boolean | string | null }) {
  if (q === true) return <span className="text-[12px] text-emerald-700">Yes</span>;
  if (q === false) return <span className="text-[12px] text-amber-800">No</span>;
  return <span className="text-[12px] text-zinc-400">Unknown</span>;
}

// ---------------------------------------------------------------- Inventory

type Row = {
  key: string; service: string; name: string; asset_type: string; primitive: string | null; algorithm: string | null; key_size: number | null; library: string | null;
  purpose: string; quantum_safe: boolean | string | null; source: string; key_source: string; key_managed: boolean | null; bound_kind: string | null; bound_label: string | null;
  location: string | null; findings: number; worst: string | null;
};

const cbomLink = (org: string) => <a href={`/api/v1${O(org)}/cbom?format=cyclonedx-1.6`} download={`${org}-cbom.json`} className="rounded-md border border-zinc-300 bg-surface px-2.5 py-1 text-[12.5px] hover:border-zinc-400 hover:bg-zinc-50">Download CBOM (CycloneDX 1.6)</a>;
function Tabs({ org, on }: { org: string; on: 'inventory' | 'pq' }) {
  const T = ({ k, label, to }: { k: string; label: string; to: string }) => (
    <a href={to} aria-current={on === k ? 'page' : undefined} className={cx('-mb-px border-b-2 px-1 py-2 text-[13px]', on === k ? 'border-ray-500 font-medium text-zinc-950' : 'border-transparent text-zinc-500 hover:text-zinc-900')}>{label}</a>
  );
  return <nav className="flex gap-5 border-b border-zinc-200 px-6"><T k="inventory" label="Inventory" to={href(org, 'crypto')} /><T k="pq" label="Post-quantum migration" to={href(org, 'crypto', { view: 'pq' })} /></nav>;
}

export function CryptoPage({ org, params }: { org: string; params: URLSearchParams }) {
  return params.get('view') === 'pq' ? <Migration org={org} /> : <Inventory org={org} params={params} />;
}

// ---------------------------------------------------------------- Post-quantum migration

type MRow = Row & { usage: string; wave: string; reason: string; replacement: string; sensitive_until: number | null; data: { name: string; tag: string; where: string }[] | null; data_total: number; public: boolean };
const WAVE: Record<string, { title: string; text: string; t?: 'bad' | 'warn' }> = {
  first: { title: 'Migrate first', text: 'Encrypts data that will still be sensitive when these algorithms are retired. Someone can record it now and decrypt it later.', t: 'bad' },
  next: { title: 'Migrate next', text: 'Encrypts data that is short-lived, or has no sensitive fields recorded.', t: 'warn' },
  unknown: { title: 'Needs an answer', text: 'We cannot rank these until someone says what they encrypt. Your coding agent can: strataview_list_crypto_gaps lists them.', t: 'warn' },
  later: { title: 'Migrate later', text: 'Signatures and certificates. Recording them today gains an attacker nothing, so they only need replacing before the deadline.' },
};

function Migration({ org }: { org: string }) {
  const r = useApi<any>(`${O(org)}/crypto/migration`);
  const d = r.data;
  const life = d ? Object.entries(d.lifetimes as Record<string, number>).map(([k, v]) => `${k} ${v} ${v === 1 ? 'year' : 'years'}`).join(', ') : '';
  return (
    <div className="flex h-full flex-col">
      <Header title="Cryptography" sub={d ? `${d.rows.length} assets use algorithms a quantum computer could break` : ''} right={cbomLink(org)} />
      <Tabs org={org} on="pq" />
      {!d ? <Loading error={r.error} /> : (
        <div className="min-h-0 flex-1 overflow-auto px-6 pb-6 pt-4">
          <Stats cols={5}>
            {['first', 'next', 'unknown', 'later'].map((w) => <a key={w} href={`#wave-${w}`} onClick={(e) => { e.preventDefault(); document.getElementById(`wave-${w}`)?.scrollIntoView({ behavior: 'smooth' }); }} className="hover:bg-zinc-50"><Stat label={WAVE[w].title} value={d.counts[w]} t={d.counts[w] ? WAVE[w].t : undefined} /></a>)}
            <Stat label="Already quantum-safe" value={d.counts.safe} sub={d.counts.not_assessed ? `${d.counts.not_assessed} more not assessed` : undefined} />
          </Stats>
          <p className="mt-3 max-w-[90ch] text-[13px] text-zinc-600">
            NIST deprecates RSA, elliptic-curve and Diffie-Hellman algorithms after <b>{d.timeline.deprecated_after}</b> and disallows them after <b>{d.timeline.disallowed_after}</b>, at any key size (<a className="text-ray-700 hover:underline" href={d.timeline.url} target="_blank" rel="noreferrer">{d.timeline.source}</a>).
            {' '}The order assumes data stays sensitive for: {life}. Change this with <code className="mono rounded bg-zinc-100 px-1 text-[12px]">data_lifetime_years</code> in <a className="text-ray-700 hover:underline" href={href(org, 'settings')}>Settings</a>.
          </p>
          {!d.rows.length && <Empty>No quantum-vulnerable crypto found{d.counts.not_assessed ? `; ${d.counts.not_assessed} assets are not assessed` : ''}.</Empty>}
          {['first', 'next', 'unknown', 'later'].map((w) => {
            const rows: MRow[] = d.rows.filter((x: MRow) => x.wave === w);
            if (!rows.length) return null;
            return (
              <section key={w} id={`wave-${w}`} className="mt-6">
                <h2 className="text-[15px] font-semibold text-zinc-950">{WAVE[w].title} <span className="font-normal text-zinc-500">{rows.length}</span></h2>
                <p className="mb-2 max-w-[90ch] text-[12.5px] text-zinc-600">{WAVE[w].text}</p>
                <table className="w-full min-w-[980px] table-fixed border-separate border-spacing-0 text-[13px]">
                  <colgroup><col className="w-[24%]" /><col className="w-[22%]" /><col className="w-[30%]" /><col className="w-[24%]" /></colgroup>
                  <thead><tr>{['Asset', 'Used in', w === 'later' ? 'Why later' : 'Data and why', 'Replace with'].map((h) => <th key={h} className="border-b border-zinc-200 px-2 py-2 text-left text-[12px] font-medium text-zinc-500">{h}</th>)}</tr></thead>
                  <tbody>
                    {rows.map((x) => (
                      <tr key={x.key} className="align-top hover:bg-ray-50/60">
                        <td className="border-b border-zinc-100 px-2 py-2">
                          <a className="mono block truncate font-medium text-ray-700 hover:underline" title={x.name} href={cryptoPage(org, x.key)}>{x.name}</a>
                          <div className="truncate text-[11.5px] text-zinc-500">{TYPE[x.asset_type] ?? x.asset_type}{x.purpose !== 'Unknown' ? ` · ${PURPOSE[x.purpose] ?? x.purpose}` : ''}</div>
                        </td>
                        <td className="border-b border-zinc-100 px-2 py-2">
                          <div className="truncate" title={x.service}>{x.service}{x.public && <span className="ml-1.5"><Chip t="warn">public</Chip></span>}</div>
                          <div className="mono truncate text-[11.5px] text-zinc-500" title={x.bound_label ?? x.location ?? ''}>{x.bound_label ?? x.location ?? ''}</div>
                        </td>
                        <td className="border-b border-zinc-100 px-2 py-2">
                          {w !== 'later' && x.data && x.data.length > 0 && (
                            <div className="mb-1 flex flex-wrap gap-1">
                              {x.data.slice(0, 4).map((f, i) => <span key={i} className="inline-flex items-center gap-1 text-[12px]" title={f.where}><span className="mono">{f.name}</span><SensTag s={f.tag} /></span>)}
                              {x.data_total > 4 && <span className="text-[12px] text-zinc-500">and {x.data_total - 4} more</span>}
                            </div>
                          )}
                          <div className="text-[12px] text-zinc-600">{x.reason}</div>
                        </td>
                        <td className="border-b border-zinc-100 px-2 py-2 text-[12.5px] text-zinc-800">{x.replacement}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </section>
            );
          })}
        </div>
      )}
    </div>
  );
}

/** Crypto used by an endpoint or around a data store, for their pages and the flow panel. */
export function CryptoCard({ org, rows, empty }: { org: string; rows: (Row & { via: string | null })[]; empty?: string }) {
  if (!rows?.length && !empty) return null;
  return (
    <Card title={`Cryptography (${rows.length})`}>
      {rows.length ? (
        <ul className="space-y-2">
          {rows.map((x) => (
            <li key={x.key} className="min-w-0">
              <div className="flex items-center gap-2">
                <a className="mono min-w-0 truncate text-[12.5px] font-medium text-ray-700 hover:underline" title={x.name} href={cryptoPage(org, x.key)}>{x.name}</a>
                {x.worst && <Sev s={x.worst} />}
              </div>
              <div className="text-[11.5px] text-zinc-500">
                {x.purpose === 'Unknown' ? 'Purpose unknown' : PURPOSE[x.purpose] ?? x.purpose}{x.key_source !== 'No key' && x.key_source !== 'Unknown' ? ` · key: ${x.key_source.toLowerCase()}` : ''}{x.quantum_safe === false ? ' · not quantum-safe' : ''}
              </div>
              {x.via && <div className="mono truncate text-[11px] text-zinc-500" title={x.via}>in {x.via}</div>}
            </li>
          ))}
        </ul>
      ) : <div className="text-[12.5px] text-zinc-500">{empty}</div>}
    </Card>
  );
}

function Inventory({ org, params }: { org: string; params: URLSearchParams }) {
  const r = useApi<Row[]>(`${O(org)}/crypto/inventory`);
  const [text, setText] = useState('');
  const [f, setF] = useState<Record<string, string>>(() => Object.fromEntries(['service', 'purpose', 'type', 'key', 'state'].flatMap((k) => (params.get(k) ? [[k, params.get(k)!]] : []))));
  const data = r.data ?? [];
  const set = (k: string, v: string) => setF((x) => { const n = { ...x }; if (v) n[k] = v; else delete n[k]; return n; });
  const opts = useMemo(() => {
    const u = (fn: (x: Row) => string) => [...new Set(data.map(fn))].sort();
    return { service: u((x) => x.service), purpose: u((x) => x.purpose), type: u((x) => x.asset_type), key: u((x) => x.key_source) };
  }, [data]);
  const rows = data.filter((x) =>
    (!f.service || x.service === f.service) && (!f.purpose || x.purpose === f.purpose) && (!f.type || x.asset_type === f.type) && (!f.key || x.key_source === f.key) &&
    (!f.state || (f.state === 'findings' ? x.findings > 0 : f.state === 'in_code' ? /Hard-coded|committed/.test(x.key_source) : f.state === 'unbound' ? !x.bound_kind : f.state === 'not_quantum_safe' ? x.quantum_safe === false : true)) &&
    (!text || `${x.name} ${x.service} ${x.algorithm ?? ''} ${x.library ?? ''} ${x.location ?? ''} ${x.bound_label ?? ''}`.toLowerCase().includes(text.toLowerCase())));
  const stat = {
    findings: data.filter((x) => x.findings > 0).length,
    hardcoded: data.filter((x) => /Hard-coded|committed/.test(x.key_source)).length,
    unbound: data.filter((x) => !x.bound_kind).length,
    pq: data.filter((x) => x.quantum_safe === false).length,
  };
  const Select = ({ k, label, o, fmt }: { k: string; label: string; o: string[]; fmt?: (v: string) => string }) => (
    <select aria-label={label} value={f[k] ?? ''} onChange={(e) => set(k, e.target.value)} className={cx('h-8 rounded-md border bg-surface px-2 text-[12.5px]', f[k] ? 'border-ray-400 text-ray-800' : 'border-zinc-300')}>
      <option value="">{label}: all</option>
      {o.map((v) => <option key={v} value={v}>{fmt ? fmt(v) : v}</option>)}
    </select>
  );
  const Tile = ({ state, label, value, t }: { state: string; label: string; value: number; t?: 'bad' | 'warn' }) => (
    <button onClick={() => set('state', f.state === state ? '' : state)} className={cx('text-left hover:bg-zinc-50', f.state === state && 'bg-ray-50')}>
      <Stat label={label} value={value} t={value ? t : undefined} />
    </button>
  );

  return (
    <div className="flex h-full flex-col">
      <Header
        title="Cryptography"
        sub={r.data ? `${data.length} crypto assets in ${new Set(data.map((x) => x.service)).size} services: algorithms, protocols, certificates and key material` : ''}
        right={cbomLink(org)}
      />
      <Tabs org={org} on="inventory" />
      <div className="px-6 pt-4">
        <Stats cols={5}>
          <button onClick={() => set('state', '')} className={cx('text-left hover:bg-zinc-50', !f.state && 'bg-ray-50')}><Stat label="All assets" value={data.length} /></button>
          <Tile state="findings" label="With open findings" value={stat.findings} t="bad" />
          <Tile state="in_code" label="Keys in code or repo" value={stat.hardcoded} t="bad" />
          <Tile state="unbound" label="Not linked to an endpoint" value={stat.unbound} t="warn" />
          <Tile state="not_quantum_safe" label="Not quantum-safe" value={stat.pq} t="warn" />
        </Stats>
      </div>
      <div className="flex flex-wrap items-center gap-2 px-6 py-3">
        <input value={text} onChange={(e) => setText(e.target.value)} placeholder="Search name, algorithm, library, file…" className="h-8 w-72 rounded-md border border-zinc-300 bg-surface px-2.5 text-[12.5px]" />
        <Select k="type" label="Type" o={opts.type} fmt={(v) => TYPE[v] ?? v} />
        <Select k="purpose" label="Purpose" o={opts.purpose} fmt={(v) => PURPOSE[v] ?? v} />
        <Select k="key" label="Key source" o={opts.key} />
        <Select k="service" label="Service" o={opts.service} />
        {(Object.keys(f).length > 0 || text) && <button onClick={() => { setF({}); setText(''); }} className="text-[12px] text-zinc-500 hover:underline">Clear filters</button>}
        <span className="ml-auto text-[12px] text-zinc-500">{rows.length} shown</span>
      </div>
      <div className="min-h-0 flex-1 overflow-auto px-6 pb-6">
        {!r.data ? <Loading error={r.error} /> : (
          <table className="w-full min-w-[1120px] table-fixed border-separate border-spacing-0 text-[13px]">
            <colgroup><col className="min-w-64" /><col className="w-36" /><col className="w-48" /><col className="w-44" /><col className="w-48" /><col className="w-24" /><col className="w-24" /></colgroup>
            <thead className="sticky top-0 z-10 bg-surface">
              <tr>{['Asset', 'Purpose', 'Service', 'Key source', 'Protects', 'Quantum-safe', 'Findings'].map((h) => <th key={h} className="border-b border-zinc-200 px-2 py-2 text-left text-[11.5px] font-medium uppercase tracking-wide text-zinc-500">{h}</th>)}</tr>
            </thead>
            <tbody>
              {rows.map((x) => (
                <tr key={x.key} onClick={() => go(org, 'crypto-asset', { key: x.key })} className="cursor-pointer hover:bg-ray-50/60">
                  <td className="border-b border-zinc-100 px-2 py-2">
                    <div className="mono truncate font-medium text-zinc-900" title={x.name}>{x.name}</div>
                    <div className="truncate text-[11.5px] text-zinc-500">{TYPE[x.asset_type] ?? x.asset_type}{x.primitive ? ` · ${PRIMITIVE[x.primitive] ?? x.primitive}` : ''}{x.library ? ` · ${x.library}` : ''}</div>
                  </td>
                  <td className="border-b border-zinc-100 px-2 py-2 text-[12px]">{x.purpose === 'Unknown' ? <span className="text-zinc-400">Unknown</span> : PURPOSE[x.purpose] ?? x.purpose}</td>
                  <td className="truncate border-b border-zinc-100 px-2 py-2 text-[12px]" title={x.service}>{x.service}</td>
                  <td className="border-b border-zinc-100 px-2 py-2"><KeyChip label={x.key_source} managed={x.key_managed} /></td>
                  <td className="border-b border-zinc-100 px-2 py-2">
                    {x.bound_label ? <><div className="mono truncate text-[12px]" title={x.bound_label}>{x.bound_label}</div><div className="text-[11px] text-zinc-500">{BOUND[x.bound_kind!] ?? x.bound_kind}</div></> : <span className="text-[12px] text-zinc-400">Not linked</span>}
                  </td>
                  <td className="border-b border-zinc-100 px-2 py-2"><Quantum q={x.quantum_safe} /></td>
                  <td className="border-b border-zinc-100 px-2 py-2">{x.findings ? <span className="inline-flex items-center gap-1.5"><Sev s={x.worst} />{x.findings > 1 && <span className="text-[11px] text-zinc-500">×{x.findings}</span>}</span> : <span className="text-[12px] text-zinc-400">None</span>}</td>
                </tr>
              ))}
              {!rows.length && <tr><td colSpan={7}><Empty>{data.length ? 'No crypto assets match these filters' : 'No crypto assets yet. Scan a repository or import a CBOM (see the README).'}</Empty></td></tr>}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- Asset page

function Dl({ rows }: { rows: [string, ReactNode][] }) {
  const shown = rows.filter(([, v]) => v != null && v !== '' && v !== false);
  if (!shown.length) return <div className="text-zinc-400">Nothing recorded</div>;
  return (
    <dl className="grid grid-cols-[140px_minmax(0,1fr)] gap-x-3 gap-y-2 text-[13px]">
      {shown.map(([k, v]) => <Fragment key={k}><dt className="text-zinc-500">{k}</dt><dd className="min-w-0 break-words text-zinc-800">{v}</dd></Fragment>)}
    </dl>
  );
}
const yesNo = (v: unknown, bad: 'true' | 'false') => (v == null ? null : <Chip t={String(v) === bad ? 'bad' : 'good'}>{v ? 'Yes' : 'No'}</Chip>);
const unk = (v: any): any => (v == null || v === '' || v === 'Unknown' ? null : v);

function SensList({ items }: { items: { name: string; sensitivity: string; where: string }[] }) {
  if (!items?.length) return null;
  return (
    <div className="mt-3">
      <div className="mb-1 text-[12px] font-medium text-zinc-600">Sensitive data here</div>
      <div className="flex flex-wrap gap-1.5">
        {items.map((s, i) => <span key={i} className="inline-flex items-center gap-1 rounded-md border border-zinc-200 bg-zinc-50 px-1.5 py-0.5 text-[12px]"><span className="mono">{s.name}</span><SensTag s={s.sensitivity} /><span className="text-[10.5px] text-zinc-400">{s.where}</span></span>)}
      </div>
    </div>
  );
}

function Protects({ org, p }: { org: string; p: any }) {
  if (!p) {
    return (
      <p className="text-zinc-600">
        Not linked to an endpoint, outbound call or data store yet, so we can't say which data it protects. Your coding agent can fill this in:
        the MCP tool <code className="mono rounded bg-zinc-100 px-1 text-[12px]">strataview_list_crypto_gaps</code> lists assets like this one with their code locations.
      </p>
    );
  }
  if (p.missing) return <p className="text-zinc-600">Linked to <span className="mono">{p.label}</span>, which is no longer in the model.</p>;
  if (p.kind === 'endpoint') {
    return (
      <div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-[12px] text-zinc-500">Endpoint</span>
          <a className="mono font-medium text-ray-700 hover:underline" href={href(org, 'endpoint', { key: p.key })}>{p.label}</a>
          {['Public_Internet', 'Partner_External'].includes(p.visibility) ? <Chip t="warn">public{p.exposure ? ` (${p.exposure})` : ''}</Chip> : <span className="text-[12px] text-zinc-500">{p.visibility}</span>}
          <a className="text-[12px] text-ray-700 hover:underline" href={href(org, 'flow', { key: p.key })}>View request flow →</a>
        </div>
        <SensList items={p.sensitive} />
        <div className="mt-3 grid grid-cols-2 gap-3">
          <div><div className="mb-1 text-[12px] font-medium text-zinc-600">Request</div><Fields fields={p.request} empty="Not extracted" /></div>
          <div><div className="mb-1 text-[12px] font-medium text-zinc-600">Response</div><Fields fields={p.response} empty="Not extracted" /></div>
        </div>
        {p.access?.length > 0 && (
          <div className="mt-3">
            <div className="mb-1 text-[12px] font-medium text-zinc-600">Data stores this endpoint touches</div>
            {p.access.map((a: any, i: number) => (
              <div key={i} className="mb-2 rounded-md border border-zinc-200 p-2">
                <a className="hover:underline" href={href(org, 'datastore', { key: a.datastore })}><span className="mono">{a.container}</span> <span className="text-[12px] text-zinc-500">{a.operation} · {a.engine}</span></a>
                <div className="mt-1"><Fields fields={a.fields} empty="No columns extracted" /></div>
              </div>
            ))}
          </div>
        )}
      </div>
    );
  }
  if (p.kind === 'outbound_call') {
    return (
      <div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-[12px] text-zinc-500">Outbound call</span>
          <span className="mono font-medium">{p.label}</span>
          {p.to_endpoint && <a className="text-[12px] text-ray-700 hover:underline" href={href(org, 'endpoint', { key: p.to_endpoint })}>Open target →</a>}
          {p.tls != null && <Chip t={p.tls ? 'good' : 'warn'}>{p.tls ? 'TLS' : 'no TLS'}</Chip>}
        </div>
        {p.from_endpoint && <div className="mt-1 text-[12px] text-zinc-500">Made while handling <a className="mono text-ray-700 hover:underline" href={href(org, 'endpoint', { key: p.from_endpoint })}>{p.from_endpoint.split('|').slice(1).join(' ')}</a></div>}
        <SensList items={p.sensitive} />
        <div className="mt-3 grid grid-cols-2 gap-3">
          <div><div className="mb-1 text-[12px] font-medium text-zinc-600">Sends</div><Fields fields={p.request} empty="Not extracted" /></div>
          <div><div className="mb-1 text-[12px] font-medium text-zinc-600">Receives</div><Fields fields={p.response} empty="Not extracted" /></div>
        </div>
      </div>
    );
  }
  return (
    <div>
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-[12px] text-zinc-500">Data store</span>
        <a className="font-medium text-ray-700 hover:underline" href={href(org, 'datastore', { key: p.key })}>{p.label}</a>
      </div>
      <SensList items={p.sensitive} />
      {(p.containers ?? []).map((c: any) => <div key={c.name} className="mt-2 rounded-md border border-zinc-200 p-2"><div className="mono mb-1">{c.name} <span className="text-[11px] text-zinc-400">{c.kind}</span></div><Fields fields={c.fields} empty="No columns extracted" /></div>)}
    </div>
  );
}

export function CryptoAssetPage({ org, k }: { org: string; k: string }) {
  const r = useApi<any>(`${O(org)}/crypto/asset?key=${encodeURIComponent(k)}`);
  if (!r.data) return <Loading error={r.error?.startsWith('404') ? 'This crypto asset is not in the model any more (a re-scan may have moved or removed it).' : r.error} />;
  const { asset: a, purpose, key_source: ks, protects, encrypted_fields, related, findings, migration } = r.data;
  const open = findings.filter((f: any) => f.status === 'Open');
  const worst = [...open].sort((x: any, y: any) => SEV_RANK[x.severity] - SEV_RANK[y.severity])[0]?.severity;

  const algorithm: [string, ReactNode][] = a.asset_type === 'protocol' ? [
    ['Protocol', unk(a.protocol) && String(a.protocol).toUpperCase()], ['Version', unk(a.version)], ['Cipher suites', a.cipher_suites?.length ? <span className="mono text-[12px]">{a.cipher_suites.join(', ')}</span> : null],
    ['Certificate checks', yesNo(a.certificate_validation, 'false')], ['Hostname checks', yesNo(a.hostname_verification, 'false')],
  ] : a.asset_type === 'certificate' ? [
    ['Public key', unk(a.algorithm) && <span className="mono">{[a.algorithm, a.key_size, unk(a.curve)].filter(Boolean).join(' · ')}</span>],
    ['Subject', unk(a.certificate?.subject)], ['Issuer', unk(a.certificate?.issuer)], ['Valid from', unk(a.certificate?.not_before)], ['Valid until', unk(a.certificate?.not_after)],
    ['Signature algorithm', unk(a.certificate?.signature_algorithm)], ['Format', unk(a.certificate?.format)],
  ] : [
    ['Algorithm', unk(a.algorithm) ? <span className="mono">{a.algorithm}</span> : <span className="text-amber-800">Unknown</span>],
    ['Primitive', unk(a.primitive) && (PRIMITIVE[a.primitive] ?? a.primitive)],
    ['Key size', a.key_size != null ? `${a.key_size} bits` : null], ['Curve', unk(a.curve)], ['Mode', unk(a.mode) && String(a.mode).toUpperCase()], ['Padding', unk(a.padding)],
    ['Digest', unk(a.hash)], ['Iterations', a.iterations], ['Cost', a.cost], ['Static IV', a.static_iv ? <Chip t="bad">constant IV or nonce</Chip> : null],
    ['Operations', a.crypto_functions?.length ? a.crypto_functions.join(', ') : null], ['OID', unk(a.oid) && <span className="mono">{a.oid}</span>],
  ];
  if (a.jwt) algorithm.push(['JWT verified', yesNo(a.jwt.verifies, 'false')], ['JWT algorithms', a.jwt.algorithms?.length ? a.jwt.algorithms.join(', ') : a.jwt.algorithms === null ? <Chip t="warn">no allow-list</Chip> : null], ['Accepts alg none', a.jwt.accepts_none ? <Chip t="bad">yes</Chip> : null]);
  algorithm.push(['Library', unk(a.library) && <span className="mono">{a.library}</span>], ['Quantum-safe', <Quantum q={a.quantum_safe ?? 'Unknown'} />]);

  return (
    <div>
      <div className="border-b border-zinc-200 px-6 pb-4 pt-5">
        <div className="flex items-center gap-1.5 text-[12px] text-zinc-500">
          <a href={href(org, 'crypto')} className="hover:underline">Cryptography</a> /
          <a href={href(org, 'crypto', { service: a.service })} className="hover:underline">{a.service}</a>
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <span className="rounded-md bg-zinc-100 px-1.5 py-0.5 text-[11.5px] font-medium text-zinc-700">{TYPE[a.asset_type] ?? a.asset_type}</span>
          {worst ? <Sev s={worst} /> : <span className="text-[12px] text-emerald-700">No open findings</span>}
          <Source s={a.source} />
        </div>
        <h1 className="mono mt-2 text-[22px] font-semibold leading-tight tracking-[-0.015em] text-zinc-950">{a.name}</h1>
        <div className="mt-1 text-zinc-600">{purpose.label} in <a className="hover:underline" href={href(org, 'service', { name: a.service })}>{a.service}</a></div>
      </div>

      <div className="grid grid-cols-[minmax(0,1fr)_340px] gap-4 p-6">
        <div className="grid content-start gap-4">
          <Card title="What it is used for">
            <p className="text-[14px] leading-relaxed text-zinc-800">{purpose.text}</p>
            {a.notes && <p className="mt-2 text-zinc-600">{a.notes}</p>}
          </Card>
          <Card title={a.asset_type === 'protocol' ? 'Protocol' : a.asset_type === 'certificate' ? 'Certificate' : a.asset_type === 'related-crypto-material' ? 'Algorithm it is for' : 'Algorithm'}>
            <Dl rows={algorithm} />
          </Card>
          <Card title="Key: where it comes from">
            <div className="flex flex-wrap items-center gap-2"><KeyChip label={ks.label} managed={ks.managed} /></div>
            {ks.note && <p className="mt-2 text-[12.5px] text-zinc-600">{ks.note}{ks.from && <>: <a className="mono text-ray-700 hover:underline" href={cryptoPage(org, ks.from)}>open the key material</a></>}</p>}
            {ks.label === 'Unknown' && <p className="mt-2 text-[12.5px] text-zinc-600">The scanner did not find where the key is loaded from. An agent or a person can record it.</p>}
            {/Hard-coded|committed/.test(ks.label) && <p className="mt-2 text-[12.5px] text-red-800">Anyone with read access to the code has the key. Move it to a secrets manager or environment variable and rotate it.</p>}
            {a.material && <div className="mt-3"><Dl rows={[['Material', unk(a.material.type)], ['Size', a.material.size != null ? `${a.material.size} bits` : null], ['Format', unk(a.material.format)]]} /></div>}
          </Card>
          <Card title="What it protects"><Protects org={org} p={protects} /></Card>
          {encrypted_fields.length > 0 && (
            <Card title="Stored fields marked encrypted in this service">
              <table className="w-full text-[13px]"><tbody>
                {encrypted_fields.map((x: any, i: number) => (
                  <tr key={i} className="border-b border-zinc-100 last:border-0">
                    <td className="py-1.5"><a className="mono hover:underline" href={href(org, 'datastore', { key: x.datastore })}>{x.container}.{x.field}</a> <SensTag s={x.sensitivity} /></td>
                    <td className="text-[12px] text-zinc-500">{x.engine}</td>
                    <td className="mono text-[12px]">{x.algorithm ?? 'algorithm not recorded'}</td>
                    <td className="text-[12px] text-zinc-500">{x.key_source ? `key: ${x.key_source}` : ''}</td>
                  </tr>
                ))}
              </tbody></table>
            </Card>
          )}
          <Card title={`Where it is in the code (${a.citations?.length ?? 0})`}>
            {a.citations?.length ? a.citations.map((c: any, i: number) => <Cite key={i} c={c} />) : <div className="text-zinc-400">No code location recorded</div>}
          </Card>
        </div>

        <div className="grid content-start gap-4">
          <Card title={`Findings (${findings.length})`}>
            {findings.length ? (
              <ul className="space-y-2">
                {findings.map((f: any) => (
                  <li key={f.id}>
                    <a href={findingPage(org, f.ref)} className="block rounded-md border border-zinc-200 p-2 hover:border-zinc-300 hover:bg-zinc-50">
                      <div className="flex items-center gap-2"><span className="mono text-[12px] font-medium text-ray-700">{f.ref}</span><Sev s={f.severity} />{f.status !== 'Open' && <span className="text-[11px] text-zinc-500">{f.status.replace('_', ' ')}</span>}</div>
                      <div className="mt-1 text-[13px] font-medium text-zinc-900">{f.title}</div>
                    </a>
                  </li>
                ))}
              </ul>
            ) : <div className="text-zinc-500">No rule fires on this asset.</div>}
          </Card>
          {migration && (
            <Card title="Post-quantum migration" right={<a className="text-[12px] text-ray-700 hover:underline" href={href(org, 'crypto', { view: 'pq' })}>See the order</a>}>
              <div className="font-medium text-zinc-900">{WAVE[migration.wave].title}</div>
              <p className="mt-1 text-[12.5px] text-zinc-600">{migration.reason}.</p>
              <p className="mt-2 text-[12.5px] text-zinc-600">Replace with: <span className="text-zinc-800">{migration.replacement}</span></p>
            </Card>
          )}
          {related.length > 0 && (
            <Card title="Related crypto in the same file">
              <ul className="space-y-1.5">
                {related.map((x: any) => (
                  <li key={x.key}><a className="mono text-[12.5px] text-ray-700 hover:underline" href={cryptoPage(org, x.key)}>{x.name}</a> <span className="text-[11.5px] text-zinc-500">{TYPE[x.asset_type] ?? x.asset_type}{x.purpose !== 'Unknown' ? ` · ${PURPOSE[x.purpose] ?? x.purpose}` : ''}</span></li>
                ))}
              </ul>
            </Card>
          )}
          <Card title="Details">
            <Dl rows={[
              ['Service', <a className="hover:underline" href={href(org, 'service', { name: a.service })}>{a.service}</a>],
              ['Purpose', purpose.label],
              ['Found by', <>{a.source === 'import' ? `CBOM import${a.tool ? ` (${a.tool})` : ''}` : a.source === 'llm' ? 'Agent' : a.source === 'human' ? 'A person' : 'Scanner'}</>],
              ['Key', <span className="mono break-all text-[11.5px] text-zinc-500">{a.key}</span>],
            ]} />
          </Card>
        </div>
      </div>
    </div>
  );
}
