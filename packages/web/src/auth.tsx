/** Sign-in, the MCP consent screen, personal access tokens and members. */
import { useEffect, useState, type ReactNode } from 'react';
import { api, useApi } from './api.ts';
import { Body, Btn, Code, Header, Loading, Logo, Panel, Section, Table, cx } from './ui.tsx';

export interface Me {
  id: string;
  email: string;
  name: string;
  via: 'session' | 'token' | 'oauth' | 'open';
  off: boolean;
  all_orgs: Role | null;
  orgs: Record<string, Role>;
}
export type Role = 'admin' | 'editor' | 'viewer';
export interface AuthConfig { off: boolean; local: boolean; sso: { name: string } | null; setup: boolean; mcp: string }

/** Better Auth's own endpoints, under /api/auth. */
async function authCall<T = any>(path: string, body?: unknown, method = body === undefined ? 'GET' : 'POST'): Promise<T> {
  const res = await fetch(`/api/auth${path}`, {
    method,
    headers: body === undefined ? undefined : { 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: 'same-origin',
  });
  const text = await res.text();
  const data = text ? JSON.parse(text) : {};
  if (!res.ok) throw new Error(data.message ?? data.error_description ?? data.error ?? `${res.status}`);
  return data;
}
export const signOut = async () => {
  await authCall('/sign-out', {});
  location.href = '/';
};
export const isAdmin = (me: Me | null | undefined) => !!me && (me.all_orgs === 'admin' || Object.values(me.orgs).includes('admin'));

const input = 'h-10 w-full rounded-lg border px-3';
const primary = 'h-10 w-full rounded-lg bg-zinc-900 px-3 font-medium text-white hover:bg-zinc-700 disabled:opacity-50';

function Shell({ children, title, sub }: { children: ReactNode; title: string; sub?: ReactNode }) {
  return (
    <div className="flex h-full flex-col items-center justify-center gap-7 bg-paper px-4">
      <div className="flex items-center gap-2.5">
        <Logo size={26} />
        <span className="text-[18px] font-semibold tracking-[-0.015em] text-zinc-950">Strata<span className="font-normal text-zinc-500">View</span></span>
      </div>
      <div className="sv-rise w-full max-w-[400px] rounded-2xl border border-zinc-200 bg-surface p-8 shadow-[0_16px_40px_-20px_oklch(0.2_0.02_260/0.25)]">
        <h1 className="text-[20px] font-semibold tracking-[-0.015em] text-zinc-950">{title}</h1>
        {sub && <p className="mt-1 text-zinc-500">{sub}</p>}
        <div className="mt-6">{children}</div>
      </div>
      <p className="text-[12.5px] text-zinc-500">Self-hosted. Your code and model stay on this server.</p>
    </div>
  );
}

/**
 * Sign in or, on a fresh install, create the first (admin) account. When an MCP client sent the person here,
 * the signed oauth_query goes along so Better Auth continues the authorization afterwards.
 */
export function SignIn({ oauth }: { oauth?: string }) {
  const [c, setC] = useState<AuthConfig | null>(null);
  const [mode, setMode] = useState<'in' | 'up'>('in');
  const [f, setF] = useState({ name: '', email: '', password: '' });
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    fetch('/api/auth-config').then((r) => r.json()).then((x: AuthConfig) => { setC(x); if (x.setup) setMode('up'); });
  }, []);
  const after = (r: any) => {
    if (r?.url && r.redirect !== false) location.href = r.url;
    else location.href = oauth ? `/login?${oauth}` : '/';
  };
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr('');
    setBusy(true);
    try {
      const extra = oauth ? { oauth_query: oauth } : {};
      after(mode === 'up'
        ? await authCall('/sign-up/email', { name: f.name || f.email.split('@')[0], email: f.email, password: f.password, ...extra })
        : await authCall('/sign-in/email', { email: f.email, password: f.password, ...extra }));
    } catch (x: any) {
      setErr(x.message);
      setBusy(false);
    }
  };
  const sso = async () => {
    setBusy(true);
    try {
      after(await authCall('/sign-in/social', { provider: 'sso', callbackURL: oauth ? `/login?${oauth}` : '/', ...(oauth ? { oauth_query: oauth } : {}) }));
    } catch (x: any) {
      setErr(x.message);
      setBusy(false);
    }
  };
  if (!c) return <Shell title="Loading…"><span /></Shell>;
  const title = c.setup ? 'Create the admin account' : mode === 'up' ? 'Create your account' : oauth ? 'Sign in to connect your agent' : 'Sign in';
  const sub = c.setup ? 'This is a new StrataView. The first account becomes admin of every org.' : mode === 'up' ? 'Use the email an admin invited.' : undefined;
  return (
    <Shell title={title} sub={sub}>
      {c.sso && !c.setup && (
        <>
          <button onClick={sso} disabled={busy} className={primary}>Continue with {c.sso.name}</button>
          {c.local && <div className="my-4 flex items-center gap-3 text-[12px] text-zinc-400"><span className="h-px flex-1 bg-zinc-200" />or<span className="h-px flex-1 bg-zinc-200" /></div>}
        </>
      )}
      {c.local && (
        <form onSubmit={submit} className="flex flex-col gap-3">
          {mode === 'up' && <input className={input} placeholder="Name" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} autoComplete="name" />}
          <input className={input} placeholder="Email" type="email" required value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} autoComplete="email" autoFocus />
          <input className={input} placeholder={mode === 'up' ? 'Password (12+ characters)' : 'Password'} type="password" required minLength={mode === 'up' ? 12 : 1}
            value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} autoComplete={mode === 'up' ? 'new-password' : 'current-password'} />
          <button disabled={busy} className={cx(primary, c.sso && 'bg-surface text-zinc-900 ring-1 ring-zinc-300 hover:bg-zinc-50')}>{mode === 'up' ? 'Create account' : 'Sign in'}</button>
        </form>
      )}
      {err && <div className="mt-3 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-red-800">{err}</div>}
      {c.local && !c.setup && (
        <button onClick={() => { setMode(mode === 'in' ? 'up' : 'in'); setErr(''); }} className="mt-4 text-zinc-500 underline-offset-2 hover:underline">
          {mode === 'in' ? 'Invited? Create your account' : 'Have an account? Sign in'}
        </button>
      )}
    </Shell>
  );
}

/** Where Better Auth sends the person to approve an MCP client. */
export function Consent() {
  const qs = location.search.slice(1);
  const p = new URLSearchParams(qs);
  const clientId = p.get('client_id') ?? '';
  const scopes = (p.get('scope') ?? '').split(' ').filter(Boolean);
  const [client, setClient] = useState<{ client_name?: string; client_uri?: string } | null>(null);
  const [me, setMe] = useState<Me | null>(null);
  const [err, setErr] = useState('');
  useEffect(() => {
    authCall(`/oauth2/public-client?client_id=${encodeURIComponent(clientId)}`).then(setClient).catch(() => setClient({}));
    api<Me>('/me').then(setMe).catch(() => {});
  }, [clientId]);
  const answer = async (accept: boolean) => {
    try {
      const r = await authCall('/oauth2/consent', { accept, oauth_query: qs });
      if (r.url) location.href = r.url;
    } catch (x: any) {
      setErr(x.message);
    }
  };
  const write = scopes.includes('strataview:write') || !scopes.includes('strataview:read');
  const name = client?.client_name || clientId;
  return (
    <Shell title={`Allow ${name}?`} sub={me ? <>Signed in as <b>{me.email}</b></> : undefined}>
      <p className="text-zinc-600">This agent will be able to use StrataView over MCP as you, in every org you can open:</p>
      <ul className="mt-3 list-disc space-y-1 pl-5 text-zinc-700">
        <li>read services, endpoints, flows and findings</li>
        {write && <li>add and update extracted data, and change grouping (only where you are editor or admin)</li>}
      </ul>
      <p className="mt-3 text-[12px] text-zinc-500">Access lasts until you disconnect it under Tokens. Each sign-in token expires after an hour and is refreshed automatically.</p>
      {err && <div className="mt-3 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-red-800">{err}</div>}
      <div className="mt-5 flex gap-2">
        <button onClick={() => answer(false)} className="h-10 flex-1 rounded-lg border border-zinc-200 px-3 font-medium hover:bg-zinc-50">Deny</button>
        <button onClick={() => answer(true)} className={cx(primary, 'flex-1')}>Allow</button>
      </div>
    </Shell>
  );
}

const when = (s: string | null) => (s ? new Date(s).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' }) : '—');
const ago = (s: string | null) => {
  if (!s) return 'never';
  const m = (Date.now() - new Date(s).getTime()) / 60000;
  return m < 2 ? 'just now' : m < 120 ? `${Math.round(m)} min ago` : m < 2880 ? `${Math.round(m / 60)} h ago` : when(s);
};

/** Personal access tokens and MCP apps the person connected. */
export function TokensPage({ org, me }: { org: string; me: Me }) {
  const tokens = useApi<any[]>('/me/tokens');
  const apps = useApi<any[]>('/me/apps');
  const [f, setF] = useState({ name: '', days: 90, org: '', role: '' });
  const [made, setMade] = useState<{ key: string; name: string } | null>(null);
  const [err, setErr] = useState('');
  const [copied, setCopied] = useState(false);
  const origin = location.origin.replace(':5173', ':4319');
  const create = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr('');
    try {
      const r = await api('/me/tokens', { method: 'POST', body: JSON.stringify({ name: f.name, days: f.days, org: f.org || null, role: f.role || null }) });
      setMade({ key: r.key, name: r.name });
      setF({ name: '', days: 90, org: '', role: '' });
      tokens.reload();
    } catch (x: any) {
      setErr(String(x.message).replace(/^\d+ /, '').replace(/^\{"error":"(.*)"\}$/, '$1'));
    }
  };
  const revoke = async (id: string) => {
    await api(`/me/tokens/${encodeURIComponent(id)}`, { method: 'DELETE' });
    tokens.reload();
  };
  const disconnect = async (id: string) => {
    await api(`/me/apps/${encodeURIComponent(id)}`, { method: 'DELETE' });
    apps.reload();
  };
  const orgs = Object.keys(me.orgs);
  const sel = 'h-8 rounded-lg border px-2.5';
  return (
    <div>
      <Header title="Tokens" sub={`How agents, the CLI and CI sign in as you. You are signed in as ${me.email}.`} />
      <Body className="max-w-[1000px] space-y-10 border-t border-zinc-100">
        <Section title="Connect an agent" sub="Add the server, then sign in from the browser window it opens. There is no secret to copy.">
          <Code>{`claude mcp add --transport http strataview ${origin}/mcp/${org}`}</Code>
          <p className="mt-2 text-[13px] text-zinc-500">In Claude Code, run <span className="mono">/mcp</span> and pick strataview, then Authenticate, if the browser does not open on its own.</p>
        </Section>
        <Section title="Connected apps">
          {!apps.data ? <Loading error={apps.error} /> : !apps.data.length ? <p className="text-zinc-500">None yet. Apps you allow from the sign-in screen show up here.</p> : (
            <Panel>
              <Table dense head={['App', 'Allowed', 'Last sign-in', '']}>
                {apps.data.map((a) => (
                  <tr key={a.client_id}>
                    <td className="max-w-[260px] truncate font-medium text-zinc-950" title={a.client_id}>{a.name}</td>
                    <td>{when(a.since)}</td>
                    <td>{ago(a.last_token)}</td>
                    <td className="text-right"><Btn danger onClick={() => disconnect(a.client_id)}>Disconnect</Btn></td>
                  </tr>
                ))}
              </Table>
            </Panel>
          )}
        </Section>
        <Section title="Personal access tokens" sub={<>For the CLI, CI and MCP clients that cannot sign in through a browser. Send one as <span className="mono text-[12.5px]">Authorization: Bearer sv_…</span>, or set <span className="mono text-[12.5px]">STRATAVIEW_TOKEN</span> for <span className="mono text-[12.5px]">npm run push</span>.</>}>
          {me.via !== 'session' ? <p className="text-zinc-500">Sign in to the web app to create tokens.</p> : (
            <form onSubmit={create} className="flex flex-wrap items-center gap-2">
              <input className={cx(sel, 'w-56')} placeholder='Name, e.g. "CI scanner"' value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} required />
              <select className={sel} value={f.org} onChange={(e) => setF({ ...f, org: e.target.value })}>
                <option value="">All my orgs</option>
                {orgs.map((o) => <option key={o} value={o}>Only {o}</option>)}
              </select>
              <select className={sel} value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}>
                <option value="">My full role</option>
                <option value="editor">At most editor</option>
                <option value="viewer">Read only</option>
              </select>
              <select className={sel} value={f.days} onChange={(e) => setF({ ...f, days: Number(e.target.value) })}>
                {[7, 30, 90, 180, 366].map((d) => <option key={d} value={d}>Expires in {d === 366 ? '1 year' : `${d} days`}</option>)}
              </select>
              <Btn primary>Create token</Btn>
            </form>
          )}
          {err && <div role="alert" className="mt-2 text-red-700">{err}</div>}
          {made && (
            <div className="mt-3 rounded-lg border border-amber-300 bg-amber-50 p-3">
              <div className="mb-1 font-medium">Copy “{made.name}” now. It won't be shown again.</div>
              <div className="flex gap-2">
                <code className="mono flex h-8 flex-1 items-center truncate rounded-lg bg-surface px-2.5 ring-1 ring-amber-200">{made.key}</code>
                <Btn primary onClick={() => { navigator.clipboard.writeText(made.key); setCopied(true); }}>{copied ? 'Copied' : 'Copy'}</Btn>
                <Btn quiet onClick={() => { setMade(null); setCopied(false); }}>Done</Btn>
              </div>
            </div>
          )}
          <div className="mt-4">
            {!tokens.data ? <Loading error={tokens.error} /> : !tokens.data.length ? <p className="text-zinc-500">No tokens yet.</p> : (
              <Panel><Table dense head={['Name', 'Starts with', 'Limited to', 'Created', 'Expires', 'Last used', '']}>
                {tokens.data.map((t) => {
                  const expired = t.expires_at && new Date(t.expires_at) < new Date();
                  return (
                    <tr key={t.id} className={cx(expired && 'text-zinc-400')}>
                      <td className="font-medium">{t.name}</td>
                      <td className="mono text-[12.5px]">{t.start}…</td>
                      <td>{[t.org ?? 'all orgs', t.role ? (t.role === 'viewer' ? 'read only' : `≤ ${t.role}`) : null].filter(Boolean).join(', ')}</td>
                      <td>{when(t.created_at)}</td>
                      <td>{expired ? 'expired' : when(t.expires_at)}</td>
                      <td>{ago(t.last_used)}</td>
                      <td className="text-right"><Btn danger onClick={() => revoke(t.id)}>Revoke</Btn></td>
                    </tr>
                  );
                })}
              </Table></Panel>
            )}
          </div>
        </Section>
      </Body>
    </div>
  );
}

/** Admins: who can open which org, and with what role. Invites are just a row for an email not yet signed up. */
export function MembersPage({ me }: { me: Me }) {
  const m = useApi<{ manage: '*' | string[]; members: any[] }>('/members');
  const orgList = useApi<{ id: string }[]>('/orgs');
  const [f, setF] = useState({ email: '', org: '', role: 'viewer' });
  const [msg, setMsg] = useState('');
  const set = async (email: string, org: string, role: string | null) => {
    setMsg('');
    try {
      await api('/members', { method: 'PUT', body: JSON.stringify({ email, org, role }) });
      m.reload();
      return true;
    } catch (x: any) {
      setMsg(String(x.message).replace(/^\d+ /, '').replace(/^\{"error":"(.*)"\}$/, '$1'));
      return false;
    }
  };
  if (!m.data) return <div className="p-6"><Loading error={m.error} /></div>;
  const all = m.data.manage === '*';
  const orgs = all ? ['*', ...(orgList.data ?? []).map((o) => o.id)] : (m.data.manage as string[]);
  const org = f.org || orgs[0];
  const label = (o: string) => (o === '*' ? 'All orgs' : o);
  const people = new Map<string, any[]>();
  for (const r of m.data.members) people.set(r.email, [...(people.get(r.email) ?? []), r]);
  const sel = 'h-8 rounded-lg border px-2.5';
  return (
    <div>
      <Header title="Members" sub="Admins manage members. Editors can push data, triage and change grouping. Viewers read." />
      <Body className="max-w-[1000px] space-y-10 border-t border-zinc-100">
        <Section title="Invite or change access" sub="People who have not signed up yet can then create their account with this email.">
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              if (await set(f.email, org, f.role)) setF({ ...f, email: '' });
            }}
            className="flex flex-wrap items-center gap-2"
          >
            <input className={cx(sel, 'w-72')} type="email" required placeholder="name@company.com" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} />
            <select className={sel} value={org} onChange={(e) => setF({ ...f, org: e.target.value })}>
              {orgs.map((o) => <option key={o} value={o}>{label(o)}</option>)}
            </select>
            <select className={sel} value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}>
              <option value="viewer">Viewer</option>
              <option value="editor">Editor</option>
              <option value="admin">Admin</option>
            </select>
            <Btn primary>Save</Btn>
          </form>
          {msg && <div role="alert" className="mt-2 text-red-700">{msg}</div>}
        </Section>
        <Section title={`People (${people.size})`}>
          <Panel><Table head={['Person', 'Access', 'Last seen', '']}>
            {[...people].map(([email, rows]) => (
              <tr key={email} className="align-top">
                <td>
                  <div className="font-medium text-zinc-950">{rows[0].name ?? email}</div>
                  <div className="text-zinc-500">{rows[0].name ? email : ''}{!rows[0].user_id && <span className="ml-1 rounded-full bg-amber-100 px-1.5 text-[11px] font-medium text-amber-800">invited</span>}{email === me.email && <span className="ml-1 text-[11px] text-zinc-400">(you)</span>}</div>
                </td>
                <td>
                  <div className="flex flex-col gap-1">
                    {rows.map((r) => (
                      <div key={r.org} className="flex items-center gap-2">
                        <span className="w-32 truncate">{label(r.org)}</span>
                        <select className={sel} value={r.role} onChange={(e) => set(email, r.org, e.target.value)}>
                          <option value="viewer">Viewer</option>
                          <option value="editor">Editor</option>
                          <option value="admin">Admin</option>
                        </select>
                        <Btn danger onClick={() => set(email, r.org, null)}>Remove</Btn>
                      </div>
                    ))}
                  </div>
                </td>
                <td>{ago(rows[0].last_seen)}</td>
                <td />
              </tr>
            ))}
          </Table></Panel>
        </Section>
      </Body>
    </div>
  );
}
