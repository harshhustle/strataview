import { useEffect, useRef, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes } from 'react';
import { citePath, citeUrl } from './cite.ts';

export const cx = (...c: (string | false | null | undefined)[]) => c.filter(Boolean).join(' ');

/** Model values are identifiers (JWT_Custom); people read words. Anything not listed only loses its underscores. */
const WORDS: Record<string, string> = {
  Public_Internet: 'Internet', Partner_External: 'Partner', Internal_Mesh: 'Internal', JWT_Custom: 'Custom JWT', OAuth2_Bearer_JWT: 'OAuth2 JWT', Session_Cookie: 'Session cookie',
  HTTP_Basic: 'HTTP Basic', HTTP_Digest: 'HTTP Digest', mTLS_Client_Cert: 'Client certificate', Bearer_Header_Custom: 'Bearer token, own check', HMAC_Signature: 'HMAC signature', IAM_SigV4: 'AWS IAM signature', Custom_Filter: 'Custom filter', WebSocket_Publish: 'WebSocket push', SSE: 'Server-sent events', API_Key: 'API key', Custom_Middleware: 'Custom middleware', Authenticated_Only: 'Any signed-in user', RBAC: 'Role-based', ABAC: 'Attribute-based',
  Deny_All: 'Denied to all', Bean_Validation: 'Bean Validation', Accepted_Risk: 'Accepted risk', False_Positive: 'False positive', DB_Query: 'Database', none: 'None', Internal_Core: 'Internal core',
  forwarded_user_token: 'User token forwarded', service_credential: 'Service credential', Internal_Service: 'Internal service',
};
export const human = (v: unknown) => {
  const s = String(v ?? 'Unknown');
  return WORDS[s] ?? (/^\w+$/.test(s) ? s.replace(/_/g, ' ') : s);
};
export const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;

// ---------------------------------------------------------------- Icons

const ICON: Record<string, ReactNode> = {
  overview: <><path d="M2.5 13.5v-4M6.2 13.5v-7M9.8 13.5V8M13.5 13.5v-11" /></>,
  findings: <><path d="M8 2 14.5 13.5h-13z" /><path d="M8 6.5v3.2M8 11.6v.1" /></>,
  threats: <><path d="M8 1.8 13.5 4v4c0 3.2-2.2 5.3-5.5 6.4C4.7 13.3 2.5 11.2 2.5 8V4z" /></>,
  crypto: <><circle cx="5" cy="11" r="2.8" /><path d="m7 9 6.2-6.200M10.8 5.200l1.9 1.9" /></>,
  map: <><rect x="1.8" y="2.5" width="4.7" height="3.8" rx="1" /><rect x="9.5" y="9.7" width="4.7" height="3.8" rx="1" /><path d="M6.5 4.400H9a1.5 1.5 0 0 1 1.5 1.500v3.8" /></>,
  services: <><path d="m8 1.8 5.7 3.100v6.200L8 14.200l-5.7-3.100V4.900z" /><path d="M2.5 5 8 8l5.5-3M8 8v6" /></>,
  endpoints: <><path d="M5 4 1.5 8 5 12M11 4l3.5 4L11 12M9 3.500l-2 9" /></>,
  grouping: <><rect x="2" y="2" width="5" height="5" rx="1.2" /><rect x="9" y="2" width="5" height="5" rx="1.2" /><rect x="2" y="9" width="5" height="5" rx="1.2" /><rect x="9" y="9" width="5" height="5" rx="1.2" /></>,
  coverage: <><circle cx="8" cy="8" r="6" /><path d="M8 2v6l4.2 4.2" /></>,
  settings: <><path d="M2 4.500h6M12 4.500h2M2 11.500h2M8 11.500h6" /><circle cx="10" cy="4.5" r="1.8" /><circle cx="6" cy="11.5" r="1.8" /></>,
  tokens: <><rect x="2" y="7" width="12" height="7" rx="1.6" /><path d="M5 7V5a3 3 0 0 1 6 0v2" /></>,
  members: <><circle cx="6" cy="5.5" r="2.5" /><path d="M1.5 13.500c.3-2.6 2-4 4.5-4s4.2 1.4 4.5 4M10.5 3.300a2.4 2.4 0 0 1 0 4.500M12 9.900c1.5.5 2.3 1.7 2.5 3.6" /></>,
  datastore: <><ellipse cx="8" cy="3.8" rx="5.5" ry="2" /><path d="M2.5 3.800v8.400c0 1.1 2.5 2 5.5 2s5.5-.9 5.5-2V3.800M2.5 8c0 1.1 2.5 2 5.5 2s5.5-.9 5.5-2" /></>,
  search: <><circle cx="7" cy="7" r="4.5" /><path d="m10.5 10.5 3.5 3.5" /></>,
  chevron: <path d="m6 3.5 4.5 4.500L6 12.5" />,
  close: <path d="m4 4 8 8M12 4l-8 8" />,
  arrow: <path d="M3 8h10M9 4l4 4-4 4" />,
  up: <path d="m3.5 10 4.5-4.5 4.5 4.5" />,
  down: <path d="M3.5 6 8 10.5 12.5 6" />,
  lock: <><rect x="3" y="7" width="10" height="7" rx="1.6" /><path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2" /></>,
  check: <path d="m3 8.5 3.2 3.200L13 4.8" />,
  out: <><path d="M6.5 3.500h-3v9h9v-3M9 2.500h4.500V7M13.5 2.5 7.5 8.5" /></>,
};
export function Icon({ n, size = 16, className }: { n: string; size?: number; className?: string }) {
  return <svg width={size} height={size} viewBox="0 0 16 16" aria-hidden fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" className={cx('shrink-0', className)}>{ICON[n]}</svg>;
}
const Chev = () => <Icon n="chevron" size={13} className="sv-chev text-zinc-400" />;

// ---------------------------------------------------------------- Severity

/** Severity as a strata meter: four layers, filled from the bottom; colour, depth and the word all say the same thing. */
const SEV: Record<string, { n: number; text: string; fill: string }> = {
  Critical: { n: 4, text: 'text-red-700', fill: 'bg-red-600' },
  High: { n: 3, text: 'text-orange-700', fill: 'bg-orange-500' },
  Medium: { n: 2, text: 'text-amber-800', fill: 'bg-amber-400' },
  Low: { n: 1, text: 'text-zinc-600', fill: 'bg-zinc-400' },
};
export const SEV_ORDER = ['Critical', 'High', 'Medium', 'Low'];
export const SEV_RANK: Record<string, number> = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 };
/** `icon` draws only the meter; the word stays available to screen readers and on hover. */
export function Sev({ s, icon }: { s: string | null | undefined; icon?: boolean }) {
  if (!s) return <span className="text-zinc-400">—</span>;
  const v = SEV[s] ?? { n: 0, text: 'text-zinc-600', fill: 'bg-zinc-400' };
  return (
    <span title={icon ? s : undefined} className={cx('inline-flex items-center gap-1.5 whitespace-nowrap align-middle text-[12px] font-medium', v.text)}>
      <span aria-hidden className="flex w-[14px] flex-col-reverse items-start gap-[1.5px]">
        {[1, 2, 3, 4].map((i) => <span key={i} className={cx('block h-[2.5px] rounded-[1px]', i <= v.n ? v.fill : 'bg-zinc-200')} style={{ width: 8 + i * 1.5 }} />)}
      </span>
      {icon ? <span className="sr-only">{s}</span> : s}
    </span>
  );
}
export const countSev = (items: { severity: string }[]) => items.reduce((a: Record<string, number>, x) => ((a[x.severity] = (a[x.severity] ?? 0) + 1), a), {});
/** How a set of findings splits by severity, as one thin bar. */
export function SevBar({ counts, className = 'h-1.5 w-24' }: { counts: Record<string, number>; className?: string }) {
  const on = SEV_ORDER.filter((s) => counts[s]);
  const label = on.map((s) => `${counts[s]} ${s.toLowerCase()}`).join(', ');
  return (
    <span role="img" aria-label={label} title={label} className={cx('inline-flex gap-[2px] overflow-hidden rounded-full', className)}>
      {on.map((s) => <span key={s} className={cx('h-full min-w-[3px]', SEV[s].fill)} style={{ flexGrow: counts[s], flexBasis: 0 }} />)}
    </span>
  );
}
/** The large version: bar plus a legend whose entries filter. */
export function SevFilter({ counts, value, onPick }: { counts: Record<string, number>; value?: string; onPick: (s: string) => void }) {
  return (
    <div>
      <SevBar counts={counts} className="h-2 w-full" />
      <div className="mt-2 flex flex-wrap gap-x-1 gap-y-1">
        {SEV_ORDER.filter((s) => counts[s] || value === s).map((s) => (
          <button key={s} aria-pressed={value === s} onClick={() => onPick(value === s ? '' : s)} className={cx('inline-flex items-center gap-2 rounded-lg px-2 py-1 text-[13px]', value === s ? 'bg-ray-50 text-ray-800 ring-1 ring-ray-300' : 'text-zinc-600 hover:bg-zinc-100')}>
            <span aria-hidden className={cx('size-2 rounded-[2px]', SEV[s].fill)} />{s}<b className="font-semibold tabular-nums text-zinc-900">{(counts[s] ?? 0).toLocaleString()}</b>
          </button>
        ))}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- Methods, controls, tags

const METHOD: Record<string, string> = {
  GET: 'text-emerald-700', POST: 'text-ray-600', PUT: 'text-amber-700',
  DELETE: 'text-red-700', PATCH: 'text-violet-700',
};
/** HTTP method as a fixed-width mono tag; colour only reinforces the word. */
export function Method({ m }: { m: string }) {
  return <span className={cx('mono inline-block min-w-13 text-[11px] font-semibold tracking-tight', METHOD[m] ?? 'text-zinc-500')}>{m}</span>;
}
/** A route with the part it shares with its neighbours muted, so the part that differs is what you read. */
export function RoutePath({ path, shared = '' }: { path: string; shared?: string }) {
  const on = shared && path.startsWith(shared) && path.length > shared.length;
  return <span className="mono text-[12.5px]" title={path}>{on ? <><span className="text-zinc-400">{shared}</span><span className="text-zinc-900">{path.slice(shared.length)}</span></> : <span className="text-zinc-900">{path}</span>}</span>;
}
/** Longest prefix, cut at a slash, that every path starts with. */
export function sharedPrefix(paths: string[]) {
  if (paths.length < 2) return '';
  let p = paths[0];
  for (const x of paths) while (p && !x.startsWith(p)) p = p.slice(0, -1);
  return p.slice(0, p.lastIndexOf('/') + 1).length > 1 ? p.slice(0, p.lastIndexOf('/')) : '';
}

export type Tone = 'good' | 'warn' | 'bad' | 'na';
/** Green / amber / red signal for a control value. */
export function tone(kind: 'authn' | 'authz' | 'validation' | 'transport' | 'identity', v: string | null | undefined): Tone {
  const s = (v ?? 'Unknown').toString();
  // Not in map / Third party / Connected client: past the edge of what was uploaded, so neither good nor bad.
  if (/^(N\/A|—|Not in map|Third party|Connected client)$/.test(s)) return 'na';
  if (/Unknown/.test(s)) return 'warn';
  switch (kind) {
    case 'authn': return s === 'None' ? 'bad' : /HTTP_Basic|HTTP_Digest|Custom|Session/.test(s) ? 'warn' : 'good';
    case 'authz': return s === 'None' ? 'bad' : /Authenticated_Only/.test(s) ? 'warn' : 'good';
    case 'validation': return s === 'None' ? 'bad' : 'good';
    case 'transport': return /Plain|HTTP\b|tls off/i.test(s) && !/HTTPS|TLS on/i.test(s) ? 'warn' : 'good';
    case 'identity': return /none|service_credential/i.test(s) ? 'warn' : 'good';
  }
}
const TONE: Record<Tone, string> = { good: 'text-zinc-700', warn: 'text-zinc-800', bad: 'font-medium text-red-700', na: 'text-zinc-500' };
const DOT: Record<Tone, string> = { good: 'bg-emerald-500', warn: 'bg-amber-400', bad: 'bg-red-600', na: 'bg-zinc-300' };
/** The dot's shape changes with the tone too, so the signal survives without colour vision. */
export function Dot({ t }: { t: Tone }) {
  return <span aria-hidden className={cx('size-[7px] shrink-0', DOT[t], t === 'bad' ? 'rotate-45 rounded-[1px]' : t === 'warn' ? 'rounded-[1.5px]' : 'rounded-full')} />;
}
/** Control status: a dot and a word. No pill, so a table of healthy values stays quiet and the red ones stand out. */
export function Chip({ t, children, title }: { t: Tone; children: ReactNode; title?: string }) {
  return (
    <span title={title} className={cx('inline-flex max-w-full items-center gap-1.5 align-middle text-[12.5px]', TONE[t])}>
      <Dot t={t} />
      <span className="truncate">{children}</span>
    </span>
  );
}
export function Ctl({ kind, v }: { kind: Parameters<typeof tone>[0]; v: string | null | undefined }) {
  return <Chip t={tone(kind, v)} title={v ?? ''}>{v === 'N/A' ? '—' : human(v)}</Chip>;
}
/** A neutral label: what kind of thing this is. */
export function Tag({ children, title }: { children: ReactNode; title?: string }) {
  return <span title={title} className="inline-flex items-center whitespace-nowrap rounded-md bg-zinc-100 px-1.5 py-0.5 text-[11.5px] text-zinc-600">{children}</span>;
}

export function SensTag({ s }: { s: string | null | undefined }) {
  if (!s || s === 'Public' || s === 'Internal') return null;
  const c = s === 'PCI' || s === 'Secret' ? 'bg-fuchsia-700 text-white' : s === 'PII' ? 'bg-fuchsia-50 text-fuchsia-800' : 'bg-zinc-100 text-zinc-700';
  return <span className={cx('rounded-md px-1.5 py-px text-[11px] font-medium', c)}>{s}</span>;
}

export function Source({ s }: { s?: string }) {
  if (!s) return null;
  return <span className="text-[12px] text-zinc-500">{s === 'human' ? 'Set by a person' : s === 'llm' ? 'Judged by an agent' : s === 'import' ? 'Imported' : 'Found by the scanner'}</span>;
}

/** How sure the model is about a finding. Neutral colours on purpose: confidence is not severity. */
const CONF: Record<string, { label: string; cls: string; hint: string }> = {
  confirmed: { label: 'Confirmed', cls: 'bg-zinc-900 text-white', hint: 'A person confirmed the deciding fact.' },
  agent: { label: 'Agent-judged', cls: 'bg-ray-50 text-ray-800', hint: 'An agent read the code and decided. Worth a quick check.' },
  scanner: { label: 'Scanner-detected', cls: 'bg-zinc-100 text-zinc-600', hint: 'Found by the deterministic scanner.' },
  unassessed: { label: 'Not yet assessed', cls: 'border border-dashed border-zinc-400 text-zinc-600', hint: 'Nobody has checked the deciding fact yet.' },
};
export const confidenceLabel = (c: string) => CONF[c]?.label ?? c;
export function Confidence({ c, title }: { c: string; title?: string }) {
  const v = CONF[c] ?? CONF.scanner;
  return <span title={title ?? v.hint} className={cx('inline-flex items-center whitespace-nowrap rounded-md px-1.5 py-0.5 text-[11.5px]', v.cls)}>{v.label}</span>;
}

// ---------------------------------------------------------------- Page structure

export type Crumb = [label: ReactNode, to?: string];
/** Page title, one line of context, and the page's actions. */
export function Header({ title, sub, right, crumbs }: { title: ReactNode; sub?: ReactNode; right?: ReactNode; crumbs?: Crumb[] }) {
  return (
    <header className="px-5 pb-5 pt-7 md:px-8">
      {crumbs && (
        <nav aria-label="Breadcrumb" className="mb-2 flex flex-wrap items-center gap-1.5 text-[12.5px] text-zinc-500">
          {crumbs.map(([l, to], i) => <span key={i} className="inline-flex items-center gap-1.5">{i > 0 && <span aria-hidden className="text-zinc-300">/</span>}{to ? <a href={to} className="hover:text-zinc-900 hover:underline">{l}</a> : <span>{l}</span>}</span>)}
        </nav>
      )}
      <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
        <div className="min-w-0 max-w-full flex-1 basis-80">
          <h1 className="break-words text-[24px] font-semibold leading-tight tracking-[-0.02em] text-zinc-950">{title}</h1>
          {sub && <div className="mt-1.5 max-w-[80ch] text-[14px] text-zinc-500">{sub}</div>}
        </div>
        {right && <div className="flex flex-wrap items-center gap-2">{right}</div>}
      </div>
    </header>
  );
}

/** Tabs with counts. Left and right arrows move between them. */
export function Tabs({ tabs, value, onChange, className }: { tabs: { k: string; label: string; n?: number; bad?: boolean }[]; value: string; onChange: (k: string) => void; className?: string }) {
  const box = useRef<HTMLDivElement>(null);
  const move = (d: number) => {
    const i = (tabs.findIndex((t) => t.k === value) + d + tabs.length) % tabs.length;
    onChange(tabs[i].k);
    (box.current?.children[i] as HTMLElement)?.focus();
  };
  return (
    <div ref={box} role="tablist" onKeyDown={(e) => { if (e.key === 'ArrowRight') move(1); if (e.key === 'ArrowLeft') move(-1); }} className={cx('flex shrink-0 gap-6 overflow-x-auto overflow-y-hidden border-b border-zinc-200 px-5 md:px-8', className)}>
      {tabs.map((t) => (
        <button key={t.k} role="tab" aria-selected={value === t.k} tabIndex={value === t.k ? 0 : -1} onClick={() => onChange(t.k)}
          className={cx('relative whitespace-nowrap pb-2.5 pt-1.5 text-[13.5px] focus-visible:!outline-offset-[-2px]', value === t.k ? 'font-medium text-zinc-950 after:absolute after:inset-x-0 after:bottom-0 after:h-[2px] after:rounded-full after:bg-ray-500' : 'text-zinc-500 hover:text-zinc-900')}>
          {t.label}{t.n != null && <span className={cx('ml-1.5 text-[12px] font-normal tabular-nums', t.bad && t.n ? 'text-red-700' : 'text-zinc-400')}>{t.n.toLocaleString()}</span>}
        </button>
      ))}
    </div>
  );
}

/** Body of a page: one measure, so wide screens don't stretch every line. */
export const Body = ({ children, className }: { children: ReactNode; className?: string }) => <div className={cx('max-w-[1440px] px-5 py-6 md:px-8', className)}>{children}</div>;
/** Main column with a quieter rail beside it; the rail drops below on narrow screens. */
export function Split({ children, rail }: { children: ReactNode; rail: ReactNode }) {
  return <div className="grid gap-x-10 gap-y-8 xl:grid-cols-[minmax(0,1fr)_320px]"><div className="min-w-0 space-y-8">{children}</div><aside className="min-w-0 space-y-7">{rail}</aside></div>;
}
/** A titled section. No box: space and the heading separate it. */
export function Section({ title, sub, right, children, className }: { title: ReactNode; sub?: ReactNode; right?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={className}>
      <div className="mb-3 flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <div className="min-w-0"><h2 className="text-[15px] font-semibold text-zinc-950">{title}</h2>{sub && <p className="mt-0.5 max-w-[85ch] text-[13px] text-zinc-500">{sub}</p>}</div>
        {right}
      </div>
      {children}
    </section>
  );
}
export const Panel = ({ children, className }: { children: ReactNode; className?: string }) => <div className={cx('overflow-hidden rounded-[var(--radius-panel)] border border-zinc-200 bg-surface', className)}>{children}</div>;

export function Card({ title, right, children, className }: { title?: ReactNode; right?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={cx('min-w-0 rounded-[var(--radius-panel)] border border-zinc-200 bg-surface', className)}>
      {title && (
        <header className="flex min-h-10 flex-wrap items-center justify-between gap-2 px-4 pt-3">
          <h3 className="text-[13.5px] font-semibold text-zinc-950">{title}</h3>
          {right}
        </header>
      )}
      <div className={title ? 'px-4 pb-4 pt-2' : 'p-4'}>{children}</div>
    </section>
  );
}

/** Label and value pairs. Empty values are left out. */
export function Facts({ rows, wide }: { rows: [string, ReactNode][]; wide?: boolean }) {
  const shown = rows.filter(([, v]) => v != null && v !== '' && v !== false);
  if (!shown.length) return <div className="text-zinc-500">Nothing recorded</div>;
  return (
    <dl className={cx('grid gap-x-4 gap-y-2.5 text-[13px]', wide ? 'grid-cols-[160px_minmax(0,1fr)]' : 'grid-cols-[96px_minmax(0,1fr)]')}>
      {shown.map(([k, v]) => <div key={k} className="contents"><dt className="text-zinc-500">{k}</dt><dd className="min-w-0 break-words text-zinc-900">{v}</dd></div>)}
    </dl>
  );
}

/**
 * One plain question about how something is protected, its answer, and the evidence behind it on demand.
 * Stack several in a <Panel>.
 */
export function Question({ q, a, t, note, locked, children }: { q: string; a: ReactNode; t: Tone; note?: ReactNode; locked?: boolean; children?: ReactNode }) {
  const row = (
    <div className="grid w-full grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 px-4 py-3 sm:grid-cols-[230px_minmax(0,1fr)_auto]">
      <span className="min-w-0 break-words text-zinc-600 max-sm:col-span-2">{q}</span>
      <span className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-0.5">
        <Dot t={t} /><span className={cx('font-medium', t === 'bad' ? 'text-red-700' : 'text-zinc-950')}>{a}</span>
        {note && <span className="text-[13px] text-zinc-500">{note}</span>}
        {locked && <span title="Set by a person. Scans and agents cannot change it." className="text-zinc-400"><Icon n="lock" size={13} /><span className="sr-only">Locked</span></span>}
      </span>
      {children ? <Chev /> : <span className="w-[13px]" />}
    </div>
  );
  if (!children) return <div className="border-b border-zinc-100 last:border-0">{row}</div>;
  return (
    <details className="border-b border-zinc-100 last:border-0">
      <summary className="hover:bg-zinc-50">{row}</summary>
      <div className="space-y-2 px-4 pb-4 text-[13px] text-zinc-700 sm:pl-[262px]">{children}</div>
    </details>
  );
}

/** A folding block for detail that most visits don't need. */
export function Fold({ title, n, children, open }: { title: ReactNode; n?: number; children: ReactNode; open?: boolean }) {
  return (
    <details open={open}>
      <summary className="-mx-2 flex items-center gap-2 rounded-lg px-2 py-1.5 font-medium text-zinc-800 hover:bg-zinc-50"><Chev />{title}{n != null && <span className="font-normal tabular-nums text-zinc-400">{n}</span>}</summary>
      <div className="pb-1 pl-[21px] pt-2">{children}</div>
    </details>
  );
}

/** A reading in a strip. Put several inside <Stats>. */
export function Stat({ label, value, sub, t }: { label: string; value: ReactNode; sub?: ReactNode; t?: 'bad' | 'warn' }) {
  return (
    <div className="min-w-0 px-4 py-3">
      <div className="truncate text-[12.5px] text-zinc-500">{label}</div>
      <div className={cx('mt-0.5 text-[22px] font-semibold leading-tight tracking-[-0.02em] tabular-nums', t === 'bad' ? 'text-red-700' : 'text-zinc-950')}>{typeof value === 'number' ? value.toLocaleString() : value}</div>
      {sub && <div className="mt-0.5 truncate text-[12px] text-zinc-500" title={typeof sub === 'string' ? sub : undefined}>{sub}</div>}
    </div>
  );
}
export function Stats({ children, cols }: { children: ReactNode; cols: number }) {
  return (
    <div className="grid grid-cols-2 gap-px overflow-hidden rounded-[var(--radius-panel)] border border-zinc-200 bg-zinc-200 *:bg-surface lg:[grid-template-columns:repeat(var(--cols),minmax(0,1fr))]" style={{ ['--cols' as any]: cols }}>
      {children}
    </div>
  );
}

// ---------------------------------------------------------------- Controls

const BTN = 'inline-flex h-8 items-center gap-1.5 whitespace-nowrap rounded-lg px-3 text-[13px] font-medium disabled:opacity-50';
const LOOK = { primary: 'bg-zinc-900 text-white hover:bg-zinc-700', plain: 'border border-zinc-200 bg-surface text-zinc-800 hover:border-zinc-300 hover:bg-zinc-50', quiet: 'text-zinc-600 hover:bg-zinc-100 hover:text-zinc-900', danger: 'text-red-700 hover:bg-red-50' };
export function Btn({ children, primary, quiet, danger, className, ...p }: ButtonHTMLAttributes<HTMLButtonElement> & { primary?: boolean; quiet?: boolean; danger?: boolean }) {
  return <button {...p} className={cx(BTN, LOOK[primary ? 'primary' : danger ? 'danger' : quiet ? 'quiet' : 'plain'], className)}>{children}</button>;
}
export function LinkBtn({ href, children, primary, quiet, title, download }: { href: string; children: ReactNode; primary?: boolean; quiet?: boolean; title?: string; download?: string }) {
  return <a href={href} title={title} download={download} className={cx(BTN, LOOK[primary ? 'primary' : quiet ? 'quiet' : 'plain'])}>{children}</a>;
}
export const FIELD = 'h-8 rounded-lg border border-zinc-300 px-2.5 text-[13px]';
export function Search({ className, ...p }: InputHTMLAttributes<HTMLInputElement>) {
  return (
    <span className={cx('relative inline-block', className ?? 'w-64')}>
      <Icon n="search" size={14} className="pointer-events-none absolute left-2.5 top-[9px] text-zinc-400" />
      <input type="search" aria-label={p.placeholder} {...p} className={cx(FIELD, 'w-full !pl-8')} />
    </span>
  );
}
/** A filter that reads as its own label until it is set. */
export function Pick({ label, options, value, onPick, fmt, ...p }: { label: string; options: string[]; value: string; onPick: (v: string) => void; fmt?: (v: string) => string } & Omit<SelectHTMLAttributes<HTMLSelectElement>, 'value'>) {
  return (
    <select {...p} aria-label={label} value={value} onChange={(e) => onPick(e.target.value)} className={cx('h-8 max-w-44 rounded-lg border px-2 text-[13px]', value ? '!border-ray-400 !bg-ray-50 text-ray-800' : '!border-zinc-200 text-zinc-600')}>
      <option value="">{label}</option>
      {options.map((o) => <option key={o} value={o}>{fmt ? fmt(o) : human(o)}</option>)}
    </select>
  );
}
/** On/off filter with the number of rows it would leave. */
export function Toggle({ on, onClick, children, n, title }: { on: boolean; onClick: () => void; children: ReactNode; n?: number; title?: string }) {
  return (
    <button aria-pressed={on} onClick={onClick} title={title} className={cx('inline-flex h-8 items-center gap-1.5 whitespace-nowrap rounded-full border px-3 text-[13px]', on ? 'border-ray-400 bg-ray-50 text-ray-800' : 'border-zinc-200 text-zinc-600 hover:border-zinc-300 hover:bg-zinc-50')}>
      {children}{n != null && <span className={cx('tabular-nums', on ? 'text-ray-700' : 'text-zinc-400')}>{n.toLocaleString()}</span>}
    </button>
  );
}
/** Pick one of a few ways to look at the same thing. */
export function Segmented<T extends string>({ label, value, options, onChange }: { label: string; value: T; options: [T, string][]; onChange: (v: T) => void }) {
  return (
    <div role="group" aria-label={label} className="inline-flex h-8 items-center rounded-lg bg-zinc-100 p-0.5">
      {options.map(([k, l]) => <button key={k} aria-pressed={value === k} onClick={() => onChange(k)} className={cx('h-7 whitespace-nowrap rounded-md px-2.5 text-[13px]', value === k ? 'bg-surface font-medium text-zinc-950 shadow-[0_1px_2px_oklch(0.2_0.02_260/0.12)]' : 'text-zinc-600 hover:text-zinc-900')}>{l}</button>)}
    </div>
  );
}

/**
 * A detail panel that shares the row with a list. On narrow screens it covers the list instead. Escape closes it.
 */
export function SidePanel({ children, onClose, label, bar }: { children: ReactNode; onClose: () => void; label: string; bar?: ReactNode }) {
  useEffect(() => {
    const f = (e: KeyboardEvent) => e.key === 'Escape' && !/^(INPUT|TEXTAREA|SELECT)$/.test((e.target as HTMLElement).tagName) && onClose();
    addEventListener('keydown', f);
    return () => removeEventListener('keydown', f);
  }, [onClose]);
  return (
    <aside aria-label={label} className="sv-slide z-20 flex w-[480px] shrink-0 flex-col border-l border-zinc-200 bg-surface max-xl:absolute max-xl:inset-y-0 max-xl:right-0 max-xl:max-w-full max-xl:shadow-[-16px_0_40px_-16px_oklch(0.2_0.02_260/0.25)]">
      <div className="flex h-12 shrink-0 items-center gap-1 border-b border-zinc-100 px-3">
        {bar}
        <button onClick={onClose} aria-label="Close" className="ml-auto flex size-8 items-center justify-center rounded-lg text-zinc-500 hover:bg-zinc-100 hover:text-zinc-900"><Icon n="close" /></button>
      </div>
      <div className="min-h-0 flex-1 overflow-auto px-5 py-5">{children}</div>
    </aside>
  );
}

// ---------------------------------------------------------------- Tables, evidence, fields

export function Table({ head, children, dense }: { head: ReactNode[]; children: ReactNode; dense?: boolean }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse text-left">
        <thead>
          <tr>{head.map((h, i) => <th key={i} className="whitespace-nowrap border-b border-zinc-200 px-3 py-2 text-[12.5px] font-medium text-zinc-500 first:pl-4 last:pr-4">{h}</th>)}</tr>
        </thead>
        <tbody className={cx('[&>tr]:border-b [&>tr]:border-zinc-100 [&>tr:last-child]:border-0 [&>tr]:transition-colors [&>tr:hover]:bg-zinc-50 [&_td]:px-3 [&_td:first-child]:pl-4 [&_td:last-child]:pr-4', dense ? '[&_td]:py-2' : '[&_td]:py-3')}>{children}</tbody>
      </table>
    </div>
  );
}

/** Where a fact comes from: file and line, with the code itself. */
export function Cite({ c }: { c: any }) {
  if (!c) return null;
  const loc = `${citePath(c)}:${c.line_start}${c.line_end && c.line_end !== c.line_start ? `-${c.line_end}` : ''}`;
  const cut = loc.lastIndexOf('/') + 1;
  const url = citeUrl(c);
  const name = <span className="mono block truncate [direction:rtl] text-left"><bdi><span className="text-zinc-400">{loc.slice(0, cut)}</span><span className="text-zinc-700">{loc.slice(cut)}</span></bdi></span>;
  return (
    <figure className="mt-2 overflow-hidden rounded-lg bg-zinc-50 ring-1 ring-inset ring-zinc-200/70">
      <figcaption className="px-3 pt-2 text-[11.5px]" title={loc}>{url ? <a className="hover:underline" href={url} target="_blank" rel="noreferrer">{name}</a> : name}</figcaption>
      {c.snippet ? <pre className="mono overflow-x-auto px-3 pb-2.5 pt-1 text-[12px] leading-relaxed text-zinc-800">{c.snippet}</pre> : <div className="h-2" />}
    </figure>
  );
}
export const Code = ({ children }: { children: ReactNode }) => <pre className="mono overflow-x-auto rounded-lg bg-bedrock px-3.5 py-3 text-[12px] leading-relaxed text-zinc-100">{children}</pre>;

export const countSensitive = (fs: any[] | undefined): number => (fs ?? []).reduce((n, f) => n + (f.sensitivity && !['Public', 'Internal'].includes(f.sensitivity) ? 1 : 0) + countSensitive(f.children), 0);
export function Fields({ fields, empty = 'None' }: { fields: any[] | undefined; empty?: string }) {
  if (!fields?.length) return <div className="text-[13px] text-zinc-500">{empty}</div>;
  const rows: ReactNode[] = [];
  const walk = (fs: any[], depth: number, prefix: string) =>
    fs.forEach((f, i) => {
      rows.push(
        <div key={prefix + i} className="flex items-center gap-2.5 border-b border-zinc-100 py-1.5 last:border-0" style={{ paddingLeft: depth * 16 }}>
          <span className="mono text-[12.5px] text-zinc-900">{f.name}{f.is_array ? '[]' : ''}</span>
          <SensTag s={f.sensitivity} />
          {f.constraints && <span className="min-w-0 truncate text-[11.5px] text-zinc-500" title={`Checked by ${f.constraints}`}>{f.constraints}</span>}
          <span className="ml-auto shrink-0 pl-2 text-[12px] text-zinc-400">{f.location && f.location !== 'body' ? `${f.location} · ` : ''}{f.type}</span>
        </div>,
      );
      if (f.children?.length) walk(f.children, depth + 1, prefix + i + '.');
    });
  walk(fields, 0, '');
  return <div>{rows}</div>;
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="px-4 py-10 text-center text-zinc-500">{children}</div>;
}
export function Loading({ error }: { error?: string | null }) {
  return error
    ? <div role="alert" className="m-6 rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-red-800">{error}</div>
    : <div className="flex items-center gap-2 p-8 text-zinc-500"><span aria-hidden className="size-3 animate-spin rounded-full border-[1.5px] border-zinc-300 border-t-ray-600 motion-reduce:animate-none" />Loading…</div>;
}

/** The mark: three tilted strata with a ray of sight cutting through them. */
export function Logo({ size = 22 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" aria-hidden className="shrink-0">
      <path d="M3 6.5 21 3.5v4L3 10.5z" fill="oklch(0.32 0.025 260)" />
      <path d="M3 12.5 21 9.5v4L3 16.5z" fill="oklch(0.5 0.025 258)" />
      <path d="M3 18.5 21 15.5v4L3 22.5z" fill="oklch(0.7 0.02 255)" />
      <path d="M5 23 19 1" stroke="var(--color-ray-500)" strokeWidth="2" strokeLinecap="round" />
    </svg>
  );
}

/** A reach path drawn as steps down a line: Internet, gateway route, service and endpoint. */
export function PathChain({ nodes }: { nodes: string[] }) {
  if (!nodes?.length) return null;
  return (
    <ol className="relative space-y-2.5 pl-5 text-[13px]">
      <span aria-hidden className="absolute bottom-2 left-[4px] top-2 w-px bg-zinc-300" />
      {nodes.map((n, i) => (
        <li key={i} className="relative break-words">
          <span aria-hidden className={cx('absolute -left-5 top-[5px] size-[9px] rounded-full border-2 border-surface', i === nodes.length - 1 ? 'bg-ray-500' : 'bg-zinc-400')} />
          <span className={i === nodes.length - 1 ? 'font-medium text-zinc-950' : 'text-zinc-600'}>{n}</span>
        </li>
      ))}
    </ol>
  );
}
