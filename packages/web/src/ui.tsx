import type { ButtonHTMLAttributes, ReactNode } from 'react';

export const cx = (...c: (string | false | null | undefined)[]) => c.filter(Boolean).join(' ');

/** Severity as a strata meter: four layers, filled from the bottom; colour, depth and the word all say the same thing. */
const SEV: Record<string, { n: number; text: string; fill: string }> = {
  Critical: { n: 4, text: 'text-red-700', fill: 'bg-red-600' },
  High: { n: 3, text: 'text-orange-700', fill: 'bg-orange-500' },
  Medium: { n: 2, text: 'text-amber-800', fill: 'bg-amber-500' },
  Low: { n: 1, text: 'text-zinc-600', fill: 'bg-zinc-500' },
};
export const SEV_ORDER = ['Critical', 'High', 'Medium', 'Low'];
export function Sev({ s }: { s: string | null | undefined }) {
  if (!s) return <span className="text-zinc-400">—</span>;
  const v = SEV[s] ?? { n: 0, text: 'text-zinc-600', fill: 'bg-zinc-400' };
  return (
    <span className={cx('inline-flex items-center gap-1.5 whitespace-nowrap align-middle text-[11.5px] font-semibold', v.text)}>
      <span aria-hidden className="flex flex-col-reverse gap-[1.5px]">
        {[1, 2, 3, 4].map((i) => <span key={i} className={cx('block h-[2.5px] rounded-[1px]', i <= v.n ? v.fill : 'bg-zinc-200')} style={{ width: 8 + i * 1.5 }} />)}
      </span>
      {s}
    </span>
  );
}

const METHOD: Record<string, string> = {
  GET: 'text-emerald-700', POST: 'text-ray-600', PUT: 'text-amber-700',
  DELETE: 'text-red-700', PATCH: 'text-violet-700',
};
/** HTTP method as a fixed-width mono tag; colour only reinforces the word. */
export function Method({ m }: { m: string }) {
  return <span className={cx('mono inline-block min-w-12 text-[11px] font-semibold tracking-tight', METHOD[m] ?? 'text-zinc-500')}>{m}</span>;
}

/** Green / amber / red signal for a control value. */
export function tone(kind: 'authn' | 'authz' | 'validation' | 'transport' | 'identity', v: string | null | undefined): 'good' | 'warn' | 'bad' | 'na' {
  const s = (v ?? 'Unknown').toString();
  // Not in map / Third party: past the edge of what was uploaded, so neither good nor bad.
  if (/^(N\/A|—|Not in map|Third party)$/.test(s)) return 'na';
  if (/Unknown/.test(s)) return 'warn';
  switch (kind) {
    case 'authn': return s === 'None' ? 'bad' : /HTTP_Basic|Custom|Session/.test(s) ? 'warn' : 'good';
    case 'authz': return s === 'None' ? 'bad' : /Authenticated_Only/.test(s) ? 'warn' : 'good';
    case 'validation': return s === 'None' ? 'bad' : 'good';
    case 'transport': return /Plain|HTTP\b|tls off/i.test(s) && !/HTTPS|TLS on/i.test(s) ? 'warn' : 'good';
    case 'identity': return /none|service_credential/i.test(s) ? 'warn' : 'good';
  }
}
const TONE = { good: 'bg-emerald-50 text-emerald-800', warn: 'bg-amber-50 text-amber-900', bad: 'bg-red-50 text-red-800', na: 'bg-zinc-100 text-zinc-600' };
const DOT = { good: 'bg-emerald-500', warn: 'bg-amber-500', bad: 'bg-red-600', na: 'bg-zinc-400' };
/** Control status: a tinted pill with a leading dot, so the signal survives without colour vision. */
export function Chip({ t, children, title }: { t: keyof typeof TONE; children: ReactNode; title?: string }) {
  return (
    <span title={title} className={cx('inline-flex max-w-full items-center gap-1.5 rounded-full py-0.5 pl-1.5 pr-2 text-[11.5px] font-medium', TONE[t])}>
      <span aria-hidden className={cx('size-1.5 shrink-0', DOT[t], t === 'bad' ? 'rotate-45 rounded-[1px]' : t === 'warn' ? 'rounded-[1px]' : 'rounded-full')} />
      <span className="truncate">{children}</span>
    </span>
  );
}
export function Ctl({ kind, v }: { kind: Parameters<typeof tone>[0]; v: string | null | undefined }) {
  return <Chip t={tone(kind, v)} title={v ?? ''}>{v ?? 'Unknown'}</Chip>;
}

export function SensTag({ s }: { s: string | null | undefined }) {
  if (!s || s === 'Public' || s === 'Internal') return null;
  const c = s === 'PCI' || s === 'Secret' ? 'bg-fuchsia-700 text-white' : s === 'PII' ? 'bg-fuchsia-100 text-fuchsia-800' : 'bg-zinc-100 text-zinc-700';
  return <span className={cx('mono rounded-sm px-1 text-[10px] font-semibold', c)}>{s}</span>;
}

export function Card({ title, right, children, className }: { title?: ReactNode; right?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={cx('rounded-[var(--radius-panel)] border border-zinc-200 bg-surface', className)}>
      {title && (
        <header className="flex min-h-10 items-center justify-between gap-2 px-4 pt-3">
          <h3 className="text-[13px] font-semibold text-zinc-900">{title}</h3>
          {right}
        </header>
      )}
      <div className={title ? 'px-4 pb-4 pt-2' : 'p-4'}>{children}</div>
    </section>
  );
}

/** A reading on the instrument strip. Put several inside <Stats> so they share one ruled panel. */
export function Stat({ label, value, sub, t }: { label: string; value: ReactNode; sub?: ReactNode; t?: 'bad' | 'warn' }) {
  return (
    <div className="min-w-0 px-4 py-3">
      <div className="flex items-center gap-1.5 text-[12px] text-zinc-500">
        {t && <span aria-hidden className={cx('size-1.5 rounded-full', t === 'bad' ? 'bg-red-600' : 'bg-amber-500')} />}
        {label}
      </div>
      <div className={cx('mt-1 text-[26px] font-medium leading-none tracking-tight tabular-nums', t === 'bad' ? 'text-red-700' : 'text-zinc-950')}>{value}</div>
      {sub && <div className="mt-1.5 truncate text-[11.5px] text-zinc-500" title={typeof sub === 'string' ? sub : undefined}>{sub}</div>}
    </div>
  );
}
export function Stats({ children, cols }: { children: ReactNode; cols: number }) {
  return (
    <div className="grid divide-x divide-zinc-200 rounded-[var(--radius-panel)] border border-zinc-200 bg-surface" style={{ gridTemplateColumns: `repeat(${cols}, minmax(0, 1fr))` }}>
      {children}
    </div>
  );
}

export function Btn({ children, primary, className, ...p }: ButtonHTMLAttributes<HTMLButtonElement> & { primary?: boolean }) {
  return (
    <button {...p} className={cx(
      'inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium disabled:opacity-50',
      primary ? 'bg-zinc-900 text-white hover:bg-zinc-700' : 'border border-zinc-300 bg-surface text-zinc-800 hover:border-zinc-400 hover:bg-zinc-50',
      className,
    )}>{children}</button>
  );
}

export function Table({ head, children, dense }: { head: ReactNode[]; children: ReactNode; dense?: boolean }) {
  return (
    <div className="overflow-auto">
      <table className="w-full border-collapse text-left">
        <thead className="sticky top-0 z-[1] bg-surface/95 backdrop-blur-[2px]">
          <tr>{head.map((h, i) => <th key={i} className="border-b border-zinc-200 px-3 py-2 text-[12px] font-medium text-zinc-500 first:pl-4 last:pr-4">{h}</th>)}</tr>
        </thead>
        <tbody className={cx('[&>tr]:border-b [&>tr]:border-zinc-100 [&>tr:last-child]:border-0 [&>tr]:transition-colors [&>tr:hover]:bg-ray-50/60 [&_td]:px-3 [&_td:first-child]:pl-4 [&_td:last-child]:pr-4', dense ? '[&_td]:py-1.5' : '[&_td]:py-2.5')}>{children}</tbody>
      </table>
    </div>
  );
}

export function Cite({ c }: { c: any }) {
  if (!c) return null;
  const loc = `${c.file_path}:${c.line_start}${c.line_end && c.line_end !== c.line_start ? `-${c.line_end}` : ''}`;
  const url = c.repo && /^[\w.-]+\/[\w.-]+$/.test(c.repo) && c.commit_sha ? `https://github.com/${c.repo}/blob/${c.commit_sha}/${c.file_path}#L${c.line_start}` : null;
  return (
    <div className="mt-1.5 overflow-hidden rounded-md border border-zinc-200 bg-zinc-50">
      <div className="flex items-start gap-1.5 px-2.5 py-1 text-[11px] text-zinc-500">
        <span aria-hidden className="text-zinc-400">⌁</span>
        {url ? <a className="mono min-w-0 break-all text-ray-700 hover:underline" href={url} target="_blank" rel="noreferrer">{loc}</a> : <span className="mono min-w-0 break-all">{loc}</span>}
      </div>
      {c.snippet && <pre className="mono overflow-x-auto border-t border-zinc-200 bg-surface px-2.5 py-1.5 text-[11px] leading-relaxed text-zinc-700">{c.snippet}</pre>}
    </div>
  );
}

export function Source({ s }: { s?: string }) {
  if (!s) return null;
  const c = s === 'human' ? 'bg-ray-100 text-ray-800' : s === 'llm' ? 'bg-violet-100 text-violet-800' : 'bg-zinc-100 text-zinc-600';
  return <span className={cx('mono rounded-sm px-1 text-[10px] font-medium', c)}>{s}</span>;
}

export function Fields({ fields, empty = 'None' }: { fields: any[] | undefined; empty?: string }) {
  if (!fields?.length) return <div className="text-zinc-400">{empty}</div>;
  const rows: ReactNode[] = [];
  const walk = (fs: any[], depth: number, prefix: string) =>
    fs.forEach((f, i) => {
      rows.push(
        <div key={prefix + i} className="flex items-center gap-2 py-px" style={{ paddingLeft: depth * 14 }}>
          <span className="mono text-[12px]">{f.name}{f.is_array ? '[]' : ''}</span>
          {f.location && f.location !== 'body' && <span className="text-[10px] text-zinc-400">{f.location}</span>}
          <span className="mono text-[11px] text-zinc-400">{f.type}</span>
          <SensTag s={f.sensitivity} />
          {f.constraints && <span className="truncate text-[10px] text-emerald-700">{f.constraints}</span>}
        </div>,
      );
      if (f.children?.length) walk(f.children, depth + 1, prefix + i + '.');
    });
  walk(fields, 0, '');
  return <div>{rows}</div>;
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="py-10 text-center text-zinc-500">{children}</div>;
}
export function Loading({ error }: { error?: string | null }) {
  return error
    ? <div className="m-6 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-red-800">{error}</div>
    : <div className="flex items-center gap-2 p-6 text-zinc-500"><span aria-hidden className="size-3 animate-spin rounded-full border-[1.5px] border-zinc-300 border-t-ray-600 motion-reduce:animate-none" />Loading…</div>;
}

/** The mark: three tilted strata with a ray of sight cutting through them. */
export function Logo({ size = 22, onDark }: { size?: number; onDark?: boolean }) {
  const band = onDark ? ['oklch(0.93 0.01 255)', 'oklch(0.72 0.02 257)', 'oklch(0.5 0.025 260)'] : ['oklch(0.32 0.025 260)', 'oklch(0.5 0.025 258)', 'oklch(0.7 0.02 255)'];
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" aria-hidden>
      <path d="M3 6.5 21 3.5v4L3 10.5z" fill={band[0]} />
      <path d="M3 12.5 21 9.5v4L3 16.5z" fill={band[1]} />
      <path d="M3 18.5 21 15.5v4L3 22.5z" fill={band[2]} />
      <path d="M5 23 19 1" stroke="var(--color-ray-500)" strokeWidth="2" strokeLinecap="round" />
    </svg>
  );
}

/** How sure the model is about a finding. Neutral colours on purpose: confidence is not severity. */
const CONF: Record<string, { label: string; cls: string; hint: string }> = {
  confirmed: { label: 'Confirmed', cls: 'bg-zinc-900 text-white', hint: 'A person confirmed the deciding fact.' },
  agent: { label: 'Agent-judged', cls: 'bg-ray-100 text-ray-800', hint: 'An agent read the code and decided. Worth a quick check.' },
  scanner: { label: 'Scanner-detected', cls: 'bg-zinc-100 text-zinc-700', hint: 'Found by the deterministic scanner.' },
  unassessed: { label: 'Not yet assessed', cls: 'border border-dashed border-zinc-400 text-zinc-600', hint: 'Nobody has checked the deciding fact yet.' },
};
export const confidenceLabel = (c: string) => CONF[c]?.label ?? c;
export function Confidence({ c, title }: { c: string; title?: string }) {
  const v = CONF[c] ?? CONF.scanner;
  return <span title={title ?? v.hint} className={cx('inline-flex items-center whitespace-nowrap rounded-full px-2 py-0.5 text-[11px] font-medium', v.cls)}>{v.label}</span>;
}

/** A reach path drawn as a chain of nodes: Internet → gateway route → service · endpoint. */
export function PathChain({ nodes }: { nodes: string[] }) {
  if (!nodes?.length) return null;
  return (
    <div className="flex flex-wrap items-center gap-1 text-[12px]">
      {nodes.map((n, i) => (
        <span key={i} className="inline-flex items-center gap-1">
          {i > 0 && <span aria-hidden className="text-zinc-400">→</span>}
          <span className={cx('rounded-md border px-1.5 py-0.5', i === nodes.length - 1 ? 'border-zinc-300 bg-surface font-medium text-zinc-900' : 'border-zinc-200 bg-zinc-50 text-zinc-600')}>{n}</span>
        </span>
      ))}
    </div>
  );
}
