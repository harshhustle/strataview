import { useEffect, useState, useCallback } from 'react';

/** Calls /api/v1 with the session cookie. A 401 means the session ended: the app shows sign-in. */
export async function api<T = any>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`/api/v1${path}`, {
    ...init,
    credentials: 'same-origin',
    headers: { 'content-type': 'application/json', ...(init?.headers ?? {}) },
  });
  if (res.status === 401) dispatchEvent(new Event('sv:signed-out'));
  if (!res.ok) throw new Error(`${res.status} ${await res.text()}`);
  const ct = res.headers.get('content-type') ?? '';
  return (ct.includes('json') ? res.json() : res.text()) as Promise<T>;
}
export const q = (o: Record<string, string | number | undefined | null>) =>
  Object.entries(o).filter(([, v]) => v != null && v !== '').map(([k, v]) => `${k}=${encodeURIComponent(String(v))}`).join('&');

/** Tiny fetch hook: re-runs when the path changes or reload() is called. */
export function useApi<T = any>(path: string | null) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [n, setN] = useState(0);
  useEffect(() => {
    if (!path) return;
    let live = true;
    setError(null);
    api<T>(path).then((d) => live && setData(d)).catch((e) => live && setError(String(e.message ?? e)));
    return () => { live = false; };
  }, [path, n]);
  const reload = useCallback(() => setN((x) => x + 1), []);
  return { data, error, reload, loading: !data && !error };
}

/** Hash router: #/<org>/<page>?a=b */
export function useRoute() {
  const parse = (n: number) => {
    const h = location.hash.replace(/^#\/?/, '');
    const [p, qs] = h.split('?');
    const [org, page = 'overview', ...rest] = p.split('/').map(decodeURIComponent);
    return { org: org || '', page, rest, params: new URLSearchParams(qs ?? ''), n };
  };
  // n counts navigations, so a page that keeps its own view state in the address (see keepParams) still resets on a real one.
  const [r, setR] = useState(() => parse(0));
  useEffect(() => {
    const f = () => setR((old) => parse(old.n + 1));
    addEventListener('hashchange', f);
    return () => removeEventListener('hashchange', f);
  }, []);
  return r;
}
export const href = (org: string, page: string, params?: Record<string, string | undefined>) =>
  `#/${encodeURIComponent(org)}/${page}${params && q(params) ? `?${q(params)}` : ''}`;
export const go = (org: string, page: string, params?: Record<string, string | undefined>) => { location.hash = href(org, page, params); };

/** Writes a page's view state (tab, filters, selection) into the address without navigating, so Back and shared links restore it. */
export const keepParams = (org: string, page: string, params: Record<string, string | undefined>) => {
  const to = href(org, page, params);
  if (location.hash !== to) history.replaceState(history.state, '', to);
};
/** A tab kept in the address as ?tab=. `base` is what identifies the page (its key or name). */
export function useTab(org: string, page: string, base: Record<string, string | undefined>, first: string): [string, (t: string) => void] {
  const [tab, set] = useState(() => new URLSearchParams(location.hash.split('?')[1] ?? '').get('tab') ?? first);
  return [tab, (t) => { set(t); keepParams(org, page, { ...base, tab: t === first ? undefined : t }); }];
}
