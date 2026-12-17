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
  const parse = () => {
    const h = location.hash.replace(/^#\/?/, '');
    const [p, qs] = h.split('?');
    const [org, page = 'overview', ...rest] = p.split('/').map(decodeURIComponent);
    return { org: org || '', page, rest, params: new URLSearchParams(qs ?? '') };
  };
  const [r, setR] = useState(parse);
  useEffect(() => {
    const f = () => setR(parse());
    addEventListener('hashchange', f);
    return () => removeEventListener('hashchange', f);
  }, []);
  return r;
}
export const href = (org: string, page: string, params?: Record<string, string | undefined>) =>
  `#/${encodeURIComponent(org)}/${page}${params && q(params) ? `?${q(params)}` : ''}`;
export const go = (org: string, page: string, params?: Record<string, string | undefined>) => { location.hash = href(org, page, params); };
