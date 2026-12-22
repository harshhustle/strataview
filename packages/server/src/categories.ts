/**
 * Service categories: what kind of work a service, endpoint or call does (crypto, auth, notification, payment…).
 * Patterns come from the taxonomy (DEFAULT_SERVICE_CATEGORIES when the org has none). A service gets a category from
 * its name; an endpoint from its service, its path, or crypto that encrypts, decrypts or hashes in its handler; a call
 * from the endpoint or service it reaches, or else from its URL, topic or external host.
 */
import { DEFAULT_SERVICE_CATEGORIES } from '@strataview/schema';
import type { Model } from './model.ts';

export interface Category { id: string; label: string; re: RegExp; hosts: RegExp | null }

export function categoryDefs(m: Model): Category[] {
  const defs = (m.taxonomy.service_categories as any[] | undefined)?.length ? (m.taxonomy.service_categories as any[]) : DEFAULT_SERVICE_CATEGORIES;
  const out: Category[] = [];
  for (const d of defs) {
    try {
      out.push({ id: d.id, label: d.label ?? d.id, re: new RegExp(d.pattern, 'i'), hosts: d.hosts ? new RegExp(d.hosts, 'i') : null });
    } catch {
      /* a bad pattern in an org's taxonomy matches nothing */
    }
  }
  return out;
}

const match = (defs: Category[], ...texts: (string | null | undefined)[]) =>
  defs.filter((d) => texts.some((t) => t && d.re.test(t))).map((d) => d.id);
const uniq = (a: string[]) => [...new Set(a)];

/** Crypto operations that protect or reveal data, as opposed to TLS, signing, random IDs and so on. */
const PROTECTS = /encrypt|decrypt|digest|keyderive|wrap|unwrap|tokeni/i;
export const protectsData = (a: any) =>
  ['field_encryption', 'password_hash'].includes(a.purpose) || (a.purpose !== 'transport' && a.purpose !== 'non_security' && (a.crypto_functions ?? []).some((f: string) => PROTECTS.test(f)));

/** Sets `categories` on every service, endpoint and edge of the model. */
export function categorize(m: Model) {
  const defs = categoryDefs(m);
  for (const s of m.services.values()) s.categories = uniq([...(s.data.categories ?? []), ...match(defs, s.name, ...(s.data.aliases ?? []))]);
  const cryptoEps = new Set<string>();
  for (const a of m.crypto.values()) {
    if (!protectsData(a) || !a.bound_to?.key) continue;
    if (a.bound_to.kind === 'endpoint') cryptoEps.add(a.bound_to.key);
    else if (a.bound_to.kind === 'outbound_call') {
      const ep = m.calls.get(a.bound_to.key)?.source_endpoint;
      if (ep) cryptoEps.add(ep);
    }
  }
  for (const e of m.endpoints.values()) {
    const svc = m.services.get(e.service);
    e.crypto_local = cryptoEps.has(e.key);
    e.categories = uniq([...(e.data.categories ?? []), ...(svc?.categories ?? []), ...match(defs, e.data.path), ...(cryptoEps.has(e.key) ? ['crypto'] : [])]);
  }
  for (const x of m.edges) {
    const call = m.calls.get(x.call_key);
    const to = x.to_endpoint ? m.endpoints.get(x.to_endpoint)?.categories : x.to_service ? m.services.get(x.to_service)?.categories : null;
    const host = x.external_name ?? x.target_host ?? '';
    x.categories = uniq([
      ...(to ?? []),
      ...(to?.length ? [] : match(defs, x.to_service, x.path, call?.url_template, call?.topic)),
      ...defs.filter((d) => host && (d.hosts?.test(host) || d.re.test(host))).map((d) => d.id),
    ]);
  }
}

export const categoryLabel = (m: Model, id: string) => categoryDefs(m).find((d) => d.id === id)?.label ?? id;
