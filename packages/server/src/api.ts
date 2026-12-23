/**
 * REST API (org-scoped). Entity keys contain "|" and "/", so they travel as ?key= query params.
 */
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { AuthKit } from './auth.ts';
import { TIERS } from '@strataview/schema';
import { groupingContext, setGrouping, setDomainDepth, setDomainColor, depthMap, colorMap, type Assignment } from './grouping.ts';
import type { Store, Kind } from './store.ts';
import { KINDS, trackedBranch } from './store.ts';
import type { ModelCache, Model } from './model.ts';
import { highestSensitivity } from './model.ts';
import { probableOwnHosts } from './linker.ts';
import { buildFlow, flowDossier } from './flows.ts';
import { ThreatReview } from './threat-review.ts';
import { threatReport } from './threat-report.ts';
import { toThreatDragon, toThreagile } from './threat-export.ts';
import { RULES, BUCKETS, isSecurity } from './rules.ts';
import { toCycloneDx, cryptoRows } from './cbom.ts';
import { cryptoInventory, cryptoAssetDetail, endpointCrypto, datastoreCrypto, serviceCrypto, pqcMigration } from './crypto-view.ts';
import { cbomToBundle } from './cbom-import.ts';
import { tableRows, tableKey } from './tables.ts';
import { categoryDefs } from './categories.ts';
import { clientSide, outsideTargets } from './atlas-targets.ts';

const searchCache = new WeakMap<Model, { type: string; label: string; sub: string; key: string; service: string }[]>();
function searchIndex(m: Model) {
  let idx = searchCache.get(m);
  if (idx) return idx;
  idx = [];
  for (const s of m.services.values()) idx.push({ type: 'service', label: s.name, sub: `${s.domain_cluster} · ${s.trust_boundary}`, key: s.name, service: s.name });
  for (const e of m.endpoints.values()) {
    idx.push({ type: 'endpoint', label: `${e.data.method} ${e.data.path}`, sub: e.service, key: e.key, service: e.service });
    const walk = (fs: any[] | undefined, where: string, prefix = '') =>
      fs?.forEach((f) => {
        idx!.push({ type: 'field', label: prefix + f.name, sub: `${where} of ${e.data.method} ${e.data.path}${f.sensitivity ? ` · ${f.sensitivity}` : ''}`, key: e.key, service: e.service });
        walk(f.children, where, `${prefix}${f.name}.`);
      });
    walk(e.data.request_schema, 'request');
    walk(e.data.response_schema, 'response');
  }
  for (const d of m.datastores.values())
    for (const c of d.containers ?? []) {
      idx.push({ type: 'container', label: c.name, sub: `${d.engine} ${c.kind} · ${d.service}`, key: d.key, service: d.service });
      for (const f of c.fields ?? []) idx.push({ type: 'column', label: `${c.name}.${f.name}`, sub: `${d.engine} · ${d.service}${f.sensitivity ? ` · ${f.sensitivity}` : ''}`, key: d.key, service: d.service });
    }
  searchCache.set(m, idx);
  return idx;
}

function serviceSummary(m: Model, name: string) {
  const s = m.services.get(name)!;
  const f = m.findings.filter((x) => x.service === name && x.status === 'Open' && isSecurity(x));
  return {
    name: s.name,
    domain_cluster: s.domain_cluster,
    trust_boundary: s.trust_boundary,
    consumer_type: s.consumer_type,
    lifecycle_status: s.lifecycle_status,
    language: s.data.language ?? null,
    framework: s.data.framework ?? null,
    repo: s.data.repo ?? null,
    endpoints: s.endpoint_keys.length,
    public_endpoints: s.endpoint_keys.filter((k) => m.endpoints.get(k)!.visibility === 'Public_Internet').length,
    datastores: s.datastore_keys.map((k) => m.datastores.get(k)!.engine),
    inbound: (m.inboundByService.get(name) ?? []).length,
    outbound: m.edges.filter((e) => e.from_service === name).length,
    coverage: s.data.coverage ?? null,
    findings: { total: f.length, critical: f.filter((x) => x.severity === 'Critical').length, high: f.filter((x) => x.severity === 'High').length },
  };
}

function endpointRow(m: Model, key: string) {
  const e = m.endpoints.get(key)!;
  const d = e.data;
  const f = m.findings.filter((x) => x.target_key === key && x.status === 'Open' && isSecurity(x));
  return {
    key, service: e.service, method: d.method, path: d.path, protocol: d.protocol, visibility: e.visibility, exposure: e.exposure,
    authn: d.authn?.mechanism ?? 'Unknown', authz: d.authz?.model ?? 'Unknown', validation: d.input_validation?.library ?? 'Unknown',
    callers: (m.inboundByEndpoint.get(key) ?? []).length,
    sensitivity: highestSensitivity([...(d.request_schema ?? []), ...(d.response_schema ?? [])]),
    gaps: f.length, worst: f[0]?.severity ?? null,
  };
}

export function registerApi(app: FastifyInstance, store: Store, cache: ModelCache, kit: AuthKit) {
  const P = '/api/v1/orgs/:org';
  type Q = { Params: { org: string }; Querystring: Record<string, string> };
  const model = (org: string) => cache.get(org);

  // Only the orgs this caller can see, each with their role.
  app.get('/api/v1/orgs', async (req) => {
    const { all, orgs } = await kit.orgsOf(req.principal!);
    const allRole = all ? await kit.roleIn(req.principal!, '*') : null;
    return (await store.listOrgs())
      .map((o) => ({ ...o, role: orgs.get(o.id) ?? allRole }))
      .filter((o) => o.role);
  });
  app.get('/api/v1/rules', async () => RULES);
  app.get('/api/v1/buckets', async () => BUCKETS);

  app.post<Q & { Body: any }>(`${P}/ingest`, async (req, reply) => {
    const r = await store.ingest(req.params.org, req.body, { dryRun: req.query.dry_run === 'true', allowUntrackedBranch: req.query.allow_untracked_branch === 'true' });
    if (r.errors) reply.code(400);
    // A scan can bring the calls or the endpoints that show a "third party" to be the organisation's own API.
    if (r.run_id != null && (req.body as any)?.source?.connector === 'ci_cli') {
      const own = probableOwnHosts(await model(req.params.org));
      if (own.length) r.probably_own_api = own;
    }
    return r;
  });
  app.get<Q>(`${P}/own-hosts`, async (req) => probableOwnHosts(await model(req.params.org)));

  app.get<Q>(`${P}/overview`, async (req) => {
    const m = await model(req.params.org);
    const open = m.findings.filter((f) => f.status === 'Open' && isSecurity(f));
    const bySev: Record<string, number> = {};
    const byRule: Record<string, number> = {};
    const byBucket: Record<string, number> = {};
    for (const f of open) {
      bySev[f.severity] = (bySev[f.severity] ?? 0) + 1;
      byRule[f.rule] = (byRule[f.rule] ?? 0) + 1;
      byBucket[f.bucket] = (byBucket[f.bucket] ?? 0) + 1;
    }
    const eps = [...m.endpoints.values()];
    return {
      services: m.services.size,
      endpoints: eps.length,
      public_endpoints: eps.filter((e) => e.visibility === 'Public_Internet').length,
      unauthenticated_public: eps.filter((e) => e.visibility === 'Public_Internet' && e.data.authn?.mechanism === 'None').length,
      datastores: m.datastores.size,
      edges: m.edges.length,
      edges_by_status: m.edges.reduce((a: any, e) => ((a[e.status] = (a[e.status] ?? 0) + 1), a), {}),
      findings_by_severity: bySev,
      findings_by_rule: byRule,
      findings_by_bucket: byBucket,
      coverage_gaps: m.findings.filter((f) => f.status === 'Open' && !isSecurity(f)).length,
      built_at: m.builtAt,
    };
  });

  app.get<Q>(`${P}/services`, async (req) => {
    const m = await model(req.params.org);
    return [...m.services.keys()].sort().map((n) => serviceSummary(m, n));
  });
  app.get<Q>(`${P}/service`, async (req, reply) => {
    const m = await model(req.params.org);
    const s = m.services.get(req.query.name);
    if (!s) return reply.code(404).send({ error: 'not found' });
    return {
      summary: serviceSummary(m, s.name),
      data: s.data,
      locked_fields: s.locked_fields,
      endpoints: s.endpoint_keys.map((k) => endpointRow(m, k)).sort((a, b) => a.path.localeCompare(b.path)),
      datastores: s.datastore_keys.map((k) => m.datastores.get(k)),
      inbound: m.inboundByService.get(s.name) ?? [],
      outbound: m.edges.filter((e) => e.from_service === s.name),
      findings: m.findings.filter((f) => f.service === s.name),
    };
  });
  app.get<Q>(`${P}/endpoints`, async (req) => {
    const m = await model(req.params.org);
    const vis = req.query.visibility;
    return [...m.endpoints.keys()].map((k) => endpointRow(m, k)).filter((r) => !vis || r.visibility === vis);
  });
  app.get<Q>(`${P}/endpoint`, async (req, reply) => {
    const m = await model(req.params.org);
    const e = m.endpoints.get(req.query.key);
    if (!e) return reply.code(404).send({ error: 'not found' });
    const access = [...m.datastores.values()].flatMap((d) => (d.access ?? []).filter((a: any) => a.endpoint === e.key).map((a: any) => ({ ...a, datastore: d.key, engine: d.engine })));
    return {
      row: endpointRow(m, e.key), data: e.data, visibility: e.visibility, exposure: e.exposure, locked_fields: e.locked_fields,
      inbound: m.inboundByEndpoint.get(e.key) ?? [], outbound: m.edgesByEndpoint.get(e.key) ?? [], access,
      calls: (m.edgesByEndpoint.get(e.key) ?? []).map((x) => m.calls.get(x.call_key)),
      findings: m.findings.filter((f) => f.target_key === e.key || f.related.includes(e.key)),
      crypto: endpointCrypto(m, e.key),
    };
  });
  app.get<Q>(`${P}/datastore`, async (req, reply) => {
    const m = await model(req.params.org);
    const d = m.datastores.get(req.query.key);
    if (!d) return reply.code(404).send({ error: 'not found' });
    return {
      data: d,
      findings: m.findings.filter((f) => f.target_key.startsWith(d.key)),
      tables: (d.containers ?? []).map((c: any) => m.tables.get(tableKey(d.engine, c.name))).filter(Boolean),
      crypto: datastoreCrypto(m, d.key),
    };
  });
  app.get<Q>(`${P}/tables`, async (req) => {
    const q: any = req.query;
    return tableRows(await model(req.params.org), { container: q.container || undefined, service: q.service || undefined, engine: q.engine || undefined, shared_only: q.shared_only === 'true' || q.shared_only === '1', limit: q.limit ? Number(q.limit) : undefined });
  });
  app.get<Q>(`${P}/categories`, async (req) => {
    const m = await model(req.params.org);
    return categoryDefs(m).map((d) => ({ id: d.id, label: d.label, services: [...m.services.values()].filter((s) => s.categories.includes(d.id)).map((s) => s.name) }));
  });
  app.get<Q>(`${P}/edges`, async (req) => {
    const m = await model(req.params.org);
    return m.edges.filter((e) => (!req.query.status || e.status === req.query.status) && (!req.query.service || e.from_service === req.query.service));
  });
  app.get<Q>(`${P}/findings`, async (req) => {
    const m = await model(req.params.org);
    const q = req.query;
    return m.findings.filter(
      (f) =>
        (!q.severity || f.severity === q.severity) && (!q.rule || f.rule === q.rule) && (!q.service || f.service === q.service) && (!q.status || f.status === q.status) &&
        // Coverage gaps only when asked for by bucket or rule; they are not security findings.
        (q.bucket ? f.bucket === q.bucket : q.rule ? true : isSecurity(f)),
    );
  });
  // One finding (SV-12-3) or one issue (SV-12): the finding, plus every occurrence of the same rule in the same service.
  app.get<Q>(`${P}/finding`, async (req, reply) => {
    const m = await model(req.params.org);
    const ref = (req.query.ref ?? '').toUpperCase();
    const finding = m.findings.find((f) => f.ref === ref || f.id === req.query.ref) ?? null;
    const group = finding?.group_ref ?? ref;
    const items = m.findings.filter((f) => f.group_ref === group);
    if (!items.length) return reply.code(404).send({ error: `no finding ${req.query.ref}` });
    return { ref: finding?.ref ?? group, group_ref: group, finding, items };
  });
  app.put<Q & { Body: { finding_id: string; status: string; note?: string } }>(`${P}/triage`, async (req) => {
    const ok = ['Open', 'Accepted_Risk', 'False_Positive', 'Fixed'];
    if (!ok.includes(req.body.status)) throw Object.assign(new Error(`status must be one of ${ok.join(', ')}`), { statusCode: 400 });
    await store.setTriage(req.params.org, req.body.finding_id, req.body.status, req.body.note);
    return { ok: true };
  });
  app.get<Q>(`${P}/flow`, async (req, reply) => {
    const m = await model(req.params.org);
    if (!m.endpoints.has(req.query.key)) return reply.code(404).send({ error: 'not found' });
    const flow = buildFlow(m, req.query.key, Number(req.query.depth ?? 10), { upstream: true });
    const endpoints = Object.fromEntries(flow.hops.filter((h) => h.endpoint_key).map((h) => [h.endpoint_key, endpointRow(m, h.endpoint_key!)]));
    const crypto = Object.fromEntries(Object.keys(endpoints).map((ek) => [ek, endpointCrypto(m, ek)]).filter(([, xs]) => xs.length));
    return { ...flow, endpoints, crypto, findings: m.findings.filter((f) => isSecurity(f) && flow.hops.some((h) => h.endpoint_key === f.target_key || h.edge_key === f.target_key)) };
  });
  app.get<Q>(`${P}/flow/dossier.md`, async (req, reply) => {
    const m = await model(req.params.org);
    const md = flowDossier(m, buildFlow(m, req.query.key, 10, { upstream: true }));
    reply.header('content-type', 'text/markdown; charset=utf-8').header('content-disposition', 'attachment; filename="flow-dossier.md"');
    return md;
  });
  // Threat model of a flow (key = endpoint key), a service (key = its name) or the estate (no key).
  const review = new ThreatReview(store.database);
  const threatsOf = async (org: string, q: Record<string, string>) => {
    if (!['flow', 'service', 'estate'].includes(q.scope)) throw Object.assign(new Error('scope must be flow, service or estate'), { statusCode: 400 });
    const m = await model(org);
    const key = q.scope === 'estate' ? '' : q.key ?? '';
    const t = await review.get(m, q.scope, key);
    if (!t) throw Object.assign(new Error(`no ${q.scope === 'flow' ? 'endpoint' : 'service'} ${key}`), { statusCode: 404 });
    return { m, t };
  };
  /** Decisions and sign-offs are a person's word, so an access token (which an agent or a CI job may hold) is not enough. */
  const person = (req: FastifyRequest) => {
    const p = req.principal!;
    if (p.via !== 'session' && p.via !== 'open') throw Object.assign(new Error('Threat decisions, confirmations and sign-offs need a person signed in to the app, not a token'), { statusCode: 403 });
    return p.email;
  };
  const file = (reply: FastifyReply, type: string, name: string) => reply.header('content-type', `${type}; charset=utf-8`).header('content-disposition', `attachment; filename="${name}"`);
  app.get<Q>(`${P}/threats`, async (req) => {
    const q = req.query as Record<string, string>;
    const { t } = await threatsOf(req.params.org, q);
    return { ...t, ...(await review.history(req.params.org, t, Number(q.since) || undefined)) };
  });
  app.get<Q>(`${P}/threats/report.md`, async (req, reply) => {
    const { t } = await threatsOf(req.params.org, req.query as Record<string, string>);
    const h = await review.history(req.params.org, t);
    file(reply, 'text/markdown', 'threat-model.md');
    return threatReport(t, { signoff: h.signoffs[0], diff: h.diff });
  });
  app.get<Q>(`${P}/threats/threat-dragon.json`, async (req, reply) => {
    const { t } = await threatsOf(req.params.org, req.query as Record<string, string>);
    file(reply, 'application/json', 'threat-model.threat-dragon.json');
    return JSON.stringify(toThreatDragon(t), null, 2);
  });
  app.get<Q>(`${P}/threats/threagile.yaml`, async (req, reply) => {
    const { m, t } = await threatsOf(req.params.org, req.query as Record<string, string>);
    file(reply, 'application/yaml', 'threagile.yaml');
    return toThreagile(m, t);
  });
  app.put<Q & { Body: any }>(`${P}/threats/decision`, async (req) => {
    const by = person(req);
    await review.decide(await model(req.params.org), by, req.body);
    return { ok: true };
  });
  app.delete<Q & { Querystring: { threat_id: string } }>(`${P}/threats/decision`, async (req) => {
    person(req);
    await review.undecide(req.params.org, req.query.threat_id);
    return { ok: true };
  });
  app.post<Q & { Body: any }>(`${P}/threats/custom`, async (req) => {
    const p = req.principal!;
    const source = p.via === 'session' || p.via === 'open' ? 'human' : 'llm';
    return { id: await review.add(await model(req.params.org), p.email, source, req.body) };
  });
  app.post<Q & { Params: { org: string; id: string } }>(`${P}/threats/custom/:id/confirm`, async (req) => {
    person(req);
    await review.confirm(req.params.org, Number(req.params.id) || 0);
    return { ok: true };
  });
  app.delete<Q & { Params: { org: string; id: string } }>(`${P}/threats/custom/:id`, async (req) => {
    person(req);
    await review.remove(req.params.org, Number(req.params.id) || 0);
    return { ok: true };
  });
  app.post<Q & { Body: { scope: string; key?: string; note?: string } }>(`${P}/threats/signoff`, async (req) => {
    const by = person(req);
    const { m, t } = await threatsOf(req.params.org, { scope: req.body?.scope, key: req.body?.key ?? '' });
    return { id: await review.signOff(m, by, t.scope, t.key, req.body.note) };
  });
  app.get<Q>(`${P}/search`, async (req) => {
    const m = await model(req.params.org);
    const q = (req.query.q ?? '').toLowerCase().trim();
    if (!q) return [];
    const hits = searchIndex(m)
      .map((x) => {
        const l = x.label.toLowerCase();
        const i = l.indexOf(q);
        const tail = l.split(/[./ ]/).pop() ?? '';
        return { x, s: i < 0 ? -1 : tail === q ? 0 : tail.startsWith(q) ? 1 : i === 0 ? 2 : 3 };
      })
      .filter((h) => h.s >= 0)
      .sort((a, b) => a.s - b.s || a.x.label.length - b.x.label.length);
    return hits.slice(0, 50).map((h) => h.x);
  });
  app.get<Q>(`${P}/graph`, async (req) => {
    const m = await model(req.params.org);
    const agg = new Map<string, { from: string; to: string; count: number; sensitivity: string | null; async: boolean; tls_off: number }>();
    for (const e of m.edges) {
      if (!e.to_service || e.to_service === e.from_service) continue;
      const k = `${e.from_service}>${e.to_service}`;
      const a = agg.get(k) ?? { from: e.from_service, to: e.to_service, count: 0, sensitivity: null, async: false, tls_off: 0 };
      a.count++;
      a.async ||= e.is_async;
      if (e.tls === false) a.tls_off++;
      const rank: any = { PII: 3, PCI: 4, Secret: 4 };
      if (e.highest_sensitivity && (rank[e.highest_sensitivity] ?? 1) > (a.sensitivity ? rank[a.sensitivity] ?? 1 : 0)) a.sensitivity = e.highest_sensitivity;
      agg.set(k, a);
    }
    return { services: [...m.services.keys()].map((n) => serviceSummary(m, n)), edges: [...agg.values()], boundaries: m.taxonomy.trust_boundaries };
  });
  /**
   * Everything the zoomable map needs in one payload. Hierarchy: tier > domain > service > endpoint, plus a Data tier
   * (stores grouped by their owner's domain). `links` are individual calls at endpoint granularity where known; the
   * client aggregates them to service and domain level, so every drawn line can list the calls it stands for.
   */
  app.get<Q>(`${P}/atlas`, async (req) => {
    const m = await model(req.params.org);
    const fieldNames = (fs: any[] | undefined) => {
      const out: { name: string; sensitivity?: string }[] = [];
      const walk = (xs: any[] | undefined, pre: string) => xs?.forEach((f) => { out.push({ name: pre + f.name, sensitivity: f.sensitivity }); walk(f.children, `${pre}${f.name}.`); });
      walk(fs, '');
      return out.sort((a, b) => (b.sensitivity ? 1 : 0) - (a.sensitivity ? 1 : 0)).slice(0, 10);
    };
    const services = [...m.services.keys()].sort().map((n) => {
      const s = m.services.get(n)!;
      return {
        ...serviceSummary(m, n),
        tier: s.tier,
        crypto: serviceCrypto(m, n),
        endpoint_rows: s.endpoint_keys.map((k) => {
          const d = m.endpoints.get(k)!.data;
          return { ...endpointRow(m, k), ownership: d.authz?.ownership_check ?? 'Unknown', request: fieldNames(d.request_schema), response: fieldNames(d.response_schema) };
        }).sort((a, b) => a.path.localeCompare(b.path)),
      };
    });
    const stores = [...m.datastores.values()].map((d) => {
      const owner = m.services.get(d.service);
      return {
        key: d.key, service: d.service, domain: owner?.domain_cluster ?? 'Other', engine: d.engine, instance: d.instance_name ?? 'default',
        tls: d.connection?.tls ?? null, literal_pw: !!d.connection?.has_literal_default_password, containers: (d.containers ?? []).map((c: any) => c.name),
      };
    });
    const label = (k: string | null) => { const e = k ? m.endpoints.get(k) : null; return e ? `${e.data.method} ${e.data.path}` : null; };
    const links: any[] = [];
    // Service calls (sync and async) from the linker.
    for (const e of m.edges) {
      if (!e.to_service || e.to_service === e.from_service) continue;
      links.push({
        kind: e.is_async ? 'async' : 'call', from: e.from_service, to: e.to_service, from_ep: e.from_endpoint, to_ep: e.to_endpoint,
        from_label: label(e.from_endpoint) ?? clientSide(m, e.from_service), to_label: label(e.to_endpoint) ?? (e.method || e.path ? `${e.method ?? ''} ${e.path ?? ''}`.trim() : e.protocol),
        identity: e.auth?.identity_propagation ?? 'Unknown', tls: e.tls, sensitivity: e.highest_sensitivity, status: e.status,
      });
    }
    // Ingress routes: edge proxy -> gateway (service level) and gateway -> each exposed endpoint.
    const hostTo = (v: string) => { const h = String(v ?? '').toLowerCase().replace(/^\w+:\/\//, '').split(/[:/]/)[0]; return [...m.services.values()].find((s) => s.name.toLowerCase() === h || (s.data.aliases ?? []).some((a: string) => String(a).toLowerCase() === h))?.name; };
    const seenRoute = new Set<string>();
    for (const f of m.facts) {
      if (f.kind !== 'gateway_route' || !m.services.has(f.scope)) continue;
      const t = hostTo(f.value);
      if (!t || t === f.scope || m.services.get(t)!.endpoint_keys.length) continue; // endpoint-level routes come from exposure below
      const k = `${f.scope}>${t}`;
      if (seenRoute.has(k)) continue;
      seenRoute.add(k);
      links.push({ kind: 'route', from: f.scope, to: t, from_ep: null, to_ep: null, from_label: f.name, to_label: null, identity: 'n/a', tls: /^https/i.test(String(f.value)), sensitivity: null, status: 'linked' });
    }
    for (const ep of m.endpoints.values()) {
      const gw = ep.exposure?.match(/^via (\S+) route (\S+)/);
      if (!gw || !m.services.has(gw[1])) continue;
      links.push({ kind: 'route', from: gw[1], to: ep.service, from_ep: null, to_ep: ep.key, from_label: gw[2], to_label: label(ep.key), identity: 'n/a', tls: null, sensitivity: null, status: 'linked' });
    }
    // Data access: endpoint -> store.
    for (const d of m.datastores.values()) {
      for (const a of d.access ?? []) {
        links.push({ kind: 'db', from: d.service, to: `store:${d.key}`, from_ep: a.endpoint, to_ep: null, from_label: label(a.endpoint), to_label: `${a.operation} ${a.container ?? ''}`.trim(), store: d.key, identity: 'n/a', tls: d.connection?.tls ?? null, sensitivity: null, status: 'linked' });
      }
    }
    const present = new Set(services.map((s) => s.tier));
    const known = TIERS.filter((t) => present.has(t) || ['Frontend', 'Gateway / BFF', 'Backend'].includes(t));
    const extra = [...present].filter((t) => !TIERS.includes(t)).sort();
    return { tiers: [...known, ...extra, 'Data'], services, stores, links, outside: outsideTargets(m), domain_depth: depthMap(m), domain_color: colorMap(m) };
  });
  // Grouping: the agent-facing context, and human overrides (source 'human', never replaced by an agent).
  app.get<Q>(`${P}/grouping`, async (req) => groupingContext(await model(req.params.org), { limit: 500 }));
  app.put<Q & { Body: { assignments?: Assignment[]; renames?: { from: string; to: string }[]; dry_run?: boolean } }>(`${P}/grouping`, async (req) =>
    setGrouping(await model(req.params.org), store, req.params.org, req.body ?? {}, 'human'));
  // Map settings for one domain: opening depth and/or colour (color null or '' = automatic).
  app.put<Q & { Body: { domain: string; depth?: number; color?: string | null } }>(`${P}/grouping/domain`, async (req) => {
    const b = req.body ?? ({} as any);
    if (b.depth == null && !('color' in b)) return { error: 'give depth and/or color' };
    let r: any = { ok: true, domain: b.domain };
    if ('color' in b) { r = await setDomainColor(store, req.params.org, b.domain, b.color ?? null); if (r.error) return r; }
    if (b.depth != null) r = { ...r, ...(await setDomainDepth(store, req.params.org, b.domain, Number(b.depth))) };
    return r;
  });
  app.get<Q>(`${P}/taxonomy`, async (req) => store.getTaxonomy(req.params.org));
  app.put<Q & { Body: any }>(`${P}/taxonomy`, async (req) => {
    await store.setTaxonomy(req.params.org, req.body as any);
    return { ok: true };
  });
  app.patch<Q & { Body: { kind: Kind; key: string; changes: { path: string; value: any; lock?: boolean }[] } }>(`${P}/entity`, async (req) => {
    if (!KINDS.includes(req.body.kind)) throw Object.assign(new Error('bad kind'), { statusCode: 400 });
    return store.patchEntity(req.params.org, req.body.kind, req.body.key, req.body.changes);
  });
  // Repos: remote, tracked branch and the commit the model is at. PUT sets the tracked branch (null = automatic) and strict_commits.
  app.get<Q>(`${P}/repos`, async (req) => {
    const [m, scans] = await Promise.all([model(req.params.org), store.listScans(req.params.org)]);
    // scans: the latest full scan per scanned folder (path_prefix), with its report of what could not be read.
    // A repo scanned without git has no row of its own, only scans.
    const bare = [...new Set(scans.map((s) => s.repo))].filter((r) => !m.repos.has(r)).map((repo) => ({ repo }) as any);
    return [...m.repos.values(), ...bare].map((r) => ({ ...r, effective_tracked_branch: trackedBranch(r), scans: scans.filter((s) => s.repo === r.repo) }));
  });
  app.put<Q & { Body: { repo: string; tracked_branch?: string | null; strict_commits?: boolean } }>(`${P}/repos`, async (req, reply) => {
    const b = req.body ?? ({} as any);
    if (!b.repo) return reply.code(400).send({ error: 'repo is required' });
    const r = await store.setRepoSettings(req.params.org, b.repo, b);
    return { ...r, effective_tracked_branch: trackedBranch(r) };
  });
  app.get<Q>(`${P}/stale`, async (req) => store.listStale(req.params.org, req.query.service || undefined, Math.min(Number(req.query.limit) || 200, 1000)));
  app.get<Q>(`${P}/runs`, async (req) => store.listRuns(req.params.org));
  app.get<Q>(`${P}/run`, async (req) => store.getRun(req.params.org, Number(req.query.id)));
  app.get<Q>(`${P}/facts`, async (req) => (await model(req.params.org)).facts);
  // Cryptography: inventory rows, and the CycloneDX 1.6 CBOM export (?service= narrows both).
  app.get<Q>(`${P}/crypto`, async (req) => cryptoRows(await model(req.params.org), req.query.service || undefined));
  // Cryptography page: every asset with its key source, binding and open findings; and one asset in detail.
  app.get<Q>(`${P}/crypto/inventory`, async (req) => cryptoInventory(await model(req.params.org)));
  app.get<Q>(`${P}/crypto/migration`, async (req) => pqcMigration(await model(req.params.org)));
  app.get<Q>(`${P}/crypto/asset`, async (req, reply) => {
    const d = cryptoAssetDetail(await model(req.params.org), req.query.key ?? '');
    return d ?? reply.code(404).send({ error: 'not found' });
  });
  // CBOM import: converts a CycloneDX CBOM to crypto_assets of one repo's services and ingests it, replacing the same
  // tool's earlier import. convert_only=true returns the bundle without ingesting.
  app.post<Q & { Body: any }>(`${P}/cbom/import`, async (req, reply) => {
    const q = req.query;
    if (!q.repo) return reply.code(400).send({ error: 'repo is required (the repo name the services were scanned under)' });
    const { bundle, stats } = cbomToBundle(req.body, await model(req.params.org), { repo: q.repo, tool: q.tool || undefined, includeTests: q.include_tests === 'true' });
    if (q.convert_only === 'true') return { stats, bundle };
    const r = await store.ingest(req.params.org, bundle, { dryRun: q.dry_run === 'true' });
    if (r.errors) reply.code(400);
    return { stats, ...r, diff: r.diff.slice(0, 200) };
  });
  app.get<Q>(`${P}/cbom`, async (req, reply) => {
    const format = req.query.format ?? 'cyclonedx-1.6';
    if (format !== 'cyclonedx-1.6') return reply.code(400).send({ error: `unsupported format "${format}"; use cyclonedx-1.6` });
    const m = await model(req.params.org);
    if (req.query.service && !m.services.has(req.query.service)) return reply.code(404).send({ error: `unknown service ${req.query.service}` });
    reply.header('content-type', 'application/vnd.cyclonedx+json; version=1.6');
    if (req.query.download === 'true') reply.header('content-disposition', `attachment; filename="${req.params.org}${req.query.service ? `-${req.query.service}` : ''}.cbom.json"`);
    return toCycloneDx(m, { service: req.query.service || undefined });
  });
}
