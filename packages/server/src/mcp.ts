/**
 * Stateless MCP server over Streamable HTTP at /mcp/:org (and /mcp for the default org).
 * Tool inputs reuse the TypeBox JSON Schemas; responses are deliberately small
 * (counts, ids, errors) to keep agent context lean.
 */
import type { FastifyInstance } from 'fastify';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { CallToolRequestSchema, ListToolsRequestSchema, ListResourcesRequestSchema, ReadResourceRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { IngestBundle } from '@strataview/schema';
import { readFileSync, existsSync } from 'node:fs';
import path from 'node:path';
import type { Store } from './store.ts';
import type { ModelCache } from './model.ts';
import type { AuthKit, Role } from './auth.ts';
import { groupingContext, setGrouping, domainsInUse } from './grouping.ts';
import { isSecurity } from './rules.ts';
import { cryptoGaps } from './cbom.ts';
import { TIERS } from '@strataview/schema';
import { findEndpoints, endpointContext, flowOutline, dataUsage, checkout, checkouts } from './nav.ts';
import { probableOwnHosts } from './linker.ts';
import { tableRows } from './tables.ts';
import { ThreatReview } from './threat-review.ts';
import { STRIDE } from './threats.ts';

/**
 * The ingest schema as a tool input schema. Tuples become plain arrays (minItems / maxItems keep the length): the
 * array form of `items` is rejected by the Anthropic API, and a client then drops the whole tool.
 */
export const strip = (s: any): any =>
  JSON.parse(JSON.stringify(s, (k, v) => (k === 'additionalProperties' || k === 'additionalItems' || k === '$id' ? undefined : k === 'items' && Array.isArray(v) ? v[0] ?? {} : v)));

export const TOOLS = [
  {
    name: 'strataview_get_org_schema',
    description: 'Taxonomy (trust boundaries, sensitivity tags, consumer types) and the compact service catalog. Call first to align names.',
    inputSchema: { type: 'object', properties: { offset: { type: 'integer' }, limit: { type: 'integer' } } },
  },
  {
    name: 'strataview_get_grouping_context',
    description:
      'Org-wide grouping step. Returns every service as one compact row (repo, framework, current tier/domain and their source, path prefixes, who it calls, who calls it, data stores) plus the domains already in use. Read it, then assign tier + domain for the whole estate with strataview_set_grouping. Run on first onboarding and when new services show src "~" (heuristic). only: "unassigned" limits rows to those.',
    inputSchema: { type: 'object', properties: { only: { type: 'string', enum: ['all', 'unassigned'] }, offset: { type: 'integer' }, limit: { type: 'integer' } } },
  },
  {
    name: 'strataview_set_grouping',
    description:
      'Assign tier and/or domain to services (org-wide, overrides repo bundles and name heuristics; a field a human set keeps the human value and is listed in kept_human). renames merges or renames a whole domain. depths sets how far in each domain opens on the map. Validates first: unknown services, reserved tier "Data", near-duplicate domain names, too many single-service domains. Use dry_run: true first, fix warnings, then apply. Returns changes and the resulting tier/domain sizes.',
    inputSchema: {
      type: 'object',
      properties: {
        assignments: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              service: { type: 'string' },
              tier: { type: 'string', description: `${TIERS.join(' | ')} (others accepted)` },
              domain: { type: 'string', description: 'Business capability, Title Case, e.g. Order, Payment, Identity' },
              rationale: { type: 'string', description: 'One short reason, e.g. "serves /api/v1/orderservice; owns orders DB"' },
              clear: { type: 'boolean', description: 'Remove the stored grouping (back to repo bundle / heuristic)' },
            },
            required: ['service'],
          },
        },
        renames: { type: 'array', items: { type: 'object', properties: { from: { type: 'string' }, to: { type: 'string' } }, required: ['from', 'to'] } },
        depths: {
          type: 'array',
          description: 'Map opening depth per domain: 1 (default) opens at the normal service level; 2-4 keep the group collapsed until the user zooms further in. Use 2-3 for large or rarely inspected domains (shared libraries, admin, legacy) so the overview stays readable.',
          items: { type: 'object', properties: { domain: { type: 'string' }, depth: { type: 'integer', minimum: 1, maximum: 4 } }, required: ['domain', 'depth'] },
        },
        dry_run: { type: 'boolean' },
      },
    },
  },
  {
    name: 'strataview_get_service',
    description: 'Compact view of one service: endpoints with which judged fields (authn/authz/validation/response) are still Unknown or parser-only. Use it to decide what to extract next.',
    inputSchema: { type: 'object', properties: { name: { type: 'string' } }, required: ['name'] },
  },
  {
    name: 'strataview_list_crypto_gaps',
    description:
      'Crypto assets with facts still to judge: Unknown algorithm, key size (keys, ciphers and signatures only), purpose (password_hash, token_signing, token_verification, transport, field_encryption, integrity, secret_generation, id_generation, non_security) or binding (the endpoint or call it protects). Each row has the asset key, what is missing, the parser\'s current values and the code locations to read. Read the code at the repo\'s model_commit and upsert the asset with the same key, the resolved fields, citations and source "llm".',
    inputSchema: { type: 'object', properties: { service: { type: 'string' }, missing: { type: 'string', enum: ['algorithm', 'key_size', 'purpose', 'bound_to'] }, limit: { type: 'integer' } } },
  },
  {
    name: 'strataview_upsert',
    description:
      'Upsert any of services, endpoints, outbound_calls, datastores, routing_facts, crypto_assets (natural keys; see resource strataview://docs/extraction). mode "partial" (default) merges; "full" marks missing entities of the listed services removed. remove: [{kind: endpoint|outbound_call|datastore, key}] takes entries off the map that an agent or a person added; what a scan found cannot be removed. Set source on judged objects (authn, authz, input_validation, auth) and on crypto_assets you judged to "llm". Returns counts and errors only.',
    inputSchema: {
      type: 'object',
      properties: { bundle: strip(IngestBundle), dry_run: { type: 'boolean' } },
      required: ['bundle'],
    },
  },
  {
    name: 'strataview_list_unresolved_calls',
    description: 'Outbound calls not traced to an endpoint, with the reason. status: unmapped = an internal service that is not in the map (target names what to upload next); unresolved = host unknown (upsert routing_facts kind env_var/manual, or correct the call); service_only = service known, endpoint not. When you correct a call, set url_template: it wins over host and path, so a corrected host next to an old url_template changes nothing. probably_own_api lists public hosts that count as third parties although the calls of browser and mobile apps there match one service of the map: confirm with the code or a person that the host is the organisation\'s own, then upsert the routing fact in fix.manual_fact (or have an admin add the domain to internal_domains in the taxonomy).',
    inputSchema: { type: 'object', properties: { service: { type: 'string' }, limit: { type: 'integer' } } },
  },
  {
    name: 'strataview_list_findings',
    description:
      'Open security findings, optionally filtered by service, rule or bucket (authn_authz, resource_authz, data_exposure, transport_secrets, input, lifecycle, coverage). Compact rows; coverage gaps only when bucket=coverage. confidence=unassessed means nobody has checked the deciding fact yet: assess it in code and upsert the result.',
    inputSchema: { type: 'object', properties: { service: { type: 'string' }, rule: { type: 'string' }, bucket: { type: 'string' }, limit: { type: 'integer' } } },
  },
  {
    name: 'strataview_get_finding',
    description: 'One finding by its SV id (e.g. SV-12-3) or internal id, with its explanation: facts (with citations), reach path, attack scenario, impact, confidence and a stack-specific fix.',
    inputSchema: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'] },
  },
  {
    name: 'strataview_list_repos',
    description:
      'Repos in the model and what to check out before reading their code: remote, tracked branch (the only branch that feeds the live model), the commit of the latest scan and the path prefix citations are relative to. Read code at model_commit, never at whatever branch happens to be checked out. scans lists every scan folder of each repo with its own commit and report: what the scan could not read (unsupported frameworks and languages with an example, services with route-like code but no endpoints, Node.js catch-all routes with no calls found, services only declared, source files outside every service). Work through those by reading the code and upserting what is missing.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'strataview_list_stale',
    description:
      'Judged facts (source llm or human) whose cited code changed since they were judged: the cited lines were edited, or the file was deleted or changed in a way lines cannot be mapped. Each row names the entity, the JSON pointer of the fact (e.g. /authz), the old citation and snippet. Re-read the code at the repo\'s model_commit and upsert the fact again with fresh citations; that clears it. Pointer "/" is a whole endpoint, call or data store someone added: send it again, or take it off with remove if the code is gone. Work these before anything else after a code change.',
    inputSchema: { type: 'object', properties: { service: { type: 'string' }, limit: { type: 'integer' } } },
  },
  {
    name: 'strataview_find_endpoints',
    description:
      'Navigation: find where a route is handled across all repos. Match by path (concrete like /api/v1/orders/42 or templated; gateway prefixes tolerated), method, service and/or text (path, handler symbol or file). Ranked rows with the handler\'s code location (repo@commit:file:line). Use before grepping repos.',
    inputSchema: { type: 'object', properties: { path: { type: 'string' }, method: { type: 'string' }, service: { type: 'string' }, text: { type: 'string' }, limit: { type: 'integer' } } },
  },
  {
    name: 'strataview_get_endpoint_context',
    description:
      'Navigation: everything around one endpoint key: handler location, execution steps, outbound calls and the endpoints they land on, callers (with call sites), and data store containers it reads or writes. Use it to know which files a change touches before opening code.',
    inputSchema: { type: 'object', properties: { key: { type: 'string' } }, required: ['key'] },
  },
  {
    name: 'strataview_get_flow',
    description:
      'Navigation: end-to-end path of a request from an entry endpoint across services and data stores, one compact row per hop with its code location. Use it to see every service a change or bug may involve.',
    inputSchema: { type: 'object', properties: { key: { type: 'string' }, max_depth: { type: 'integer' } }, required: ['key'] },
  },
  {
    name: 'strataview_find_data_usage',
    description:
      'Navigation: data store containers (tables, collections, key patterns) matching a container name, field name, engine or service, with the owning service, sharing services and every endpoint that reads or writes them. Use it for schema changes and to find who depends on a table.',
    inputSchema: { type: 'object', properties: { container: { type: 'string' }, field: { type: 'string' }, engine: { type: 'string' }, service: { type: 'string' }, limit: { type: 'integer' } } },
  },
  {
    name: 'strataview_list_tables',
    description:
      'Navigation: who writes and who reads each table (collection, key pattern) across services, with the sensitive fields recorded on it. shared_only lists tables touched by more than one service: data handed from one flow to another through a database. Use it to follow a write path to its read path.',
    inputSchema: { type: 'object', properties: { container: { type: 'string' }, service: { type: 'string' }, engine: { type: 'string' }, shared_only: { type: 'boolean' }, limit: { type: 'integer' } } },
  },
  {
    name: 'strataview_get_threat_model',
    description:
      'STRIDE threat model computed from the scanned code. scope "flow" (key = entry endpoint key), "service" (key = service name) or "estate" (no key). Returns totals plus open and unknown threats, one compact row each; ask for status "mitigated" separately. decision is what an architect decided: respect it, do not work on a threat that has one.',
    inputSchema: { type: 'object', properties: { scope: { type: 'string', enum: ['flow', 'service', 'estate'] }, key: { type: 'string' }, status: { type: 'string', enum: ['open', 'unknown', 'mitigated'] }, limit: { type: 'integer' } }, required: ['scope'] },
  },
  {
    name: 'strataview_list_unknown_threats',
    description:
      'Threats StrataView cannot settle because a fact is missing. Each row names the fact (needs) and where to start reading. Read the code at the repo\'s model_commit, then upsert that fact on the target entity with citations and source "llm"; the threat then becomes open or mitigated by itself. If the code does not answer it, leave it unknown.',
    inputSchema: { type: 'object', properties: { service: { type: 'string' }, template: { type: 'string', description: 'Catalogue id, e.g. TM-E-02' }, limit: { type: 'integer' } } },
  },
  {
    name: 'strataview_add_threat',
    description:
      'Suggest a threat the catalogue does not cover, such as a business-logic flaw you saw in the code. Attach it to one target from the model and cite the code. It is marked as an agent suggestion and counts only after a person confirms it. Do not re-add catalogue threats or findings.',
    inputSchema: {
      type: 'object',
      properties: {
        target_kind: { type: 'string', enum: ['endpoint', 'edge', 'datastore', 'container', 'service', 'secret', 'crypto_asset'] },
        target_key: { type: 'string', description: 'The entity key; a container is "<datastore key>#<container name>"' },
        stride: { type: 'string', enum: STRIDE },
        severity: { type: 'string', enum: ['Critical', 'High', 'Medium', 'Low'] },
        title: { type: 'string' },
        threat: { type: 'string', description: 'What an attacker does and what they get, in one or two sentences' },
        mitigation: { type: 'string', description: 'The control that would stop it' },
        citations: { type: 'array', minItems: 1, items: { type: 'object', properties: { file_path: { type: 'string' }, line_start: { type: 'integer' }, line_end: { type: 'integer' }, snippet: { type: 'string' }, commit_sha: { type: 'string' } }, required: ['file_path', 'line_start'] } },
      },
      required: ['target_kind', 'target_key', 'stride', 'severity', 'title', 'threat', 'mitigation', 'citations'],
    },
  },
];

function docsPath() {
  for (const p of [path.resolve('skill/strataview-extract/SKILL.md'), path.resolve('../../skill/strataview-extract/SKILL.md')]) if (existsSync(p)) return p;
  return null;
}

/** Tools that change data; they need the editor role. */
/** A scan report without the parts only a chart needs; long lists are cut and say so. */
function compactReport(r: any) {
  if (!r) return null; // a scan from before reports were sent
  const cut = (xs: any[] | undefined) => ((xs?.length ?? 0) > 25 ? [...xs!.slice(0, 25), `${xs!.length - 25} more`] : xs ?? []);
  const at = (c: any) => (c?.file_path ? `${c.file_path}:${c.line_start}` : null);
  return {
    could_not_read: cut(r.lines),
    unsupported: cut((r.unsupported ?? []).map((u: any) => ({ framework: u.label, kind: u.kind, files: u.files, services: u.services, folders: Object.keys(u.folders ?? {}).slice(0, 10), example: at(u.example) }))),
    languages_without_a_pack: r.languages ?? undefined,
    silent_services: cut((r.silent_services ?? []).map((s: any) => ({ service: s.service, example: at(s.example) }))),
    open_routes: cut((r.open_routes ?? []).map((o: any) => ({ endpoint: o.endpoint, why: o.why, example: at(o.example) }))),
    declared_only: cut(r.declared_only),
    outside_every_service: r.outside ? { files: r.outside.files, by_folder: r.outside.by_folder } : undefined,
  };
}
const WRITES = new Set(['strataview_upsert', 'strataview_set_grouping', 'strataview_add_threat']);

function buildServer(org: string, store: Store, cache: ModelCache, role: Role, who: string) {
  const review = new ThreatReview(store.database);
  const place = (c: any) => `${c.file_path}:${c.line_start}`;
  const server = new Server({ name: 'strataview', version: '0.4.3' }, { capabilities: { tools: {}, resources: {} } });
  const text = (o: any) => ({ content: [{ type: 'text', text: typeof o === 'string' ? o : JSON.stringify(o) }] });

  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS as any }));
  server.setRequestHandler(ListResourcesRequestSchema, async () => ({
    resources: [
      { uri: 'strataview://docs/extraction', name: 'Extraction blueprint', mimeType: 'text/markdown', description: 'How to extract and upsert StrataView data' },
      { uri: 'strataview://schema/ingest', name: 'Ingest JSON Schema', mimeType: 'application/json' },
    ],
  }));
  server.setRequestHandler(ReadResourceRequestSchema, async (req) => {
    const uri = req.params.uri;
    if (uri === 'strataview://schema/ingest') return { contents: [{ uri, mimeType: 'application/json', text: JSON.stringify(IngestBundle) }] };
    if (uri === 'strataview://docs/extraction') {
      const p = docsPath();
      return { contents: [{ uri, mimeType: 'text/markdown', text: p ? readFileSync(p, 'utf8') : 'Not available' }] };
    }
    throw new Error(`unknown resource ${uri}`);
  });

  server.setRequestHandler(CallToolRequestSchema, async (req) => {
    const a: any = req.params.arguments ?? {};
    if (WRITES.has(req.params.name) && role === 'viewer' && !a.dry_run)
      return { ...text(`${req.params.name} changes data and needs the editor role in "${org}"; this credential is viewer.`), isError: true };
    const m = await cache.get(org);
    switch (req.params.name) {
      case 'strataview_get_org_schema': {
        const off = a.offset ?? 0;
        const lim = Math.min(a.limit ?? 500, 2000);
        const names = [...m.services.keys()].sort();
        return text({
          org,
          trust_boundaries: m.taxonomy.trust_boundaries.map((b) => b.id),
          sensitivity_tags: m.taxonomy.sensitivity_tags,
          consumer_types: m.taxonomy.consumer_types,
          tiers: TIERS,
          domains_in_use: domainsInUse(m).map((d) => d[0]),
          services_total: names.length,
          services: names.slice(off, off + lim).map((n) => {
            const s = m.services.get(n)!;
            return [n, s.tier, s.domain_cluster, s.trust_boundary, s.endpoint_keys.length];
          }),
          services_columns: ['name', 'tier', 'domain', 'boundary', 'endpoints'],
        });
      }
      case 'strataview_get_grouping_context':
        return text(groupingContext(m, a));
      case 'strataview_set_grouping':
        return text(await setGrouping(m, store, org, a, 'llm'));
      case 'strataview_get_service': {
        const s = m.services.get(a.name);
        if (!s) return text({ error: `unknown service ${a.name}` });
        const st = (o: any) => (!o || o.mechanism === 'Unknown' || o.model === 'Unknown' || o.library === 'Unknown' ? 'unknown' : o.source ?? 'parser');
        return text({
          name: s.name, repo: s.data.repo, checkout: checkout(m, s.data.repo, s.data.path_prefix), coverage: s.data.coverage,
          stale_facts: (await store.listStale(org, s.name, 500)).length,
          crypto: (() => {
            const all = [...m.crypto.values()].filter((c) => c.service === s.name);
            return { assets: all.length, with_gaps: cryptoGaps(m, s.name).length, findings: m.findings.filter((f) => f.service === s.name && f.bucket === 'cryptography' && f.status === 'Open').length };
          })(),
          endpoints_columns: ['key', 'authn', 'authz', 'validation', 'response_schema'],
          endpoints: s.endpoint_keys.map((k) => {
            const d = m.endpoints.get(k)!.data;
            return [k, st(d.authn), st(d.authz), st(d.input_validation), d.response_schema?.length ? 'yes' : 'no'];
          }),
        });
      }
      case 'strataview_list_crypto_gaps': {
        const rows = cryptoGaps(m, a.service).filter((g) => !a.missing || g.missing.includes(a.missing));
        return text({
          total: rows.length,
          checkouts: checkouts(m, rows.map((g) => g.service)),
          columns: ['key', 'missing', 'asset_type', 'primitive', 'algorithm', 'key_size', 'purpose', 'library', 'source', 'locations'],
          rows: rows.slice(0, Math.min(a.limit ?? 100, 500)).map((g) => [g.key, g.missing, g.asset_type, g.primitive, g.algorithm, g.key_size, g.purpose, g.library, g.source, g.locations]),
        });
      }
      case 'strataview_upsert': {
        const bundle = { source: { connector: 'mcp_agent' }, ...a.bundle };
        bundle.source = { connector: 'mcp_agent', ...bundle.source };
        const r = await store.ingest(org, bundle, { dryRun: !!a.dry_run });
        return text({ run_id: r.run_id, dry_run: r.dry_run, counts: r.counts, locked_skipped: r.locked_skipped.length, errors: r.errors, warnings: r.warnings, stale_cleared: r.stale_cleared, diff_sample: a.dry_run ? r.diff.slice(0, 50) : undefined });
      }
      case 'strataview_list_unresolved_calls': {
        const rows = m.edges.filter((e) => (e.status === 'unresolved' || e.status === 'service_only' || e.status === 'unmapped') && (!a.service || e.from_service === a.service));
        const own = probableOwnHosts(m).filter((h) => !a.service || h.service === a.service || h.apps.includes(a.service));
        return text({
          total: rows.length,
          ...(own.length ? { probably_own_api: own.map((h) => ({ ...h, evidence: h.evidence.slice(0, 10).map((x) => ({ call: x.call, endpoint: x.endpoint, app: x.app, call_key: x.call_key, at: x.citations[0] ? place(x.citations[0]) : null })) })) } : {}),
          columns: ['call_key', 'status', 'target', 'reason'],
          rows: rows.slice(0, a.limit ?? 100).map((e) => [e.call_key, e.status, e.to_service ?? e.target_host ?? null, e.resolution.at(-1)]),
        });
      }
      case 'strataview_list_findings': {
        const rows = m.findings.filter(
          (f) => f.status === 'Open' && (!a.service || f.service === a.service) && (!a.rule || f.rule === a.rule) && (a.bucket ? f.bucket === a.bucket : a.rule || isSecurity(f)),
        );
        return text({
          total: rows.length,
          columns: ['ref', 'id', 'severity', 'bucket', 'confidence', 'title', 'description'],
          rows: rows.slice(0, a.limit ?? 50).map((f) => [f.ref, f.id, f.severity, f.bucket, f.confidence, f.title, f.description]),
        });
      }
      case 'strataview_get_finding': {
        const f = m.findings.find((x) => x.id === a.id || x.ref === String(a.id).toUpperCase());
        return text(f ?? { error: `no finding ${a.id}` });
      }
      case 'strataview_list_stale': {
        const rows: any[] = await store.listStale(org, a.service, Math.min(a.limit ?? 100, 500));
        return text({
          total: rows.length,
          checkouts: checkouts(m, rows.map((r) => r.service)),
          columns: ['kind', 'key', 'pointer', 'source', 'reason', 'old_location', 'old_snippet', 'changed_in'],
          rows: rows.map((r) => [r.kind, r.key, r.pointer, r.source, r.reason, `${r.file}:${r.line_start}${r.line_end !== r.line_start ? `-${r.line_end}` : ''}`, r.snippet,
            `${String(r.base_commit).slice(0, 7)}..${String(r.head_commit).slice(0, 7)}`]),
        });
      }
      case 'strataview_list_repos': {
        const svcCount = new Map<string, number>();
        for (const sv of m.services.values()) if (sv.data.repo) svcCount.set(sv.data.repo, (svcCount.get(sv.data.repo) ?? 0) + 1);
        const names = [...new Set([...m.repos.keys(), ...m.scans.map((s) => s.repo), ...svcCount.keys()])].sort();
        return text({
          columns: ['repo', 'remote_url', 'tracked_branch', 'model_commit', 'model_branch', 'path_prefix', 'scanned_at', 'services', 'note'],
          rows: names.map((n) => {
            const c: any = checkout(m, n);
            return [n, c.remote_url ?? null, c.tracked_branch ?? null, c.model_commit ?? null, c.model_branch ?? null, c.path_prefix ?? null, c.scanned_at ?? null, svcCount.get(n) ?? 0, c.note ?? null];
          }),
          scans: m.scans.map((s) => ({ repo: s.repo, path_prefix: s.path_prefix ?? null, model_commit: s.commit_sha ?? null, scanned_at: s.scanned_at, report: compactReport(s.report) })),
        });
      }
      case 'strataview_find_endpoints':
        return text(findEndpoints(m, a));
      case 'strataview_get_endpoint_context':
        return text(endpointContext(m, a.key));
      case 'strataview_get_flow':
        return text(flowOutline(m, a.key, a.max_depth));
      case 'strataview_find_data_usage':
        return text(dataUsage(m, a));
      case 'strataview_list_tables':
        return text(tableRows(m, a));
      case 'strataview_get_threat_model': {
        const t = ['flow', 'service', 'estate'].includes(a.scope) ? await review.get(m, a.scope, a.scope === 'estate' ? '' : a.key ?? '') : null;
        if (!t) return text({ error: `no ${a.scope} "${a.key ?? ''}"; scope is flow (endpoint key), service (name) or estate` });
        const { signoffs, diff } = await review.history(org, t);
        const rows = t.threats.filter((x) => (a.status ? x.status === a.status : x.status !== 'mitigated'));
        return text({
          scope: t.scope, key: t.key, summary: t.summary, not_covered: t.gaps.slice(0, 20),
          last_signoff: signoffs[0] ? { reviewer: signoffs[0].reviewer, at: signoffs[0].at, changes_since: diff!.changes.length } : null,
          total: rows.length,
          columns: ['id', 'status', 'severity', 'stride', 'title', 'target', 'reason', 'needs', 'findings', 'decision', 'locations'],
          rows: rows.slice(0, Math.min(a.limit ?? 100, 500)).map((x) => [x.id, x.confirmed ? x.status : 'suggested', x.severity, x.stride, x.title, x.target.label, x.reason, x.needs, x.findings.map((f) => f.ref || f.rule),
            x.decision ? `${x.decision.status}${x.decision.revisit ? ` (needs another look: ${x.decision.revisit})` : ''}` : null, x.citations.map(place)]),
        });
      }
      case 'strataview_list_unknown_threats': {
        const all = (await review.get(m, 'estate', ''))!.threats.filter((x) => x.status === 'unknown' && !(x.decision && !x.decision.revisit) && (!a.service || x.service === a.service));
        const rows = all.filter((x) => !a.template || x.template === a.template);
        const shown = rows.slice(0, Math.min(a.limit ?? 100, 500));
        const by = new Map<string, number>();
        for (const x of all) by.set(`${x.template} ${x.title}`, (by.get(`${x.template} ${x.title}`) ?? 0) + 1);
        return text({
          total: rows.length, by_template: Object.fromEntries(by),
          checkouts: checkouts(m, shown.map((x) => x.service)),
          columns: ['id', 'title', 'target_kind', 'target_key', 'reason', 'needs', 'locations'],
          rows: shown.map((x) => [x.id, x.title, x.target.kind, x.target.key, x.reason, x.needs, (x.citations.length ? x.citations : x.at).map(place)]),
        });
      }
      case 'strataview_add_threat':
        try {
          return text({ id: await review.add(m, who, 'llm', a), status: 'suggested; a person must confirm it before it counts' });
        } catch (e: any) {
          if (!e.statusCode) throw e;
          return { ...text({ error: e.message }), isError: true };
        }
    }
    return text({ error: `unknown tool ${req.params.name}` });
  });
  return server;
}

export function registerMcp(app: FastifyInstance, store: Store, cache: ModelCache, defaultOrg: string, kit: AuthKit) {
  const rpcError = (reply: any, status: number, message: string) => reply.code(status).send({ jsonrpc: '2.0', error: { code: -32001, message }, id: null });
  const handler = async (req: any, reply: any) => {
    const org = req.params.org ?? defaultOrg;
    // OAuth access token or personal access token; without one, the 401 tells the client where to sign in.
    const who = await kit.mcpPrincipal(req);
    if ('res' in who) {
      reply.code(who.res.status);
      who.res.headers.forEach((v, k) => reply.header(k, v));
      return reply.send(await who.res.text());
    }
    const role = await kit.roleIn(who.p, org);
    if (!role) return rpcError(reply, 403, `${who.p.email} has no access to org "${org}". Ask a StrataView admin to add you.`);
    if (!(await store.listOrgs()).some((o) => o.id === org)) {
      if (kit.rank(role) < kit.rank('editor')) return rpcError(reply, 403, `Org "${org}" does not exist, and creating it needs the editor role.`);
      await store.ensureOrg(org);
    }
    const server = buildServer(org, store, cache, role, who.p.email);
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    reply.hijack();
    reply.raw.on('close', () => {
      transport.close();
      server.close();
    });
    await server.connect(transport);
    await transport.handleRequest(req.raw, reply.raw, req.body);
  };
  const notAllowed = async (_req: any, reply: any) => reply.code(405).send({ error: 'Method not allowed (stateless server)' });
  app.post('/mcp', handler);
  app.post('/mcp/:org', handler);
  app.get('/mcp', notAllowed);
  app.get('/mcp/:org', notAllowed);
  app.delete('/mcp', notAllowed);
}
