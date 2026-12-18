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
import { findEndpoints, endpointContext, flowOutline, dataUsage, checkout } from './nav.ts';
import { tableRows } from './tables.ts';

const strip = (s: any): any => JSON.parse(JSON.stringify(s, (k, v) => (k === 'additionalProperties' || k === '$id' ? undefined : v)));

const TOOLS = [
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
      'Upsert any of services, endpoints, outbound_calls, datastores, routing_facts, crypto_assets (natural keys; see resource strataview://docs/extraction). mode "partial" (default) merges; "full" marks missing entities of the listed services removed. Set source on judged objects (authn, authz, input_validation, auth) and on crypto_assets you judged to "llm". Returns counts and errors only.',
    inputSchema: {
      type: 'object',
      properties: { bundle: strip(IngestBundle), dry_run: { type: 'boolean' } },
      required: ['bundle'],
    },
  },
  {
    name: 'strataview_list_unresolved_calls',
    description: 'Outbound calls not traced to an endpoint, with the reason. status: unmapped = an internal service that is not in the map (target names what to upload next); unresolved = host unknown (upsert routing_facts kind env_var/manual, or correct the call); service_only = service known, endpoint not.',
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
      'Repos in the model and what to check out before reading their code: remote, tracked branch (the only branch that feeds the live model), the commit of the latest scan and the path prefix citations are relative to. Read code at model_commit, never at whatever branch happens to be checked out.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'strataview_list_stale',
    description:
      'Judged facts (source llm or human) whose cited code changed since they were judged: the cited lines were edited, or the file was deleted or changed in a way lines cannot be mapped. Each row names the entity, the JSON pointer of the fact (e.g. /authz), the old citation and snippet. Re-read the code at the repo\'s model_commit and upsert the fact again with fresh citations; that clears it. Work these before anything else after a code change.',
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
];

function docsPath() {
  for (const p of [path.resolve('skill/strataview-extract/SKILL.md'), path.resolve('../../skill/strataview-extract/SKILL.md')]) if (existsSync(p)) return p;
  return null;
}

/** Tools that change data; they need the editor role. */
const WRITES = new Set(['strataview_upsert', 'strataview_set_grouping']);

function buildServer(org: string, store: Store, cache: ModelCache, role: Role) {
  const server = new Server({ name: 'strataview', version: '0.3.2' }, { capabilities: { tools: {}, resources: {} } });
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
          name: s.name, repo: s.data.repo, checkout: checkout(m, s.data.repo), coverage: s.data.coverage,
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
          checkouts: Object.fromEntries([...new Set(rows.map((g) => m.services.get(g.service)?.data.repo).filter(Boolean))].map((repo) => [repo, checkout(m, repo)])),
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
        return text({
          total: rows.length,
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
          checkouts: Object.fromEntries([...new Set(rows.map((r) => m.services.get(r.service)?.data.repo).filter(Boolean))].map((repo) => [repo, checkout(m, repo)])),
          columns: ['kind', 'key', 'pointer', 'source', 'reason', 'old_location', 'old_snippet', 'changed_in'],
          rows: rows.map((r) => [r.kind, r.key, r.pointer, r.source, r.reason, `${r.file}:${r.line_start}${r.line_end !== r.line_start ? `-${r.line_end}` : ''}`, r.snippet,
            `${String(r.base_commit).slice(0, 7)}..${String(r.head_commit).slice(0, 7)}`]),
        });
      }
      case 'strataview_list_repos': {
        const svcCount = new Map<string, number>();
        for (const sv of m.services.values()) if (sv.data.repo) svcCount.set(sv.data.repo, (svcCount.get(sv.data.repo) ?? 0) + 1);
        const names = [...new Set([...m.repos.keys(), ...svcCount.keys()])].sort();
        return text({
          columns: ['repo', 'remote_url', 'tracked_branch', 'model_commit', 'model_branch', 'path_prefix', 'scanned_at', 'services', 'note'],
          rows: names.map((n) => {
            const c: any = checkout(m, n);
            return [n, c.remote_url ?? null, c.tracked_branch ?? null, c.model_commit ?? null, c.model_branch ?? null, c.path_prefix ?? null, c.scanned_at ?? null, svcCount.get(n) ?? 0, c.note ?? null];
          }),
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
    const server = buildServer(org, store, cache, role);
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
