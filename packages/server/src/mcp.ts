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
import { TIERS } from '@strataview/schema';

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
    name: 'strataview_upsert',
    description:
      'Upsert any of services, endpoints, outbound_calls, datastores, routing_facts (natural keys; see resource strataview://docs/extraction). mode "partial" (default) merges; "full" marks missing entities of the listed services removed. Set source on judged objects (authn, authz, input_validation, auth) to "llm". Returns counts and errors only.',
    inputSchema: {
      type: 'object',
      properties: { bundle: strip(IngestBundle), dry_run: { type: 'boolean' } },
      required: ['bundle'],
    },
  },
  {
    name: 'strataview_list_unresolved_calls',
    description: 'Outbound calls the linker could not resolve to a service/endpoint, with the reason. Fix by upserting routing_facts (kind env_var/manual) or correcting the call.',
    inputSchema: { type: 'object', properties: { service: { type: 'string' }, limit: { type: 'integer' } } },
  },
  {
    name: 'strataview_list_findings',
    description: 'Open security findings, optionally filtered by service or rule. Compact rows.',
    inputSchema: { type: 'object', properties: { service: { type: 'string' }, rule: { type: 'string' }, limit: { type: 'integer' } } },
  },
];

function docsPath() {
  for (const p of [path.resolve('skill/strataview-extract/SKILL.md'), path.resolve('../../skill/strataview-extract/SKILL.md')]) if (existsSync(p)) return p;
  return null;
}

/** Tools that change data; they need the editor role. */
const WRITES = new Set(['strataview_upsert', 'strataview_set_grouping']);

function buildServer(org: string, store: Store, cache: ModelCache, role: Role) {
  const server = new Server({ name: 'strataview', version: '0.1.0' }, { capabilities: { tools: {}, resources: {} } });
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
          name: s.name, repo: s.data.repo, coverage: s.data.coverage,
          endpoints_columns: ['key', 'authn', 'authz', 'validation', 'response_schema'],
          endpoints: s.endpoint_keys.map((k) => {
            const d = m.endpoints.get(k)!.data;
            return [k, st(d.authn), st(d.authz), st(d.input_validation), d.response_schema?.length ? 'yes' : 'no'];
          }),
        });
      }
      case 'strataview_upsert': {
        const bundle = { source: { connector: 'mcp_agent' }, ...a.bundle };
        bundle.source = { connector: 'mcp_agent', ...bundle.source };
        const r = await store.ingest(org, bundle, { dryRun: !!a.dry_run });
        return text({ run_id: r.run_id, dry_run: r.dry_run, counts: r.counts, locked_skipped: r.locked_skipped.length, errors: r.errors, diff_sample: a.dry_run ? r.diff.slice(0, 50) : undefined });
      }
      case 'strataview_list_unresolved_calls': {
        const rows = m.edges.filter((e) => (e.status === 'unresolved' || e.status === 'service_only') && (!a.service || e.from_service === a.service));
        return text({
          total: rows.length,
          columns: ['call_key', 'status', 'reason'],
          rows: rows.slice(0, a.limit ?? 100).map((e) => [e.call_key, e.status, e.resolution.at(-1)]),
        });
      }
      case 'strataview_list_findings': {
        const rows = m.findings.filter((f) => f.status === 'Open' && (!a.service || f.service === a.service) && (!a.rule || f.rule === a.rule));
        return text({
          total: rows.length,
          columns: ['id', 'severity', 'title', 'description'],
          rows: rows.slice(0, a.limit ?? 50).map((f) => [f.id, f.severity, f.title, f.description]),
        });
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
