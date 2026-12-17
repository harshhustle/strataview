<div align="center">

# StrataView

**A self-hosted security architecture model for microservice estates.**

Map every service, endpoint, control, service-to-service call and data store from source code,
link them across repositories, and get findings you can trace back to the exact line that caused them.

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Status: alpha](https://img.shields.io/badge/status-alpha-orange.svg)
![Node.js 22+](https://img.shields.io/badge/node-%E2%89%A522-339933.svg)
![MCP](https://img.shields.io/badge/MCP-server-8A2BE2.svg)

[Quick start](#quick-start) · [How it works](#how-it-works) · [Agent extraction](#agent-extraction-mcp) · [Rules](#security-rules) · [Configuration](#configuration)

</div>

---

## Why StrataView

Security reviews of microservice systems usually run on hand-drawn diagrams that were out of date the week they
were drawn. StrataView builds the model from the code instead, and keeps it current as the code changes:

- **Evidence-first.** Every fact in the model carries a citation: repo, commit, file, line range and snippet.
  A field nobody can cite stays `Unknown`; it is never guessed.
- **Deterministic first, AI second.** A fast tree-sitter scanner extracts what is certain. Your own coding agent
  (Claude Code or any MCP client) fills in what needs judgment, such as ownership checks, custom auth filters
  and unresolved call targets, and writes back only the changes.
- **Humans stay in control.** Values a person set are locked: neither the parser nor an agent can overwrite them.
  Every change is versioned and can be dry-run first.
- **Self-hosted.** Runs on one machine with an embedded Postgres. Your source code and model never leave your
  network; the agent runs in your environment, not ours.

## Features

| | |
|---|---|
| **Estate map** | Zoomable map from tiers (Frontend → Gateway/BFF → Backend → Data) to business domains, services, endpoints and their controls. Click a link to see the calls behind it. |
| **Endpoint passports** | Per-endpoint view of authentication, authorization, ownership checks, input validation, sensitive fields and execution steps, each with citations. |
| **Request flows** | End-to-end flow of a request across services and data stores, exportable as a Markdown security dossier. |
| **Cross-repo linker** | Resolves outbound calls to target endpoints using routing facts: env vars, Spring config, Docker Compose and nginx gateway routes. |
| **Findings** | 14 deterministic rules (IDOR/BOLA, missing auth, confused deputy, crown-jewel reachability, static secrets…) with triage states that persist across re-scans. |
| **Coverage** | Shows how much of each service the extraction actually described, so gaps are visible rather than silent. |
| **Multi-tenant** | Organizations, per-org roles (viewer, editor, admin), OIDC single sign-on and scoped personal access tokens. |

## How it works

```
  source repos ──► scanner (tree-sitter) ──► skeleton bundle ──┐
                                                               ├──► StrataView server ──► linker ──► rules ──► UI
  your agent (MCP) ──► judged deltas, with citations ──────────┘      (merge, locks,
     reads code + design docs / DFDs                                    revisions)
```

1. **Scan.** The CLI parses each repository and emits a JSON bundle of services, endpoints, controls, outbound
   calls, data stores and routing facts, all cited.
2. **Enrich.** An agent connected over MCP reads the gaps (`Unknown` fields, unresolved calls), inspects the code
   and any design documents or data flow diagrams, and upserts partial changes marked `source: "llm"`.
3. **Link and evaluate.** The server resolves calls across repositories, groups services into tiers and domains,
   and runs the rules engine.
4. **Review.** Architects browse the map, flows and findings, triage findings and lock values they have confirmed.

## Supported stacks

| Language pack | Frameworks and sources |
|---|---|
| Java | Spring Boot / Spring MVC, Spring Security (`HttpSecurity`, `@PreAuthorize`), Bean Validation, RestTemplate / WebClient / Feign, JPA, MongoDB, Redis, Cassandra, Spring Cloud Gateway |
| Node.js | Express, auth middleware and JWT handling, joi / zod / express-validator, HTTP clients, MySQL / PostgreSQL / MongoDB / Redis, Kafka and RabbitMQ producers |
| Infrastructure | Docker Compose, `.env` files, nginx gateway routes |

For other languages, an agent can supply the model directly through the [MCP tools](#agent-extraction-mcp) or the
ingest API.

## Quick start

Requires **Node.js 22 or later**.

```bash
git clone https://github.com/harshhustle/strataview.git
cd strataview
npm install
npm run build          # builds the web UI
npm start              # http://127.0.0.1:4319, embedded Postgres in ./data
```

Open http://127.0.0.1:4319 and create the first account; it becomes admin of every organization.

Scan a repository and push the result:

```bash
npm run scan -- /path/to/repo --out skeleton.json --repo my-org/my-repo
npm run push -- skeleton.json --org my-org
```

## Agent extraction (MCP)

StrataView exposes an MCP server per organization. Connect Claude Code:

```bash
claude mcp add --transport http strataview http://127.0.0.1:4319/mcp/my-org
```

Claude Code opens a browser to sign in and authorize it (OAuth 2.1, with Client ID Metadata Documents and dynamic
client registration). Clients without OAuth support can send a personal access token instead: create one under
**Tokens** and add `--header "Authorization: Bearer sv_…"`.

Then, inside a repository, ask the agent to *"use the strataview-extract skill to enrich this service"*.
The extraction instructions live in [`skill/strataview-extract/SKILL.md`](skill/strataview-extract/SKILL.md) and are
also served as the MCP resource `strataview://docs/extraction`, so any MCP client gets the same guidance.

| Tool | Purpose |
|---|---|
| `strataview_get_org_schema` | Taxonomy: trust boundaries, sensitivity tags, consumer types, tiers, domains |
| `strataview_get_service` | Current model of a service, including `Unknown` fields |
| `strataview_list_unresolved_calls` | Outbound calls whose target could not be resolved |
| `strataview_upsert` | Write partial changes; supports `dry_run` |
| `strataview_list_findings` | Findings for a service, to check the result |
| `strataview_get_grouping_context` / `strataview_set_grouping` | Org-wide tier and domain assignment |

The agent works within fixed rules: every value needs a citation, secret values are never sent, and design
documents can point it to the code but cannot by themselves mark a control as present.

## Security rules

| ID | Rule | Category |
|---|---|---|
| R01 | Public endpoint without authentication | AuthN |
| R02 | Public endpoint without authorization | AuthZ |
| R03 | Possible IDOR / BOLA: object id without ownership check | AuthZ |
| R04 | Request body without input validation | Input validation |
| R05 | Sensitive fields returned without masking | Data exposure |
| R06 | Unencrypted transport | Encryption in transit |
| R07 | Confused deputy: user identity not propagated | AuthZ |
| R08 | Crown-jewel data reachable from a weak public entry point | Attack path |
| R09 | Sensitive data stored without field-level encryption | Encryption at rest |
| R10 | Static credentials in configuration | Secret management |
| R11 | Sensitive data published to a less-trusted consumer | Data lineage |
| R12 | Call to a deprecated or decommissioned service | Lifecycle |
| R13 | Incomplete extraction coverage | Coverage |
| R14 | Unresolved outbound calls | Coverage |

Each finding links to the entities and citations that triggered it and can be triaged as `Open`, `Accepted_Risk`,
`False_Positive` or `Fixed`. Triage survives re-scans.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `PORT` / `HOST` | `4319` / `127.0.0.1` | Listen address |
| `STRATAVIEW_DATA_DIR` | `data` | Embedded Postgres (PGlite) data directory |
| `DATABASE_URL` | – | Use an external PostgreSQL instead of PGlite |
| `STRATAVIEW_URL` | `http://HOST:PORT` | Public base URL; the OAuth issuer and MCP resource derive from it. Use https outside localhost |
| `BETTER_AUTH_SECRET` | generated into `DATA_DIR/auth-secret` | Signs sessions and OAuth state. Set it when running more than one instance |
| `STRATAVIEW_LOCAL_ACCOUNTS` | `on` | `off` disables email and password sign-in (SSO only) |
| `STRATAVIEW_OIDC_ISSUER`, `_CLIENT_ID`, `_CLIENT_SECRET`, `_NAME` | – | Single sign-on with any OIDC provider (Okta, Entra ID, Google, Keycloak). Redirect URI: `<STRATAVIEW_URL>/api/auth/callback/sso`. See the [Okta guide](docs/sso-okta.md) |
| `STRATAVIEW_SSO_DEFAULT_ROLE` | – | `viewer`, `editor` or `admin` for anyone signing in through SSO. Unset means invite only |
| `STRATAVIEW_AUTH` | `on` | `off` skips sign-in and makes everyone admin. Refused unless `HOST` is a loopback address |
| `STRATAVIEW_DEFAULT_ORG` | `default` | Organization for `/mcp` without an org segment |
| `STRATAVIEW_TOKEN` (CLI) | – | Personal access token used by `npm run push` |

### Users, roles and tokens

The first account on a new server becomes admin of every organization. After that, only emails an admin has added
under **Members** can sign up, plus SSO users when `STRATAVIEW_SSO_DEFAULT_ROLE` is set.

| Role (per org or all orgs) | Can |
|---|---|
| viewer | Read everything in the org: map, flows, findings |
| editor | Also push data (CLI, MCP `strataview_upsert`), change grouping, triage findings |
| admin | Also add, change and remove members |

Personal access tokens (`sv_…`) are stored hashed, shown once, expire after 7 days to 1 year, and can be limited to
one organization and a lower role.

## Project layout

```
packages/schema   TypeBox ingest schema and default taxonomy
packages/server   Fastify API, MCP endpoint, store (merge, locks, revisions), linker, rules, flows
packages/cli      tree-sitter scanner (Java, Node.js, infrastructure) and push client
packages/web      React UI: map, findings, services, endpoints, flows, coverage, settings
skill/            Agent extraction skill (also served over MCP)
docs/             Guides
```

## Development

```bash
npm run dev:server     # API with reload
npm run dev:web        # Vite on :5173, proxies /api and /mcp
npm run typecheck
```

StrataView has been exercised against open-source reference systems such as
[TrainTicket](https://github.com/FudanSELab/train-ticket) and
[Sock Shop](https://github.com/microservices-demo/front-end). Clone them anywhere and point `npm run scan` at them.

## Status

StrataView is **alpha** software. The data model and APIs may change between releases. Do not expose a server to
the internet without TLS and SSO configured.

## Contributing

Issues and pull requests are welcome. For larger changes, please open an issue first to discuss the approach.
Run `npm run typecheck` before submitting.

## License

Licensed under the [Apache License 2.0](LICENSE).
