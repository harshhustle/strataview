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
| **Request flows** | End-to-end flow of a request across services, queues and data stores, starting from an HTTP route, a consumer or a scheduled job, exportable as a Markdown security dossier. Each hop shows what kind of service it reaches (crypto, auth, notification, payment…), the header, flag or config value it only runs under, and which other services read the tables it writes. A data protection table follows every sensitive field: cleartext, protected, or protected only under a condition. |
| **Cross-repo linker** | Resolves outbound calls to target endpoints using routing facts: env vars, Spring config, Docker Compose and nginx gateway routes. Same-origin calls from a browser app are matched on path, gRPC calls on their full method name. |
| **Findings** | Deterministic rules (IDOR/BOLA, missing auth, confused deputy, static secrets…) grouped into categories with OWASP API / CWE tags. Every finding has a stable ID (`SV-12-3`) and its own page explaining the attack scenario, reach path, evidence, confidence and a stack-specific fix. A sortable, filterable table lists them; triage persists across re-scans. |
| **Cryptography (CBOM)** | A crypto inventory (algorithms, protocols, certificates, key material) tied to the service and, where known, the endpoint, call or store that uses them. Built-in Java, Node.js, Python, Go and C# detectors, CBOM import from CBOMkit and cdxgen, rules R15–R21, R23 and R24, a post-quantum migration order and CycloneDX 1.6 CBOM export. |
| **Threat model** | A data-flow diagram and STRIDE threats for a flow, a service or the whole estate, generated from the scanned code. Each threat is open, mitigated or unknown, and every mitigated one cites the code that shows the control. Record decisions, sign off, and see what changed since. Exports to Markdown, OWASP Threat Dragon and Threagile. |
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
| Java | Spring Boot / Spring MVC, JAX-RS (Jersey, CXF), SOAP services (JAX-WS), Struts 1 and 2 actions, servlets (`@WebServlet` and `web.xml`), WebSocket endpoints (`@ServerEndpoint`, `@MessageMapping`); gRPC services with their interceptors; Spring Security in Java and in XML, `@PreAuthorize`, `ContainerRequestFilter`s, servlet filters (from `web.xml`, `FilterRegistrationBean` or `ServletContext.addFilter`), `web.xml` security constraints, `@RolesAllowed`; Bean Validation; HTTP clients (RestTemplate, WebClient, Feign, Retrofit, JAX-RS and MicroProfile clients, `HttpURLConnection`, `java.net.http`, Apache HttpClient, OkHttp, Unirest); Spring Data, JPA / Hibernate, JDBC, MongoDB, Redis, Cassandra, Spring Cloud Gateway |
| Node.js | Express, Koa, Fastify and NestJS, basic hapi and restify routes; socket.io, ws, express-ws, Fastify sockets and NestJS gateways; gRPC services (`@grpc/grpc-js`, NestJS); auth middleware, hooks, guards and JWT handling, joi / zod / express-validator, HTTP clients, MySQL / PostgreSQL / MongoDB / Redis, Kafka and RabbitMQ producers |
| Python | Flask, FastAPI (routers, `Depends`, WebSockets), Flask-SocketIO, Flask-Sock, python-socketio, websockets, Django Channels, the WebSocket routes of Starlette, aiohttp, Tornado and Sanic, gRPC services with their interceptors, Django and Django REST framework (urlpatterns, routers, viewsets, permission classes), Pydantic, SQLAlchemy / Django ORM, requests / httpx, MongoDB, Redis, Kafka and RabbitMQ |
| Go | net/http (Go 1.22 patterns), gin, echo, chi, gorilla/mux, fiber, httprouter; WebSockets (gorilla, coder / nhooyr, gobwas/ws, golang.org/x/net/websocket, fiber); gRPC services with their interceptors; middleware groups, binding / validate tags, database/sql, GORM, pgx, MongoDB, go-redis, Kafka and RabbitMQ |
| C# | ASP.NET Core controllers and minimal APIs (`MapGroup`, `RequireAuthorization`), SignalR hubs, raw WebSockets (`AcceptWebSocketAsync`), gRPC services (`MapGrpcService`), JWT / Entra ID / cookie schemes, DataAnnotations and FluentValidation, HttpClient, EF Core, Dapper, MongoDB, StackExchange.Redis, Kafka, RabbitMQ and MassTransit |
| Browser apps | React (Vite, Create React App, Next.js), React Native, Vue 2 and 3, Nuxt, Angular (Angular CLI and Nx workspaces), Svelte, SvelteKit, Solid, Preact, and apps with a bundler and no framework, mapped as Frontend services. Calls made with fetch, axios, ky and ofetch (instances and their base URLs), Angular's HttpClient and httpResource, Nuxt's useFetch, SWR, RTK Query, GraphQL clients, jQuery, XMLHttpRequest, WebSocket, RxJS webSocket, socket.io-client and EventSource, also through local wrappers. API routes of Next.js, SvelteKit (`+server.ts`, form actions) and Nuxt (`server/api`, `server/routes`) are endpoints of the app |
| Infrastructure | Docker Compose, `.env` files, nginx gateway routes |

A browser app usually calls a same-origin path such as `/api/users`, or a base URL that only exists at build time. The
linker matches those calls to endpoints on method and path, and links one only when a single service matches. A base
URL on a public domain is treated as a third party until you [say it is yours](#your-own-api-on-a-public-domain). An
endpoint that a browser app calls counts as reachable from the internet, and the endpoint says which app exposes it. Set
the visibility yourself to override this.

**Browser apps.** A browser app and a server that share one `package.json` become two services, also when their files sit
in the same folder, as long as the browser code can be told apart: components, Next.js pages, a script that `index.html`
loads or the bundler puts into it, or code that mounts an app, and what those import. A file both sides load is read for
the server; only its same-origin calls are also listed for the browser app. An app is followed into packages of the same
repository that it imports. A component library without a page or an entry that mounts an app is not a service.

Scripts in `.vue` and `.svelte` files are read; calls written in the markup are not. Angular base URLs come from the
environment file the code imports, and only interceptors the app registers count. Nuxt `runtimeConfig` values appear as
their `NUXT_...` variable with the configured default.

**Java services.** Spring Boot apps, war modules, projects with a `WEB-INF/web.xml` and jars with web resources that no
other service depends on. Parent poms and library modules are not services; a handler is followed into the libraries its
service packages. Filters are followed for each endpoint, so paths and methods they let through show as open, and a
condition that cannot be read shows as `Unknown`. A filter that a setting turns on or off is judged with the value in the
service's own `application.properties` or `application.yml`, or the default in the code, and the note names the setting.
Profile-specific files and environment variables are not read, so production may differ.

The context root of a war comes from the EAR, a server descriptor (`jboss-web.xml`, `weblogic.xml`, Liberty `server.xml`
and others), the Dockerfile, a deploy plugin or `META-INF/context.xml`, in that order. The coverage note names the source,
and says so when sources disagree.

A SOAP service has one endpoint per operation (`/services/orders getOrder`). Struts actions have the method `ANY`. When
several methods share a verb and path and differ by media type, the extra ones carry it in their key:
`svc|POST|/orders (consumes application/xml)`.

**Login checks in Node.js.** The scan follows the start-up code to see which middleware, hooks and guards run before each
route, including router scope, order, mount path and allow-lists. A route is shown as protected only when a caller
without credentials, and one with a made-up credential, is always turned away. A check that configuration can switch off,
that sits on a path the scan cannot read, or that lets some values of a path parameter through shows as `Unknown`, and the
note says why. Session loaders, optional logins and tokens that are only decoded or only have to be present do not count.
SvelteKit and Nuxt endpoints are judged the same way, from `hooks.server.ts`, `server/middleware`, wrappers and the
handler itself.

**WebSockets.** Each connection path is an endpoint, and so is each named event or hub method (`/chat chat:send`). A second
server on the same path is named after its port (`/ (port 8082)`). Messages inherit the login check made when the socket
connects. In Node.js, Python, Go and C# code, a check counts only when the code verifies a token, key or session and refuses
other callers. Checking that a header is present, loading a session, checking the `Origin` header, limiting the rate, or
sending an "unauthorized" message and carrying on does not count. A check that runs only under a condition the scan cannot
follow shows as `Unknown`. Middleware from outside the repository is judged by its name; when it is given a function from
the repository, such as `grpc_auth.UnaryServerInterceptor(verify)`, that function is judged instead.

**gRPC.** Each method of a service is an endpoint (`/package.Service/Method`), in Go, C#, Python (`grpcio`, also asyncio),
Node.js (`@grpc/grpc-js`), NestJS (`@GrpcMethod`) and Java (grpc-java, its Spring Boot starters, Quarkus). Names and request
fields come from the `.proto` files in the repository. Interceptors, NestJS guards and checks inside the method are followed
for that method: an interceptor that skips it, that lets callers without a token through, or that covers only unary calls when
the method streams does not protect it. A server that only takes client certificates counts as mTLS. When the server a service
is added to, or its list of interceptors, cannot be followed, the login shows as `Unknown`. So do Spring Security rules for
gRPC and, in Java, a check written inside the method. In a NestJS app that serves HTTP and gRPC, global guards do not run for
gRPC unless `inheritAppConfig` is set, and the endpoint says so.

HTTP calls in Node.js are followed through local wrappers, shared `axios`, `got` and `request` clients and client classes, so
each call shows the URL and method its caller passes. `config.get('orders.url')` is resolved from `config/default.*`; only
the settings that calls use are sent, without credentials.

gRPC client calls are read in Go, C#, Python, Node.js (`@grpc/grpc-js`, NestJS `ClientGrpc`) and Java (including
`@GrpcClient` with its Spring or Quarkus configuration). The address is followed from the stub to the channel it was made
with, through variables, fields, helper functions, environment variables and configuration. When the address does not lead
to a service in the map (it could not be read, it is localhost, or nothing in the map has that name), the call is linked
by its full method name, if exactly one service implements it, with Medium confidence, or Low when the `.proto` package is
unknown on one side. A host on a public domain stays a third party.

Not read yet:

- Java: WS-Security policies in a WSDL, SOAP handler chains, CXF interceptors added in Java code, Struts validation files
  and outbound SOAP client calls;
- Python: HTTP routes of aiohttp, Tornado and Sanic, and Starlette's plain `Route` (their WebSocket routes are read);
- gRPC: servers in Kotlin and Scala, servers made with Connect or grpclib, and clients made with Connect, gRPC-Web or
  Kotlin;
- Node.js: calls behind a function picked from a table at run time (`registry[service][method]`; the scan prints a note for a
  route like that when it finds no call), settings outside `config/default.*`, and client classes that get their URL through `super(...)`;
- Node.js: path prefixes computed at run time, and login checks written inside a Fastify handler (these routes show as
  having no login). A check that queries a database or another service may show as `Unknown`, and so may the second of two
  Express routers mounted on the same path;
- browser apps: calls in Vue and Svelte markup, and Nuxt's `app.baseURL`.

A rescan with a newer version can change the picture: endpoints whose code only looked like a login check move to `None` or
`Unknown`, routes that were missed appear, and paths gain a mount prefix or context root they lacked.

The scan says which code it [could not read](#what-a-scan-could-not-read). For other languages, an agent can supply the model directly through the [MCP tools](#agent-extraction-mcp) or the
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

| `scan` option | |
|---|---|
| `--out <file>` | Where to write the bundle. Default: `.strataview/skeleton.json` in the scanned folder |
| `--repo <name>` | Repo name on the server. Default: the folder name |
| `--branch <name>` | Branch, when git and the CI variables do not tell |
| `--since <commit>\|model` | Send only services changed since a commit; see [incremental scans](#incremental-scans-and-stale-facts) |
| `--service-prefix <p>` | Put `<p>` before every service name. Run a full scan after changing it, not `--since` |
| `--path-prefix <p>` | Path of the scanned folder inside its repo, when there is no git to tell; see [monorepos](#scanning-a-monorepo-in-several-pushes) |
| `--explain` (or `--dry-run`) | Write nothing; list what is and is not a service |

### Why a folder is or is not a service

```bash
npm run scan -- /path/to/repo --explain
```

```
passed   admin  Gemfile: no pack reads Ruby
service  node  payments (express): package.json depends on express
passed   platform  pom.xml packaging=pom (parent)
passed   platform/core  library that is part of service orders-war
service  platform/orders-war  orders-war (JAX-RS): pom.xml packaging=war
```

It lists every folder with a build file or source code. The same reason is stored on each service as `detected_by`.

A folder with a generic name (`node`, `api`, `server`, `app`, ...) takes the name in its `package.json`, `pom.xml`,
`.csproj`, `go.mod` or `pyproject.toml`. If two services still end up with one name, the scan stops and names both folders.

### Declaring services by hand

Put a `.strataview.yml` in the folder you scan when the scanner misses a service, names it badly or picks up code that
should stay off the map:

```yaml
service_prefix: shop-            # optional; --service-prefix wins over it
path_prefix: team-a              # optional; only needed without git, see "Scanning a monorepo"
ignore: [legacy/old-admin]       # optional, folders to leave out
services:
  - name: orders                 # required
    path: services/orders/api    # required, relative to this file
    framework: Spring Boot       # the rest is optional
    tier: Backend
    language: Java
    trust_boundary: Internal_Core
    consumer_type: Internal_Service
    domain: Order
```

A service found at a declared path takes the declared name and values. You can also declare the folder above it, if that
folder holds no other code. A declared folder that no language pack recognises still appears on the map, with unknown
coverage, so an agent can fill it in; what an agent enters there survives later scans. An unknown key, a service path that
does not exist or a service inside an ignored folder stops the scan.

Folders under `ignore` are not opened at all, not even when other code imports from them, and appear nowhere in the results.

A full scan of a folder removes the services that folder no longer holds, deleted or now ignored. A service that only gets
another name through `.strataview.yml` or `--service-prefix` keeps what people and agents entered. If the code itself gives
another name, StrataView treats it as a different service and carries nothing over, so a new service never inherits a login
or an accepted risk from the one it replaced. The push result lists `removed_services`, `renamed_services` and
`removed_work` (removed entries that held a person's or an agent's work).

Endpoints, calls and data stores that an agent or a person added, because the scanner did not see them, stay when their
service is scanned again. They go when the service goes, or when someone sends them in `remove` of an upsert. Once a scan
finds the same entry itself, it counts as the scan's and goes when the code does.

After a change to `.strataview.yml` or `--service-prefix`, `scan --since model` sends every service. Other incremental scans
are refused and ask for a full one.

### What a scan could not read

Each scan prints what it had to skip:

```
note: 2 files use Ruby on Rails; no pack handles them (admin 2)
note: 2 source files outside every service: admin (Ruby 2)
note: 1 routing fact belongs to no service (constants in shared code, .env files outside every service)
```

It also names services that have route-like code but no endpoints. The report is in the bundle under
`source.scan_report`, and the server keeps the latest one per scanned folder (`GET /api/v1/orgs/:org/repos`, field `scans`, or the MCP tool `strataview_list_repos`).
Affected services have `coverage.status: "unknown"`: their endpoint count is a lower bound, and the Coverage page lists them
with the reason. Routing facts that belong to no service carry `unattached: true`.

### Scanning a monorepo in several pushes

A large repo can be scanned and pushed folder by folder under one `--repo` name:

```bash
npm run scan -- /path/to/mono/team-a --repo my-org/mono --out a.json && npm run push -- a.json --org my-org
npm run scan -- /path/to/mono/team-b --repo my-org/mono --out b.json && npm run push -- b.json --org my-org
```

- The scan records each folder's path inside the git repo (`path_prefix`). A push replaces only the services and facts of its
  own folder; the others stay.
- Service names must be unique across the folders. When two folders hold a service of the same name, use
  `--service-prefix` or give them names in `.strataview.yml`. The server warns when a push replaces a service that came from
  another folder.
- `--since model` uses the last commit scanned for that folder.
- Without git information (a source tarball, a Docker build context), name each folder with `--path-prefix <path in the repo>`,
  or `path_prefix:` in that folder's `.strataview.yml`. The option wins over the file, and the file over git. Use `.` for the
  repo root. Without any of these the server cannot tell the folders apart, so it removes nothing and warns about it.

### Your own API on a public domain

Calls from a browser or mobile app to, for example, `https://api.acme.com` count as a third party until you say the host is
yours. When at least three distinct calls match the endpoints of one service, StrataView reports the host as "probably your
own API": after a push, on the Coverage page and in `strataview_list_unresolved_calls`. It never links a public host for this
reason by itself. To fix it, do one of these:

- on the Coverage page, click **Link … to …** (that service only) or **Add to internal domains**;
- add the domain to `internal_domains` in the taxonomy (Settings). Calls to it, and to gateway-like names under it
  (`www.acme.com`, `api-staging.acme.com` for `acme.com`), are then matched to a service on method and path. A name such as
  `billing.acme.com` points to a service of its own and shows as not in the map until that service is scanned;
- add a routing fact of kind `manual` (name = host, value = service). When one host serves several services, give the name as
  a URL with a path: `https://api.acme.com/billing` maps only the calls below `/billing`. The longest matching path wins.

### Where calls leave the map

The last column of the map, **Outside the map**, shows where calls go when they leave the services you uploaded: internal
hosts that are not in the map, third parties, topics nobody consumes, WebSocket clients, and targets that could not be worked
out. They are gaps, not services: they are gray, are never counted as services and cannot be moved in Edit mode. Dotted lines
lead to them. Click a card or a line to list the calls, with the reason and the place in the code; click a call to open its
flow at that step. Each kind shows at most 120 cards and folds the rest into one "N more" card. The **Outside the map**
checkbox hides the column.

Tab moves through the lines and cards on screen, Enter or Space opens one, and Esc closes the panel.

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
| `strataview_list_unresolved_calls` | Outbound calls whose target could not be resolved, and public hosts that are probably your own API |
| `strataview_upsert` | Write partial changes; supports `dry_run` |
| `strataview_list_findings` | Findings for a service or category, to check the result |
| `strataview_get_finding` | One finding by SV id (e.g. `SV-12-3`) with its full explanation |
| `strataview_get_grouping_context` / `strataview_set_grouping` | Org-wide tier and domain assignment |
| `strataview_list_crypto_gaps` | Crypto assets whose algorithm, key size, purpose or binding is still `Unknown`, with code locations |
| `strataview_list_stale` | Agent or human facts whose cited code changed since they were judged: the agent's re-check queue |
| `strataview_list_repos` | Per repo: remote, tracked branch and the exact commit the model was built from, so the agent reads the same code; also what each scan could not read |
| `strataview_find_endpoints` | Navigation: where a route is handled, by path, method, service or text, with code location |
| `strataview_get_endpoint_context` | Navigation: an endpoint's handler, steps, outbound calls, callers and data access, each with a code location |
| `strataview_get_flow` | Navigation: a request's end-to-end path across services and data stores, one row per hop |
| `strataview_find_data_usage` | Navigation: which tables, collections or fields exist where, and which endpoints read or write them |
| `strataview_list_tables` | Navigation: who writes and who reads each table across services; `shared_only` shows data handed from one flow to another through a database |
| `strataview_get_threat_model` | STRIDE threats of a flow, a service or the estate, with status, evidence and the architect's decision |
| `strataview_list_unknown_threats` | Threats that wait on a missing fact, with the fact and where to read |
| `strataview_add_threat` | Suggests a threat the catalogue cannot know; a person must confirm it |

### Branches and commits

The live model follows **one tracked branch per repo**: a branch an editor set (`PUT /api/v1/orgs/:org/repos`), else
the remote's default branch, else the first branch a full scan came from. A monorepo has one tracked branch for all its
services.

- `strataview scan` records the commit, branch (from CI variables on a detached HEAD, or `--branch`), the origin remote
  without credentials, the remote's default branch, whether the working tree was dirty, and the scan folder's path
  inside the git repo. Citation file paths are relative to that folder.
- The server rejects a push from another branch, because it would overwrite the live model. Use
  `push --allow-other-branch` only on purpose; branch and PR changes belong in a what-if review.
- Agent upserts whose citations point at a different commit than the repo's latest full scan get a warning. With
  `strict_commits: true` on the repo they are rejected.
- MCP tools return a `checkout` (remote, tracked branch, model commit, path prefix) so the agent reads code at the
  commit the model describes. For a monorepo [pushed folder by folder](#scanning-a-monorepo-in-several-pushes), each folder
  has its own.

### Incremental scans and stale facts

```bash
npm run scan -- /path/to/repo --repo my-org/my-repo --since model --org my-org --token sv_…
npm run push -- /path/to/repo/.strataview/skeleton.json --org my-org
```

`--since <commit>` (or `model`, the commit the server last scanned) runs `git diff` locally and rescans only the
services whose folders changed. The bundle carries changed file names and hunk line ranges, never file contents. The
server then maps every citation made at the base commit through the diff:

- cited lines that did not change get their line numbers shifted and move to the new commit, in every service,
  rescanned or not;
- agent or human facts whose cited lines were edited, or whose file was deleted, become **stale**. For an entry an agent
  or a person added, that is the entry as a whole. A full scan has no diff to check these against, so it only warns.

`strataview_list_stale` (or `GET /api/v1/orgs/:org/stale`) is the agent's work queue: it re-judges only those facts,
so agent cost follows the size of the change, not the size of the repo. Upserting a fresh value for a stale fact, or a
person editing it, clears it.

The navigation tools are read-only and work for viewer credentials. They let any coding agent, not just a security
one, find the files a change touches across repositories before it opens code.

The agent works within fixed rules: every value needs a citation, secret values are never sent, and design
documents can point it to the code but cannot by themselves mark a control as present.

## Cryptography (CBOM)

A bundle can carry `crypto_assets`: one per algorithm use, protocol setting, certificate or piece of key material.
Fields follow CycloneDX 1.6 `cryptoProperties` (`asset_type`, `primitive`, `algorithm`, `mode`, `padding`,
`key_size`, `curve`, `protocol`, `version`, `certificate`, `material`, `library`), plus StrataView context:
`purpose` (`password_hash`, `token_signing`, `token_verification`, `transport`, `field_encryption`, `integrity`,
`secret_generation`, `id_generation`, `non_security`, `Unknown`)
and `bound_to` (`{ kind: "endpoint" | "outbound_call" | "datastore", key }`). Assets ingest, diff, lock and go stale
like any other entity. An asset with `source: "llm"` or `"human"` is judged as a whole: a later parser or import
ingest only fills its empty or `Unknown` fields.

```bash
npx tsx packages/cli/src/index.ts cbom --org default --out cbom.json        # whole org
npx tsx packages/cli/src/index.ts cbom --service orders-svc                 # one service, to stdout
```

or `GET /api/v1/orgs/:org/cbom?format=cyclonedx-1.6[&service=]`. The export has one `application` component per
service, one `cryptographic-asset` per asset with `evidence.occurrences` from its citations (snippets are never
exported), `library` components that `provide` the assets, and StrataView context as `strataview:` properties.
`GET /api/v1/orgs/:org/crypto` returns the inventory as rows.

**Detectors.** `scan` finds crypto in Java, Node.js, Python, Go and C# code and config with tree-sitter:

- **Java**: JCA `getInstance` calls (with Java's defaults, so `"AES"` is AES/ECB), key sizes from `initialize`,
  `SSLContext` versions, trust-all `X509TrustManager`s and hostname verifiers, Spring password encoders, BCrypt,
  `PBEKeySpec` iterations, static IVs, literal keys in `SecretKeySpec`, jjwt and auth0 java-jwt, and
  `java.util.Random` when its output reaches a password, token, OTP or similar.
- **Node.js**: `crypto` (hashes, HMACs, ciphers, static IVs, key pairs, PBKDF2, scrypt), `jsonwebtoken`,
  `bcrypt`, TLS options (`rejectUnauthorized: false`, old `minVersion`, no-op `checkServerIdentity`) and
  `Math.random` feeding secrets.
- **Python**: `hashlib`, `hmac`, PyCryptodome and `cryptography` ciphers and keys, PBKDF2, bcrypt, PyJWT
  (`verify_signature: False`), `verify=False` and unverified SSL contexts, and `random` feeding secrets.
- **Go**: `crypto/*` hashes, ciphers (ECB via `block.Encrypt`, static IVs and nonces), RSA / ECDSA / Ed25519,
  `x/crypto` PBKDF2, bcrypt, scrypt and Argon2, golang-jwt (missing `WithValidMethods`, `ParseUnverified`),
  `tls.Config` and `math/rand` feeding secrets.
- **C#**: `System.Security.Cryptography` (with .NET defaults, such as CBC and `Rfc2898DeriveBytes`' 1000 SHA-1
  iterations), BCrypt.Net, ASP.NET Identity hashing, `SymmetricSecurityKey` / `TokenValidationParameters`,
  certificate callbacks that return `true`, old `SslProtocols`, and `System.Random` feeding secrets.
- **Files**: private keys, X.509 certificates (PEM and DER: names, validity dates, public key), keystores, `server.ssl.enabled-protocols`, `NODE_TLS_REJECT_UNAUTHORIZED=0`.

Algorithm names are resolved through constants, fields and `.properties` values. Each asset is tied to the endpoint
or outbound call whose code it sits in. Snippets have string literals other than algorithm names replaced with
`<redacted>`, and test code is skipped. On OWASP Benchmark v1.2 the detectors and rules find every weak cipher,
weak hash and weak random case with no false positives (CWE-327, 328 and 330: 477 true and 498 false cases).

**Import.** Existing CBOMs from CBOMkit, cdxgen or another CycloneDX 1.6 tool can be imported into one repo's services:

```bash
npx tsx packages/cli/src/index.ts import-cbom cbom.json --repo keycloak [--include-tests] [--dry-run]
```

or `POST /api/v1/orgs/:org/cbom/import?repo=keycloak`. Each occurrence is assigned to the service whose folder
contains the file, test paths are skipped, and the asset gets a purpose guess and a binding like a scanned one.
Re-importing replaces that tool's earlier import for the repo. Occurrences in folders that belong to no service are
reported in the result, not imported.

**Post-quantum migration.** The Cryptography page has a second tab that puts every quantum-vulnerable asset in the
order to replace it (also `GET /api/v1/orgs/:org/crypto/migration`):

1. **Migrate first**: encrypts data that will still be sensitive after 2030. It can be recorded now and decrypted later.
2. **Migrate next**: encrypts short-lived data, or data with no sensitive fields recorded.
3. **Needs an answer**: what it encrypts, or whether it encrypts at all, is not known yet.
4. **Migrate later**: signatures and certificates, which cannot be harvested now and broken later.

The dates come from [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) (final, October 2026): RSA, elliptic-curve
and Diffie-Hellman algorithms are deprecated after 2030 and disallowed after 2035, at any key size. How long data stays
sensitive is an assumption you can change per sensitivity tag with `data_lifetime_years` in the taxonomy (Settings);
the default is `{ "PII": 10, "PCI": 5, "Secret": 1 }`.

Crypto also shows on the endpoint, data store and flow pages and in the flow dossier, and the map can be coloured by
each service's worst crypto finding. On a data store page, crypto comes from the endpoints that write to it, which does
not prove that the stored value is the encrypted one.

**Agent enrichment.** `strataview_list_crypto_gaps` lists assets whose algorithm, key size, purpose or binding is
still `Unknown`. The extraction skill tells the agent to read the code, decide (for example, MD5 for an ETag is
`non_security`, `Random` building a reset token is `secret_generation`), and upsert the fact with a citation.

## Threat model

**Threat model** in the sidebar covers the whole estate, with services grouped by domain. The button on a flow or service
page opens the model of just that part. Each one is a draft to start a design review from, instead of a blank
whiteboard:

- a **data-flow diagram** with processes, data stores, external parties and trust boundaries. Unencrypted connections
  are red. Click a box or an arrow to see its threats;
- **STRIDE threats** from a fixed catalogue, each for one endpoint, call, data store, service, secret or crypto asset;
- what the model **does not cover**, such as calls to services that were not uploaded.

| Status | Meaning |
|---|---|
| Open | The model shows the control is missing. Matching findings and their triage are listed with it. |
| Unknown | The model cannot tell. The threat names the fact that would settle it. |
| Mitigated | The control is recorded **and** cited in code. A control with no code location counts as unknown. |

### Decisions and sign-off

Record a decision on any open or unknown threat: risk accepted, mitigated elsewhere, risk transferred or not applicable.
A reason is required; an owner and a review date are optional. The decision is shown next to the computed status and never
replaces it. It survives re-scans, and it asks for another look when the status changes or the review date passes.

Add threats the catalogue cannot know, such as business-logic flaws. Agents can suggest threats too, with a code
location; a suggestion is not counted until a person confirms it.

**Sign off this model** keeps a copy with the reviewer, the date and the scanned commits. The page then lists what changed
since: new threats, threats that are gone, and changed statuses or decisions. One reviewer is enough. Decisions,
confirmations and sign-offs need an editor signed in to the app; access tokens are refused.

### Rate limiting and audit logging

The scanner looks for common rate limiters and audit logs in all five languages, plus nginx. Finding one in a service does
not prove it covers everything, so the threat stays unknown unless the code applies it to every request. Finding none
proves nothing either: a load balancer may do it. An agent or a person settles it by setting `rate_limiting` or
`audit_logging` on the service (`detected`, `coverage: "all"`, citations).

### Exports

| Format | Notes |
|---|---|
| Markdown | Diagram (Mermaid, which GitHub and GitLab draw), threats, decisions, last sign-off and changes since. |
| [OWASP Threat Dragon](https://owasp.org/www-project-threat-dragon/) v2 JSON | Threats sit on their box or arrow. Unknown threats arrive as Open with severity TBD, because Threat Dragon has no "unknown". Accepted and transferred risks stay Open with the decision in the description. |
| [Threagile](https://github.com/Threagile/threagile) YAML | Assets, data, links and trust boundaries. Threagile works out its own risks. Fields it requires but the code cannot tell, such as business criticality, are placeholders: check them. |

`GET /api/v1/orgs/:org/threats?scope=flow|service|estate&key=…` returns the same data as JSON; add `/report.md`,
`/threat-dragon.json` or `/threagile.yaml` for a file. `key` is an endpoint key or a service name; estate needs none.

The catalogue is in `packages/server/src/threats.ts`. Where Threagile has a rule for the same threat, the entry names it.

## Security rules

Findings are grouped into categories, and each rule is tagged with the matching
[OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/) entry and CWE.

| Category | ID | Rule | OWASP API / CWE |
|---|---|---|---|
| Authentication & Authorization | R01 | Public endpoint without authentication | API2 · CWE-306 |
| | R02 | Public endpoint without authorization | API5 · CWE-862 |
| | R07 | Confused deputy: user identity not propagated | CWE-441 |
| Resource-Level Authorization | R03 | Possible IDOR / BOLA: object id without ownership check | API1 · CWE-639 |
| Sensitive data exposure | R05 | Sensitive fields returned without masking | API3 · CWE-213 |
| | R09 | Sensitive data stored without field-level encryption | CWE-311, CWE-312 |
| | R11 | Sensitive data published to a less-trusted consumer | CWE-359 |
| | R22 | Sensitive data protected only when a header or flag is set | CWE-311, CWE-693 |
| Transport & secrets | R06 | Unencrypted transport | CWE-319 |
| | R10 | Static credentials in configuration | CWE-798 |
| Input handling | R04 | Request body without input validation | CWE-20 |
| Cryptography | R15 | Broken or risky algorithm (DES/3DES/RC4, ECB, RSA PKCS#1 v1.5 encryption, static IV, MD5/SHA-1 for security) | CWE-327, CWE-328, CWE-329 |
| | R16 | Insufficient key size (RSA/DH/DSA < 2048, EC < 224, AES < 128, HMAC < 112 bits) | CWE-326 |
| | R17 | Weak password storage (plaintext, fast hash, low bcrypt cost or PBKDF2 iterations) | CWE-916, CWE-759 |
| | R18 | JWT accepts `none`, is decoded without verification, or has no algorithm allow-list | API2 · CWE-347, CWE-345 |
| | R19 | TLS with certificate or hostname checks off, or SSL / TLS 1.0-1.1 | CWE-295, CWE-757 |
| | R20 | Non-cryptographic random used for secrets | CWE-338 |
| | R21 | Key in source or the repository (literal keys, private key files, keystores) | CWE-321, CWE-798 |
| | R23 | Long-lived sensitive data behind quantum-vulnerable encryption (Low until 2030, then Medium, High after 2035) | CWE-327 |
| | R24 | Certificate expired, or expiring within 30 days | CWE-298 |
| Architecture & lifecycle | R12 | Call to a deprecated or decommissioned service | API9 · CWE-1104 |

Crown-jewel reachability is not a separate rule: when a public endpoint with R01 or R03 reaches PII, PCI or secret
data downstream, that path is added to the finding's impact and raises its severity (R01 to Critical, R03 to at
least High). A missing login on a sign-in or self-registration endpoint is rated Low, since it has to be open.

Crypto thresholds live in one table (`CRYPTO_THRESHOLDS` in `packages/server/src/rules.ts`) with their sources:
NIST SP 800-131A Rev. 2, SP 800-57, SP 800-52 Rev. 2, IR 8547, RFC 7518 and the OWASP Password Storage Cheat Sheet.
A hash with an `Unknown` purpose is reported at Low severity as *Not yet assessed*. A crypto finding on an asset
tied to a public endpoint is raised one severity level.

Every finding carries a structured explanation built from the model, not a generic sentence:

- **What could go wrong**: an attack scenario with the real endpoint, parameters and fields.
- **How it is reached**: the path, e.g. Internet → gateway route → service endpoint.
- **What we found**: the specific facts, each with its citation.
- **How sure we are**: *Confirmed* (set by a person), *Agent-judged*, *Scanner-detected* or *Not yet assessed*
  (the deciding fact is still `Unknown`).
- **How to fix**: a fix for the service's stack (Spring, Node.js, Python, Go or .NET) where it is known.

**Finding IDs.** Each issue (one rule in one service) gets a number, `SV-12`, and each place it occurs gets a
second number, `SV-12-3`. IDs are stored, so they stay the same across re-scans; new issues and occurrences get
the next free number. The Findings page is a table with one row per occurrence (search, filters by category,
severity, service and confidence, sorting, bulk triage). Each row opens the finding's page at
`#/<org>/finding?ref=SV-12-3`; `SV-12` opens the issue with all its occurrences, which can be triaged together.
Each finding can be triaged as `Open`, `Accepted_Risk`, `False_Positive` or `Fixed`; triage survives re-scans.

**Coverage gaps** (R13 incomplete extraction coverage, R14 unresolved outbound calls) say where the model could not
see, including services with code no language pack reads. They are not vulnerabilities and are listed on the Coverage page instead of with the findings.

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
packages/cli      tree-sitter scanner (Java, Node.js, Python, Go, C#, browser apps, infrastructure) and push client
packages/web      React UI: map, findings, services, endpoints, flows, coverage, settings
skill/            Agent extraction skill (also served over MCP)
docs/             Guides
```

## Development

```bash
npm run dev:server     # API with reload
npm run dev:web        # Vite on :5173, proxies /api and /mcp
npm run typecheck
npm test               # node:test suites in packages/*/test
```

StrataView has been exercised against open-source reference systems such as
[TrainTicket](https://github.com/FudanSELab/train-ticket) and
[Sock Shop](https://github.com/microservices-demo/front-end). Clone them anywhere and point `npm run scan` at them.

The crypto regression test (`packages/server/test/crypto-regression.test.ts`) checks the hand-labeled fixtures in
`packages/server/test/fixtures/crypto-*` on every run. It also scores
[OWASP Benchmark](https://github.com/OWASP-Benchmark/BenchmarkJava) when a checkout is at `samples/BenchmarkJava`
(GPL-2.0, so it is not vendored): `git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkJava samples/BenchmarkJava`.

## Status

StrataView is **alpha** software. The data model and APIs may change between releases. Do not expose a server to
the internet without TLS and SSO configured.

## Contributing

Issues and pull requests are welcome. For larger changes, please open an issue first to discuss the approach.
Run `npm run typecheck` before submitting.

## License

Licensed under the [Apache License 2.0](LICENSE).
