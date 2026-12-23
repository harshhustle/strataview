---
name: strataview-extract
description: Extract a repository's security architecture (services, endpoints, authn/authz, validation, outbound calls, data stores) and push it to a StrataView server over MCP. Use when asked to "scan this repo for StrataView", "update StrataView", "map this service's security posture", or to resolve StrataView gaps (unresolved calls, Unknown fields).
---

# StrataView extraction

You are filling in a security model that a deterministic parser already started. The parser is fast and
cites everything, but it cannot judge intent. Your job is the judgment, with evidence, in as few tokens as possible.

## Ground rules

1. **Evidence or nothing.** Every value you set needs a citation `{repo, commit_sha, file_path, line_start, line_end, snippet}`
   where the snippet is ≤ 6 lines copied from the file. If you cannot cite it, leave the field `Unknown`.
   Design documents count as evidence too (see *Design documents and diagrams* below), with the limits set there.
2. **Never send secret values.** Record *that* a literal password/key exists (`has_literal_default: true`) and where,
   never the value. Replace any secret in a snippet with `<redacted>`.
3. **Mark your work.** Set `source: "llm"` on every `authn`, `authz`, `input_validation` and `auth` object you write.
   The server never lets `llm` overwrite `human` and keeps human-locked fields.
4. **Send deltas.** Use `mode: "partial"` and include only the entities you change. Natural keys:
   service = `name`; endpoint = `service|METHOD|/path` (path params as `{name}`); outbound call = any stable string
   you choose (reuse the parser's key when enriching one); datastore = `service|engine|instance`.
5. **Dry-run first** when you change more than ~20 entities: `strataview_upsert {bundle, dry_run: true}`, check the
   diff and `locked_skipped`, then send it for real.

## Workflow

0. **Read the right code.** The live model tracks one branch per repo. `strataview_list_repos` (or the `checkout` in
   `strataview_get_service`) gives the repo's `tracked_branch` and the exact `model_commit` the model was built from.
   Before reading code, make sure your checkout is at that commit (`git rev-parse HEAD`). If it is not:
   - you are on the tracked branch but newer: rescan with `--since model` and push first (step 2), so parser and you describe the same code;
   - you are on another branch: `git fetch && git checkout <model_commit>` (a worktree keeps your branch intact);
     never enrich the live model from a feature branch;
   - the repo has no `tracked_branch` yet: use the remote's default branch (`git symbolic-ref refs/remotes/origin/HEAD`),
     and if that is unclear, ask the user. Never just use the branch that happens to be checked out.

   Cite with `commit_sha` = `model_commit`. Citation `file_path`s are relative to `path_prefix` inside the git repo.
   `strataview_upsert` warns when your citations use another commit than the model's (or rejects them if the repo
   has `strict_commits`): fix the checkout, do not ignore the warning.
1. **Stale facts first.** `strataview_list_stale {service}` lists judged facts (yours or a person's) whose cited
   lines changed since they were judged. For each, read the code at `model_commit`, then upsert that field again with
   fresh citations, even when the answer is the same; that clears it. Facts whose code did not change were already
   moved to the new commit and line numbers by the server: do not re-check them.
2. Run the deterministic scan first if the server has nothing for this repo
   (`npm run scan -- <repoDir> --out skeleton.json && npm run push -- skeleton.json --org <org>` from the StrataView checkout), or ask the user to.
   The scan records the branch, commit, remote and path prefix; the server refuses a scan from a branch other than the
   tracked one, because it would overwrite the live model.
   Read what the scan prints: its `note:` lines (also `source.scan_report` in the skeleton, and `strataview_list_repos` for
   the last scan of each folder) list the code no pack could read. That list is your work: see *Code the scanner could not read*. If services look wrong (missing, misnamed,
   two with one name), run `npm run scan -- <repoDir> --explain` to see why each folder was or was not taken as a service.
3. Skim the design documents and diagrams available for this repo (see below) to get the intended architecture
   before reading code; they tell you where to look.
4. `strataview_get_service {name}` for each service in this repo. Look at what is `Unknown`, `None` or missing.
5. `strataview_list_unresolved_calls {service}`: outbound calls whose target could not be resolved. Read the call
   site, work out the target host/path (config, env, service discovery, client wrapper), and send back the call with
   `host: {kind: "literal"|"env"|"service_name", value}` and `path`. If the call already has a `url_template`,
   correct that instead: it wins over `host`. A host that comes from a config key goes in the `url_template` as
   `${cfg:<key>}/path/{id}` (`${env:<NAME>}` for an environment variable). Do not use `host.kind: "config"`: the key
   would be read as a host name. If a config file in the repo gives the value, add it as a routing fact
   `{key: "config|<service>|<key>", kind: "config", scope: "<service>", name: "<key>", value: "<url>"}`, without any
   credentials in the URL. If none does, leave the placeholder in.
   Never drop a call because its target is not in StrataView; the map shows where it leaves:
   - host known, service not uploaded: send the call with that host. It shows as "not in map" and names what to upload next.
     An internal host on a public domain shows as a third party until someone says it is yours. When the tool answers that a
     host is "probably your own API", check the cited calls and tell the user the two fixes it names (`internal_domains`, or
     a `manual` routing fact). Do not rewrite those calls to another host.
   - third party: send the real host (`api.stripe.com`), not the SDK or product name.
   - cannot be determined: leave it unresolved, do not guess a host, and put what you tried in the call's `notes`.
6. **Calls the scanner never extracted.** Step 5 lists only calls the scanner saw. Compare the `outbound_calls` of each
   service in `skeleton.json` (no file: run the scan with `--out`, without pushing) with its code. Look closer at:
   - a Frontend service with no calls, or far fewer than its screens need;
   - a backend that uses an HTTP client (`request`, `axios`, `got`, `RestTemplate`, `HttpClient`, ...), directly or
     through a local wrapper (`makeCall`, `httpClient`, a shared axios instance), but has few or no calls;
   - an endpoint whose handler clearly calls something while `strataview_get_endpoint_context` shows no `calls`.

   In Node.js the scanner follows arguments through local wrappers, shared `axios`/`got`/`request` clients and client classes, and
   turns `config.get('a.b')` into `${cfg:a.b}`, with the value from `config/default.*`. A value set only in another config
   file (`production.json`) is not read: add it as in step 5. It does not follow a function picked from a table at runtime.
   For Node.js routes that run such a function, the scan prints `no calls found for N catch-all routes` with the first
   three, and lists them in `open_routes` of the report (`source.scan_report` in the skeleton, `strataview_list_repos` on the server). Work through each one: see "Catch-all routes that dispatch
   through a lookup" below. The note is not complete: a route with one unrelated call (a logger, an auth check) gets none, and
   a wrapper the scanner lost gets none either. For those, find the place where the HTTP library is invoked, then every caller of that
   wrapper, through as many wrappers as there are. Add one outbound call per caller and target: `url_template` as in
   step 5, with `{param}` for parts known only at runtime; `method`; `source_endpoint` = the endpoint whose handler
   makes the call; citations to the caller and the wrapper. Skip calls the scanner already has.
7. Judge what the parser cannot. Spend tokens here, in this order:
   - **Ownership / IDOR** (`authz.ownership_check`): for endpoints taking an object id, does the code check that the
     object belongs to the caller (e.g. `order.accountId.equals(principal.id)`, a `WHERE user_id = ?` from the token)?
     `true` / `false` with a citation to the check or to the unguarded lookup.
   - **Real authentication**: custom filters/middleware. Does the JWT filter verify signature + expiry, or only decode?
     Put checks in `authn.token_validation_checks` (e.g. `["signature", "exp"]`) and weaknesses in `notes`.
   - **Manual validation**: hand-written checks the parser marked `None` → `library: "Manual"` + `constraints_summary`.
   - **Identity propagation** on outbound calls: `forwarded_user_token`, `service_credential`, `none`,
     `token_exchange`, `mtls_identity`.
   - **Response filtering**: if a handler masks fields before returning, say so in `response_filtering_notes`.
   - **Sensitive fields** the dictionary missed: set `sensitivity` (`PII`, `PCI`, `Secret`, `Credentials`, …) on fields.
   - **Cryptography**: `strataview_list_crypto_gaps {service}`; see *Cryptography* below.
   - **Missing execution steps**: if a handler does work the parser did not see (a client wrapper, a reflective call),
     add `execution_steps` with citations.
8. `strataview_upsert` the partial bundle. Then `strataview_list_findings {service}` and spot-check that the findings
   now match what you saw in code. If a finding is wrong because the model is wrong, fix the model; do not argue
   with the finding.

   Before you finish, check these again, and fix or explain each one to the user: Frontend services with no calls;
   backends with an HTTP client and no calls; catch-all endpoints with no `calls`; endpoints that browsers reach but
   whose `exposure` is `Internal_Mesh` (the frontend call is missing or not linked, or the service has the wrong trust boundary).
9. **Look after what you added.** Endpoints, calls and data stores you added stay on the map when the service is scanned
   again, so always cite them: a `--since model` scan then lists one whose code changed in `strataview_list_stale` with
   pointer `/`. Send it again with fresh citations if it still holds. If its code is gone, it was wrong, or the scanner now finds
   the same call under another key, take it off: `strataview_upsert {bundle: {mode: "partial", remove: [{kind: "outbound_call", key}]}}`
   (also `endpoint`, `datastore`). This works only for entries an agent or a person added and no person edited.

## Code the scanner could not read

The scanner reads Java (Spring, JAX-RS, SOAP, Struts, servlets), Node.js, Python, Go, C# and browser apps (React, Vue, Nuxt,
Angular, Svelte, SvelteKit). Everything else, and anything it only half understood, is left for you, and it says so:

- **Scan notes** (`note: 180 files use <framework>; no pack handles them`, `source files outside every service`): each
  names folders. Decide whether a folder is a service. If it is, add it (below); if it is a library or tooling, leave it.
- **`coverage.status: "unknown"`** on a service in `strataview_get_service`, with a reason: its endpoint count is a lower
  bound. Find the routes the parser missed (the reason names the framework or marker) and upsert them as endpoints.
- **A service the scanner cannot see** (unsupported language, unusual layout): ask the user to declare it in
  `.strataview.yml` at the scan root (`services: [{name, path, framework, tier}]`), rescan and push. It then appears with
  unknown coverage. Fill in its endpoints, calls and data stores with `strataview_upsert`; what you enter survives later
  scans. Declare it rather than upserting a service on your own, so that the scan and you agree on its name and folder.
  A wrong or generic service name is fixed the same way (`name` in the yml, or `--service-prefix`), never by renaming keys.
- **Frontends** (React, Vue, Angular, Svelte and the like) are services with tier `Frontend` and no endpoints,
  except for API routes of Next.js, Nuxt and SvelteKit. Their outbound calls have
  `source_endpoint: null`; keep it null when you add or correct one. A same-origin path (`/api/users`) is linked on
  method and path, so correct the `url_template` path and method rather than inventing a host. The scan
  does not read calls written in Vue or Svelte markup (`@click="$fetch(...)"`): add those.
  It follows simple URL helpers and shared clients, but can lose a URL that passes through several wrappers or an options
  object, or a base path read from `window` or config. Read the helper and the wrapper, then add one call per concrete
  path they produce (`/services/{tenant}/orders/create`). Direct `fetch()` calls beside the wrapper (loggers, analytics)
  are separate calls: search for them too.
- **Catch-all routes that dispatch through a lookup** (`/services/:tenant/:service/:method` plus a registry map, switch or
  handler table). The scanner sees one generic endpoint. Open the registry and add one endpoint per entry, with the
  dispatch values filled into the path: `svc|POST|/services/{tenant}/orders/create`. Do not write the operation after a
  space as for SOAP or WebSockets: a REST call never links to such a path. Keep the generic endpoint; a caller links to
  the more exact path. Set `source_endpoint` of each downstream call to its own operation, and judge `authn`, `authz`
  and validation per operation, including what the generic route does before it dispatches.
  When the operation is chosen by the body or a header, the path cannot tell operations apart: keep the one endpoint, set
  it as `source_endpoint` of every downstream call, and name the operation in the call's `notes`.
- **WebSockets and other non-HTTP entry points** are endpoints with `protocol: "WebSocket"`, `method: "WS"` and the
  connection path, plus the event or hub method after a space when there is one: `svc|WS|/chat chat:send`. SOAP and gRPC
  operations are `protocol: "SOAP"` with `svc|POST|/services/orders getOrder` and `protocol: "gRPC"` with
  `/package.Service/Method`. Message consumers and scheduled jobs keep `method: "N/A"` and the topic or job name as the path. Never key one by file and line.
- **gRPC client calls** are read. One with a placeholder host (`{Quotes address}`) is linked by method name when a single
  service implements it. If it stays unresolved, set `url_template: "grpc://<host>/package.Service/Method"` (`grpcs` for
  TLS) and keep `path` as the full method name.
- **gRPC servers** in Go, C#, Python, Node.js, NestJS and Java are read. Not read: Kotlin and Scala, Connect, grpclib. Add
  their methods as endpoints. An `Unknown` login on a gRPC endpoint means its server or interceptors could not be followed:
  open the file in the notes, and check that the interceptor is on this server, refuses callers without a valid credential
  with `UNAUTHENTICATED`, and does not skip this method.
- **Auth the parser could not follow** shows as `Unknown` with a note that says why (a filter whose exemptions it could not
  read, a setting with no value in the source, a check that asks a database or another service). Spring Security XML,
  filters registered in code, middleware order and router scope are read: do not redo them. Read what the note names, then set `authn` / `authz` per endpoint with citations. A filter that lets some paths through is the usual gap: check
  every path it covers, not the filter as a whole.

## Cryptography

The parser (or an imported CBOM) finds algorithm uses, TLS settings, JWT handling, password hashing, random
generators and key material, and fills in what it can read from the call. Your job is the facts it cannot read.

1. `strataview_list_crypto_gaps {service}` lists assets with an `Unknown` algorithm, key size, purpose or binding,
   with the code locations. Work algorithm and purpose first: they decide the findings (rules R15–R21).
2. For each row, read the cited lines and follow the data one or two hops:
   - **algorithm / key size**: resolve the constant, property (`application.yml`, `.properties`, env default) or
     wrapper method that supplies it. `Cipher.getInstance("AES")` is AES/ECB/PKCS5Padding; Node `createCipheriv`
     names carry the key size (`aes-256-gcm`).
   - **purpose**: what the output is used for. `password_hash` (a stored password or credential), `token_signing` /
     `token_verification` (session or API tokens), `transport` (TLS), `field_encryption` (data at rest),
     `integrity` (a MAC or signature someone verifies), `secret_generation` (keys, OTPs, reset tokens, session ids),
     `id_generation` (identifiers that do not need to be secret), `non_security` (ETags, cache keys, checksums,
     dedup, sharding, test data). MD5 for an ETag is `non_security`; MD5 on a password is `password_hash`.
     `java.util.Random` that picks a retry jitter is `non_security`; the same call building a reset token is
     `secret_generation`.
   - **bound_to**: the endpoint (`{"kind": "endpoint", "key": "svc|POST|/login"}`), outbound call (`"kind": "outbound_call"`)
     or data store (`"kind": "datastore"`) whose request or data it protects. Leave it out if the asset is shared
     plumbing used everywhere (a `PasswordEncoder` bean, a shared HTTP client): upsert it with `source: "llm"` and a
     note saying so, which closes the gap.
3. Upsert the asset with **the same `key`** the gap row shows, only the fields you resolved, `source: "llm"`, and
   citations to the lines that decided it (the property line, the caller that stores the hash, the route that
   returns the token). A wrong parser value counts: correct it with a citation. Leave a field `Unknown` if the code
   does not settle it.
4. Assets the parser missed (a custom wrapper, a crypto library it does not know) can be added with a new key
   `"<service>|<asset_type>|<name>|<file>"`. Fill `asset_type` (`algorithm` | `protocol` | `certificate` |
   `related-crypto-material`), `primitive`, `algorithm`, `mode`, `padding`, `key_size`, `library` and, as they apply,
   `iterations`, `cost`, `static_iv`, `certificate_validation`, `hostname_verification`, `jwt` and `material`.

Never send key material, passwords or secrets, not even in a snippet: write `<redacted>` in their place and record
only where the material lives (`material.stored_in`: `literal`, `repository_file`, `env`, `config`, `keystore`, `kms`, `vault`).

```json
{
  "mode": "partial",
  "crypto_assets": [{
    "key": "ts-auth-service|algorithm|SHA-256|src/main/java/auth/util/Digest.java",
    "service": "ts-auth-service", "asset_type": "algorithm", "algorithm": "SHA-256",
    "purpose": "non_security", "source": "llm",
    "notes": "Hashes the response body for the ETag header; no secret involved",
    "citations": [{"repo": "org/repo", "commit_sha": "abc123", "file_path": "src/main/java/auth/web/CacheFilter.java",
                   "line_start": 41, "line_end": 42, "snippet": "response.setHeader(\"ETag\", Digest.sha256(body));"}]
  }]
}
```

## Threat model

The threat model is computed from the facts you extract. You do not set a threat's status; you supply the missing fact.

1. `strataview_list_unknown_threats {service?}` lists threats that wait on a fact, with `needs` (the fact) and where to
   start reading. Read the code at `model_commit` and upsert that fact with citations and `source: "llm"`. The threat then
   turns open or mitigated by itself. If the code does not answer it, leave it unknown.
2. Two facts sit on the service: `rate_limiting` (incoming requests per caller) and `audit_logging` (who changed what):
   `{"detected": true, "coverage": "all", "library": "Bucket4j", "source": "llm", "citations": [...]}`. Use
   `coverage: "all"` only when it covers every public endpoint, or every change to sensitive data; otherwise `"some"`.
   Use `detected: false` only when you checked the service and what sits in front of it. A client-side throttle on
   outgoing calls is not rate limiting, and ordinary application logs are not an audit log.
3. `strataview_add_threat` suggests a threat the catalogue cannot know, such as a business-logic flaw you saw in the code.
   Cite the code. It counts only after a person confirms it, so suggest few and make each one concrete.
4. `strataview_get_threat_model {scope, key}` shows the result. Threats with a `decision` were settled by an architect:
   leave them alone.

## Design documents and diagrams

You may use any design material you can read: architecture and design docs, data flow diagrams (DFDs), threat
models, sequence and deployment diagrams, ADRs, API specs (OpenAPI, AsyncAPI, protobuf), runbooks, wiki pages and
READMEs. Look for them in the repo (`docs/`, `design/`, `architecture/`, `adr/`, `*.md`, `*.drawio`, `*.puml`,
`*.mmd`, `*.svg`, `*.pdf`, `openapi*.yaml`) and use any the user points you to outside it.

- **What docs are good for:** resolving outbound call targets and protocols, external systems and third parties,
  trust boundaries, which service owns which data store, data sensitivity (PII, PCI, secrets) on flows and fields,
  consumer types, and tier/domain grouping. A DFD often answers "who talks to whom, carrying what" faster than code.
- **Code wins.** Docs describe intent; code is what runs. When a doc and the code disagree, model the code and put the
  difference in `notes` (e.g. "DFD shows mTLS to payment-service; client uses plain HTTP"). That gap is often a finding.
- **Never mark a control present on a doc alone.** Do not set `ownership_check: true`, an `authn` mechanism, a
  validation library or `tls: true` because a doc says so. Use the doc to know where to look, then cite the code.
  If the code cannot be found, leave the field `Unknown` and record the doc's claim in `notes`.
- **Doc-only entities are fine** when they have no code in scope (an external payment gateway, a managed queue, a
  partner API): add them, cite the doc, and say in `notes` that they come from design material.
- **Cite docs like code**, with an extra marker: `file_path` is the repo path or the doc's URL, `line_start` the line,
  or the page or slide number for PDFs and diagrams, `snippet` the quoted text or the diagram label/edge
  (e.g. `"Order Service -> Payment Gateway: card data (HTTPS)"`), and `"evidence": "design_doc"`.
- **Check the date.** Prefer the newest doc; if a doc looks stale (names services that no longer exist), say so in
  `notes` and lean on the code.

## Grouping the estate (tiers and domains)

The map groups services by **tier** (architecture layer) and **domain** (business capability). The server guesses both
from names; the guess is weak for most real estates. Grouping is an **org-wide** decision, so do it in one pass over
every service, not per repo.

When: first onboarding of an org, or when `strataview_get_grouping_context {only: "unassigned"}` returns rows.

1. `strataview_get_grouping_context` (page with `offset` if `next_offset` is set). Each row has path prefixes,
   who it calls, who calls it and its data stores. That is usually enough; open a repo only for ambiguous services.
2. Decide:
   - **Tier**: `Frontend` (serves UI), `Gateway / BFF` (edge entry, backend-for-frontend), `Backend` (business
     services), `Workers` (queue/schedule consumers, few HTTP callers), `Platform` (shared auth, config,
     notification, audit). `Data` is reserved for data stores.
   - **Domain**: the business capability the service serves (`Order`, `Payment`, `Identity`, `Catalog`), not the team,
     repo or technology. Aim for 3-15 services per domain; fold one-off services into the closest capability.
     Reuse names from `domains_in_use`. Title Case, singular.
   - A service that serves browsers directly (renders pages, holds sessions) and forwards to backend services is
     `Gateway / BFF`, not `Backend`, even when its code is plain Express. `strataview_set_grouping` does not set its trust
     boundary: upsert `services: [{name, trust_boundary, citations}]`. Use `DMZ_Edge` when browsers reach it directly, which makes
     all its endpoints public, and `BFF_Zone` when a gateway stands in front. An org can have its own boundaries: take the
     ids from `strataview_get_org_schema`.
   - A service that mainly calls one domain and owns no data usually belongs to that domain.
3. `strataview_set_grouping {assignments: [{service, tier, domain, rationale}], dry_run: true}`. Fix every warning
   (near-duplicate names, too many singletons), then send it again without `dry_run`. Use `renames` to merge or
   rename a whole domain. A field with src `H` is a human decision: leave it; the server keeps the human value and lists it in `kept_human`.
4. Per-repo extraction may still set `domain_cluster` / `tier` on a service in a bundle; the org-wide grouping
   overrides it, and a human choice overrides both.
5. Optional: `depths` sets how far in each domain opens on the map (1 = normal, 2-4 = stays a collapsed block until the
   user zooms further in). Use 2-3 for big or rarely inspected domains (shared platform libraries, admin, legacy) so the
   overview stays readable; leave core business domains at 1. `domain_depth` in the context shows current values; a depth
   a person set is kept and reported in `kept_human`.

## Bundle shape (minimal example)

```json
{
  "source": {"connector": "mcp", "agent_name": "claude-code", "repo": "org/repo", "commit_sha": "abc123"},
  "mode": "partial",
  "endpoints": [{
    "key": "ts-order-service|GET|/api/v1/orderservice/order/{orderId}",
    "service": "ts-order-service", "method": "GET", "path": "/api/v1/orderservice/order/{orderId}",
    "authz": {"model": "None", "ownership_check": false, "source": "llm",
              "notes": "Looks up the order by id without comparing order.accountId to the caller",
              "citations": [{"repo": "org/repo", "commit_sha": "abc123", "file_path": "…/OrderServiceImpl.java",
                             "line_start": 120, "line_end": 124, "snippet": "Order order = orderRepository.findById(id)…"}]}
  }]
}
```

Cryptography goes in `crypto_assets`; see *Cryptography* below.

`strataview://schema/ingest` has the full JSON schema; `strataview_get_org_schema` returns the org's taxonomy
(trust boundaries, sensitivity tags, consumer types, tiers, domains in use). Unknown enum values are accepted, but prefer the listed ones.

## Token budget

- Do not re-extract what the parser already cited unless it is wrong.
- Read handlers and their direct callees; stop at framework code.
- One upsert per service is ideal; batch endpoints.
