/**
 * StrataView ingest schema (v0.1).
 *
 * One TypeBox definition gives both the JSON Schema used to validate REST/MCP
 * payloads and the TypeScript types used across server, CLI and web.
 *
 * Entities are addressed by natural keys, not UUIDs, so external agents can
 * upsert without looking anything up first:
 *   service        -> name                                  e.g. "ts-order-service"
 *   endpoint       -> "<service>|<METHOD>|<path or topic>"  e.g. "ts-order-service|POST|/api/v1/orderservice/order"
 *   outbound_call  -> "<service>|<file>:<line>"             (any stable string the producer chooses)
 *   datastore      -> "<service>|<engine>|<instance>"
 *   routing_fact   -> "<kind>|<scope>|<key>"
 *   crypto_asset   -> "<service>|<asset type>|<name>|<file>:<line>"  (any stable string the producer chooses)
 * Enumerations are open: core values are listed in docs, any other string is a custom value.
 */
import { Type, type Static, type TSchema } from '@sinclair/typebox';

const Str = Type.String();
const OptStr = Type.Optional(Type.Union([Type.String(), Type.Null()]));
const OptBool = Type.Optional(Type.Union([Type.Boolean(), Type.Null()]));
const Open = <T extends TSchema>(props: Record<string, T> | any) => Type.Object(props, { additionalProperties: true });

/** Where a judged value came from. Parser output never overwrites llm/human output. `import`: another tool's
 * output (e.g. a CycloneDX CBOM), same precedence as parser. */
export const Source = Type.Union([Type.Literal('parser'), Type.Literal('import'), Type.Literal('llm'), Type.Literal('human')]);

export const Citation = Open({
  repo: OptStr,
  commit_sha: OptStr,
  file_path: Str,
  line_start: Type.Integer(),
  line_end: Type.Optional(Type.Integer()),
  snippet: OptStr,
});
export type Citation = Static<typeof Citation>;
const Cites = Type.Optional(Type.Array(Citation));

export interface Field {
  name: string;
  type?: string | null;
  required?: boolean | null;
  sensitivity?: string | null;
  is_array?: boolean | null;
  children?: Field[];
}
export const FieldSchema = Type.Recursive((This) =>
  Open({
    name: Str,
    type: OptStr,
    required: OptBool,
    sensitivity: OptStr,
    is_array: OptBool,
    children: Type.Optional(Type.Array(This)),
  }),
);

export const AuthN = Open({
  mechanism: Str, // OAuth2_Bearer_JWT | JWT_Custom | Bearer_Header_Custom | mTLS_Client_Cert | API_Key | HMAC_Signature | HTTP_Basic | HTTP_Digest | Session_Cookie | IAM_SigV4 | Custom_Filter | Custom_Middleware | None | Unknown | N/A
  issuer_or_verifier: OptStr,
  token_validation_checks: Type.Optional(Type.Array(Str)),
  source: Type.Optional(Source),
  notes: OptStr,
  citations: Cites,
});
export const AuthZ = Open({
  model: Str, // RBAC | ABAC | OAuth_Scopes | Resource_Ownership_Check | Tenant_Isolation | Authenticated_Only | None | Unknown
  rules: Type.Optional(Type.Array(Str)),
  enforcement_point: OptStr,
  ownership_check: Type.Optional(Type.Union([Type.Boolean(), Type.Null(), Type.Literal('Unknown')])),
  source: Type.Optional(Source),
  notes: OptStr,
  citations: Cites,
});
export const InputValidation = Open({
  library: OptStr, // Bean_Validation | zod | joi | express-validator | None | Unknown
  validated_surfaces: Type.Optional(Type.Array(Str)), // body | path | query | headers
  constraints_summary: OptStr,
  sanitization: OptStr,
  source: Type.Optional(Source),
  citations: Cites,
});

export const ExecutionStep = Open({
  step_order: Type.Integer(),
  step_type: Str, // Validate | AuthZ | Crypto_Vault | Outbound_Call | DB_Query | Publish_Event | Response_Transform
  target_type: OptStr, // outbound_call | datastore | endpoint | secret | event
  target_ref: OptStr, // key of the referenced entity; for datastore: "<datastore key>#<container>"
  operation: OptStr, // read | write | ...
  summary: OptStr,
  citation: Type.Optional(Citation),
});

export const Coverage = Open({
  expected_endpoints: Type.Optional(Type.Integer()),
  extracted_endpoints: Type.Optional(Type.Integer()),
  estimated: OptBool,
  /** "unknown": part of the service's code was not understood, so the counts are a lower bound even when they match. */
  status: OptStr,
  notes: OptStr,
});

/** A control that works for the whole service. detected false: someone checked and there is none; "Unknown": not found. */
export const ServiceControl = Open({
  detected: Type.Union([Type.Boolean(), Type.Null(), Type.Literal('Unknown')]),
  coverage: OptStr, // all | some | Unknown: every public endpoint (rate limiting) or every sensitive change (audit logging)
  library: OptStr,
  source: Type.Optional(Source),
  notes: OptStr,
  citations: Cites,
});

export const Service = Open({
  name: Str,
  repo: OptStr,
  repo_path: OptStr,
  language: OptStr,
  framework: OptStr,
  domain_cluster: OptStr, // business capability, e.g. Order, Payment, Identity (reuse names from strataview_get_org_schema)
  tier: OptStr, // Frontend | Gateway / BFF | Backend | Workers | Platform (architecture layer on the map)
  sub_domain: OptStr,
  trust_boundary: OptStr,
  consumer_type: OptStr, // External_Facing | Gateway | BFF | Internal_Service | Async_Worker | Library
  lifecycle_status: OptStr, // PROPOSED | ACTIVE | DEPRECATED | DECOMMISSIONED
  is_shared_infra: OptBool,
  owner_squad: OptStr,
  slack_channel: OptStr,
  aliases: Type.Optional(Type.Array(Str)), // hostnames this service answers to
  runtime: Type.Optional(Open({ platform: OptStr, port: Type.Optional(Type.Union([Type.Integer(), Type.Null()])) })),
  security_summary: Type.Optional(Open({ authn_filters: Type.Optional(Type.Array(Str)), notes: OptStr })),
  secret_management: Type.Optional(
    Type.Array(Open({ secret_type: Str, provider: Str, has_literal_default: OptBool, name: OptStr, citations: Cites })),
  ),
  rate_limiting: Type.Optional(ServiceControl), // incoming requests per caller
  audit_logging: Type.Optional(ServiceControl), // who changed what
  coverage: Type.Optional(Coverage),
  detected_by: OptStr, // why the scanner took this folder for a service, e.g. "package.json depends on express"
  renamed_from: OptStr, // name before a generic folder name was replaced, a declaration or a prefix applied
  code_name: OptStr, // what the code alone calls it: no declaration, no prefix. Tells a renamed service from another one in its folder
  path_prefix: OptStr, // scan root of the push that owns the service, inside the git repo (null = the repo root)
  citations: Cites,
});
export type Service = Static<typeof Service>;

export const Endpoint = Open({
  key: Str,
  service: Str,
  protocol: Type.Optional(Str), // REST | gRPC | GraphQL | SOAP | WebSocket | Kafka_Consumer | RabbitMQ_Consumer | SQS_Consumer | Webhook
  method: Str, // GET | POST | ... | WS | N/A
  /**
   * Normalized with {param} placeholders, or topic/queue name. "/x/**" takes everything below /x. WebSocket: the
   * connection path, then the event after a space ("/chat chat:send"); a second server on the same path is told apart
   * by its port or name ("/ (port 8082)"). SOAP: the address, then the operation after a space ("/services/orders
   * getOrder"). gRPC: "/package.Service/Method".
   */
  path: Str,
  consumes: Type.Optional(Type.Array(Str)), // media types a method is limited to, when several share a verb and path
  produces: Type.Optional(Type.Array(Str)),
  any_path: OptBool, // WebSocket: the server sets no path, so it accepts connections on any
  handshake: OptBool, // WebSocket: the connection itself, not one of its messages
  visibility: OptStr, // Public_Internet | Partner_External | BFF_Only | Internal_Mesh | Admin_Internal (derived when absent)
  handler: Type.Optional(Open({ file: OptStr, symbol: OptStr })),
  authn: Type.Optional(AuthN),
  authz: Type.Optional(AuthZ),
  input_validation: Type.Optional(InputValidation),
  request_schema: Type.Optional(Type.Array(FieldSchema)),
  response_schema: Type.Optional(Type.Array(FieldSchema)),
  response_filtering_notes: OptStr,
  execution_steps: Type.Optional(Type.Array(ExecutionStep)),
  confidence: OptStr,
  citations: Cites,
});
export type Endpoint = Static<typeof Endpoint>;

export const HostRef = Open({
  kind: Str, // literal | env | config | service_name | unknown
  value: OptStr,
  default: OptStr,
});

export const OutboundCall = Open({
  key: Str,
  service: Str,
  source_endpoint: OptStr, // endpoint key whose handler makes this call (null = background job)
  step_order: Type.Optional(Type.Integer()),
  protocol: Str, // REST | gRPC | GraphQL | WebSocket | SSE | WebSocket_Publish (push to connected clients) | Kafka_Produce | RabbitMQ_Publish | SQS_Publish | Webhook_Outbound
  method: OptStr,
  url_template: OptStr, // e.g. "http://${env:PAYMENT_HOST}/api/v1/pay/{id}"
  host: Type.Optional(HostRef),
  path: OptStr,
  topic: OptStr,
  is_async: OptBool,
  listens: Type.Optional(Type.Union([Type.Array(Str), Type.Null()])), // WebSocket: events the client handles on this connection
  runs_on: OptStr, // "server": code of a browser app that runs on its server (Next.js, Nuxt, SvelteKit)
  auth: Type.Optional(
    Open({
      mechanism: OptStr,
      identity_propagation: OptStr, // forwarded_user_token | service_credential | none | Unknown
      source: Type.Optional(Source),
      notes: OptStr,
    }),
  ),
  tls: OptBool,
  request_fields: Type.Optional(Type.Array(FieldSchema)),
  response_fields: Type.Optional(Type.Array(FieldSchema)),
  citations: Cites,
});
export type OutboundCall = Static<typeof OutboundCall>;

export const DataField = Open({
  name: Str,
  type: OptStr,
  nullable: OptBool,
  sensitivity: OptStr,
  encryption: Type.Optional(Open({ is_encrypted: OptBool, algorithm: OptStr, key_source: OptStr })),
});
export const Container = Open({
  name: Str,
  kind: Str, // table | collection | key_pattern | index | bucket_prefix
  schema_source: OptStr, // migration | orm_model | inferred_from_code
  primary_key: OptStr,
  fields: Type.Optional(Type.Array(DataField)),
  citations: Cites,
});
export const DataStore = Open({
  key: Str,
  service: Str,
  shared_with: Type.Optional(Type.Array(Str)),
  engine: Str, // PostgreSQL | MySQL | MongoDB | Redis | Cassandra | DynamoDB | Elasticsearch | S3 | ...
  instance_name: OptStr,
  connection: Type.Optional(
    Open({
      host: Type.Optional(HostRef),
      tls: OptBool,
      auth_method: OptStr,
      credential_source: OptStr, // static_config | env | secret_manager | none | Unknown
      has_literal_default_password: OptBool,
      citations: Cites,
    }),
  ),
  encryption_at_rest: Type.Optional(Open({ enabled: OptBool, notes: OptStr })),
  containers: Type.Optional(Type.Array(Container)),
  access: Type.Optional(
    Type.Array(Open({ endpoint: Str, container: Str, operation: Str })), // read | write
  ),
  citations: Cites,
});
export type DataStore = Static<typeof DataStore>;

export const RoutingFact = Open({
  key: Str,
  kind: Str, // env_var | compose_service | app_name | gateway_route | topic | manual (name: a host, or a URL whose path narrows it; value: the service)
  scope: OptStr, // service the fact belongs to (env var scope), or null for global
  name: Str, // env var name, hostname, route pattern
  value: OptStr, // env var value, target hostname/service
  unattached: OptBool, // belongs to no service of the scan: the cited file is in none, or the compose container is none
  citations: Cites,
});
export type RoutingFact = Static<typeof RoutingFact>;

/**
 * One cryptographic asset: an algorithm use, a certificate, a protocol configuration or a piece of key material,
 * attached to the service (and, when known, the endpoint, call or data store) that uses it. Fields map onto
 * CycloneDX 1.6 `cryptoProperties`, so the CBOM export is a projection. `purpose` and `bound_to` are StrataView's
 * context and are exported as `strataview:` properties.
 * A top-level `source` makes the whole asset a judged fact: a lower-precedence ingest only fills its empty fields.
 */
export const CryptoAsset = Open({
  key: Str,
  service: Str,
  asset_type: Str, // algorithm | certificate | protocol | related-crypto-material
  name: OptStr, // display name; derived from algorithm/mode/key size, protocol/version, subject or material type when absent
  primitive: OptStr, // block-cipher | stream-cipher | hash | mac | signature | pke | kem | kdf | key-agree | drbg | ae | xof | other | unknown
  algorithm: OptStr, // AES | RSA | ECDSA | SHA-256 | HMAC-SHA256 | bcrypt | ... | Unknown
  mode: OptStr, // cbc | ecb | gcm | ctr | ccm | cfb | ofb | ...
  padding: OptStr, // pkcs5 | pkcs7 | pkcs1v15 | oaep | raw | ...
  key_size: Type.Optional(Type.Union([Type.Integer(), Type.Null()])),
  curve: OptStr, // P-256 | secp256k1 | Ed25519 | ...
  crypto_functions: Type.Optional(Type.Array(Str)), // encrypt | decrypt | digest | sign | verify | keygen | keyderive | tag | ...
  oid: OptStr,
  hash: OptStr, // digest inside a signature, HMAC or KDF: SHA-1 in SHA1withRSA, SHA-256 in PBKDF2WithHmacSHA256
  iterations: Type.Optional(Type.Union([Type.Integer(), Type.Null()])), // PBKDF2 iterations
  cost: Type.Optional(Type.Union([Type.Integer(), Type.Null()])), // bcrypt log rounds, scrypt N, argon2 time cost
  static_iv: OptBool, // IV or nonce is a constant
  protocol: OptStr, // tls | ssh | ipsec | ...
  version: OptStr, // protocol version, e.g. 1.2
  cipher_suites: Type.Optional(Type.Array(Str)),
  certificate_validation: OptBool, // false: trust-all manager, rejectUnauthorized: false, ...
  hostname_verification: OptBool, // false: NoopHostnameVerifier, checkServerIdentity: () => undefined, ...
  jwt: Type.Optional(
    Open({
      verifies: OptBool, // false: decode without verification, parseUnsecured, alg none accepted
      algorithms: Type.Optional(Type.Union([Type.Array(Str), Type.Null()])), // allow-list given to verify; null = none given
      accepts_none: OptBool,
      key_stored_in: OptStr, // literal | env | config | vault | keystore | jwks | Unknown
    }),
  ),
  certificate: Type.Optional(
    Open({ subject: OptStr, issuer: OptStr, not_before: OptStr, not_after: OptStr, signature_algorithm: OptStr, format: OptStr }),
  ),
  material: Type.Optional(
    Open({
      type: OptStr, // key | secret-key | private-key | public-key | password | token | salt | initialization-vector | ...
      size: Type.Optional(Type.Union([Type.Integer(), Type.Null()])),
      format: OptStr, // PEM | JKS | PKCS12 | raw | ...
      stored_in: OptStr, // literal | repository_file | env | config | vault | keystore | kms | Unknown
    }),
  ),
  library: OptStr, // javax.crypto | node:crypto | bcrypt | jsonwebtoken | bouncycastle | ...
  purpose: OptStr, // password_hash | token_signing | token_verification | transport | field_encryption | integrity | secret_generation | id_generation | non_security | Unknown
  bound_to: Type.Optional(Type.Union([Open({ kind: Str, key: Str }), Type.Null()])), // kind: endpoint | outbound_call | datastore
  quantum_safe: Type.Optional(Type.Union([Type.Boolean(), Type.Null(), Type.Literal('Unknown')])),
  source: Type.Optional(Source),
  tool: OptStr, // for source "import": the tool that produced it (cbomkit, cdxgen, ...)
  notes: OptStr,
  citations: Cites,
});
export type CryptoAsset = Static<typeof CryptoAsset>;

export const IngestBundle = Open({
  source: Open({
    connector: Str, // mcp_agent | rest_api | ci_cli | manual_ui
    agent_name: OptStr,
    agent_version: OptStr,
    repo: OptStr,
    commit_sha: OptStr,
    branch: OptStr, // branch the scanned commit is on; checked against the repo's tracked branch
    remote_url: OptStr, // origin remote, without credentials
    default_branch: OptStr, // the remote's default branch (origin/HEAD)
    dirty: OptBool, // working tree had uncommitted changes when scanned
    /** Who named path_prefix: option | manifest | git; null = nobody, so the server cannot tell this scan folder from another. */
    path_prefix_source: OptStr,
    /** What decides service names (--service-prefix, .strataview.yml): an incremental scan must match the model's. */
    scan_config: Type.Optional(Type.Union([Open({ service_prefix: OptStr, manifest: OptStr }), Type.Null()])),
    complete: OptBool, // a scan with `changes` that lists every service of its folder all the same
    path_prefix: OptStr, // scan root inside the git repo; git path = path_prefix + "/" + citation file_path
    /** Incremental scans: names of all services in the scan folder, to notice names the map does not have. */
    service_names: Type.Optional(Type.Union([Type.Array(Str), Type.Null()])),
    /** What the scan could not read: code no language pack handles, files outside every service, facts without an owner. */
    scan_report: Type.Optional(Type.Union([Open({ lines: Type.Optional(Type.Array(Str)) }), Type.Null()])),
  }),
  /** full: entities of the listed services missing from the bundle are marked removed. partial: merge only. */
  mode: Type.Optional(Type.Union([Type.Literal('full'), Type.Literal('partial')])),
  services: Type.Optional(Type.Array(Service)),
  endpoints: Type.Optional(Type.Array(Endpoint)),
  outbound_calls: Type.Optional(Type.Array(OutboundCall)),
  datastores: Type.Optional(Type.Array(DataStore)),
  routing_facts: Type.Optional(Type.Array(RoutingFact)),
  crypto_assets: Type.Optional(Type.Array(CryptoAsset)),
  /** Endpoints, calls and data stores an agent or a person added that are wrong or gone. What a scan found cannot be removed this way. */
  remove: Type.Optional(Type.Array(Open({ kind: Type.Union([Type.Literal('endpoint'), Type.Literal('outbound_call'), Type.Literal('datastore')]), key: Str }))),
  /** A CBOM import: crypto_assets of `tool` in services of `repo` that this bundle does not list are removed. */
  replace_import: Type.Optional(Open({ tool: Str, repo: Str })),
  /** Committed changes since base_commit (scan --since): file names and hunk line ranges only, never content. */
  changes: Type.Optional(
    Open({
      base_commit: Str,
      head_commit: Str,
      deleted_dirs: Type.Optional(Type.Array(Str)), // folders gone at head: services there are removed
      files: Type.Array(
        Open({
          path: Str,
          status: Str, // added | modified | deleted | renamed
          old_path: OptStr,
          hunks: Type.Union([Type.Array(Type.Tuple([Type.Integer(), Type.Integer(), Type.Integer(), Type.Integer()])), Type.Null()]),
        }),
      ),
    }),
  ),
});
export type IngestBundle = Static<typeof IngestBundle>;

export const TrustBoundary = Open({ id: Str, label: Str, rank: Type.Integer(), color: Str });
export const Taxonomy = Open({
  trust_boundaries: Type.Array(TrustBoundary),
  sensitivity_tags: Type.Array(Str),
  consumer_types: Type.Array(Str),
  /** First match wins: assigns trust boundary / consumer type / domain to services by name regex. */
  assignment_rules: Type.Optional(
    Type.Array(Open({ pattern: Str, trust_boundary: OptStr, consumer_type: OptStr, domain_cluster: OptStr, tier: OptStr })),
  ),
  /** Field-name regex -> sensitivity tag, applied when a field has no tag. */
  sensitivity_dictionary: Type.Optional(Type.Array(Open({ pattern: Str, tag: Str }))),
  crown_jewel_tags: Type.Optional(Type.Array(Str)),
  /** Years data with each sensitivity tag must stay secret; ranks post-quantum migration (default DEFAULT_DATA_LIFETIME_YEARS). */
  data_lifetime_years: Type.Optional(Type.Record(Type.String(), Type.Number({ minimum: 0 }))),
  /** What kind of work a service does (crypto, auth, notification…), matched on names, paths, URLs and hosts. */
  service_categories: Type.Optional(Type.Array(Open({ id: Str, label: Str, pattern: Str, hosts: Type.Optional(Str) }))),
  /** DNS suffixes of the org's own services (e.g. corp.acme.com): calls to unknown hosts under them are `unmapped`, not external. */
  internal_domains: Type.Optional(Type.Array(Str)),
});
export interface Taxonomy {
  trust_boundaries: { id: string; label: string; rank: number; color: string; [k: string]: unknown }[];
  sensitivity_tags: string[];
  consumer_types: string[];
  assignment_rules?: { pattern: string; trust_boundary?: string | null; consumer_type?: string | null; domain_cluster?: string | null; tier?: string | null }[];
  sensitivity_dictionary?: { pattern: string; tag: string }[];
  crown_jewel_tags?: string[];
  /** Years data with each sensitivity tag must stay secret; ranks post-quantum migration. */
  data_lifetime_years?: Record<string, number>;
  /**
   * Kinds of service, first match per kind. `pattern` (case-insensitive regex) is tested on service names, endpoint paths,
   * outbound URLs and topics; `hosts` on external host names. An endpoint whose crypto encrypts, decrypts or hashes is 'crypto' too.
   */
  service_categories?: { id: string; label: string; pattern: string; hosts?: string }[];
  /** DNS suffixes of the org's own services (e.g. corp.acme.com): calls to unknown hosts under them are `unmapped`, not external. */
  internal_domains?: string[];
  /** Per-domain map settings. depth 1-4: how far you zoom in before the group opens into its services (1 = default).
   * color: one of DOMAIN_COLORS, chosen by a person on the map (absent = automatic). */
  domain_settings?: Record<string, { depth?: number; by?: 'human' | 'llm'; color?: string }>;
  [k: string]: unknown;
}

/** Colours a person can give a domain on the map (the web app holds the values). */
export const DOMAIN_COLORS = ['sky', 'cyan', 'teal', 'mint', 'green', 'forest', 'lime', 'olive', 'brown', 'pink', 'magenta', 'purple', 'violet', 'indigo', 'slate'] as const;

/** Recommended tiers, in map order. Others are accepted and drawn between Backend and Data. */
export const TIERS = ['Frontend', 'Gateway / BFF', 'Backend', 'Workers', 'Platform'];

/** Built-in service kinds. An org's taxonomy can replace them; absent means these. */
export const DEFAULT_SERVICE_CATEGORIES: NonNullable<Taxonomy['service_categories']> = [
  { id: 'crypto', label: 'Crypto / key management', pattern: '(^|[^a-z])(crypt|encrypt|decrypt|cipher|kms|keystore|key-?(service|manager|mgmt|vault)|hsm|vault|tokeni[sz]|detokeni[sz]|secure-?store)', hosts: 'kms\\.|vault|keyvault|cloudkms|secretsmanager|hsm' },
  { id: 'auth', label: 'Authentication / identity', pattern: '(^|[^a-z])(auth|oauth|oidc|login|sso|identity|iam|token-?service|sts|saml|jwt)', hosts: 'okta|auth0|cognito|login\\.microsoftonline|accounts\\.google|keycloak|ping(identity|one)' },
  { id: 'notification', label: 'Notifications (SMS, email, push)', pattern: '(^|[^a-z])(sms|email|mail|notif|push|alert|twilio|sendgrid|otp)', hosts: 'twilio|sendgrid|mailgun|ses\\.|sns\\.|fcm|firebase|pagerduty|slack' },
  { id: 'payment', label: 'Payments', pattern: '(^|[^a-z])(payment|billing|charge|checkout|card|invoice|refund|stripe|adyen)', hosts: 'stripe|adyen|braintree|paypal|checkout\\.com|razorpay|square' },
  { id: 'audit', label: 'Audit / change log', pattern: '(^|[^a-z])(audit|change-?set|changelog|ledger|journal|event-?store)' },
  { id: 'storage', label: 'File / object storage', pattern: '(^|[^a-z])(blob|bucket|upload|file-?(service|store)|document-?(service|store)|s3|storage)', hosts: 's3\\.|blob\\.core|storage\\.googleapis' },
  { id: 'search', label: 'Search', pattern: '(^|[^a-z])(search|elastic|opensearch|solr|algolia)', hosts: 'algolia|elastic' },
  { id: 'analytics', label: 'Analytics / tracking', pattern: '(^|[^a-z])(analytic|tracking|telemetry|metric|segment|mixpanel)', hosts: 'segment|mixpanel|amplitude|google-analytics|datadog' },
];

/** Assumed, for an org to correct: personal data outlives a decade, card data its card, and secrets are rotated yearly. */
export const DEFAULT_DATA_LIFETIME_YEARS: Record<string, number> = { PII: 10, PCI: 5, Secret: 1 };

export const DEFAULT_TAXONOMY: Taxonomy = {
  trust_boundaries: [
    { id: 'Public_Internet', label: 'Public Internet', rank: 0, color: '#ef4444' },
    { id: 'DMZ_Edge', label: 'DMZ / Edge', rank: 1, color: '#f97316' },
    { id: 'BFF_Zone', label: 'BFF Zone', rank: 2, color: '#eab308' },
    { id: 'Internal_Core', label: 'Internal Core', rank: 3, color: '#3b82f6' },
    { id: 'Restricted_PCI_Vault', label: 'Restricted / PCI Vault', rank: 4, color: '#8b5cf6' },
  ],
  sensitivity_tags: ['Public', 'Internal', 'PII', 'PCI', 'Secret'],
  consumer_types: ['External_Facing', 'Gateway', 'BFF', 'Internal_Service', 'Async_Worker'],
  assignment_rules: [
    { pattern: '(^|[-_])(gateway|edge|ingress|ui|dashboard|front-?end|web)([-_]|$)', trust_boundary: 'DMZ_Edge', consumer_type: 'Gateway' },
    { pattern: '(^|[-_])bff([-_]|$)', trust_boundary: 'BFF_Zone', consumer_type: 'BFF' },
    { pattern: '(^|[-_])(payment|card|vault|billing)', trust_boundary: 'Restricted_PCI_Vault', consumer_type: 'Internal_Service' },
  ],
  sensitivity_dictionary: [
    { pattern: '^(password|passwd|pwd|secret|.*token|api_?key|private_?key|client_?secret|salt|hash(ed)?_?password)$', tag: 'Secret' },
    { pattern: '^(card_?(no|num|number)?|pan|cvv|cvc|card_?holder|expiry|exp_?(month|year|date)|account_?(no|number)|iban|bank_?account|routing_?number|long_?num)$', tag: 'PCI' },
    { pattern: '^(email|e_?mail|phone|mobile|phone_?(no|num|number)|ssn|dob|date_?of_?birth|birth_?date|first_?name|last_?name|full_?name|user_?name|contacts_?name|name|address|street|city|zip|postcode|post_?code|document_?(num|number)|id_?card|passport|national_?id|gender|ip_?address)$', tag: 'PII' },
  ],
  crown_jewel_tags: ['PCI', 'Secret', 'PII'],
  data_lifetime_years: DEFAULT_DATA_LIFETIME_YEARS,
  service_categories: DEFAULT_SERVICE_CATEGORIES,
};

export const SENSITIVITY_RANK: Record<string, number> = { Public: 0, Internal: 1, PII: 3, PCI: 4, Secret: 4 };

export * from './crypto.ts';
