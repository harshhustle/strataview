/**
 * Users, sign-in, roles and tokens, built on Better Auth.
 *
 * - People sign in with email + password and/or the org's OIDC single sign-on (STRATAVIEW_OIDC_*).
 *   The first account becomes admin of every org; after that, only invited emails can sign up.
 * - Roles are per org (admin > editor > viewer), kept in our own `memberships` table, keyed by email so
 *   an admin can invite someone before they first sign in. org '*' means every org.
 * - MCP clients sign in through the browser (OAuth 2.1, Client ID Metadata Documents or dynamic
 *   registration) and get short-lived JWTs for the resource `<base>/mcp`, which covers every `/mcp/<org>`.
 * - Personal access tokens (prefix `sv_`) are for the CLI, CI and MCP clients without OAuth. Each can be
 *   limited to one org and a lower role.
 * - STRATAVIEW_AUTH=off turns all of this off (everyone is admin), and is only allowed on a loopback host.
 */
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { betterAuth } from 'better-auth';
import { APIError } from 'better-auth/api';
import { fromNodeHeaders } from 'better-auth/node';
import { genericOAuth, jwt } from 'better-auth/plugins';
import { getMigrations } from 'better-auth/db/migration';
import { apiKey } from '@better-auth/api-key';
import { cimd } from '@better-auth/cimd';
import { fetchClientMetadataResource } from '@better-auth/cimd/node';
import { mcp, requireMcpAuth } from '@better-auth/mcp';
import { oauthProviderAuthServerMetadata, oauthProviderOpenIdConfigMetadata } from '@better-auth/oauth-provider';
import { PostgresDialect } from 'kysely';
import type { Db } from './db.ts';

export type Role = 'admin' | 'editor' | 'viewer';
export const ROLES: Role[] = ['viewer', 'editor', 'admin'];
const rank = (r: Role | null | undefined) => (r ? ROLES.indexOf(r) + 1 : 0);
const lower = (a: Role | null, b: Role | null | undefined): Role | null => (b && rank(b) < rank(a) ? b : a);
export const isRole = (r: unknown): r is Role => ROLES.includes(r as Role);

/** Who is calling, and what their credential allows. */
export interface Principal {
  userId: string;
  email: string;
  name: string;
  via: 'session' | 'token' | 'oauth' | 'open';
  /** A token may be limited to a lower role than the person has. */
  cap?: Role;
  /** A token may be limited to one org. */
  org?: string;
}

const SCOPES = ['openid', 'profile', 'email', 'offline_access', 'strataview:read', 'strataview:write'];
const DAY = 86400;

function loadSecret(dataDir: string) {
  if (process.env.BETTER_AUTH_SECRET) return process.env.BETTER_AUTH_SECRET;
  const file = path.resolve(dataDir, 'auth-secret');
  if (existsSync(file)) return readFileSync(file, 'utf8').trim();
  mkdirSync(path.dirname(file), { recursive: true });
  const s = randomBytes(32).toString('base64url');
  writeFileSync(file, s, { mode: 0o600 });
  return s;
}

const isLoopback = (host: string) => ['127.0.0.1', 'localhost', '::1'].includes(host);

export async function setupAuth(app: FastifyInstance, db: Db, opts: { host: string; port: number }) {
  const off = process.env.STRATAVIEW_AUTH === 'off';
  if (off && !isLoopback(opts.host)) throw new Error('STRATAVIEW_AUTH=off is only allowed when HOST is 127.0.0.1 or localhost');
  const base = (process.env.STRATAVIEW_URL ?? `http://${opts.host === '0.0.0.0' ? '127.0.0.1' : opts.host}:${opts.port}`).replace(/\/$/, '');
  const mcpResource = `${base}/mcp`;
  const localAccounts = process.env.STRATAVIEW_LOCAL_ACCOUNTS !== 'off';
  const ssoDefault = isRole(process.env.STRATAVIEW_SSO_DEFAULT_ROLE) ? (process.env.STRATAVIEW_SSO_DEFAULT_ROLE as Role) : null;
  const sso = process.env.STRATAVIEW_OIDC_ISSUER && process.env.STRATAVIEW_OIDC_CLIENT_ID
    ? {
        name: process.env.STRATAVIEW_OIDC_NAME ?? 'Single sign-on',
        config: {
          providerId: 'sso',
          discoveryUrl: `${process.env.STRATAVIEW_OIDC_ISSUER.replace(/\/$/, '')}/.well-known/openid-configuration`,
          clientId: process.env.STRATAVIEW_OIDC_CLIENT_ID,
          clientSecret: process.env.STRATAVIEW_OIDC_CLIENT_SECRET ?? '',
          scopes: ['openid', 'profile', 'email'],
          pkce: true,
          requireIdTokenVerification: true,
        },
      }
    : null;
  const origins = new Set([new URL(base).origin]);
  if (isLoopback(new URL(base).hostname)) for (const h of ['127.0.0.1', 'localhost']) origins.add(`${new URL(base).protocol}//${h}:${new URL(base).port}`);

  const userCount = async () => Number((await db.query(`SELECT count(*)::int AS n FROM "user"`))[0]?.n ?? 0);
  const invited = async (email: string) => (await db.query(`SELECT 1 FROM memberships WHERE email=$1 LIMIT 1`, [email.toLowerCase()])).length > 0;

  const auth = betterAuth({
    appName: 'StrataView',
    baseURL: base,
    basePath: '/api/auth',
    secret: loadSecret(process.env.STRATAVIEW_DATA_DIR ?? 'data'),
    database: new PostgresDialect({ pool: db.pool as any }) as any,
    trustedOrigins: [...origins],
    disabledPaths: ['/token'],
    telemetry: { enabled: false },
    emailAndPassword: { enabled: localAccounts, minPasswordLength: 12, autoSignIn: true },
    session: { expiresIn: 7 * DAY, updateAge: DAY },
    databaseHooks: {
      user: {
        create: {
          // Only the first account, invited emails, and (if configured) anyone from the org's SSO may join.
          before: async (user, ctx) => {
            if ((await userCount()) === 0 || (await invited(user.email))) return;
            if (ssoDefault && !ctx?.path?.startsWith('/sign-up')) return;
            throw new APIError('FORBIDDEN', { message: 'This email has not been invited. Ask a StrataView admin to add you.' });
          },
          after: async (user) => {
            const email = user.email.toLowerCase();
            if ((await userCount()) === 1) await setMembership(db, email, '*', 'admin', 'first account');
            else if (ssoDefault && !(await invited(email))) await setMembership(db, email, '*', ssoDefault, 'sso default');
            members.clear();
          },
        },
      },
    },
    plugins: [
      jwt({ disableSettingJwtHeader: true }),
      mcp({
        loginPage: '/login',
        consentPage: '/consent',
        resource: mcpResource,
        scopes: SCOPES,
        accessTokenExpiresIn: 3600,
        // MCP clients register themselves before anyone signs in; the person still signs in and consents.
        allowDynamicClientRegistration: true,
        allowUnauthenticatedClientRegistration: true,
        clientRegistrationDefaultScopes: SCOPES,
        clientRegistrationAllowedScopes: SCOPES,
        // Claude Code, Cursor and others register a loopback callback without saying they are native apps.
        clientRegistrationDefaultApplicationType: 'infer',
      } as any),
      cimd({ fetchClientMetadataResource, metadataProfile: 'mcp-2026-07-28' } as any),
      apiKey({
        defaultPrefix: 'sv_',
        enableMetadata: true,
        keyExpiration: { defaultExpiresIn: 90 * DAY, maxExpiresIn: 366 },
        rateLimit: { enabled: false },
      } as any),
      ...(sso ? [genericOAuth({ config: [sso.config] })] : []),
    ],
  });

  // Create or update Better Auth's tables.
  const { runMigrations } = await getMigrations(auth.options);
  await runMigrations();

  // ---------- memberships (cached briefly; every change clears the cache) ----------
  const members = new Map<string, { at: number; rows: { org_id: string; role: Role }[] }>();
  const rolesOf = async (email: string) => {
    const k = email.toLowerCase();
    const hit = members.get(k);
    if (hit && Date.now() - hit.at < 10_000) return hit.rows;
    const rows = await db.query<{ org_id: string; role: Role }>(`SELECT org_id, role FROM memberships WHERE email=$1`, [k]);
    members.set(k, { at: Date.now(), rows });
    return rows;
  };
  /** The role this principal has in an org, after any token limits. */
  const roleIn = async (p: Principal, org: string): Promise<Role | null> => {
    if (p.via === 'open') return 'admin';
    if (p.org && p.org !== org) return null;
    let best: Role | null = null;
    for (const m of await rolesOf(p.email)) if ((m.org_id === org || m.org_id === '*') && rank(m.role) > rank(best)) best = m.role;
    return lower(best, p.cap);
  };
  const orgsOf = async (p: Principal): Promise<{ all: boolean; orgs: Map<string, Role> }> => {
    if (p.via === 'open') return { all: true, orgs: new Map() };
    const rows = await rolesOf(p.email);
    const all = rows.some((r) => r.org_id === '*') && !p.org;
    const orgs = new Map<string, Role>();
    for (const r of rows) {
      if (r.org_id === '*') continue;
      if (p.org && r.org_id !== p.org) continue;
      const role = lower(r.role, p.cap);
      if (role) orgs.set(r.org_id, role);
    }
    if (p.org) {
      const role = await roleIn(p, p.org);
      if (role) orgs.set(p.org, role);
    }
    return { all, orgs };
  };

  // ---------- resolving the caller ----------
  const OPEN: Principal = { userId: 'local', email: 'local', name: 'Local (auth off)', via: 'open' };
  const userById = async (id: string) => (await db.query<{ id: string; email: string; name: string }>(`SELECT id, email, name FROM "user" WHERE id=$1`, [id]))[0];
  const bearer = (req: FastifyRequest) => {
    const h = req.headers.authorization;
    return h?.startsWith('Bearer ') ? h.slice(7).trim() : null;
  };
  const fromToken = async (key: string): Promise<Principal | null> => {
    const r: any = await auth.api.verifyApiKey({ body: { key } });
    if (!r?.valid || !r.key) return null;
    const u = await userById(r.key.referenceId ?? r.key.userId);
    if (!u) return null;
    const meta = typeof r.key.metadata === 'string' ? JSON.parse(r.key.metadata) : r.key.metadata ?? {};
    return { userId: u.id, email: u.email, name: u.name, via: 'token', cap: isRole(meta.role) ? meta.role : undefined, org: meta.org || undefined };
  };
  /** Session cookie or personal access token. */
  const principal = async (req: FastifyRequest): Promise<Principal | null> => {
    if (off) return OPEN;
    const tok = bearer(req);
    if (tok) return tok.startsWith('sv_') ? fromToken(tok) : null;
    const s = await auth.api.getSession({ headers: fromNodeHeaders(req.headers) });
    return s ? { userId: s.user.id, email: s.user.email, name: s.user.name, via: 'session' } : null;
  };

  // MCP: an OAuth access token for <base>/mcp, or a personal access token. On failure, the RFC 9728 challenge.
  const claimsOf = new WeakMap<Request, any>();
  const verifyMcp = requireMcpAuth(auth as any, async (r, claims) => {
    claimsOf.set(r, claims);
    return new Response(null, { status: 204 });
  }, { resource: mcpResource });
  const mcpPrincipal = async (req: FastifyRequest): Promise<{ p: Principal } | { res: Response }> => {
    if (off) return { p: OPEN };
    const tok = bearer(req);
    if (tok?.startsWith('sv_')) {
      const p = await fromToken(tok);
      return p ? { p } : { res: new Response(JSON.stringify({ jsonrpc: '2.0', error: { code: -32001, message: 'Invalid or expired token' }, id: null }), { status: 401, headers: { 'content-type': 'application/json' } }) };
    }
    const probe = new Request(`${base}${req.url}`, { method: 'POST', headers: fromNodeHeaders(req.headers) });
    const res = await verifyMcp(probe);
    if (res.status !== 204) return { res };
    const c = claimsOf.get(probe);
    const u = c?.sub ? await userById(String(c.sub)) : null;
    if (!u) return { res: new Response(JSON.stringify({ jsonrpc: '2.0', error: { code: -32001, message: 'Unknown user' }, id: null }), { status: 401, headers: { 'content-type': 'application/json' } }) };
    const scopes = new Set(String(c.scope ?? '').split(' '));
    return { p: { userId: u.id, email: u.email, name: u.name, via: 'oauth', cap: scopes.has('strataview:read') && !scopes.has('strataview:write') ? 'viewer' : undefined } };
  };

  // ---------- routes: Better Auth's own, discovery documents, config ----------
  const toWeb = (req: FastifyRequest, body?: Buffer) =>
    new Request(new URL(req.url, base), {
      method: req.method,
      headers: fromNodeHeaders(req.headers),
      body: body && body.length && req.method !== "GET" && req.method !== "HEAD" ? new Uint8Array(body) : undefined,
    });
  const send = async (reply: FastifyReply, res: Response) => {
    reply.status(res.status);
    res.headers.forEach((v, k) => {
      if (k !== 'set-cookie' && k !== 'content-length') reply.header(k, v);
    });
    const cookies = res.headers.getSetCookie();
    if (cookies.length) reply.header('set-cookie', cookies);
    return reply.send(Buffer.from(await res.arrayBuffer()));
  };
  await app.register(async (f) => {
    // Better Auth parses bodies itself (JSON for sign-in, form-encoded for /oauth2/token), so hand it the raw bytes.
    f.removeAllContentTypeParsers();
    f.addContentTypeParser('*', { parseAs: 'buffer' }, (_req, body, done) => done(null, body));
    f.all('/api/auth/*', async (req, reply) => send(reply, await auth.handler(toWeb(req, req.body as Buffer))));
  });
  const asMeta = (getter: (a: any) => (r: Request) => Promise<Response>) => {
    const h = getter(auth);
    return async (req: FastifyRequest, reply: FastifyReply) => send(reply, await h(toWeb(req)));
  };
  for (const p of ['/.well-known/oauth-authorization-server', '/.well-known/oauth-authorization-server/api/auth']) app.get(p, asMeta(oauthProviderAuthServerMetadata as any));
  for (const p of ['/.well-known/openid-configuration', '/.well-known/openid-configuration/api/auth']) app.get(p, asMeta(oauthProviderOpenIdConfigMetadata as any));
  // RFC 9728: one protected resource, <base>/mcp, which covers every /mcp/<org>.
  const prm = async () => ({
    resource: mcpResource,
    authorization_servers: [`${base}/api/auth`],
    bearer_methods_supported: ['header'],
    scopes_supported: ['strataview:read', 'strataview:write'],
    resource_name: 'StrataView',
  });
  for (const p of ['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp', '/.well-known/oauth-protected-resource/mcp/:org']) app.get(p, prm);

  app.get('/api/auth-config', async () => ({
    off,
    local: localAccounts,
    sso: sso ? { name: sso.name } : null,
    setup: !off && (await userCount()) === 0,
    mcp: mcpResource,
  }));

  return { auth, off, base, principal, mcpPrincipal, roleIn, orgsOf, rank, clearMembers: () => members.clear() };
}

export type AuthKit = Awaited<ReturnType<typeof setupAuth>>;

export async function setMembership(db: Db, email: string, org: string, role: Role | null, by: string) {
  const e = email.trim().toLowerCase();
  if (!role) await db.query(`DELETE FROM memberships WHERE email=$1 AND org_id=$2`, [e, org]);
  else
    await db.query(
      `INSERT INTO memberships(email, org_id, role, added_by) VALUES ($1,$2,$3,$4)
       ON CONFLICT (email, org_id) DO UPDATE SET role=EXCLUDED.role, added_by=EXCLUDED.added_by`,
      [e, org, role, by],
    );
}
