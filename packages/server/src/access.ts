/**
 * Who may call what: the guard on /api/v1, plus the members (admin) and personal-token (self) routes.
 * Reads need viewer in the org; writes need editor; managing members needs admin.
 */
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { isRole, setMembership, type AuthKit, type Principal, type Role } from './auth.ts';
import type { Db } from './db.ts';

declare module 'fastify' {
  interface FastifyRequest {
    principal?: Principal;
  }
}

const DAY = 86400;
const ORG_PATH = /^\/api\/v1\/orgs\/([^/?]+)(\/|\?|$)/;
const cleanOrg = (s: string) => s.trim().toLowerCase().replace(/[^a-z0-9._-]+/g, '-');

export function registerAccess(app: FastifyInstance, db: Db, kit: AuthKit) {
  const { roleIn, rank } = kit;

  app.addHook('onRequest', async (req, reply) => {
    if (!req.url.startsWith('/api/v1/')) return;
    const p = await kit.principal(req);
    if (!p) return reply.code(401).send({ error: 'Sign in, or send a personal access token as "Authorization: Bearer sv_…"' });
    req.principal = p;
    const m = ORG_PATH.exec(req.url);
    if (!m) return;
    const org = decodeURIComponent(m[1]);
    const need: Role = req.method === 'GET' || req.method === 'HEAD' ? 'viewer' : 'editor';
    const role = await roleIn(p, org);
    if (rank(role) < rank(need)) return reply.code(403).send({ error: role ? `This needs the ${need} role in "${org}"; you are ${role}.` : `You have no access to "${org}".` });
  });

  const me = (req: FastifyRequest) => req.principal!;

  // ---------- who am I ----------
  app.get('/api/v1/me', async (req) => {
    const p = me(req);
    const { all, orgs } = await kit.orgsOf(p);
    return {
      id: p.userId, email: p.email, name: p.name, via: p.via, off: kit.off,
      all_orgs: all ? await roleIn(p, '*') : null,
      orgs: Object.fromEntries(orgs),
      token_limits: p.via === 'token' ? { org: p.org ?? null, role: p.cap ?? null } : null,
    };
  });

  // ---------- members ----------
  /** Orgs this person may manage members of; '*' means all. */
  const adminScope = async (p: Principal) => {
    if ((await roleIn(p, '*')) === 'admin') return '*';
    const { orgs } = await kit.orgsOf(p);
    return [...orgs].filter(([, r]) => r === 'admin').map(([o]) => o);
  };
  app.get('/api/v1/members', async (req, reply) => {
    const scope = await adminScope(me(req));
    if (scope !== '*' && !scope.length) return reply.code(403).send({ error: 'Only admins can see members.' });
    const rows = await db.query(
      `SELECT m.email, m.org_id AS org, m.role, m.added_by, m.created_at, u.name, u.id AS user_id,
              (SELECT max(s."updatedAt") FROM session s WHERE s."userId" = u.id) AS last_seen
         FROM memberships m LEFT JOIN "user" u ON lower(u.email) = m.email
        ORDER BY m.email, m.org_id`,
    );
    return {
      manage: scope,
      members: scope === '*' ? rows : rows.filter((r: any) => scope.includes(r.org)),
    };
  });
  app.put<{ Body: { email?: string; org?: string; role?: string | null } }>('/api/v1/members', async (req, reply) => {
    const p = me(req);
    const email = String(req.body?.email ?? '').trim().toLowerCase();
    const org = req.body?.org === '*' ? '*' : cleanOrg(String(req.body?.org ?? ''));
    const role = req.body?.role ?? null;
    if (!/^[^@\s]+@[^@\s]+$/.test(email) || !org) return reply.code(400).send({ error: 'email and org are required' });
    if (role !== null && !isRole(role)) return reply.code(400).send({ error: 'role must be admin, editor, viewer, or null to remove' });
    if ((await roleIn(p, org)) !== 'admin') return reply.code(403).send({ error: org === '*' ? 'Only an admin of all orgs can grant access to all orgs.' : `You are not an admin of "${org}".` });
    // Never lock everyone out: keep at least one admin of all orgs.
    if (org === '*' && role !== 'admin') {
      const admins = await db.query(`SELECT email FROM memberships WHERE org_id='*' AND role='admin'`);
      if (admins.length === 1 && admins[0].email === email) return reply.code(409).send({ error: 'This is the last admin of all orgs. Make someone else admin first.' });
    }
    await setMembership(db, email, org, role as Role | null, p.email);
    kit.clearMembers();
    return { ok: true };
  });

  // ---------- personal access tokens ----------
  app.get('/api/v1/me/tokens', async (req) => {
    const rows = await db.query(
      `SELECT id, name, start, "expiresAt" AS expires_at, "createdAt" AS created_at, "lastRequest" AS last_used, metadata
         FROM apikey WHERE "referenceId" = $1 ORDER BY "createdAt" DESC`,
      [me(req).userId],
    );
    return rows.map((r: any) => {
      const meta = typeof r.metadata === 'string' ? JSON.parse(r.metadata || '{}') : r.metadata ?? {};
      return { id: r.id, name: r.name, start: r.start, expires_at: r.expires_at, created_at: r.created_at, last_used: r.last_used, org: meta.org ?? null, role: meta.role ?? null };
    });
  });
  app.post<{ Body: { name?: string; days?: number; org?: string | null; role?: string | null } }>('/api/v1/me/tokens', async (req, reply) => {
    const p = me(req);
    if (p.via !== 'session') return reply.code(403).send({ error: 'Create tokens from the web app while signed in; a token cannot create tokens.' });
    const name = String(req.body?.name ?? '').trim().slice(0, 80);
    const days = Math.round(Number(req.body?.days ?? 90));
    const org = req.body?.org ? cleanOrg(String(req.body.org)) : null;
    const role = req.body?.role ?? null;
    if (!name) return reply.code(400).send({ error: 'Give the token a name, e.g. "claude-code laptop"' });
    if (!(days >= 1 && days <= 366)) return reply.code(400).send({ error: 'days must be 1-366' });
    if (role !== null && !isRole(role)) return reply.code(400).send({ error: 'role must be admin, editor, viewer or empty' });
    if (org && !(await roleIn(p, org))) return reply.code(403).send({ error: `You have no access to "${org}".` });
    const r: any = await kit.auth.api.createApiKey({ body: { name, expiresIn: days * DAY, userId: p.userId, metadata: { org, role } } as any });
    return { id: r.id, name: r.name, key: r.key, expires_at: r.expiresAt, org, role };
  });
  app.delete<{ Params: { id: string } }>('/api/v1/me/tokens/:id', async (req) => {
    await db.query(`DELETE FROM apikey WHERE id=$1 AND "referenceId"=$2`, [req.params.id, me(req).userId]);
    return { ok: true };
  });

  // ---------- MCP apps signed in through OAuth ----------
  app.get('/api/v1/me/apps', async (req) => {
    const rows = await db.query(
      `SELECT c."clientId" AS client_id, coalesce(cl.name, c."clientId") AS name, c.scopes, c."createdAt" AS since,
              (SELECT max(t."createdAt") FROM "oauthRefreshToken" t WHERE t."clientId" = c."clientId" AND t."userId" = c."userId") AS last_token
         FROM "oauthConsent" c LEFT JOIN "oauthClient" cl ON cl."clientId" = c."clientId"
        WHERE c."userId" = $1 ORDER BY c."createdAt" DESC`,
      [me(req).userId],
    );
    return rows;
  });
  app.delete<{ Params: { client: string } }>('/api/v1/me/apps/:client', async (req) => {
    const u = me(req).userId;
    const c = req.params.client;
    for (const t of ['oauthRefreshToken', 'oauthAccessToken', 'oauthConsent']) await db.query(`DELETE FROM "${t}" WHERE "clientId"=$1 AND "userId"=$2`, [c, u]);
    return { ok: true };
  });
}
