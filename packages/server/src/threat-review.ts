/**
 * The architect's side of a threat model: decisions per threat, threats people or agents add, sign-off and what
 * changed since.
 *
 * A decision never replaces the computed status; both are shown. It is keyed by the stable threat id, so it survives
 * re-scans, and it asks for another look when the computed status changes or its due date passes.
 */
import type { Db } from './db.ts';
import type { Model } from './model.ts';
import { STRIDE, buildThreats, estateThreats, summarize, targetsOf, worstThreat, type Decision, type Stride, type Threat, type ThreatModel, type ThreatStatus } from './threats.ts';

export const DECISION_LABEL: Record<Decision['status'], string> = {
  Accepted: 'Risk accepted', Mitigated_Elsewhere: 'Mitigated elsewhere', Transferred: 'Risk transferred', Not_Applicable: 'Not applicable',
};
const SEVERITIES = ['Critical', 'High', 'Medium', 'Low'];

export interface CustomThreat {
  id: number;
  target_kind: string;
  target_key: string;
  stride: Stride;
  title: string;
  threat: string;
  mitigation: string;
  severity: any;
  citations: any[];
  source: 'human' | 'llm';
  confirmed: boolean;
  created_by: string;
}
interface Snap { id: string; title: string; where: string; status: ThreatStatus; severity: string | null; reason: string; decision: Decision['status'] | null; rationale: string | null }
export interface Snapshot { summary: ThreatModel['summary']; commits: Record<string, string>; threats: Snap[] }
export interface SignoffRow { id: number; reviewer: string; note: string | null; at: string; summary: ThreatModel['summary']; commits: Record<string, string> }
export interface Change { id: string; change: 'New' | 'Gone' | 'Status' | 'Decision'; title: string; where: string; detail: string }
export interface Diff { signoff: number; changes: Change[] }

const bad = (message: string, statusCode = 400) => Object.assign(new Error(message), { statusCode });
const iso = (d: any) => new Date(d).toISOString();
const str = (v: any, what: string, max: number, required = true): string | null => {
  const s = typeof v === 'string' ? v.trim() : '';
  if (!s) { if (required) throw bad(`${what} is required`); return null; }
  if (s.length > max) throw bad(`${what} is longer than ${max} characters`);
  return s;
};
const customId = (c: Pick<CustomThreat, 'id' | 'target_key'>) => `TM-C-${c.id}|${c.target_key}`;

/** Citations of an added threat name files of its service's scan folder; the model's own already say which folder that is. */
const inRepo = (m: Model | undefined, service: string | null | undefined, cs: any[]) => {
  const d = m?.services.get(service ?? '')?.data;
  return d?.path_prefix ? cs.map((c) => (!c.repo || c.repo === d.repo ? { ...c, path_prefix: d.path_prefix } : c)) : cs;
};

/** A copy of the computed model with added threats and decisions laid over it. The computed one is shared, so it is never changed. */
export function overlay(t: ThreatModel, decisions: Map<string, Omit<Decision, 'revisit'>>, custom: CustomThreat[], today = new Date().toISOString().slice(0, 10), m?: Model): ThreatModel {
  const targets = targetsOf(t);
  const threats: Threat[] = [...t.threats];
  const gaps = [...t.gaps];
  for (const c of custom) {
    const at = targets.get(`${c.target_kind}|${c.target_key}`);
    if (!at) {
      if (t.scope === 'estate') gaps.push(`The added threat "${c.title}" (TM-C-${c.id}) is about ${c.target_key}, which is no longer in the model`);
      continue;
    }
    threats.push({
      id: customId(c), template: `TM-C-${c.id}`, stride: c.stride, title: c.title, threat: c.threat, mitigation: c.mitigation, cwe: [], capec: null,
      status: 'open', reason: c.threat, needs: null, severity: c.severity, element: at.element, target: { kind: c.target_kind as Threat['target']['kind'], key: c.target_key, label: at.label },
      citations: inRepo(m, at.service, c.citations), service: at.service, at: at.at, source: c.source, confirmed: c.confirmed, findings: [], decision: null,
    });
  }
  const out = threats.map((x) => {
    const d = decisions.get(x.id);
    if (!d) return x;
    const revisit = d.status_then !== x.status ? `was ${d.status_then} when decided, now ${x.status}` : d.due && d.due < today ? `due date ${d.due} has passed` : null;
    return { ...x, decision: { ...d, revisit } };
  }).sort(worstThreat);
  return { ...t, threats: out, gaps, summary: summarize(out) };
}

/**
 * The commit each involved service was read at: one per scan folder, since folders of one repo are scanned at different
 * commits. Keyed "repo", or "repo (folder)" for a scan of a folder in it.
 */
function commitsOf(m: Model, services: Iterable<string>): Record<string, string> {
  const out = new Map<string, string>();
  for (const s of services) {
    const d = m.services.get(s)?.data;
    if (!d?.repo) continue;
    const scan = m.scans.find((x) => x.repo === d.repo && (x.path_prefix ?? null) === (d.path_prefix ?? null));
    // With other folders scanned, the repo's own commit is that of whichever came last: no answer for this one.
    const c = scan?.commit_sha ?? (m.scans.some((x) => x.repo === d.repo) ? null : m.repos.get(d.repo)?.last_commit);
    if (c) out.set(d.path_prefix ? `${d.repo} (${d.path_prefix})` : d.repo, c);
  }
  return Object.fromEntries([...out].sort(([a], [b]) => a.localeCompare(b)));
}
const snapshotOf = (m: Model, t: ThreatModel): Snapshot => {
  return {
    summary: t.summary,
    commits: commitsOf(m, t.elements.filter((e) => e.in_scope).flatMap((e) => [e.key ?? '', ...(e.members ?? [])])),
    threats: t.threats.filter((x) => x.confirmed).map((x) => ({ id: x.id, title: x.title, where: x.target.label, status: x.status, severity: x.severity, reason: x.reason, decision: x.decision?.status ?? null, rationale: x.decision?.rationale ?? null })),
  };
};

/** What changed between a signed-off snapshot and the model now, worst news first. */
export function diffSince(id: number, then: Snapshot, t: ThreatModel): Diff {
  const old = new Map(then.threats.map((x) => [x.id, x]));
  const changes: Change[] = [];
  const say = (d: Decision['status'] | null, why: string | null) => (d ? `${DECISION_LABEL[d]} (${why})` : 'no decision');
  for (const x of t.threats) {
    if (!x.confirmed) continue;
    const o = old.get(x.id);
    old.delete(x.id);
    const at = { id: x.id, title: x.title, where: x.target.label };
    if (!o) { changes.push({ ...at, change: 'New', detail: `${x.status}: ${x.reason}` }); continue; }
    if (o.status !== x.status) changes.push({ ...at, change: 'Status', detail: `${o.status} → ${x.status}: ${x.reason}` });
    if (o.decision !== (x.decision?.status ?? null) || o.rationale !== (x.decision?.rationale ?? null)) changes.push({ ...at, change: 'Decision', detail: `${say(o.decision, o.rationale)} → ${say(x.decision?.status ?? null, x.decision?.rationale ?? null)}` });
  }
  for (const o of old.values()) changes.push({ id: o.id, title: o.title, where: o.where, change: 'Gone', detail: `was ${o.status}: ${o.reason}` });
  return { signoff: id, changes };
}

export class ThreatReview {
  constructor(private db: Db) {}

  private async decisions(org: string) {
    const rows = await this.db.query<any>(`SELECT * FROM threat_decisions WHERE org_id=$1`, [org]);
    return new Map<string, Omit<Decision, 'revisit'>>(rows.map((r) => [r.threat_id, { status: r.status, rationale: r.rationale, owner: r.owner, due: r.due, by: r.decided_by, at: iso(r.decided_at), status_then: r.status_then }]));
  }
  private custom(org: string) {
    return this.db.query<CustomThreat>(`SELECT * FROM custom_threats WHERE org_id=$1 ORDER BY id`, [org]);
  }

  /** The model of a scope with decisions and added threats; null when the scope's key does not exist. */
  async get(m: Model, scope: string, key: string): Promise<ThreatModel | null> {
    const t = buildThreats(m, scope, key);
    if (!t) return null;
    const [d, c] = await Promise.all([this.decisions(m.org), this.custom(m.org)]);
    return overlay(t, d, c, undefined, m);
  }

  async decide(m: Model, by: string, b: any) {
    const status = b?.status as Decision['status'];
    if (!Object.hasOwn(DECISION_LABEL, status ?? '')) throw bad(`status must be one of ${Object.keys(DECISION_LABEL).join(', ')}`);
    const rationale = str(b.rationale, 'A rationale', 2000);
    const owner = str(b.owner, 'The owner', 200, false);
    const due = str(b.due, 'The due date', 10, false);
    if (due && (!/^\d{4}-\d\d-\d\d$/.test(due) || Number.isNaN(Date.parse(due)) || new Date(due).toISOString().slice(0, 10) !== due)) throw bad('The due date must be a real date written YYYY-MM-DD');
    const t = (await this.get(m, 'estate', ''))!.threats.find((x) => x.id === b.threat_id);
    if (!t) throw bad(`no threat ${b.threat_id}`, 404);
    if (!t.confirmed) throw bad('An agent suggested this threat; confirm it first', 409);
    if (t.status === 'mitigated') throw bad('This threat is already mitigated in the code', 409);
    await this.db.query(
      `INSERT INTO threat_decisions(org_id, threat_id, status, rationale, owner, due, status_then, decided_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
       ON CONFLICT (org_id, threat_id) DO UPDATE SET status=$3, rationale=$4, owner=$5, due=$6, status_then=$7, decided_by=$8, decided_at=now()`,
      [m.org, t.id, status, rationale, owner, due, t.status, by],
    );
  }
  async undecide(org: string, threatId: string) {
    await this.db.query(`DELETE FROM threat_decisions WHERE org_id=$1 AND threat_id=$2`, [org, threatId]);
  }

  /** Adds a threat. From an agent it needs a code location and stays out of every count until a person confirms it. */
  async add(m: Model, by: string, source: 'human' | 'llm', b: any): Promise<string> {
    const at = targetsOf(estateThreats(m)).get(`${b?.target_kind}|${b?.target_key}`);
    if (!at) throw bad(`nothing in the model matches target_kind "${b?.target_kind}" and target_key "${b?.target_key}"`);
    if (!STRIDE.includes(b.stride)) throw bad(`stride must be one of ${STRIDE.join(', ')}`);
    if (!SEVERITIES.includes(b.severity)) throw bad(`severity must be one of ${SEVERITIES.join(', ')}`);
    const title = str(b.title, 'A title', 200), threat = str(b.threat, 'What can happen', 2000), mitigation = str(b.mitigation, 'The control', 2000);
    if (b.citations != null && !Array.isArray(b.citations)) throw bad('citations must be a list');
    const citations = (b.citations ?? []).slice(0, 5).map((c: any) => {
      if (typeof c?.file_path !== 'string' || !Number.isInteger(c.line_start) || c.line_start < 1) throw bad('each citation needs file_path and line_start');
      const text = (v: any, n: number) => (typeof v === 'string' ? v.slice(0, n) : null);
      return { repo: text(c.repo, 300) ?? m.services.get(at.service)?.data.repo ?? null, commit_sha: text(c.commit_sha, 64), file_path: c.file_path.slice(0, 500), line_start: c.line_start, line_end: Number.isInteger(c.line_end) ? c.line_end : c.line_start, snippet: text(c.snippet, 400) };
    });
    if (source === 'llm' && !citations.length) throw bad('an agent must cite the code that shows the threat');
    const twin = (await this.custom(m.org)).find((c) => c.target_key === b.target_key && c.title.toLowerCase() === title!.toLowerCase());
    if (twin) throw bad(`already added as TM-C-${twin.id}`, 409);
    const r = await this.db.query<{ id: number }>(
      `INSERT INTO custom_threats(org_id, target_kind, target_key, stride, title, threat, mitigation, severity, citations, source, confirmed, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id`,
      [m.org, b.target_kind, b.target_key, b.stride, title, threat, mitigation, b.severity, JSON.stringify(citations), source, source === 'human', by],
    );
    return customId({ id: r[0].id, target_key: b.target_key });
  }
  async confirm(org: string, id: number) {
    const r = await this.db.query(`UPDATE custom_threats SET confirmed=TRUE WHERE org_id=$1 AND id=$2 RETURNING id`, [org, id]);
    if (!r.length) throw bad(`no added threat ${id}`, 404);
  }
  async remove(org: string, id: number) {
    const r = await this.db.query<{ target_key: string }>(`DELETE FROM custom_threats WHERE org_id=$1 AND id=$2 RETURNING target_key`, [org, id]);
    if (!r.length) throw bad(`no added threat ${id}`, 404);
    await this.undecide(org, customId({ id, target_key: r[0].target_key }));
  }

  async signOff(m: Model, reviewer: string, scope: string, key: string, note: unknown): Promise<number> {
    const t = await this.get(m, scope, key);
    if (!t) throw bad(`no ${scope} ${key}`, 404);
    const r = await this.db.query<{ id: number }>(`INSERT INTO threat_signoffs(org_id, scope, key, reviewer, note, snapshot) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
      [m.org, scope, key, reviewer, str(note, 'The note', 2000, false), JSON.stringify(snapshotOf(m, t))]);
    return r[0].id;
  }
  /** Every sign-off of a scope, newest first, and the changes since one of them (the newest unless `since` names another). */
  async history(org: string, t: ThreatModel, since?: number): Promise<{ signoffs: SignoffRow[]; diff: Diff | null }> {
    const rows = await this.db.query<any>(`SELECT id, reviewer, note, created_at, snapshot->'summary' AS summary, snapshot->'commits' AS commits FROM threat_signoffs WHERE org_id=$1 AND scope=$2 AND key=$3 ORDER BY id DESC`, [org, t.scope, t.key]);
    const signoffs = rows.map((r) => ({ id: r.id, reviewer: r.reviewer, note: r.note, at: iso(r.created_at), summary: r.summary, commits: r.commits }));
    const pick = since ? signoffs.find((s) => s.id === since) : signoffs[0];
    if (since && !pick) throw bad(`no sign-off ${since} for this model`, 404);
    if (!pick) return { signoffs, diff: null };
    const [{ snapshot }] = await this.db.query<{ snapshot: Snapshot }>(`SELECT snapshot FROM threat_signoffs WHERE org_id=$1 AND id=$2`, [org, pick.id]);
    return { signoffs, diff: diffSince(pick.id, snapshot, t) };
  }
}
