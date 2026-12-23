/** The threat model as Markdown, with a Mermaid data-flow diagram, decisions and the last sign-off. */
import { CATALOGUE, STRIDE, type DfdElement, type Stride, type Threat, type ThreatModel, type ThreatStatus } from './threats.ts';
import { DECISION_LABEL, type Diff, type SignoffRow } from './threat-review.ts';

/** Names come from scanned code: neutralise anything Mermaid, HTML or a Markdown table would act on. */
const mm = (s: string) => s.replace(/[#"<>&`\\|]/g, (c) => `#${c.charCodeAt(0)};`).replace(/\s+/g, ' ');
const cell = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(/\s+/g, ' ');

export function dfdMermaid(t: ThreatModel): string {
  const id = new Map(t.elements.map((e, i) => [e.id, `n${i}`]));
  const node = (e: DfdElement) => {
    const n = mm(e.name) + (e.note ? `<br/>(${mm(e.note)})` : e.type === 'process' && e.in_scope && t.scope === 'flow' && e.entry_points.length ? `<br/>${e.entry_points.slice(0, 3).map((k) => mm(k.split('|').slice(1).join(' '))).join('<br/>')}${e.entry_points.length > 3 ? `<br/>+${e.entry_points.length - 3} more` : ''}` : '');
    const x = id.get(e.id);
    return `${e.type === 'process' ? `${x}(["${n}"])` : e.type === 'datastore' ? `${x}[("${n}")]` : `${x}["${n}"]`}${e.in_scope ? '' : ':::context'}`;
  };
  const lines = ['flowchart LR'];
  t.boundaries.forEach((b, i) => lines.push(`  subgraph b${i}["${mm(b.label)}"]`, ...t.elements.filter((e) => e.boundary === b.id).map((e) => `    ${node(e)}`), '  end'));
  const known = new Set(t.boundaries.map((b) => b.id));
  for (const e of t.elements) if (!e.boundary || !known.has(e.boundary)) lines.push(`  ${node(e)}`);
  const plain: number[] = [];
  t.flows.forEach((f, i) => {
    if (f.tls === false) plain.push(i);
    const label = [f.label, f.data.join('/'), f.tls === true ? 'TLS' : f.tls === false ? 'no TLS' : ''].filter(Boolean).join(' · ');
    lines.push(`  ${id.get(f.from)} -->${label ? `|"${mm(label)}"|` : ''} ${id.get(f.to)}`);
  });
  lines.push('  classDef context stroke-dasharray:4 3,opacity:0.75');
  t.boundaries.forEach((_b, i) => lines.push(`  style b${i} fill:none,stroke:#d97706,stroke-dasharray:6 4`));
  if (plain.length) lines.push(`  linkStyle ${plain.join(',')} stroke:#dc2626`);
  return lines.join('\n');
}

const HEAD: Record<ThreatStatus, string> = { open: 'Open', unknown: 'Unknown', mitigated: 'Mitigated' };
const TRIAGE: Record<string, string> = { Accepted_Risk: 'risk accepted', False_Positive: 'marked false positive', Fixed: 'marked fixed' };

/** A decision in one line, for a table cell. */
const decided = (x: Threat) => !x.decision ? '—' : cell([
  `${DECISION_LABEL[x.decision.status]}: ${x.decision.rationale}`, x.decision.owner && `owner ${x.decision.owner}`, x.decision.due && `due ${x.decision.due}`,
  `${x.decision.by}, ${x.decision.at.slice(0, 10)}`, x.decision.revisit && `needs another look: ${x.decision.revisit}`,
].filter(Boolean).join('; '));

export function threatReport(t: ThreatModel, review: { signoff?: SignoffRow | null; diff?: Diff | null } = {}): string {
  const cite = (c: any) => `\`${[c.path_prefix, c.file_path].filter(Boolean).join('/').replace(/[`|\r\n]/g, '')}:${c.line_start}\``;
  const section = (s: ThreatStatus, intro: string) => {
    const mine = t.threats.filter((x) => x.status === s && x.confirmed);
    if (!mine.length) return [];
    const groups = new Map<string, Threat[]>();
    for (const x of mine) { const k = x.source === 'catalogue' ? x.template : x.id; groups.set(k, [...(groups.get(k) ?? []), x]); }
    return [
      `## ${HEAD[s]} (${mine.length})`, '', intro, '',
      ...[...groups.values()].flatMap((xs) => [
        `### ${xs[0].template} ${cell(xs[0].title)}${xs[0].source === 'catalogue' ? ` (${xs.length})` : ''}`, '',
        `${xs[0].stride} · ${xs[0].source === 'catalogue' ? [...xs[0].cwe, xs[0].capec].filter(Boolean).join(', ') : 'added by a person or an agent'}. ${cell(xs[0].threat)}${s === 'mitigated' ? '' : ` **Control:** ${cell(xs[0].mitigation)}`}`, '',
        s === 'open' ? '| Where | Severity | Why | Finding | Decision | Evidence |' : s === 'unknown' ? '| Where | Why | What would settle it | Decision |' : '| Where | Why | Evidence |',
        s === 'open' ? '|---|---|---|---|---|---|' : s === 'unknown' ? '|---|---|---|---|' : '|---|---|---|',
        ...xs.map((x) => {
          const ev = x.citations.map(cite).join(', ') || 'none recorded';
          const fs = x.findings.map((f) => `${f.ref || f.rule}${TRIAGE[f.status] ? ` (${TRIAGE[f.status]})` : ''}`).join(', ') || '—';
          const where = cell(x.target.label);
          return s === 'open' ? `| ${where} | ${x.severity} | ${cell(x.reason)} | ${fs} | ${decided(x)} | ${ev} |` : s === 'unknown' ? `| ${where} | ${cell(x.reason)} | ${cell(x.needs ?? '—')} | ${decided(x)} |` : `| ${where} | ${cell(x.reason)} | ${ev} |`;
        }), '',
      ]),
    ];
  };
  const by = (st: Stride, s: ThreatStatus) => t.threats.filter((x) => x.confirmed && x.stride === st && x.status === s).length;
  const waiting = t.threats.filter((x) => !x.confirmed);
  return [
    `# Threat model: ${cell(t.title)}`, '',
    `Generated by StrataView from the scanned code on ${t.generated_at.slice(0, 10)}. A draft for an architect to review: it covers the ${CATALOGUE.length} threats in the catalogue, not business logic.`, '',
    '| STRIDE | Open | Unknown | Mitigated |', '|---|---|---|---|',
    ...STRIDE.map((s) => `| ${s} | ${by(s, 'open')} | ${by(s, 'unknown')} | ${by(s, 'mitigated')} |`),
    `| **Total** | **${t.summary.open}** | **${t.summary.unknown}** | **${t.summary.mitigated}** |`, '',
    `${t.summary.needs_decision} open or unknown threats need a decision; ${t.summary.decided} have one.${waiting.length ? ` ${waiting.length} added by an agent wait for a person to confirm and are not counted.` : ''}`, '',
    '## Sign-off', '', ...signoff(review), '',
    '## Data-flow diagram', '',
    'Orange dashed boxes are trust boundaries. Dashed elements are neighbours, shown for context and not assessed. Red arrows are not encrypted.', '',
    '```mermaid', dfdMermaid(t), '```', '',
    ...(waiting.length ? ['## Suggested by an agent, not confirmed', '', '| Where | Threat | Control |', '|---|---|---|', ...waiting.map((x) => `| ${cell(x.target.label)} | ${cell(`${x.title}: ${x.threat}`)} | ${cell(x.mitigation)} |`), ''] : []),
    ...(t.gaps.length ? ['## Not covered', '', ...t.gaps.map((g) => `- ${cell(g)}`), ''] : []),
    ...section('open', 'The model shows that the control is missing.'),
    ...section('unknown', 'The model cannot tell. A person or a coding agent can fill in the missing fact.'),
    ...section('mitigated', 'The control is in place, with the code that shows it.'),
  ].join('\n');
}

function signoff({ signoff: s, diff: d }: { signoff?: SignoffRow | null; diff?: Diff | null }): string[] {
  if (!s) return ['Not signed off.'];
  const out = [`Signed off by ${cell(s.reviewer)} on ${s.at.slice(0, 10)}${s.note ? `: ${cell(s.note)}` : ''}.`, ''];
  if (!d || !d.changes.length) return [...out, 'Nothing has changed since.'];
  return [...out, `Changes since: ${d.changes.length}.`, '', '| Change | Threat | Where | Detail |', '|---|---|---|---|', ...d.changes.map((c) => `| ${c.change} | ${cell(c.title)} | ${cell(c.where)} | ${cell(c.detail)} |`)];
}
