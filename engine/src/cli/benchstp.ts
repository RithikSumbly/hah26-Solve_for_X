// Bench section: Summiting the Pyramid robustness levels of the bred rules and, for comparison, of
// the SigmaHQ rules that fire on the same attack files. Method and sources: src/stp.ts.
import type { Ruleset } from "../sigma/ruleset.ts";
import { parseSigma } from "../sigma/parse.ts";
import { type StpScore, STP_LEVEL_NAMES, type StpLevel, scoreStp } from "../stp.ts";
import type { ProcEvent } from "../types.ts";

export interface StpBenchRowInput {
  file: string;
  groups?: { group: number; verdict: string; ruleId: string | null; rule: string | null }[];
  rule: string | null;
  ruleId: string | null;
  verdict: string;
}

type Dist = Record<StpLevel, number>;
const emptyDist = (): Dist => ({ 1: 0, 2: 0, 3: 0, 4: 0, 5: 0 });

export interface StpBenchSection {
  method: string;
  bred: { rules: number; level: Dist; levelMaxIfAmbiguousResolvedUp: Dist; limiters: Record<string, number>; shadowOnly: { rules: number; level: Dist } };
  sigmahq: { rulesFiringOnTheseFiles: number; scored: number; level: Dist; levelMaxIfAmbiguousResolvedUp: Dist; limiters: Record<string, number> } | null;
  perRule: { file: string; group: number; ruleId: string; verdict: string; level: number; levelMax: number; limiter: string }[];
  note: string;
}

const dist = (xs: StpScore[], key: "level" | "levelMax") => xs.reduce((d, s) => ((d[s[key]] += 1), d), emptyDist());
function limiters(xs: StpScore[]): Record<string, number> {
  const o: Record<string, number> = {};
  for (const s of xs) o[s.limiter.field] = (o[s.limiter.field] ?? 0) + 1;
  return Object.fromEntries(Object.entries(o).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)));
}

export function stpBench(rows: StpBenchRowInput[], files: string[], attacks: Map<string, ProcEvent[]>, ruleset: Ruleset): StpBenchSection {
  const bred: { file: string; group: number; ruleId: string; verdict: string; score: StpScore }[] = [];
  for (const r of rows) {
    const gs = r.groups ?? [{ group: 0, verdict: r.verdict, ruleId: r.ruleId, rule: r.rule }];
    for (const g of gs) if (g.rule && g.ruleId) bred.push({ file: r.file, group: g.group, ruleId: g.ruleId, verdict: g.verdict, score: scoreStp(parseSigma(g.rule)) });
  }
  const scores = bred.map((b) => b.score);
  const shadow = bred.filter((b) => b.verdict === "shadow").map((b) => b.score);
  // SigmaHQ rules that fire on any event of any attack file in this run.
  const firing = new Set<string>();
  for (const f of files) for (const e of attacks.get(f) ?? []) for (const id of ruleset.matchAll(e)) firing.add(id);
  const sig: StpScore[] = [];
  for (const c of ruleset.rules) if (firing.has(c.id)) sig.push(scoreStp(c.rule));
  return {
    method: "stp-levels-v1 (src/stp.ts)",
    bred: { rules: bred.length, level: dist(scores, "level"), levelMaxIfAmbiguousResolvedUp: dist(scores, "levelMax"), limiters: limiters(scores), shadowOnly: { rules: shadow.length, level: dist(shadow, "level") } },
    sigmahq: firing.size > 0 ? { rulesFiringOnTheseFiles: firing.size, scored: sig.length, level: dist(sig, "level"), levelMaxIfAmbiguousResolvedUp: dist(sig, "levelMax"), limiters: limiters(sig) } : null,
    perRule: bred.map((b) => ({ file: b.file, group: b.group, ruleId: b.ruleId, verdict: b.verdict, level: b.score.level, levelMax: b.score.levelMax, limiter: `${b.score.limiter.item}` })),
    note: "STP level 1 is the easiest to evade, 5 the hardest. 'level' is the lower end of the interval STP's own pages allow (a field two pages disagree on, or that no page maps, is scored at its lowest); 'levelMaxIfAmbiguousResolvedUp' is the upper end. The event-source column is not scored: STP's pages disagree on Sysmon Event ID 1. Modifiers are not scored: STP gives no rule for match modes.",
  };
}

const fmt = (d: Dist) => ([1, 2, 3, 4, 5] as StpLevel[]).map((l) => `L${l} ${d[l]}`).join(", ");

export function stpMarkdown(s: StpBenchSection): string {
  const L: string[] = ["", "## Summiting the Pyramid robustness", ""];
  L.push("MITRE CTID Summiting the Pyramid level per rule (1 easiest to evade, 5 hardest), scored by STP's own method: ANDed observables take the lowest level, ORed the highest. Method, mapping table and sources in `engine/src/stp.ts`.", "");
  L.push("| Rules | Level (lower end) | Level (upper end, ambiguous resolved up) | Limiting field |", "|---|---|---|---|");
  L.push(`| Our bred rules (${s.bred.rules}) | ${fmt(s.bred.level)} | ${fmt(s.bred.levelMaxIfAmbiguousResolvedUp)} | ${Object.entries(s.bred.limiters).map(([k, v]) => `${k} ${v}`).join(", ")} |`);
  L.push(`| Of those, released to shadow (${s.bred.shadowOnly.rules}) | ${fmt(s.bred.shadowOnly.level)} | | |`);
  if (s.sigmahq) L.push(`| SigmaHQ rules that fire on these attack files (${s.sigmahq.scored}) | ${fmt(s.sigmahq.level)} | ${fmt(s.sigmahq.levelMaxIfAmbiguousResolvedUp)} | ${Object.entries(s.sigmahq.limiters).map(([k, v]) => `${k} ${v}`).join(", ")} |`);
  L.push("", s.note, "");
  L.push(`Level names: ${([1, 2, 3, 4, 5] as StpLevel[]).map((l) => `${l} ${STP_LEVEL_NAMES[l]}`).join("; ")}.`, "");
  return L.join("\n");
}
