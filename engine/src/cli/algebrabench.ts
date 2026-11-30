// The algebra section of the bench: every rule the engine bred (bench rows, every antigen group),
// the dose-learned antibodies and the immune-memory antibodies, each related to all of SigmaHQ.
// Subsumption verdicts are also checked against every corpus event: an event that fires the
// subsumed rule and not the subsuming one would contradict the algebra, and none may exist.
import { parseSigma } from "../sigma/parse.ts";
import { EventView } from "../sigma/view.ts";
import type { ProcEvent } from "../types.ts";
import { algebraFaults, prepareRule, relateToRuleset, type PreparedRule, type RulesetReport } from "../algebra/relate.ts";
import { trimAlgebraCaches } from "../algebra/solve.ts";
import { reportJson, showWitness, type ReportJson } from "../algebra/report.ts";

export interface BenchCandidate {
  /** Where the rule comes from: bred (a bench response, any group), variant (a fresh variant run as its own incident), dose (learned from one dose), dose-v1 (the antibody before that dose), memory (immune memory over exposures), intel (bred from a threat advisory, engine/out/intel), shipped (engine/out/rules). */
  provenance: "bred" | "variant" | "dose" | "dose-v1" | "memory" | "intel" | "shipped";
  source: string;
  benchVerdict: string | null;
  yaml: string;
  seeds: readonly ProcEvent[];
}

interface BenchRowLike {
  file: string;
  verdict: string;
  rule: string | null;
  groups?: { group: number; verdict: string; rule: string | null }[];
  variant?: { rule: string | null; verdict: string; family: string };
}

interface BenchJsonLike {
  summary: {
    reviewAttacks?: { v1?: { yaml?: string | null; verdict?: string } | null; dose?: { yaml?: string | null; verdict?: string | null; outcome?: string } | null } | null;
    exposureCurves?: { technique: string; steps: { exposure: number; file: string; yaml?: string | null; run?: { verdict?: string } }[] }[];
  };
  rows: BenchRowLike[];
}

/** Every distinct rule of a bench run (by id and text), with where it came from and the incident's events as seeds. */
export function benchCandidates(bench: BenchJsonLike, attacks: ReadonlyMap<string, readonly ProcEvent[]>, shipped: readonly { path: string; text: string }[] = []): BenchCandidate[] {
  const out: BenchCandidate[] = [];
  const seen = new Set<string>();
  const add = (c: BenchCandidate) => {
    const key = c.yaml.trim();
    if (seen.has(key)) return;
    seen.add(key);
    out.push(c);
  };
  for (const r of bench.rows) {
    const seeds = attacks.get(r.file) ?? [];
    const groups = r.groups && r.groups.length > 0 ? r.groups : r.rule ? [{ group: 0, verdict: r.verdict, rule: r.rule }] : [];
    for (const g of groups) if (g.rule) add({ provenance: "bred", source: `${r.file} group ${g.group}`, benchVerdict: g.verdict, yaml: g.rule, seeds });
    if (r.variant?.rule) add({ provenance: "variant", source: `${r.file} variant (${r.variant.family})`, benchVerdict: r.variant.verdict, yaml: r.variant.rule, seeds });
  }
  const ra = bench.summary.reviewAttacks;
  if (ra?.dose?.yaml) add({ provenance: "dose", source: "reviewAttacks.dose (learned from one dose)", benchVerdict: ra.dose.verdict ?? ra.dose.outcome ?? null, yaml: ra.dose.yaml, seeds: [] });
  if (ra?.v1?.yaml) add({ provenance: "dose-v1", source: "reviewAttacks.v1 (before the dose)", benchVerdict: ra.v1.verdict ?? null, yaml: ra.v1.yaml, seeds: [] });
  for (const c of bench.summary.exposureCurves ?? []) {
    for (const s of c.steps) if (s.yaml) add({ provenance: "memory", source: `memory ${c.technique} after exposure ${s.exposure} (${s.file})`, benchVerdict: s.run?.verdict ?? null, yaml: s.yaml, seeds: attacks.get(s.file) ?? [] });
  }
  for (const f of shipped) add({ provenance: f.path.startsWith("intel/") ? "intel" : "shipped", source: `engine/out/${f.path}`, benchVerdict: null, yaml: f.text, seeds: [] });
  return out;
}

export interface AlgebraBenchRow {
  provenance: BenchCandidate["provenance"];
  source: string;
  benchVerdict: string | null;
  report: ReportJson;
  /** Corpus events checked against each subsumption verdict, and contradictions found (must be 0). */
  differential: { verdicts: number; eventsChecked: number; contradictions: number };
}

export interface AlgebraBenchSummary {
  candidates: number;
  byProvenance: Record<string, number>;
  sigmahqRules: number;
  sigmahqModelled: number;
  pairs: number;
  /** Candidates with at least one SigmaHQ rule that subsumes or equals them (duplicates). */
  duplicates: { candidate: string; title: string; source: string; benchVerdict: string | null; by: { id: string; title: string; relation: string }[] }[];
  /** Candidates that strictly generalise at least one SigmaHQ rule. */
  generalisations: { candidate: string; source: string; rules: { id: string; title: string }[] }[];
  coverage: { new: number; covered: number; empty: number; undecided: number };
  relationTotals: { subsumedBy: number; equivalent: number; subsumes: number; overlaps: number; disjoint: number; undecided: number };
  undecided: { candidate: string; rule: string; code: string; reason: string }[];
  narrowings: number;
  faults: number;
  differential: { verdicts: number; eventsChecked: number; contradictions: number };
  timing: { totalMs: number; prepareMs: number; perCandidateMs: { median: number; p95: number; max: number }; msPerPair: number };
  domain: string;
  note: string;
}

export interface AlgebraBench {
  summary: AlgebraBenchSummary;
  rows: AlgebraBenchRow[];
}

const pct = (xs: number[], p: number) => {
  if (xs.length === 0) return 0;
  const s = xs.slice().sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.floor(p * s.length))]!;
};

interface Slim {
  c: BenchCandidate;
  id: string;
  title: string;
  domain: string;
  compared: number;
  ms: number;
  inside: { id: string; title: string; relation: string }[];
  generalises: { id: string; title: string }[];
  counts: { subsumedBy: number; equivalent: number; subsumes: number; overlaps: number; disjoint: number; undecided: number };
  undecided: { rule: string; code: string; reason: string }[];
  coverage: "new" | "covered" | "empty" | "undecided";
  narrowings: number;
}

function slim(c: BenchCandidate, rep: RulesetReport): Slim {
  return {
    c,
    id: rep.candidate.id,
    title: rep.candidate.title,
    domain: rep.domain,
    compared: rep.compared,
    ms: rep.ms,
    inside: [...rep.equivalent, ...rep.subsumedBy].map((v) => ({ id: v.b.id, title: v.b.title, relation: v.relation })),
    generalises: rep.subsumes.map((v) => ({ id: v.b.id, title: v.b.title })),
    counts: { subsumedBy: rep.subsumedBy.length, equivalent: rep.equivalent.length, subsumes: rep.subsumes.length, overlaps: rep.overlaps.length, disjoint: rep.disjoint.length, undecided: rep.undecided.length },
    undecided: rep.undecided.map((v) => {
      const q = [v.aCoversB, v.bCoversA, v.overlap].find((x) => x.result === "undecided") as { code: string; reason: string } | undefined;
      return { rule: v.b.id, code: q?.code ?? "?", reason: q?.reason ?? "" };
    }),
    coverage: rep.coverage?.status ?? "undecided",
    narrowings: rep.narrowings.length,
  };
}

/** Run the algebra over bench candidates against prepared SigmaHQ rules. corpus: every event used for the differential check. */
export function runAlgebraBench(cands: readonly BenchCandidate[], sigmahq: readonly PreparedRule[], corpus: readonly ProcEvent[], log: (m: string) => void = () => {}): AlgebraBench {
  const t0 = performance.now();
  const faults0 = algebraFaults().length;
  const views = corpus.map((e) => new EventView(e));
  const byId = new Map(sigmahq.map((s) => [s.id, s]));
  const rows: AlgebraBenchRow[] = [];
  const done: Slim[] = [];
  for (const c of cands) {
    let prep: PreparedRule;
    try {
      prep = prepareRule(parseSigma(c.yaml));
    } catch (e) {
      log(`algebra: ${c.source}: rule does not parse (${(e as Error).message}); skipped`);
      continue;
    }
    const rep = relateToRuleset(prep, sigmahq, { seeds: c.seeds });
    // Differential: every subsumption and disjointness verdict against every corpus event.
    let verdicts = 0;
    let checked = 0;
    let contradictions = 0;
    for (const v of [...rep.subsumedBy, ...rep.equivalent, ...rep.subsumes]) {
      const s = byId.get(v.b.id)!;
      verdicts++;
      for (const ev of views) {
        const fc = prep.compiled.testView(ev);
        const fs = s.compiled.testView(ev);
        checked++;
        // candidate inside the rule: fc implies fs; rule inside the candidate: fs implies fc.
        if ((v.relation !== "subsumes" && fc && !fs) || (v.relation !== "subsumed-by" && fs && !fc)) contradictions++;
      }
    }
    for (const d of rep.disjoint) {
      const s = byId.get(d.id)!;
      verdicts++;
      for (const ev of views) {
        checked++;
        if (prep.compiled.testView(ev) && s.compiled.testView(ev)) contradictions++;
      }
    }
    rows.push({ provenance: c.provenance, source: c.source, benchVerdict: c.benchVerdict, report: reportJson(rep, { maxOverlaps: 20 }), differential: { verdicts, eventsChecked: checked, contradictions } });
    done.push(slim(c, rep));
    log(`algebra: ${c.source}: inside ${rep.subsumedBy.length + rep.equivalent.length}, generalises ${rep.subsumes.length}, overlaps ${rep.overlaps.length}, disjoint ${rep.disjoint.length}, undecided ${rep.undecided.length}; coverage ${rep.coverage?.status ?? "-"}; ${Math.round(rep.ms)} ms`);
    // Bound memory over a long batch: memoised answers and oversized automata are dropped between rules.
    trimAlgebraCaches();
  }
  const totals = { subsumedBy: 0, equivalent: 0, subsumes: 0, overlaps: 0, disjoint: 0, undecided: 0 };
  for (const d of done) for (const k of Object.keys(totals) as (keyof typeof totals)[]) totals[k] += d.counts[k];
  const ms = done.map((d) => d.ms);
  const pairs = done.reduce((a, d) => a + d.compared, 0);
  const byProvenance: Record<string, number> = {};
  for (const d of done) byProvenance[d.c.provenance] = (byProvenance[d.c.provenance] ?? 0) + 1;
  const cov = { new: 0, covered: 0, empty: 0, undecided: 0 };
  for (const d of done) cov[d.coverage] += 1;
  const diff = rows.reduce((a, r) => ({ verdicts: a.verdicts + r.differential.verdicts, eventsChecked: a.eventsChecked + r.differential.eventsChecked, contradictions: a.contradictions + r.differential.contradictions }), { verdicts: 0, eventsChecked: 0, contradictions: 0 });
  const summary: AlgebraBenchSummary = {
    candidates: done.length,
    byProvenance,
    sigmahqRules: sigmahq.length,
    sigmahqModelled: sigmahq.filter((s) => !s.undecided).length,
    pairs,
    duplicates: done.filter((d) => d.inside.length > 0).map((d) => ({ candidate: d.id, title: d.title, source: d.c.source, benchVerdict: d.c.benchVerdict, by: d.inside })),
    generalisations: done.filter((d) => d.generalises.length > 0).map((d) => ({ candidate: d.id, source: d.c.source, rules: d.generalises })),
    coverage: cov,
    relationTotals: totals,
    undecided: done.flatMap((d) => d.undecided.map((u) => ({ candidate: d.id, ...u }))),
    narrowings: done.reduce((a, d) => a + d.narrowings, 0),
    faults: algebraFaults().length - faults0,
    differential: diff,
    timing: { totalMs: Math.round(performance.now() - t0), prepareMs: 0, perCandidateMs: { median: Math.round(pct(ms, 0.5)), p95: Math.round(pct(ms, 0.95)), max: Math.round(Math.max(0, ...ms)) }, msPerPair: pairs > 0 ? Math.round((ms.reduce((a, x) => a + x, 0) / pairs) * 1000) / 1000 : 0 },
    domain: done[0]?.domain ?? "",
    note: "Exact verdicts over the event domain (Sysmon EID 1 per CONTRACT section 3: Image, CommandLine and UtcTime present, any field outside the schema absent). Each non-subsumption and overlap carries a witness event that the engine's compiled rules were run on; faults counts witnesses the engine contradicted. Inside SigmaHQ (a duplicate) means a SigmaHQ rule matches every event the bred rule matches, so it should not ship. New coverage means an event exists that the bred rule fires and no SigmaHQ rule fires (engine-checked on all of them). Overlap is common between unrelated rules: any two rules whose conditions can hold at once overlap.",
  };
  return { summary, rows };
}

export function algebraMarkdown(a: AlgebraBench): string {
  const s = a.summary;
  const L: string[] = [];
  L.push("", "## Rule algebra: bred rules against SigmaHQ, decided", "");
  L.push(`Each rule below was related to all ${s.sigmahqRules} SigmaHQ rules (${s.sigmahqModelled} modelled exactly) by the rule algebra (engine/src/algebra): subsumption both ways and overlap, decided over the event domain, not sampled. Every non-subsumption and every overlap comes with a witness event that the engine's compiled rules were run on; witnesses the engine contradicted: ${s.faults}. Domain: ${s.domain}.`, "");
  L.push(`- Rules checked: ${s.candidates} (${Object.entries(s.byProvenance).map(([k, v]) => `${v} ${k}`).join(", ")}); rule pairs decided: ${s.pairs}; undecided pairs: ${s.relationTotals.undecided}.`);
  L.push(`- Duplicates of a SigmaHQ rule (a SigmaHQ rule matches every event the bred rule matches): ${s.duplicates.length === 0 ? "none" : s.duplicates.length}.`);
  for (const d of s.duplicates) L.push(`  - ${d.source} (bench verdict ${d.benchVerdict ?? "n/a"}): ${d.by.map((b) => `${b.relation === "equivalent" ? "equivalent to" : "inside"} ${b.id} (${b.title})`).join("; ")}`);
  L.push(`- Strict generalisations (the bred rule matches every event a SigmaHQ rule matches, and more): ${s.generalisations.length === 0 ? "none" : `${s.generalisations.length} rules`}.`);
  for (const g of s.generalisations) L.push(`  - ${g.source}: ${g.rules.map((r) => `${r.id} (${r.title})`).join("; ")}`);
  L.push(`- Union coverage (is there an event the bred rule fires and no SigmaHQ rule fires?): new coverage ${s.coverage.new}, covered by a union of SigmaHQ rules ${s.coverage.covered}, never fires ${s.coverage.empty}, undecided ${s.coverage.undecided}.`);
  L.push(`- Relations over all pairs: subsumed by ${s.relationTotals.subsumedBy}, equivalent ${s.relationTotals.equivalent}, generalises ${s.relationTotals.subsumes}, overlaps ${s.relationTotals.overlaps}, disjoint ${s.relationTotals.disjoint}, undecided ${s.relationTotals.undecided}.`);
  L.push(`- Narrowing suggestions from SigmaHQ's own exclusions (applies only where the bred rule lies inside the SigmaHQ rule's selections or those selections fire on the incident): ${s.narrowings}.`);
  L.push(`- Differential check: ${s.differential.verdicts} subsumption and disjointness verdicts run on every corpus event (${s.differential.eventsChecked} evaluations): ${s.differential.contradictions} contradictions.`);
  L.push(`- Time: ${(s.timing.totalMs / 1000).toFixed(1)} s in all; one rule against all ${s.sigmahqRules} SigmaHQ rules (with union coverage and narrowing) median ${s.timing.perCandidateMs.median} ms, p95 ${s.timing.perCandidateMs.p95} ms, max ${s.timing.perCandidateMs.max} ms; ${s.timing.msPerPair} ms per rule pair.`, "");
  L.push("| Rule | From | Bench verdict | Inside SigmaHQ | Generalises | Overlaps | Disjoint | Undecided | New coverage witness (no SigmaHQ rule fires) |");
  L.push("|---|---|---|---|---|---|---|---|---|");
  for (const r of a.rows) {
    const rep = r.report;
    const cov = rep.coverage;
    const covText = !cov ? "n/a" : cov.status === "new" ? `\`${showWitness(cov.witness!.fields).replace(/`/g, "'").replace(/\|/g, "\\|")}\`` : cov.status === "covered" ? `none: covered by ${cov.by!.map((b) => b.id.slice(0, 8)).join(", ")}` : cov.status;
    L.push(`| ${rep.candidate.title.replace(/\|/g, "\\|")} | ${r.source.replace(/\|/g, "\\|")} | ${r.benchVerdict ?? "n/a"} | ${rep.counts.subsumedBy + rep.counts.equivalent} | ${rep.counts.subsumes} | ${rep.counts.overlaps} | ${rep.counts.disjoint} | ${rep.counts.undecided} | ${covText} |`);
  }
  L.push("", s.note, "");
  return L.join("\n");
}
