// Round-2 bench sections: immune memory over exposures (the exposure curve), secondary response
// against its primary control, cross-procedure generalisation, and the visitor's dose latency.
//
// Exposure curve protocol: for each ATT&CK technique with two or more attack files, files are taken
// in name order. Until a memory exists, each file is a primary response (bred even when SigmaHQ
// already catches it, so the antibody exists to measure). Once a memory exists, each further file
// is a secondary response from it. An antibody becomes or replaces the memory only when it binds
// every seed and passes the gate's quality checks (all checks except "new coverage over SigmaHQ");
// otherwise the memory is kept (or stays empty) and the miss is shown.
// After every exposure the current antibody is tested on every file of the technique, including
// files it has not met yet, and on the benign training events (self hits, which negative selection
// keeps at zero by construction; counted anyway). The naive control runs the same seeds, mutants
// and selection budget without memory, and only its timing and outcome are recorded.
import { EventView } from "../sigma/view.ts";
import type { CompiledRule } from "../sigma/compile.ts";
import { respond, type ImmuneContext, type ResponseSummary } from "../respond.ts";
import { evaluateVariant, memoryFromSummary, qualityPass, respondSecondary, type MemoryAntibody, type SecondarySummary } from "../secondary.ts";
import type { ProcEvent } from "../types.ts";
import { median, quantile } from "../util/stats.ts";

async function drain<T>(gen: AsyncGenerator<unknown, T>): Promise<T> {
  for (;;) {
    const r = await gen.next();
    if (r.done) return r.value;
  }
}

export interface Coverage {
  file: string;
  caught: number;
  total: number;
  detected: boolean;
  /** True once this file has been an exposure (so its coverage is no longer out-of-sample). */
  exposed: boolean;
}

export interface RunFacts {
  verdict: string;
  matured: boolean;
  qualityPass: boolean;
  fromMemory: boolean | null;
  ms: number;
  selectionMs: number;
  generations: number;
  firstCompleteGeneration: number | null;
  born: number;
  bornAtComplete: number | null;
  holdoutHits: number | null;
  seeds: number;
  newSeeds: number;
}

export interface ExposureStep {
  exposure: number;
  file: string;
  kind: "primary" | "secondary";
  run: RunFacts;
  /** Naive control on the same seeds (secondary steps only). */
  naive: RunFacts | null;
  memoryUpdated: boolean;
  ruleId: string | null;
  /** The memory antibody after this step (its Sigma YAML), so every number above can be checked by hand. */
  yaml: string | null;
  /** The antibody this step produced when it was not remembered (failed the quality checks), for the record. */
  rejectedYaml: string | null;
  selfHits: number;
  selfEvents: number;
  coverage: Coverage[];
  techniqueCoverage: { caught: number; total: number };
  filesDetected: number;
}

export interface ExposureCurve {
  technique: string;
  files: string[];
  steps: ExposureStep[];
  /** Exposures after which every file of the technique had at least one event bound, or null. */
  exposuresToDetectAll: number | null;
  /** Files after the first, judged just before their own exposure: how many already had an event bound. */
  outOfSample: { files: number; detected: number };
}

function coverageOf(rule: CompiledRule | null, files: { file: string; events: readonly ProcEvent[] }[], exposed: Set<string>): Coverage[] {
  return files.map(({ file, events }) => {
    const caught = rule ? events.filter((e) => rule.testView(new EventView(e))).length : 0;
    return { file, caught, total: events.length, detected: caught > 0, exposed: exposed.has(file) };
  });
}

function factsOfPrimary(s: ResponseSummary, ms: number): RunFacts {
  return {
    verdict: s.verdict,
    matured: s.rule !== null,
    qualityPass: qualityPass(s),
    fromMemory: null,
    ms: Math.round(ms),
    selectionMs: 0,
    generations: s.body?.selection.generations ?? 0,
    firstCompleteGeneration: null,
    born: s.body?.selection.candidatesBorn ?? 0,
    bornAtComplete: null,
    holdoutHits: s.metrics ? s.metrics.holdout.hits : null,
    seeds: s.seeds.length,
    newSeeds: s.seeds.length,
  };
}

function factsOfSecondary(s: SecondarySummary): RunFacts {
  const x = s.secondary;
  return {
    verdict: s.verdict,
    matured: x.matured,
    qualityPass: x.qualityPass,
    fromMemory: x.matured ? x.fromMemory : null,
    ms: x.ms,
    selectionMs: x.selectionMs,
    generations: x.generations,
    firstCompleteGeneration: x.firstCompleteGeneration,
    born: x.born,
    bornAtComplete: x.bornAtComplete,
    holdoutHits: s.metrics ? s.metrics.holdout.hits : null,
    seeds: s.seeds.length,
    newSeeds: x.newSeeds.length,
  };
}

export async function exposureCurves(base: ImmuneContext, seed: number, all: Map<string, ProcEvent[]>, log: (s: string) => void): Promise<ExposureCurve[]> {
  const byTech = new Map<string, string[]>();
  for (const [file, evs] of all) {
    const t = evs[0]?._technique ?? file.split("__")[0]!;
    byTech.set(t, [...(byTech.get(t) ?? []), file]);
  }
  const selfViews = base.self.map((e) => new EventView(e));
  const curves: ExposureCurve[] = [];
  for (const [technique, filesRaw] of [...byTech].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    if (filesRaw.length < 2) continue;
    const files = filesRaw.slice().sort();
    const fileEvents = files.map((f) => ({ file: f, events: all.get(f)! }));
    // Exposure curves follow the primary antibody (group 0), as in earlier rounds; other groups are measured by the main bench.
    const ctx: ImmuneContext = { ...base, seed, benchmarkKnown: true, maxGroups: 1 };
    let memory: MemoryAntibody | null = null;
    let rule: CompiledRule | null = null;
    let yaml: string | null = null;
    const exposed = new Set<string>();
    const steps: ExposureStep[] = [];
    let exposuresToDetectAll: number | null = null;
    for (const [i, file] of files.entries()) {
      const incident = all.get(file)!;
      exposed.add(file);
      let run: RunFacts;
      let naive: RunFacts | null = null;
      let updated = false;
      let rejectedYaml: string | null = null;
      let kind: ExposureStep["kind"];
      if (!memory) {
        kind = "primary";
        const t0 = performance.now();
        const s: ResponseSummary = await drain(respond(incident, ctx));
        run = factsOfPrimary(s, performance.now() - t0);
        // Same rule as for secondary steps: only an antibody that passed the quality checks is remembered.
        const m = memoryFromSummary(s);
        if (m && s.rule && run.qualityPass) {
          memory = m;
          rule = s.rule;
          yaml = s.yaml;
          updated = true;
        } else rejectedYaml = s.yaml;
      } else {
        kind = "secondary";
        const mem: MemoryAntibody = memory;
        const s: SecondarySummary = await drain(respondSecondary(mem, incident, ctx));
        run = factsOfSecondary(s);
        const c: SecondarySummary = await drain(respondSecondary(mem, incident, ctx, { naive: true }));
        naive = factsOfSecondary(c);
        if (s.memory && s.rule && s.secondary.matured && s.secondary.qualityPass) {
          memory = s.memory;
          rule = s.rule;
          yaml = s.yaml;
          updated = true;
        } else rejectedYaml = s.yaml;
      }
      const coverage = coverageOf(rule, fileEvents, exposed);
      const tc = { caught: coverage.reduce((a, c) => a + c.caught, 0), total: coverage.reduce((a, c) => a + c.total, 0) };
      const filesDetected = coverage.filter((c) => c.detected).length;
      if (exposuresToDetectAll === null && filesDetected === files.length) exposuresToDetectAll = i + 1;
      const selfHits = rule ? selfViews.filter((v) => rule!.testView(v)).length : 0;
      steps.push({
        exposure: i + 1,
        file,
        kind,
        run,
        naive,
        memoryUpdated: updated,
        ruleId: rule ? rule.id : null,
        yaml,
        rejectedYaml,
        selfHits,
        selfEvents: selfViews.length,
        coverage,
        techniqueCoverage: tc,
        filesDetected,
      });
      log(`exposure ${technique} #${i + 1} ${file}: ${kind} ${run.verdict}${naive ? ` (naive ${naive.verdict})` : ""}; memory ${updated ? "updated" : rule ? "kept" : "none"}; files detected ${filesDetected}/${files.length}; events ${tc.caught}/${tc.total}; self hits ${selfHits}`);
    }
    // A file's out-of-sample coverage is what the memory bound in it at the step before its exposure.
    let oosFiles = 0;
    let oosDetected = 0;
    for (let i = 1; i < files.length; i++) {
      oosFiles++;
      if (steps[i - 1]!.coverage[i]!.detected) oosDetected++;
    }
    curves.push({ technique, files, steps, exposuresToDetectAll, outOfSample: { files: oosFiles, detected: oosDetected } });
  }
  return curves;
}

export interface SecondaryComparison {
  steps: number;
  /** Steps where both runs matured, compared on selection time and generations to a complete antibody. */
  bothMatured: number;
  secondaryOnly: number;
  naiveOnly: number;
  neither: number;
  generations: { secondaryFewer: number; tie: number; naiveFewer: number };
  /** Candidates born up to the first complete antibody, where both matured (machine-independent cost). */
  candidates: { secondaryFewer: number; tie: number; naiveFewer: number };
  selectionMs: { secondaryMedian: number | null; naiveMedian: number | null };
  totalMs: { secondaryMedian: number | null; naiveMedian: number | null };
  fromMemory: number;
  qualityPass: { secondary: number; naive: number };
}

export function compareSecondary(curves: ExposureCurve[]): SecondaryComparison {
  const pairs = curves.flatMap((c) => c.steps.filter((s) => s.kind === "secondary" && s.naive).map((s) => ({ s: s.run, n: s.naive! })));
  const med = (xs: number[]) => (xs.length > 0 ? Math.round(median(xs)) : null);
  const both = pairs.filter((p) => p.s.matured && p.n.matured);
  const gen = (r: RunFacts) => r.firstCompleteGeneration ?? Infinity;
  return {
    steps: pairs.length,
    bothMatured: both.length,
    secondaryOnly: pairs.filter((p) => p.s.matured && !p.n.matured).length,
    naiveOnly: pairs.filter((p) => !p.s.matured && p.n.matured).length,
    neither: pairs.filter((p) => !p.s.matured && !p.n.matured).length,
    generations: {
      secondaryFewer: both.filter((p) => gen(p.s) < gen(p.n)).length,
      tie: both.filter((p) => gen(p.s) === gen(p.n)).length,
      naiveFewer: both.filter((p) => gen(p.s) > gen(p.n)).length,
    },
    candidates: {
      secondaryFewer: both.filter((p) => (p.s.bornAtComplete ?? p.s.born) < (p.n.bornAtComplete ?? p.n.born)).length,
      tie: both.filter((p) => (p.s.bornAtComplete ?? p.s.born) === (p.n.bornAtComplete ?? p.n.born)).length,
      naiveFewer: both.filter((p) => (p.s.bornAtComplete ?? p.s.born) > (p.n.bornAtComplete ?? p.n.born)).length,
    },
    selectionMs: { secondaryMedian: med(both.map((p) => p.s.selectionMs)), naiveMedian: med(both.map((p) => p.n.selectionMs)) },
    totalMs: { secondaryMedian: med(pairs.map((p) => p.s.ms)), naiveMedian: med(pairs.map((p) => p.n.ms)) },
    fromMemory: pairs.filter((p) => p.s.fromMemory === true).length,
    qualityPass: { secondary: pairs.filter((p) => p.s.qualityPass).length, naive: pairs.filter((p) => p.n.qualityPass).length },
  };
}

export interface GeneralisationTable {
  technique: string;
  files: string[];
  /** cells[i][j]: the primary rule bred on files[i], tested on files[j] (null on the diagonal or when files[i] bred no rule). */
  cells: ({ caught: number; total: number } | null)[][];
  crossFile: { caught: number; total: number };
  filesWithRule: number;
}

export function generalisation(all: Map<string, ProcEvent[]>, rules: Map<string, CompiledRule | null>): GeneralisationTable[] {
  const byTech = new Map<string, string[]>();
  for (const [file, evs] of all) {
    const t = evs[0]?._technique ?? file.split("__")[0]!;
    byTech.set(t, [...(byTech.get(t) ?? []), file]);
  }
  const out: GeneralisationTable[] = [];
  for (const [technique, fs] of [...byTech].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    if (fs.length < 2) continue;
    const files = fs.slice().sort();
    let caught = 0;
    let total = 0;
    // Every ordered pair counts: a file whose response bred no rule catches nothing elsewhere
    // (round 3; in round 2 every file had a rule, so its totals are unchanged by this).
    const cells = files.map((src, i) =>
      files.map((dst, j) => {
        const r = rules.get(src) ?? null;
        if (i === j) return null;
        const evs = all.get(dst)!;
        total += evs.length;
        if (!r) return null;
        const c = evs.filter((e) => r.testView(new EventView(e))).length;
        caught += c;
        return { caught: c, total: evs.length };
      }),
    );
    out.push({ technique, files, cells, crossFile: { caught, total }, filesWithRule: files.filter((f) => rules.get(f)).length });
  }
  return out;
}

export interface DoseLatency {
  variants: number;
  agreement: number;
  coldMs: { median: number | null; max: number | null };
  warmMs: { median: number | null; p95: number | null; max: number | null };
  bound: number;
  note: string;
}

/**
 * The visitor's dose path on real data: every fresh certificate variant that changed only the
 * command line is replayed through evaluateVariant (the source event with the variant's command
 * line) and must give the same answer as the rule on the variant itself.
 */
export function doseLatency(rows: { summary: ResponseSummary }[], base: ImmuneContext): DoseLatency {
  const cold: number[] = [];
  const warm: number[] = [];
  let variants = 0;
  let agree = 0;
  let bound = 0;
  for (const { summary: s } of rows) {
    if (!s.rule || !s.yaml || !s.mutantsB) continue;
    const mem = memoryFromSummary(s);
    if (!mem) continue;
    const parents = new Map(s.seeds.map((e) => [e.id, e]));
    let first = true;
    for (const m of s.mutantsB.mutants) {
      if (m.edits.length !== 1 || m.edits[0]!.field !== "CommandLine") continue;
      const src = parents.get(m.parentId);
      if (!src) continue;
      const v = evaluateVariant(mem, src, m.event.CommandLine, { ruleset: base.ruleset, baseline: base.baseline });
      (first ? cold : warm).push(v.ms);
      first = false;
      variants++;
      if (v.bound === s.rule.test(m.event)) agree++;
      if (v.bound) bound++;
    }
  }
  const r = (x: number | null) => (x === null ? null : Number(x.toFixed(3)));
  const sorted = (xs: number[]) => xs.slice().sort((a, b) => a - b);
  return {
    variants,
    agreement: agree,
    coldMs: { median: cold.length ? r(median(cold)) : null, max: cold.length ? r(Math.max(...cold)) : null },
    warmMs: { median: warm.length ? r(median(warm)) : null, p95: warm.length ? r(quantile(sorted(warm), 0.95)) : null, max: warm.length ? r(Math.max(...warm)) : null },
    bound,
    note: "Each call includes the variant event, the antibody (clause by clause), all SigmaHQ rules, the injection scan and the novelty score. Cold = first call per antibody (compiles it). Measured on this machine.",
  };
}
