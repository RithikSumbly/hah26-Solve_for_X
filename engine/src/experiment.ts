// The experiment behind each certificate: replay on the incident, fresh mutants (seed set B,
// every family, the held-out family shown separately), false positives on the benign holdout
// (the only place the holdout is read), regression against the existing ruleset, and cost.
import { assertNoSynthetic } from "./synthetic.ts";
import type { MutantSet } from "./mutate/index.ts";
import type { CompiledRule } from "./sigma/compile.ts";
import type { Ruleset } from "./sigma/ruleset.ts";
import { EventView } from "./sigma/view.ts";
import type { ExperimentMetrics, FamilyRecall, MutationFamily, ProcEvent, RecallCount } from "./types.ts";
import { MUTATION_FAMILIES } from "./types.ts";
import { median, upperBound95 } from "./util/stats.ts";

/** Guarded access to the benign holdout: every read names its stage and is logged. */
export interface HoldoutAccess {
  read(stage: string): readonly ProcEvent[];
  readonly log: { stage: string; at: number }[];
}

export function guardHoldout(events: readonly ProcEvent[], onRead?: (stage: string) => void): HoldoutAccess {
  const log: { stage: string; at: number }[] = [];
  let checked = false;
  return {
    log,
    read(stage: string) {
      log.push({ stage, at: log.length });
      onRead?.(stage);
      if (stage !== "experiment") throw new Error(`holdout read from stage "${stage}"; only the experiment may read it`);
      if (!checked) {
        assertNoSynthetic(events, "benign holdout");
        checked = true;
      }
      return events;
    },
  };
}

/** Per-context cache of holdout-side facts about the existing ruleset (computed once, in the experiment stage). */
export interface RulesetHoldoutFacts {
  holdoutEvents: number;
  /** rule id -> ids of holdout events it fires on */
  hits: Map<string, string[]>;
  /** measured wall time for one pass of the whole ruleset over the holdout, scaled to 100k events */
  msPer100k: number;
  views: EventView[];
}

export function measureRuleset(ruleset: Ruleset, holdout: readonly ProcEvent[]): RulesetHoldoutFacts {
  const views = holdout.map((e) => new EventView(e));
  const hits = new Map<string, string[]>();
  // Warm the lowercase caches first so the timed pass measures rule evaluation, as the candidate timing does.
  for (const v of views) for (const f of ["Image", "CommandLine", "ParentImage", "OriginalFileName", "ParentCommandLine"]) v.lower(f);
  const t0 = performance.now();
  for (const v of views) {
    for (const r of ruleset.rules) {
      if (r.testView(v)) {
        let arr = hits.get(r.id);
        if (!arr) hits.set(r.id, (arr = []));
        arr.push(v.event.id);
      }
    }
  }
  const ms = performance.now() - t0;
  return { holdoutEvents: views.length, hits, msPer100k: views.length > 0 ? (ms * 100000) / views.length : 0, views };
}

export type LevelGroup = "informational/low" | "medium/high/critical";
export function levelGroup(level: string | undefined): LevelGroup {
  return level === "medium" || level === "high" || level === "critical" ? "medium/high/critical" : "informational/low";
}

export interface ExperimentInput {
  rule: CompiledRule;
  complexity: { complexity: number; genes: number; values: number };
  seeds: readonly ProcEvent[];
  incident: readonly ProcEvent[];
  mutantsB: MutantSet;
  heldOutFamily: MutationFamily | null;
  trainingFamilies: readonly MutationFamily[];
  holdout: HoldoutAccess;
  ruleset: Ruleset;
  facts: () => RulesetHoldoutFacts;
}

export interface ExperimentExtras {
  mutantOutcomes: { id: string; parentId: string; family: MutationFamily; caught: boolean; sigmahq: string[] }[];
  /** Distinct Computer values of the benign holdout (sorted), for the certificate's scope. */
  holdoutHosts: string[];
}

const rc = (tested: number, caught: number): RecallCount => ({ tested, caught, recall: tested > 0 ? caught / tested : null });

export function runExperiment(input: ExperimentInput): { metrics: ExperimentMetrics; extras: ExperimentExtras } {
  const { rule, ruleset } = input;
  const levelOf = new Map(ruleset.rules.map((r) => [r.id, levelGroup(r.level)]));
  const test = (e: ProcEvent) => rule.test(e);

  // Seeds and the whole incident.
  const seedIds = input.seeds.map((e) => e.id);
  const seedCaught = input.seeds.filter(test).length;
  const incCaught = input.incident.filter(test).length;
  const seedSigma = input.seeds.map((e) => ruleset.matchAll(e));

  // Fresh mutants, per family.
  const outcomes: ExperimentExtras["mutantOutcomes"] = [];
  const perFamily: FamilyRecall[] = [];
  for (const fam of MUTATION_FAMILIES) {
    const ms = input.mutantsB.mutants.filter((m) => m.family === fam);
    const st = input.mutantsB.perFamily[fam];
    let caught = 0;
    let sig = 0;
    for (const m of ms) {
      const hit = test(m.event);
      const s = ruleset.matchAll(m.event);
      if (hit) caught++;
      if (s.length > 0) sig++;
      outcomes.push({ id: m.id, parentId: m.parentId, family: fam, caught: hit, sigmahq: s });
    }
    const fr: FamilyRecall = {
      family: fam,
      heldOut: fam === input.heldOutFamily,
      applicable: ms.length > 0,
      generated: st?.generated ?? 0,
      duplicatesRemoved: st?.duplicates ?? 0,
      tested: ms.length,
      caught,
      recall: ms.length > 0 ? caught / ms.length : null,
      sigmahqCaught: sig,
      sigmahqRecall: ms.length > 0 ? sig / ms.length : null,
    };
    if (ms.length === 0) fr.note = st && st.reasons.length > 0 ? `Does not apply: ${st.reasons[0]}.` : "Does not apply to these events.";
    perFamily.push(fr);
  }
  const sum = (xs: FamilyRecall[], k: "tested" | "caught") => xs.reduce((a, f) => a + f[k], 0);
  const train = perFamily.filter((f) => !f.heldOut);
  const held = perFamily.filter((f) => f.heldOut);

  // Holdout: the only read, from the experiment stage.
  const holdout = input.holdout.read("experiment");
  const facts = input.facts();
  const hitIds: string[] = [];
  let weightedEvents = 0;
  let weightedHits = 0;
  for (const v of facts.views) {
    const w = typeof v.event._count === "number" && v.event._count > 0 ? v.event._count : 1;
    weightedEvents += w;
    if (rule.testView(v)) {
      hitIds.push(v.event.id);
      weightedHits += w;
    }
  }
  const ub = upperBound95(hitIds.length, holdout.length);

  // Regression against the existing ruleset over seeds plus fresh mutants.
  let onlyCand = 0;
  let onlySig = 0;
  let both = 0;
  let neither = 0;
  const tally = (cand: boolean, sig: boolean) => {
    if (cand && sig) both++;
    else if (cand) onlyCand++;
    else if (sig) onlySig++;
    else neither++;
  };
  input.seeds.forEach((e, i) => tally(test(e), seedSigma[i]!.length > 0));
  for (const o of outcomes) tally(o.caught, o.sigmahq.length > 0);
  const firing = new Set<string>([...seedSigma.flat(), ...outcomes.flatMap((o) => o.sigmahq)]);

  const byLevel: ExperimentMetrics["sigmahq"]["byLevel"] = (["informational/low", "medium/high/critical"] as LevelGroup[]).map((group) => {
    const inGroup = (id: string) => levelOf.get(id) === group;
    const fr = [...firing].filter(inGroup).sort();
    const hitSet = new Set<string>();
    for (const id of fr) for (const h of facts.hits.get(id) ?? []) hitSet.add(h);
    const mCaught = outcomes.filter((o) => o.sigmahq.some(inGroup)).length;
    return {
      group,
      rules: ruleset.rules.filter((r) => levelOf.get(r.id) === group).length,
      seedsCaught: seedSigma.filter((s) => s.some(inGroup)).length,
      mutantsCaught: mCaught,
      mutantRecall: outcomes.length > 0 ? mCaught / outcomes.length : null,
      firingRules: fr,
      holdoutHits: hitSet.size,
    };
  });

  // Cost: median of five timed passes of the candidate over the holdout.
  const runs: number[] = [];
  for (let k = 0; k < 5; k++) {
    const t0 = performance.now();
    let n = 0;
    for (const v of facts.views) if (rule.testView(v)) n++;
    runs.push(performance.now() - t0);
    void n;
  }
  const ruleMs = median(runs);
  const ruleMsPer100k = facts.views.length > 0 ? (ruleMs * 100000) / facts.views.length : 0;

  const metrics: ExperimentMetrics = {
    seedEvents: { total: input.seeds.length, caught: seedCaught, recall: input.seeds.length ? seedCaught / input.seeds.length : null, ids: seedIds },
    incidentEvents: { total: input.incident.length, caught: incCaught, recall: input.incident.length ? incCaught / input.incident.length : null },
    mutants: {
      seedSet: "B",
      perFamily,
      all: rc(sum(perFamily, "tested"), sum(perFamily, "caught")),
      trainingFamilies: rc(sum(train, "tested"), sum(train, "caught")),
      heldOutFamily: input.heldOutFamily,
      heldOut: rc(sum(held, "tested"), sum(held, "caught")),
    },
    holdout: {
      events: holdout.length,
      hits: hitIds.length,
      per10k: holdout.length ? (hitIds.length * 10000) / holdout.length : 0,
      upper95: ub.bound,
      upper95Method: ub.method,
      hitIds: hitIds.slice(0, 20),
      weighted: {
        events: weightedEvents,
        hits: weightedHits,
        per10k: weightedEvents ? (weightedHits * 10000) / weightedEvents : 0,
        note: "Weighted by _count, the raw occurrences behind each unique benign row. Occurrences are not independent trials, so no bound is given; the unique-event count carries the rule-of-three bound.",
      },
    },
    sigmahq: {
      rules: ruleset.rules.length,
      seedsCaught: seedSigma.filter((s) => s.length > 0).length,
      seedRuleIds: [...new Set(seedSigma.flat())].sort(),
      mutantsCaught: outcomes.filter((o) => o.sigmahq.length > 0).length,
      mutantsTested: outcomes.length,
      mutantRecall: outcomes.length ? outcomes.filter((o) => o.sigmahq.length > 0).length / outcomes.length : null,
      onlyCandidate: onlyCand,
      onlySigmahq: onlySig,
      both,
      neither,
      coverageDelta: onlyCand,
      byLevel,
    },
    cost: {
      eventsTimed: facts.views.length,
      repeats: runs.length,
      ruleMsPer100k,
      rulesetMsPer100k: facts.msPer100k,
      share: facts.msPer100k > 0 ? ruleMsPer100k / facts.msPer100k : null,
      note: "Measured on this machine: median of 5 passes of the candidate over the holdout, against one pass of the whole existing ruleset over the same events.",
    },
    rule: input.complexity,
  };
  return {
    metrics,
    extras: { mutantOutcomes: outcomes, holdoutHosts: [...new Set(holdout.map((e) => e.Computer).filter((c): c is string => !!c))].sort() },
  };
}
