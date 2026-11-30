// Coverage of a TDO by an existing ruleset, and whether that coverage survives variants.
// 1. Every synthetic event of the TDO runs through every rule (the engine matcher).
// 2. Each event gets the engine's behaviour-preserving mutation family (mutate/), and each rule that
//    caught the original is measured on how many of the variants it still catches.
// A TDO is "covered" when every event is caught and the covering rules, together, catch at least half of
// the variants; "brittle" below that; "gap" when any event is caught by no rule.
import { MUTATION_FAMILIES, type MutationFamily } from "../types.ts";
import { generateMutants } from "../mutate/index.ts";
import { EventView } from "../sigma/view.ts";
import type { CompiledRule } from "../sigma/index.ts";
import type { ProcEvent } from "./types.ts";

export const BRITTLE_BELOW = 0.5;
/** Variants per family per TDO. Seeds are fixed so a run is reproducible. */
export const COVERAGE_PER_FAMILY = 12;
export const COVERAGE_SEEDS: readonly number[] = Array.from({ length: 24 }, (_, i) => 9001 + i);

export type CoverageClass = "covered" | "brittle" | "gap";

export interface RuleRobustness {
  ruleId: string;
  title: string;
  level: string | null;
  /** Original events of the TDO this rule catches. */
  originalsCaught: number;
  variantsCaught: number;
  variantsTested: number;
  recall: number | null;
}

export interface CoverageResult {
  class: CoverageClass;
  events: number;
  /** Events at least one rule catches. */
  eventsCaught: number;
  /** Ids of the events no rule catches (the incident that is bred). */
  uncoveredEventIds: string[];
  /** Rules that catch at least one original event. */
  coveringRules: RuleRobustness[];
  variants: {
    tested: number;
    /** Caught by at least one covering rule (the number that decides covered or brittle). */
    caughtByCovering: number;
    recallCovering: number | null;
    /** Caught by any rule of the whole ruleset (information only). */
    caughtByAny: number;
    recallAny: number | null;
    perFamily: { family: MutationFamily; tested: number; caughtByCovering: number }[];
  };
  note: string | null;
}

export function classify(eventsCaught: number, events: number, recallCovering: number | null): CoverageClass {
  if (eventsCaught < events) return "gap";
  if (recallCovering !== null && recallCovering < BRITTLE_BELOW) return "brittle";
  return "covered";
}

export function measureCoverage(events: readonly ProcEvent[], rules: readonly CompiledRule[], opts: { perFamily?: number; seeds?: readonly number[]; families?: readonly MutationFamily[] } = {}): CoverageResult {
  const views = events.map((e) => new EventView(e));
  const catches = views.map((v) => rules.filter((r) => r.testView(v)));
  const uncovered = events.filter((_, i) => catches[i]!.length === 0).map((e) => e.id);
  const eventsCaught = events.length - uncovered.length;

  const covering = new Map<string, RuleRobustness>();
  catches.forEach((rs) => {
    for (const r of rs) {
      const c = covering.get(r.id) ?? { ruleId: r.id, title: r.title, level: r.level ?? null, originalsCaught: 0, variantsCaught: 0, variantsTested: 0, recall: null };
      c.originalsCaught++;
      covering.set(r.id, c);
    }
  });
  const coveringRules = rules.filter((r) => covering.has(r.id));

  // Variants of the events the ruleset already catches (a gap event has nothing to be robust about).
  const caughtEvents = events.filter((_, i) => catches[i]!.length > 0);
  const families = opts.families ?? MUTATION_FAMILIES;
  const ms = generateMutants(caughtEvents, families, opts.seeds ?? COVERAGE_SEEDS, opts.perFamily ?? COVERAGE_PER_FAMILY);
  const fam = new Map<MutationFamily, { tested: number; caughtByCovering: number }>(families.map((f) => [f, { tested: 0, caughtByCovering: 0 }]));
  let caughtByCovering = 0;
  let caughtByAny = 0;
  for (const m of ms.mutants) {
    const v = new EventView(m.event);
    let any = false;
    for (const r of rules) {
      if (!r.testView(v)) continue;
      any = true;
      break;
    }
    let cov = false;
    for (const r of coveringRules) {
      const hit = r.testView(v);
      const rr = covering.get(r.id)!;
      rr.variantsTested++;
      if (hit) {
        rr.variantsCaught++;
        cov = true;
      }
    }
    const f = fam.get(m.family)!;
    f.tested++;
    if (cov) {
      f.caughtByCovering++;
      caughtByCovering++;
    }
    if (any) caughtByAny++;
  }
  for (const c of covering.values()) c.recall = c.variantsTested > 0 ? c.variantsCaught / c.variantsTested : null;
  const tested = ms.mutants.length;
  const recallCovering = tested > 0 && covering.size > 0 ? caughtByCovering / tested : null;
  const cls = classify(eventsCaught, events.length, recallCovering);
  let note: string | null = null;
  if (cls === "gap" && eventsCaught > 0) note = `${eventsCaught} of ${events.length} events are caught; the ${uncovered.length} that are not make this a gap.`;
  if (cls !== "gap" && tested === 0) note = "no behaviour-preserving variant applied to these events, so robustness was not measured";
  return {
    class: cls,
    events: events.length,
    eventsCaught,
    uncoveredEventIds: uncovered,
    coveringRules: [...covering.values()].sort((a, b) => b.originalsCaught - a.originalsCaught || (a.ruleId < b.ruleId ? -1 : 1)),
    variants: {
      tested,
      caughtByCovering,
      recallCovering,
      caughtByAny,
      recallAny: tested > 0 ? caughtByAny / tested : null,
      perFamily: [...fam].map(([family, v]) => ({ family, ...v })),
    },
    note,
  };
}
