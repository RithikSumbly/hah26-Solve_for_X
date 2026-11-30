// The germinal centre. Candidates are born from proposers, destroyed if they fire on any self
// event (negative selection, citing the event), dosed with training mutants (affinity), and
// matured by named operators. Elites survive each generation; fitness is macro-averaged training
// recall minus a small complexity penalty, under the hard constraint of zero self hits.
// Deterministic given the rng seed (model proposers excepted).
import { compileRule, type CompiledRule } from "../sigma/compile.ts";
import { SigmaError } from "../sigma/errors.ts";
import { parseSigma } from "../sigma/parse.ts";
import { canonicalGenomeKey, genomeComplexity, isMismatchGene, renderRule, type RuleMeta } from "../sigma/render.ts";
import { EventView } from "../sigma/view.ts";
import type { MutantSet } from "../mutate/index.ts";
import type { Proposer } from "../proposers/types.ts";
import type { Atom, Candidate, Genome, ImmuneEventBody, InjectionFinding, MutationFamily, ProcEvent, ProposerName } from "../types.ts";
import type { Rng } from "../util/prng.ts";
import { MIN_CLAUSES, OPERATORS, type Operator, geneToken, hasAnchor, hasBehaviour, hasEnoughClauses, normalizeGenome } from "./operators.ts";
import { compileGene, isStructuralPattern, seedPrograms, valueGenerality } from "../antigen.ts";
import { isGeneric } from "../policy.ts";
import type { Gene } from "../types.ts";

/** Behaviour weight of one gene (see Scored.behaviour). */
export function geneBehaviour(g: Gene, generalityOf: (field: string, v: string) => "identity" | "general" | "instance", programs: Set<string>): number {
  if (isMismatchGene(g)) return 3;
  if (g.field === "Image" || g.field === "OriginalFileName") return 1;
  if (g.field !== "CommandLine") return 0;
  let w = 3;
  for (const v of g.values) {
    if (g.modifiers.includes("re") && isStructuralPattern(v)) continue;
    const t = geneToken(g, v).trim();
    let x: number;
    if (programs.has(t.toLowerCase())) x = 1;
    else if (isGeneric("CommandLine", t)) x = 0;
    else if (generalityOf("CommandLine", t) === "instance") x = -1;
    else if (/^[-/\u2013\u2014\u2015][a-z?]/i.test(t) || /^[a-z]+-[a-z]+$/i.test(t) || /^[a-z]+\.[a-z]+$/i.test(t) || /^[A-Z][a-z]+[A-Z]/.test(t)) x = 3;
    else x = 2;
    w = Math.min(w, x);
  }
  return w;
}

export interface GCConfig {
  populationSize: number;
  generations: number;
  elites: number;
  immigrants: number;
  tournament: number;
  /** Complexity penalty per unit (one detection item = 1). */
  lambda: number;
  /**
   * extension: stop after the first generation whose best candidate binds every seed and every
   * training variant (used by the secondary response and its primary control; off by default).
   */
  stopWhenComplete?: boolean;
}

export const DEFAULT_GC: GCConfig = { populationSize: 24, generations: 8, elites: 4, immigrants: 3, tournament: 3, lambda: 0.01 };

/**
 * Fitness cost of each condition whose value is an instance string of this run (an operator-chosen
 * job, task or account name, or a switch's value): an instance survives every mutation and never
 * occurs in benign data, so without a cost it looks perfect while generalising to nothing. Set a
 * priori in round 3, not tuned on attack data: one instance condition must buy at least a tenth of
 * training recall (about one mutation family) to stay. Harness strings and run locations never
 * reach selection at all (src/policy.ts).
 */
export const INSTANCE_PENALTY = 0.1;

export interface Scored {
  cand: Candidate;
  rule: CompiledRule;
  /**
   * Estimated rate at which the rule would fire on self if its clauses were independent:
   * the product of each clause's benign frequency (floored at 1/N). Used only to break ties in
   * favour of the more specific rule; the hard constraint stays zero observed self hits.
   */
  selfRate: number;
  /** Conditions whose values are instance strings of this run (see valueGenerality); fewer is better. */
  instanceGenes: number;
  /**
   * extension (round 3): how much of the rule names behaviour (defining switches, verb phrases and
   * script calls 3, other behaviour words and targets 2, program identity 1, generic syntax and
   * context 0, instances -1; per clause its weakest alternative, summed). Breaks ties after
   * fitness, complexity and instance count, toward defining flags and verbs. A priori, not tuned.
   */
  behaviour: number;
  seedHits: number;
  caught: Partial<Record<MutationFamily, number>>;
  total: Partial<Record<MutationFamily, number>>;
  recall: number;
  complexity: number;
  fitness: number;
}

export interface GCInput {
  seeds: readonly ProcEvent[];
  atoms: readonly Atom[];
  selfViews: readonly EventView[];
  training: MutantSet;
  trainingFamilies: readonly MutationFamily[];
  proposers: readonly Proposer[];
  injection: readonly InjectionFinding[];
  rng: Rng;
  meta: (genome: Genome) => RuleMeta;
  config: GCConfig;
  /** extension: maturation operators (default OPERATORS); the secondary response adds add_alternative. */
  operators?: readonly Operator[];
  /**
   * extension: proposers for immigrants after the first generation, and for refilling an empty
   * population (default: proposers). The secondary response seeds generation 0 from memory alone
   * and lets the naive repertoire in only here.
   */
  immigrantProposers?: readonly Proposer[];
}

export interface GCResult {
  winner: Scored | null;
  born: number;
  destroyedSelf: number;
  destroyedInvalid: number;
  generations: number;
  /** extension: first generation whose best candidate bound every seed, or null. */
  firstBindingGeneration?: number | null;
  /** extension: first generation whose best candidate bound every seed and every training variant, or null. */
  firstCompleteGeneration?: number | null;
  /** extension: candidates born up to the end of firstCompleteGeneration (or all, if never complete). */
  bornAtComplete?: number;
}

function better(a: Scored, b: Scored): number {
  if (a.fitness !== b.fitness) return b.fitness - a.fitness;
  if (a.complexity !== b.complexity) return a.complexity - b.complexity;
  if (a.instanceGenes !== b.instanceGenes) return a.instanceGenes - b.instanceGenes;
  if (a.behaviour !== b.behaviour) return b.behaviour - a.behaviour;
  if (a.selfRate !== b.selfRate) return a.selfRate - b.selfRate;
  const ka = canonicalGenomeKey(a.cand.genome);
  const kb = canonicalGenomeKey(b.cand.genome);
  return ka < kb ? -1 : ka > kb ? 1 : 0;
}

export async function* germinalCentre(input: GCInput): AsyncGenerator<ImmuneEventBody, GCResult> {
  const cfg = input.config;
  const seedViews = input.seeds.map((e) => new EventView(e));
  const families = input.trainingFamilies.filter((f) => input.training.mutants.some((m) => m.family === f));
  const mutantViews = input.training.mutants.map((m) => ({ family: m.family, view: new EventView(m.event) }));
  const seen = new Set<string>();
  const anchorMemo = new Map<string, boolean>();
  const programs = seedPrograms(input.seeds);
  const generalityMemo = new Map<string, "identity" | "general" | "instance">();
  const generalityOf = (field: string, v: string): "identity" | "general" | "instance" => {
    const k = `${field}|${v}`;
    let r = generalityMemo.get(k);
    if (!r) {
      r = valueGenerality(field, v, input.seeds);
      generalityMemo.set(k, r);
    }
    return r;
  };
  const alive: Scored[] = [];
  let born = 0;
  let destroyedSelf = 0;
  let destroyedInvalid = 0;
  let counter = 0;
  const geneHits = new Map<string, Set<number>>();
  const N = Math.max(1, input.selfViews.length);
  const hitsOf = (g: Genome["clauses"][number]["genes"][number]): Set<number> => {
    const key = `${g.field}|${g.modifiers.join("|")}|${JSON.stringify(g.values)}`;
    let hs = geneHits.get(key);
    if (hs) return hs;
    hs = new Set<number>();
    try {
      const r = compileGene(g);
      input.selfViews.forEach((v, i) => {
        if (r.testView(v)) hs!.add(i);
      });
    } catch {
      // An invalid gene is caught again when the whole candidate is parsed.
    }
    geneHits.set(key, hs);
    return hs;
  };
  const selfRateOf = (genome: Genome): number => {
    let rate = 1;
    for (const cl of genome.clauses) {
      const u = new Set<number>();
      for (const g of cl.genes) for (const i of hitsOf(g)) u.add(i);
      rate *= Math.max(u.size, 1) / N;
    }
    return rate;
  };

  /** Evaluate one candidate; yields its birth and, if it dies, its destruction. */
  async function* consider(raw: Genome, parentId: string | null, proposer: ProposerName, operator: string, generation: number): AsyncGenerator<ImmuneEventBody, Scored | null> {
    const genome = normalizeGenome(raw);
    const key = canonicalGenomeKey(genome);
    if (seen.has(key)) return null;
    seen.add(key);
    const id = `g${generation}-${String(counter++).padStart(3, "0")}`;
    const yaml = renderRule(input.meta(genome), genome);
    const cand: Candidate = { id, genome, yaml, parentId, proposer, operator, generation };
    born++;
    yield { type: "candidate_born", id, yaml, parentId, proposer, operator, generation };
    const behaviour = hasBehaviour(genome);
    const anchored = behaviour && hasAnchor(genome, input.seeds, anchorMemo);
    if (!anchored || !hasEnoughClauses(genome)) {
      destroyedInvalid++;
      const detail = !behaviour
        ? "Program identity and launch context are not a detection: the rule needs a condition on what the process does (its command line). A parent process is context only."
        : !anchored
          ? "The rule needs a specific behaviour condition: a program, switch, verb or script call, not a generic modifier (REG_DWORD, /f, .ps1) and not an instance string of this run."
          : `A rule needs at least ${MIN_CLAUSES} independent conditions; one condition alone is too broad to trust from a small benign sample.`;
      yield { type: "candidate_destroyed", id, reason: "invalid", detail };
      return null;
    }
    let rule: CompiledRule;
    try {
      rule = compileRule(parseSigma(yaml));
    } catch (e) {
      destroyedInvalid++;
      yield { type: "candidate_destroyed", id, reason: "invalid", detail: e instanceof SigmaError ? e.message : String(e) };
      return null;
    }
    // Negative selection: one self hit destroys the candidate.
    for (const v of input.selfViews) {
      if (rule.testView(v)) {
        destroyedSelf++;
        const ev = v.event;
        const benignEvent: { id: string; Image: string; CommandLine: string; ParentImage?: string } = { id: ev.id, Image: ev.Image, CommandLine: ev.CommandLine };
        if (ev.ParentImage !== undefined) benignEvent.ParentImage = ev.ParentImage;
        yield { type: "candidate_destroyed", id, reason: "self", detail: `Fired on benign event ${ev.id} (${ev.Image.split("\\").pop()}).`, benignEvent };
        return null;
      }
    }
    let seedHits = 0;
    for (const v of seedViews) if (rule.testView(v)) seedHits++;
    const caught: Partial<Record<MutationFamily, number>> = {};
    const total: Partial<Record<MutationFamily, number>> = {};
    for (const m of mutantViews) {
      total[m.family] = (total[m.family] ?? 0) + 1;
      if (rule.testView(m.view)) caught[m.family] = (caught[m.family] ?? 0) + 1;
    }
    const recalls = families.map((f) => (caught[f] ?? 0) / (total[f] ?? 1));
    const recall = recalls.length > 0 ? recalls.reduce((a, b) => a + b, 0) / recalls.length : seedHits / input.seeds.length;
    const complexity = genomeComplexity(genome).complexity;
    // Regex genes are judged by the token they were matured from (round 3; before, they were never counted).
    const instanceGenes = genome.clauses.reduce((n, cl) => n + cl.genes.filter((g) => g.values.some((v) => {
      const t = geneToken(g, v);
      return t !== "" && generalityOf(g.field, t) === "instance";
    })).length, 0);
    const behaviourScore = genome.clauses.reduce((n, cl) => n + Math.min(...cl.genes.map((g) => geneBehaviour(g, generalityOf, programs))), 0);
    const fitness = seedHits < input.seeds.length
      ? seedHits / input.seeds.length - 1 - cfg.lambda * complexity - INSTANCE_PENALTY * instanceGenes
      : recall - cfg.lambda * complexity - INSTANCE_PENALTY * instanceGenes;
    const s: Scored = { cand, rule, selfRate: selfRateOf(genome), instanceGenes, behaviour: behaviourScore, seedHits, caught, total, recall, complexity, fitness };
    alive.push(s);
    return s;
  }

  async function* immigrants(n: number, generation: number, parentId: string | null, from: readonly Proposer[] = input.proposers): AsyncGenerator<ImmuneEventBody, Scored[]> {
    const got: Scored[] = [];
    for (const p of from) {
      const proposals = await p.propose({ seeds: input.seeds, atoms: input.atoms, injection: input.injection, rng: input.rng.fork(`propose:${p.id}:g${generation}`), count: n, generation });
      for (const pr of proposals) {
        const s = yield* consider(pr.genome, parentId, p.name, p.name === "model" ? "model" : p.name === "memory" ? "memory" : "combination", generation);
        if (s) got.push(s);
      }
    }
    return got;
  }

  const operators = input.operators ?? OPERATORS;
  const allTraining = (s: Scored) => families.every((f) => (s.caught[f] ?? 0) === (s.total[f] ?? 0));
  let firstBindingGeneration: number | null = null;
  let firstCompleteGeneration: number | null = null;
  let bornAtComplete: number | null = null;
  let population = yield* immigrants(cfg.populationSize, 0, null);
  let lastGen = 0;
  for (let g = 0; g < cfg.generations; g++) {
    lastGen = g;
    if (population.length === 0) {
      // Everything touched self: ask the proposers again before giving up.
      population = yield* immigrants(cfg.populationSize, g, null, input.immigrantProposers ?? input.proposers);
      if (population.length === 0) break;
    }
    population.sort(better);
    const leader = population[0]!;
    for (const f of families) {
      yield { type: "dose_round", generation: g, family: f, tested: leader.total[f] ?? 0, caught: leader.caught[f] ?? 0, candidateId: leader.cand.id };
    }
    yield {
      type: "generation",
      generation: g,
      survivors: population.map((s) => ({ id: s.cand.id, fitness: Number(s.fitness.toFixed(4)), recall: Number(s.recall.toFixed(4)), complexity: s.complexity })),
    };
    const binds = leader.seedHits === input.seeds.length;
    if (binds && firstBindingGeneration === null) firstBindingGeneration = g;
    if (binds && allTraining(leader) && firstCompleteGeneration === null) {
      firstCompleteGeneration = g;
      bornAtComplete = born;
      if (cfg.stopWhenComplete) break;
    }
    if (g === cfg.generations - 1) break;
    const next: Scored[] = population.slice(0, cfg.elites);
    const rng = input.rng.fork(`mature:g${g + 1}`);
    const childTarget = cfg.populationSize - cfg.elites - cfg.immigrants;
    let made = 0;
    for (let attempt = 0; attempt < childTarget * 8 && made < childTarget; attempt++) {
      // Tournament selection.
      let parent = population[rng.int(population.length)]!;
      for (let k = 1; k < cfg.tournament; k++) {
        const other = population[rng.int(population.length)]!;
        if (better(other, parent) < 0) parent = other;
      }
      const op = rng.pick(operators);
      const childGenome = op.apply(parent.cand.genome, { rng, seeds: input.seeds, atoms: input.atoms });
      if (!childGenome || childGenome.clauses.length === 0) continue;
      made++;
      const s = yield* consider(childGenome, parent.cand.id, "immune", op.name, g + 1);
      if (s) next.push(s);
    }
    next.push(...(yield* immigrants(cfg.immigrants, g + 1, null, input.immigrantProposers ?? input.proposers)));
    next.sort(better);
    population = next.slice(0, cfg.populationSize);
  }
  alive.sort(better);
  return {
    winner: alive[0] ?? null,
    born,
    destroyedSelf,
    destroyedInvalid,
    generations: lastGen + 1,
    firstBindingGeneration,
    firstCompleteGeneration,
    bornAtComplete: bornAtComplete ?? born,
  };
}
