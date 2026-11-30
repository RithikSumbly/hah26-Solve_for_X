// The secondary immune response, and the visitor's dose.
//
// When a memory antibody meets an incident it misses (a new procedure of the technique, or a
// visitor's own variant), selection re-enters from that memory clone instead of the naive
// repertoire: generation 0 is the memory genome and copies of it repaired to bind the new seeds
// (naive proposals join only as later immigrants), and the add_alternative operator grows each
// clause to bind the new seeds while keeping the old values. Every candidate still dies on any hit against self, every survivor
// is dosed with variants of all seeds (old and new), and the winner faces the same experiment,
// gate and certificate as a primary response. The certificate records the memory antibody it came
// from. Germinal centres in the body do the same with memory B cells (Mesin, Ersching and Victora,
// Immunity 2016); the claim here is only the analogy and the measured speed-up, not biology.
//
// The control (opts.naive) runs the same seeds, mutants and selection budget without memory: it is
// a primary response to the same antigen, so the two timings compare like with like.
//
// evaluateVariant() is the fast path for a visitor's edited command line: the event is the real
// source event with only CommandLine replaced (and marked as visitor-derived), tested against the
// antibody clause by clause, in well under a millisecond once the antibody is compiled.
// Browser-safe: no Node imports.
import { extractAntigen } from "./antigen.ts";
import { type Baseline, noveltyScore } from "./baseline/index.ts";
import { appendLedger } from "./cert/ledger.ts";
import { DEFAULT_GATE } from "./gate.ts";
import { scanInjection } from "./inject.ts";
import { eventSignature, generateMutants, mutate } from "./mutate/index.ts";
import { immuneProposer } from "./proposers/immune.ts";
import type { Proposal, Proposer } from "./proposers/types.ts";
import { chooseSeeds, finishResponse, identity, widenWinner, type ContextCache, type ImmuneContext, type ResponseSummary } from "./respond.ts";
import { DEFAULT_GC, type GCResult, germinalCentre } from "./select/index.ts";
import { OPERATORS, addAlternative, geneTest, missedBy, normalizeGenome, repairAll } from "./select/operators.ts";
import { compileRule, type CompiledRule } from "./sigma/compile.ts";
import { genomeFromYaml } from "./sigma/genome.ts";
import { parseSigma } from "./sigma/parse.ts";
import { canonicalGenomeKey, type RuleMeta, winnerConditions } from "./sigma/render.ts";
import type { Ruleset } from "./sigma/ruleset.ts";
import { EventView } from "./sigma/view.ts";
import type { GateVerdict, Genome, ImmuneEvent, ImmuneEventBody, InjectionFinding, MutationFamily, Novelty, ProcEvent, ProposerName, WinnerCondition } from "./types.ts";
import { antibodyCounts, relatedness, type Relatedness } from "./relate.ts";
import { MUTATION_FAMILIES } from "./types.ts";
import { canonicalJson, sha256Hex, uuidV5 } from "./util/hash.ts";
import { Rng, hash32 } from "./util/prng.ts";
import { basename, fmtInt } from "./util/text.ts";
import { ENGINE_VERSION } from "./version.ts";

/** What a response leaves behind for the next one: the antibody and the seeds it must keep binding. */
export interface MemoryAntibody {
  /** Sigma YAML of the antibody, as bred (ResponseSummary.yaml or a certificate body's rule.yaml). */
  yaml: string;
  /** The seed events it was bred or matured on; a secondary response keeps binding every one. */
  seeds: ProcEvent[];
  ruleId?: string;
  /** Genome of the antibody; read back from yaml when absent. */
  genome?: Genome;
  certificateSha256?: string | null;
  /** Responses that shaped this antibody: 1 after a primary response, +1 per secondary response. */
  exposures?: number;
  /**
   * extension (round 3): the gate verdict of the response that produced it. A rejected antibody
   * never counts as catching anything (evaluateVariant reports counts: false for it).
   */
  verdict?: GateVerdict;
  /** extension (round 3): every gate check passed except new coverage over SigmaHQ (see qualityPass). */
  qualityPass?: boolean;
}

/**
 * True when every gate check passed except "new coverage over SigmaHQ": the antibody is good
 * enough to remember (it binds its seeds, survives enough variants, stayed off the holdout and is
 * cheap), even when the existing rules already cover the incident and nothing is deployed.
 */
export function qualityPass(s: ResponseSummary): boolean {
  const checks = s.body?.gate.checks ?? [];
  return checks.length > 0 && checks.every((c) => c.pass || c.name === "new coverage over SigmaHQ");
}

/** The memory a finished response leaves (null when no antibody bound every seed). */
export function memoryFromSummary(s: ResponseSummary, prior?: MemoryAntibody | null): MemoryAntibody | null {
  if (!s.yaml || !s.ruleId || !s.genome) return null;
  return {
    yaml: s.yaml,
    seeds: [...s.seeds],
    ruleId: s.ruleId,
    genome: s.genome,
    certificateSha256: s.certificate?.bodySha256 ?? (s.body ? sha256Hex(canonicalJson(s.body)) : null),
    exposures: (prior?.exposures ?? 0) + 1,
    verdict: s.verdict,
    qualityPass: qualityPass(s),
  };
}

export interface SecondaryOptions {
  /** Control: breed from the naive repertoire only, on exactly the same seeds (a primary response to the same antigen). */
  naive?: boolean;
  /** Stop at the first generation whose best candidate binds every seed and every training variant (default true). */
  stopWhenComplete?: boolean;
  /**
   * extension (round 3): mutation families of an evasion class to learn (a dose's named edit).
   * They are never held out and get twice the usual training variants of every seed, so the
   * matured antibody covers the class rather than the one observed variant.
   */
  learnFamilies?: readonly MutationFamily[];
}

export interface SecondaryReport {
  memoryRuleId: string;
  naive: boolean;
  /** Incident events the memory antibody already bound. */
  recalled: string[];
  /** Incident events it missed. */
  escaped: string[];
  /** Escaped events taken as new seeds (the response must bind them and every memory seed). */
  newSeeds: string[];
  /** A candidate bound every old and new seed. */
  matured: boolean;
  /** Proposer at the root of the winner's lineage ("memory" when it descends from the memory antibody). */
  winnerOrigin: ProposerName | null;
  fromMemory: boolean;
  /** The gate's checks passed, ignoring "new coverage over SigmaHQ" (quality, as opposed to deployment value). */
  qualityPass: boolean;
  generations: number;
  born: number;
  firstBindingGeneration: number | null;
  firstCompleteGeneration: number | null;
  bornAtComplete: number | null;
  /** Wall time of the germinal centre alone, and of the whole response (both measured on this machine). */
  selectionMs: number;
  ms: number;
  /** extension (round 3): evasion-class families trained (applicable ones of SecondaryOptions.learnFamilies), and how many training variants they gave. */
  learnedFamilies?: MutationFamily[];
  learnedTrainingVariants?: number;
}

export interface SecondarySummary extends ResponseSummary {
  secondary: SecondaryReport;
  /** The matured antibody as the next memory (null when nothing bound every seed). Check verdict and qualityPass before relying on it. */
  memory: MemoryAntibody | null;
}

/** Proposals from memory: the memory genome itself, then copies repaired to bind the new seeds. */
export function memoryProposer(memory: Genome): Proposer {
  return {
    name: "memory",
    id: "memory",
    promptSha256: null,
    async propose(input): Promise<Proposal[]> {
      const out: Proposal[] = [{ genome: memory, note: "the memory antibody, unchanged" }];
      const seen = new Set([canonicalGenomeKey(normalizeGenome(memory))]);
      const ctx = { rng: input.rng, seeds: input.seeds, atoms: input.atoms };
      for (let attempt = 0; attempt < input.count * 6 && out.length < input.count; attempt++) {
        const g = attempt % 2 === 0 ? repairAll(memory, ctx) : addAlternative.apply(memory, ctx);
        if (!g) continue;
        const key = canonicalGenomeKey(normalizeGenome(g));
        if (seen.has(key)) continue;
        seen.add(key);
        out.push({ genome: g, note: attempt % 2 === 0 ? "memory with every failing clause given an alternative" : "memory with one new alternative" });
      }
      return out.slice(0, input.count);
    },
  };
}

function secondaryMeta(memoryRuleId: string, seeds: readonly ProcEvent[], newSeeds: number, digest: string, responseSeed: number): (g: Genome) => RuleMeta {
  const img = basename(seeds[0]!.Image) || "process";
  const tech = seeds.find((e) => e._technique)?._technique ?? null;
  return (genome) => ({
    id: uuidV5(`${memoryRuleId}|${digest}|${canonicalGenomeKey(genome)}`),
    title: `Matured ${img} antibody from memory ${memoryRuleId.slice(0, 8)}, incident ${digest.slice(0, 8)}`,
    description: `Matured by Mithridate from memory antibody ${memoryRuleId} to bind ${newSeeds} new seed event${newSeeds === 1 ? "" : "s"} of incident ${digest.slice(0, 12)} while keeping its ${seeds.length - newSeeds} earlier seed events. Destroyed on any hit against benign training events, then dosed with behaviour-preserving variants of every seed.`,
    author: `Mithridate engine ${ENGINE_VERSION} (secondary response, seed ${responseSeed})`,
    tags: tech ? [`attack.${tech.toLowerCase()}`] : [],
    level: "medium",
    falsepositives: ["None in benign training events (negative selection). Holdout results are in the certificate."],
  });
}

const range = (n: number) => Array.from({ length: n }, (_, i) => i);

/** The secondary immune response: re-enter selection from a memory antibody to cover an incident it misses. */
export async function* respondSecondary(memory: MemoryAntibody, incident: readonly ProcEvent[], ctx: ImmuneContext, opts: SecondaryOptions = {}): AsyncGenerator<ImmuneEvent, SecondarySummary> {
  if (incident.length === 0) throw new Error("respondSecondary: the incident has no events");
  if (memory.seeds.length === 0) throw new Error("respondSecondary: the memory antibody has no seed events");
  const now = ctx.now ?? (() => performance.now());
  const clock = ctx.clock ?? (() => new Date());
  const t0 = now();
  const stamp = (b: ImmuneEventBody): ImmuneEvent => ({ ...b, t: Math.round(now() - t0) }) as ImmuneEvent;
  const naive = opts.naive === true;
  const rng = new Rng(ctx.seed, "respond-secondary");
  const cache: ContextCache = ctx.cache ?? (ctx.cache = {});
  const selfViews = cache.selfViews ?? (cache.selfViews = ctx.self.map((e) => new EventView(e)));
  const gateCfg = ctx.gate ?? DEFAULT_GATE;
  const policy = ctx.policy ?? "reported";
  const ledger = ctx.ledger;
  const record = (kind: string, data: unknown) => {
    if (ledger) appendLedger(ledger, { kind, data, time: clock().toISOString() });
  };
  const memGenome = memory.genome ?? genomeFromYaml(memory.yaml);
  const memRule = compileRule(parseSigma(memory.yaml));
  const memoryRuleId = memory.ruleId ?? memRule.id;
  const digest = sha256Hex(canonicalJson(incident.map((e) => ({ ...e }))));
  const summary: SecondarySummary = {
    verdict: "reject",
    reasons: [],
    seeds: [],
    ruleId: null,
    yaml: null,
    rule: null,
    genome: null,
    certificate: null,
    body: null,
    metrics: null,
    mutantsB: null,
    mutantOutcomes: [],
    novelty: [],
    secondary: {
      memoryRuleId,
      naive,
      recalled: [],
      escaped: [],
      newSeeds: [],
      matured: false,
      winnerOrigin: null,
      fromMemory: false,
      qualityPass: false,
      generations: 0,
      born: 0,
      firstBindingGeneration: null,
      firstCompleteGeneration: null,
      bornAtComplete: null,
      selectionMs: 0,
      ms: 0,
    },
    memory: null,
  };
  const done = () => {
    summary.secondary.ms = Math.round(now() - t0);
    return summary;
  };

  // 1. Innate layer, exactly as in a primary response.
  const findings = incident.flatMap((e) => scanInjection(e));
  for (const f of findings) yield stamp({ type: "injection_found", eventId: f.eventId, field: f.field, excerpt: f.excerpt, pattern: f.pattern });
  const scored = incident.map((e) => ({ e, novelty: noveltyScore(ctx.baseline, e), known: ctx.ruleset.matchAll(e), recalled: memRule.test(e) }));
  summary.novelty = scored.map((s) => ({ eventId: s.e.id, novelty: s.novelty, knownBy: s.known }));
  const escaped = scored.filter((s) => !s.recalled);
  summary.secondary.recalled = scored.filter((s) => s.recalled).map((s) => s.e.id);
  summary.secondary.escaped = escaped.map((s) => s.e.id);

  // 2. Seeds: the memory's seeds plus escaped events sharing an antigen, preferring the memory's own program.
  const unknownEsc = escaped.filter((s) => s.known.length === 0);
  const allKnown = escaped.length > 0 && unknownEsc.length === 0;
  let pool = policy === "novel" ? unknownEsc.filter((s) => s.novelty.novel) : unknownEsc;
  if (allKnown && ctx.benchmarkKnown) pool = escaped;
  const memIds = new Set(memory.seeds.map(identity));
  const preferred = pool.filter((s) => memIds.has(identity(s.e)));
  const from = preferred.length > 0 ? preferred : pool;
  let index = from[0];
  for (const s of from) if (index && s.novelty.score > index.novelty.score) index = s;
  const sameProgram = index
    ? pool.filter((s) => identity(s.e) === identity(index!.e)).sort((a, b) => b.novelty.score - a.novelty.score || (a.e.id < b.e.id ? -1 : 1)).map((s) => s.e)
    : [];
  const memSeedIds = new Set(memory.seeds.map((e) => e.id));
  const newSeeds = index ? chooseSeeds(index.e, sameProgram, selfViews).filter((e) => !memSeedIds.has(e.id)) : [];
  const seeds = [...memory.seeds, ...newSeeds];
  const seedIds = new Set(seeds.map((e) => e.id));
  summary.seeds = seeds;
  summary.secondary.newSeeds = newSeeds.map((e) => e.id);
  for (const s of scored) yield stamp({ type: "detected", event: s.e, novelty: s.novelty, knownBy: s.known, target: seedIds.has(s.e.id) });
  const memConditions = winnerConditions(memGenome);
  yield stamp({ type: "memory_recall", memoryRuleId, yaml: memory.yaml, conditions: memConditions, bound: summary.secondary.recalled, escaped: summary.secondary.escaped, memorySeeds: memory.seeds.length });
  for (const s of scored) if (s.recalled) yield stamp({ type: "bound", eventId: s.e.id, ruleId: memoryRuleId, by: "memory" });
  record("memory_recall", { incident: digest, memoryRuleId, bound: summary.secondary.recalled.length, escaped: escaped.length, naive });

  if (escaped.length === 0) {
    const reason = `Memory. Antibody ${memoryRuleId} already binds all ${fmtInt(incident.length)} event${incident.length === 1 ? "" : "s"} of this incident. No new version.`;
    summary.verdict = "known";
    summary.reasons = [reason];
    yield stamp({ type: "gate", verdict: "known", reasons: [reason], checks: [] });
    return done();
  }
  if (allKnown && !ctx.benchmarkKnown) {
    const ids = [...new Set(escaped.flatMap((s) => s.known))];
    const reason = `Known. The memory antibody missed ${escaped.length} event${escaped.length === 1 ? "" : "s"}, and ${ids.length} existing rule${ids.length === 1 ? "" : "s"} already catch every one. No duplicate deployed.`;
    for (const s of escaped) yield stamp({ type: "bound", eventId: s.e.id, ruleId: s.known[0]!, by: "existing" });
    summary.verdict = "known";
    summary.reasons = [reason];
    yield stamp({ type: "gate", verdict: "known", reasons: [reason], checks: [] });
    return done();
  }
  if (newSeeds.length === 0) {
    const reason = policy === "novel" ? "Within self. No escaped event is above the novelty threshold." : "No escaped event could join the seeds.";
    summary.reasons = [reason];
    yield stamp({ type: "gate", verdict: "reject", reasons: [reason], checks: [] });
    return done();
  }
  yield stamp({
    type: "trace",
    stage: "secondary",
    message: naive
      ? `Control: a primary response to the same ${seeds.length} seeds, from the naive repertoire only.`
      : `Secondary response: re-entering selection from memory antibody ${memoryRuleId} with ${memory.seeds.length} memory seed${memory.seeds.length === 1 ? "" : "s"} and ${newSeeds.length} new.`,
    data: { memorySeeds: [...memSeedIds], newSeeds: summary.secondary.newSeeds },
  });

  // 3. Antigen over every seed, old and new.
  const antigen = extractAntigen({ seeds, self: selfViews, injection: findings.filter((f) => seedIds.has(f.eventId)) });
  yield stamp({ type: "antigen", atoms: antigen.atoms, seedEventIds: [...seedIds] });

  // 4. Mutants of every seed: training set A without the held-out family, certificate set B across all.
  const probe = range(4).map((k) => hash32(`${ctx.seed}:probe:${k}`));
  const applicable = MUTATION_FAMILIES.filter((f) => seeds.some((e) => probe.some((sd) => mutate(e, f, sd).applicable)));
  // A dose's evasion class is learned, so it is never the held-out family.
  const learn = (opts.learnFamilies ?? []).filter((f) => applicable.includes(f));
  const heldOutPool = applicable.filter((f) => !learn.includes(f));
  const heldOut: MutationFamily | null = applicable.length >= 2 && heldOutPool.length > 0 ? rng.fork("held-out").pick(learn.length > 0 ? heldOutPool : applicable) : null;
  const trainingFamilies = applicable.filter((f) => f !== heldOut);
  const seedsA = range(16).map((i) => hash32(`${ctx.seed}:A:${i}`));
  const seedsB = range(48).map((i) => hash32(`${ctx.seed}:B:${i}`));
  const perTraining = ctx.mutants?.trainingPerFamily ?? 8;
  const training = generateMutants(seeds, trainingFamilies.filter((f) => !learn.includes(f)), seedsA, perTraining);
  if (learn.length > 0) {
    const learned = generateMutants(seeds, learn, range(32).map((i) => hash32(`${ctx.seed}:A:${i}`)), perTraining * 2);
    training.mutants.push(...learned.mutants);
    Object.assign(training.perFamily, learned.perFamily);
    summary.secondary.learnedFamilies = [...learn];
    summary.secondary.learnedTrainingVariants = learned.mutants.length;
  }
  const trainingSigs = new Set(training.mutants.map((m) => eventSignature(m.event)));
  const perFamilyB = ctx.mutants?.certificatePerFamily ?? Math.max(12, Math.ceil(40 / Math.max(1, applicable.length)));
  const certificateSet = generateMutants(seeds, MUTATION_FAMILIES, seedsB, perFamilyB, trainingSigs);
  summary.mutantsB = certificateSet;

  // 5. Germinal centre, re-entered from memory (or from the naive repertoire, for the control).
  // Memory first: generation 0 comes from the memory antibody alone; naive proposals join only as
  // immigrants (and refill the population if every memory candidate dies). The control is naive only.
  const naiveProposers = ctx.proposers ?? [immuneProposer()];
  const proposers: Proposer[] = naive ? [...naiveProposers] : [memoryProposer(memGenome)];
  const immigrantProposers: Proposer[] = naive ? [...naiveProposers] : [memoryProposer(memGenome), ...naiveProposers];
  const tSel = now();
  const gc = germinalCentre({
    seeds,
    atoms: antigen.atoms,
    selfViews,
    training,
    trainingFamilies,
    proposers,
    injection: findings,
    rng: rng.fork("germinal-centre"),
    meta: secondaryMeta(memoryRuleId, seeds, newSeeds.length, digest, ctx.seed),
    config: { ...DEFAULT_GC, ...ctx.selection, stopWhenComplete: opts.stopWhenComplete ?? true },
    operators: naive ? OPERATORS : [...OPERATORS, addAlternative],
    immigrantProposers,
  });
  let result: GCResult;
  const born = new Map<string, { parentId: string | null; proposer: ProposerName }>();
  for (;;) {
    const r = await gc.next();
    if (r.done) {
      result = r.value;
      break;
    }
    if (r.value.type === "candidate_born") born.set(r.value.id, { parentId: r.value.parentId, proposer: r.value.proposer });
    yield stamp(r.value);
  }
  /** Root proposer of a candidate's lineage (parents are followed to the first proposal). */
  const origin = (id: string): ProposerName => {
    let cur = born.get(id);
    for (let hops = 0; cur && cur.parentId && hops < 1000; hops++) {
      const up = born.get(cur.parentId);
      if (!up) break;
      cur = up;
    }
    return cur?.proposer ?? "immune";
  };
  summary.secondary.selectionMs = Math.round(now() - tSel);
  summary.secondary.generations = result.generations;
  summary.secondary.born = result.born;
  summary.secondary.firstBindingGeneration = result.firstBindingGeneration ?? null;
  summary.secondary.firstCompleteGeneration = result.firstCompleteGeneration ?? null;
  summary.secondary.bornAtComplete = result.firstCompleteGeneration === null || result.firstCompleteGeneration === undefined ? null : (result.bornAtComplete ?? null);
  let w = result.winner;
  if (w && w.seedHits === seeds.length && ctx.identityWidening !== false) {
    const wide = widenWinner(w, antigen.atoms, selfViews, secondaryMeta(memoryRuleId, seeds, newSeeds.length, digest, ctx.seed));
    if (wide) {
      born.set(wide.cand.id, { parentId: w.cand.id, proposer: "immune" });
      yield stamp({ type: "candidate_born", id: wide.cand.id, yaml: wide.cand.yaml, parentId: w.cand.id, proposer: "immune", operator: "widen_identity", generation: wide.cand.generation });
      result.born++;
      w = wide;
    }
  }
  if (!w || w.seedHits < seeds.length) {
    const why = !w
      ? `No candidate survived. ${result.destroyedSelf} touched self, ${result.destroyedInvalid} were invalid. The memory antibody stays as it was.`
      : `No survivor binds every old and new seed; the best bound ${w.seedHits} of ${seeds.length}. The memory antibody stays as it was.`;
    const verdict = allKnown ? "known" : "reject";
    summary.verdict = verdict;
    summary.reasons = [why];
    yield stamp({ type: "gate", verdict, reasons: [why], checks: [] });
    record("gate", { verdict, incident: digest, reason: why, secondary: true });
    return done();
  }
  summary.secondary.matured = true;
  summary.secondary.winnerOrigin = origin(w.cand.id);
  summary.secondary.fromMemory = summary.secondary.winnerOrigin === "memory";
  const ruleId = w.rule.id;
  const conditions = winnerConditions(w.cand.genome);
  yield stamp({ type: "winner", id: w.cand.id, ruleId, yaml: w.cand.yaml, conditions, fitness: Number(w.fitness.toFixed(4)) });
  const coveredOld = memory.seeds.filter((e) => w.rule.test(e)).length;
  const coveredNew = newSeeds.filter((e) => w.rule.test(e)).length;
  yield stamp({
    type: "memory_matured",
    fromRuleId: memoryRuleId,
    toRuleId: ruleId,
    yaml: w.cand.yaml,
    conditions,
    coveredOld: { caught: coveredOld, total: memory.seeds.length },
    coveredNew: { caught: coveredNew, total: newSeeds.length },
    generations: result.generations,
    firstBindingGeneration: summary.secondary.firstBindingGeneration,
    firstCompleteGeneration: summary.secondary.firstCompleteGeneration,
    born: result.born,
    naive,
    winnerOrigin: summary.secondary.winnerOrigin,
    fromMemory: summary.secondary.fromMemory,
  });
  record("winner", { incident: digest, ruleId, ruleSha256: sha256Hex(w.cand.yaml), candidate: w.cand.id, memoryRuleId, secondary: true });
  summary.ruleId = ruleId;
  summary.yaml = w.cand.yaml;
  summary.rule = w.rule;
  summary.genome = w.cand.genome;

  // 6 to 8. Experiment, gate, certificate (with lineage) and release, shared with respond().
  yield* finishResponse({
    ctx,
    cache,
    stamp,
    record,
    clock,
    gateCfg,
    summary,
    w,
    result,
    seeds,
    incident,
    certificateSet,
    heldOut,
    trainingFamilies,
    allKnown,
    digest,
    seedIds,
    policy,
    seedsA,
    seedsB,
    proposers: immigrantProposers,
    lineage: {
      response: "secondary",
      memoryRuleId,
      memoryRuleSha256: sha256Hex(memory.yaml),
      memoryCertificateSha256: memory.certificateSha256 ?? null,
      memorySeedIds: [...memSeedIds],
      newSeedIds: summary.secondary.newSeeds,
      winnerOrigin: summary.secondary.winnerOrigin ?? "immune",
      naiveControl: naive,
      ...(learn.length > 0 ? { learnedFamilies: [...learn] } : {}),
    },
    knownReasons: ["Known. The existing rules already catch every event the memory antibody missed, so this version was matured for the benchmark only and is not deployed."],
  });
  summary.secondary.qualityPass = qualityPass(summary);
  summary.memory = memoryFromSummary(summary, memory);
  return done();
}

// ------------------------------------------------------------------ the visitor's dose

/**
 * The process event a visitor's edited command line would produce: the real source event with only
 * CommandLine replaced (and Image, if given), marked as visitor-derived. Every other field, from
 * the parent process to the integrity level, is the real event's.
 */
export function variantEvent(source: ProcEvent, commandLine: string, opts: { image?: string } = {}): ProcEvent {
  const fields: string[] = [];
  if (commandLine !== source.CommandLine) fields.push("CommandLine");
  if (opts.image !== undefined && opts.image !== source.Image) fields.push("Image");
  const e: ProcEvent = {
    ...source,
    id: "v" + sha256Hex(`${source.id}|${opts.image ?? ""}|${commandLine}`).slice(0, 15),
    CommandLine: commandLine,
    _source: `visitor:${source._source}`,
    _label: "unknown",
    _visitor: { sourceId: source.id, fields },
  };
  if (opts.image !== undefined) e.Image = opts.image;
  delete e._split;
  delete e._count;
  delete e._mutation;
  return e;
}

export interface VariantVerdict {
  event: ProcEvent;
  /** The antibody binds the variant (every AND clause has a matching alternative). */
  bound: boolean;
  ruleId: string;
  /** Per detection item of the antibody (the paratope loops), whether it matches the variant. */
  conditions: (WinnerCondition & { bound: boolean })[];
  /** Per AND clause: whether any of its alternatives matches. */
  clauses: boolean[];
  /** Existing rules that fire on the variant (when a ruleset is given). */
  knownBy: string[] | null;
  injections: InjectionFinding[];
  novelty: Novelty | null;
  /** Wall time of this evaluation on this machine. */
  ms: number;
  /** extension (round 3): is the variant still the source event's attack (see relate.ts). */
  relation?: Relatedness;
  /** extension (round 3): bound by an antibody that counts (one the gate did not reject). A rejected antibody never catches anything. */
  counts?: boolean;
}

interface CompiledAntibody {
  rule: CompiledRule;
  genome: Genome;
  conditions: WinnerCondition[];
  geneTests: ((e: ProcEvent) => boolean)[][];
}
const antibodyCache = new Map<string, CompiledAntibody>();

function compiledAntibody(yaml: string, genome?: Genome): CompiledAntibody {
  let c = antibodyCache.get(yaml);
  if (c) return c;
  const g = genome ?? genomeFromYaml(yaml);
  c = { rule: compileRule(parseSigma(yaml)), genome: g, conditions: winnerConditions(g), geneTests: g.clauses.map((cl) => cl.genes.map(geneTest)) };
  if (antibodyCache.size >= 64) antibodyCache.delete(antibodyCache.keys().next().value!);
  antibodyCache.set(yaml, c);
  return c;
}

/**
 * Does the antibody bind the event a visitor's edited command line would produce? Fast: the
 * antibody is compiled once and cached, so a call is a handful of string tests, plus the existing
 * ruleset, the injection scan and the novelty score when asked for.
 */
export function evaluateVariant(
  antibody: MemoryAntibody | { yaml: string; genome?: Genome },
  source: ProcEvent,
  commandLine: string,
  opts: { ruleset?: Ruleset; baseline?: Baseline; image?: string } = {},
): VariantVerdict {
  const t0 = performance.now();
  const ab = compiledAntibody(antibody.yaml, antibody.genome);
  const event = variantEvent(source, commandLine, opts.image !== undefined ? { image: opts.image } : {});
  const hits = ab.geneTests.map((tests) => tests.map((t) => t(event)));
  const clauses = hits.map((h) => h.some(Boolean));
  const flat = hits.flat();
  const conditions = ab.conditions.map((c, i) => ({ ...c, bound: flat[i] ?? false }));
  const bound = ab.rule.test(event);
  const verdict = "verdict" in antibody ? (antibody as MemoryAntibody).verdict : undefined;
  return {
    event,
    bound,
    ruleId: ab.rule.id,
    conditions,
    clauses,
    knownBy: opts.ruleset ? opts.ruleset.matchAll(event) : null,
    injections: scanInjection(event),
    novelty: opts.baseline ? noveltyScore(opts.baseline, event) : null,
    ms: Number((performance.now() - t0).toFixed(3)),
    relation: relatedness(source, event),
    counts: bound && antibodyCounts({ verdict }),
  };
}

/** Seeds of a memory antibody that a clause misses: exported for the bench's exposure curve. */
export function memoryMisses(memory: MemoryAntibody, events: readonly ProcEvent[]): ProcEvent[] {
  const g = memory.genome ?? genomeFromYaml(memory.yaml);
  return events.filter((e) => g.clauses.some((cl) => missedBy(cl, [e]).length > 0));
}
