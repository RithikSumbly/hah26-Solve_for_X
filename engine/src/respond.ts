// respond(): the immune response as an async stream of ImmuneEvents (CONTRACT section 4).
// innate scan -> antigen -> mutants -> germinal centre -> winner -> experiment -> gate ->
// certificate -> ring. Deterministic given ctx.seed when no model proposer is configured; the
// only non-deterministic values are the t stamps, the certificate time and measured run times.
// Browser-safe: no Node imports.
import { type AttackTags, attackTags, tagOf } from "./attack.ts";
import { atomGene, compileGene, extractAntigen, isAnchorAtom, seedPrograms } from "./antigen.ts";
import { type Baseline, noveltyScore } from "./baseline/index.ts";
import { appendLedger } from "./cert/ledger.ts";
import { signCertificate } from "./cert/index.ts";
import { newRingState, promote, recommendContainment } from "./cert/rings.ts";
import { type HoldoutAccess, type RulesetHoldoutFacts, measureRuleset, runExperiment } from "./experiment.ts";
import { DEFAULT_GATE, evaluateGate, gateConfigSha256, type GateConfig } from "./gate.ts";
import { scanInjection } from "./inject.ts";
import { type MutantSet, eventSignature, generateMutants, mutate } from "./mutate/index.ts";
import { immuneProposer } from "./proposers/immune.ts";
import type { Proposer } from "./proposers/types.ts";
import { DEFAULT_GC, type GCConfig, type GCResult, germinalCentre } from "./select/index.ts";
import type { CompiledRule } from "./sigma/compile.ts";
import { canonicalGenomeKey, genomeComplexity, renderRule, type RuleMeta, winnerConditions } from "./sigma/render.ts";
import { compileRule } from "./sigma/compile.ts";
import { parseSigma } from "./sigma/parse.ts";
import { normalizeGenome, widenIdentity } from "./select/operators.ts";
import type { Ruleset } from "./sigma/ruleset.ts";
import { EventView } from "./sigma/view.ts";
import type {
  Atom,
  Certificate,
  CertificateBody,
  CorpusFileRef,
  ExperimentMetrics,
  Genome,
  ImmuneEvent,
  ImmuneEventBody,
  LedgerEntry,
  MutationFamily,
  Novelty,
  ProcEvent,
} from "./types.ts";
import { MUTATION_FAMILIES } from "./types.ts";
import { canonicalJson, sha256Hex, uuidV5 } from "./util/hash.ts";
import { Rng, hash32 } from "./util/prng.ts";
import { basename, fmtInt, programIdentity } from "./util/text.ts";
import { baseRateOf } from "./baserate.ts";
import { scoreStp } from "./stp.ts";
import { ENGINE_NAME, ENGINE_VERSION } from "./version.ts";

export interface ContextCache {
  selfViews?: EventView[];
  facts?: RulesetHoldoutFacts;
}

export interface ImmuneContext {
  /** Seeds every random choice in the response. */
  seed: number;
  /** Fitted on benign training events only (fitBaseline). */
  baseline: Baseline;
  /** Self: benign training events used for negative selection and atom self-frequency. */
  self: readonly ProcEvent[];
  /** Benign holdout behind a guard; only the experiment reads it. */
  holdout: HoldoutAccess;
  /** The existing ruleset (SigmaHQ), compiled. */
  ruleset: Ruleset;
  gate?: GateConfig;
  /** 32-byte Ed25519 secret key (hex or bytes). Without it the certificate body is computed but unsigned. */
  signingKey?: string | Uint8Array | null;
  /** Hashes of the corpus files the context was built from, for the certificate. */
  corpus?: CorpusFileRef[];
  /** Defaults to [immuneProposer()]. */
  proposers?: Proposer[];
  /** "reported" (default): breed for any incident event the ruleset misses. "novel": only for events the innate layer flags. */
  policy?: "reported" | "novel";
  selection?: Partial<GCConfig>;
  mutants?: { trainingPerFamily?: number; certificatePerFamily?: number };
  /** Bench only: breed even when the ruleset already catches the incident. The verdict stays "known". */
  benchmarkKnown?: boolean;
  /**
   * extension (round 3): widen the winner's program identity to "PE name or the program named in a
   * command line" (select/operators.ts widenIdentity), re-checked against self. Default on; chosen
   * on the tuning half of techniques only (BUILD_LOG round 3).
   */
  identityWidening?: boolean;
  /**
   * extension (round 4, N10): where self came from, stated in every certificate. Default: not
   * stated, which the certificate says in words.
   */
  selfProvenance?: string;
  /** extension (round 4): at most this many antigen groups are bred per response (default DEFAULT_MAX_GROUPS). */
  maxGroups?: number;
  /**
   * extension (round 6): ATT&CK technique ids from the threat report the incident was simulated
   * from (the intel pipeline sets it per TDO). They tag the bred rule, with source "intel-tdo".
   */
  attackTechniques?: readonly string[];
  now?: () => number;
  clock?: () => Date;
  ledger?: LedgerEntry[];
  cache?: ContextCache;
}

export interface ResponseSummary {
  verdict: "shadow" | "reject" | "known";
  reasons: string[];
  seeds: ProcEvent[];
  ruleId: string | null;
  yaml: string | null;
  rule: CompiledRule | null;
  genome: Genome | null;
  certificate: Certificate | null;
  body: CertificateBody | null;
  metrics: ExperimentMetrics | null;
  mutantsB: MutantSet | null;
  mutantOutcomes: { id: string; parentId: string; family: MutationFamily; caught: boolean; sigmahq: string[] }[];
  novelty: { eventId: string; novelty: Novelty; knownBy: string[] }[];
  /**
   * extension (round 4, N1): the antigen group this summary describes (0 is the most novel). The
   * top-level fields of respond()'s summary are group 0's; every group bred is in groups.
   */
  group?: number;
  /** extension (round 4): one summary per antigen group bred, in order; groups[0] is the top level. */
  groups?: ResponseSummary[];
  /** extension (round 4): later groups not bred because a rule released earlier in the response binds every event. */
  skippedGroups?: { group: number; eventIds: string[]; boundBy: string[] }[];
  /** extension (round 4): unknown events past the group cap; nothing was bred for them, they need their own response. */
  uncovered?: string[];
  /** extension (round 4): per incident event, the group that seeded it and the released rules that bind it. */
  coverage?: CoverageEntry[];
}

const range = (n: number) => Array.from({ length: n }, (_, i) => i);

/** Program identity of an event (programIdentity; the name earlier rounds exported). */
export const identity = (e: ProcEvent): string => programIdentity(e);
export { programIdentity };

/**
 * Seed events must share an antigen. Starting from the most novel unknown event, an event of
 * the same program joins the seeds only if it still shares at least one distinctive behaviour
 * atom (an anchor: general command-line behaviour that never fires on self, not a program name,
 * not a parent, not generic syntax, not an instance of the run) with every seed so far. Events
 * that do not fit are left for another response rather than forcing a generic rule.
 */
export function chooseSeeds(index: ProcEvent, sameProgram: readonly ProcEvent[], selfViews: readonly EventView[]): ProcEvent[] {
  const first = extractAntigen({ seeds: [index], self: selfViews });
  const programs = seedPrograms([index]);
  let shared = first.atoms.filter((a) => isAnchorAtom(a) && a.selfHits === 0 && (a.source === "mismatch" || !programs.has(a.value.toLowerCase())));
  if (shared.length === 0) return [index];
  const tests = new Map(shared.map((a) => [a.id, compileGene(atomGene(a))]));
  const seeds = [index];
  for (const e of sameProgram) {
    if (e.id === index.id) continue;
    const v = new EventView(e);
    const keep = shared.filter((a) => tests.get(a.id)!.testView(v));
    if (keep.length > 0) {
      seeds.push(e);
      shared = keep;
    }
  }
  return seeds;
}

export function ruleMeta(seeds: readonly ProcEvent[], digest: string, responseSeed: number, attack?: AttackTags | null): (g: Genome) => RuleMeta {
  const img = basename(seeds[0]!.Image) || "process";
  // Without a stated source, the incident's own label (the behaviour before round 6).
  const tags = attack !== undefined ? (attack?.techniques.map(tagOf) ?? []) : (seeds.find((e) => e._technique)?._technique ? [`attack.${seeds.find((e) => e._technique)!._technique!.toLowerCase()}`] : []);
  return (genome) => ({
    id: uuidV5(`${digest}|${canonicalGenomeKey(genome)}`),
    title: `Foreign ${img} behaviour from incident ${digest.slice(0, 8)}`,
    description: `Bred by Mithridate from ${seeds.length} seed event${seeds.length > 1 ? "s" : ""} of incident ${digest.slice(0, 12)}. Destroyed on any hit against benign training events, then dosed with behaviour-preserving variants.`,
    author: `Mithridate engine ${ENGINE_VERSION} (response seed ${responseSeed})`,
    tags,
    level: "medium",
    falsepositives: ["None in benign training events (negative selection). Holdout results are in the certificate."],
  });
}

export async function* respond(incident: readonly ProcEvent[], ctx: ImmuneContext): AsyncGenerator<ImmuneEvent, ResponseSummary> {
  if (incident.length === 0) throw new Error("respond: the incident has no events");
  const now = ctx.now ?? (() => performance.now());
  const clock = ctx.clock ?? (() => new Date());
  const t0 = now();
  const stamp = (b: ImmuneEventBody): ImmuneEvent => ({ ...b, t: Math.round(now() - t0) }) as ImmuneEvent;
  const rng = new Rng(ctx.seed, "respond");
  const cache = ctx.cache ?? (ctx.cache = {});
  const selfViews = cache.selfViews ?? (cache.selfViews = ctx.self.map((e) => new EventView(e)));
  const gateCfg = ctx.gate ?? DEFAULT_GATE;
  const policy = ctx.policy ?? "reported";
  const ledger = ctx.ledger;
  const record = (kind: string, data: unknown) => {
    if (ledger) appendLedger(ledger, { kind, data, time: clock().toISOString() });
  };
  const digest = sha256Hex(canonicalJson(incident.map((e) => ({ ...e }))));
  const summary: ResponseSummary = {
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
  };

  // 1. Innate layer: injection scan, novelty, existing rules.
  const findings = incident.flatMap((e) => scanInjection(e));
  for (const f of findings) yield stamp({ type: "injection_found", eventId: f.eventId, field: f.field, excerpt: f.excerpt, pattern: f.pattern });
  const scored = incident.map((e) => ({ e, novelty: noveltyScore(ctx.baseline, e), known: ctx.ruleset.matchAll(e) }));
  summary.novelty = scored.map((s) => ({ eventId: s.e.id, novelty: s.novelty, knownBy: s.known }));
  const unknown = scored.filter((s) => s.known.length === 0);
  const allKnown = unknown.length === 0;
  let pool = policy === "novel" ? unknown.filter((s) => s.novelty.novel) : unknown;
  if (allKnown && ctx.benchmarkKnown) pool = scored;
  // Round 4 (N1): every antigen group of the incident is bred, not only the most novel one. A
  // benign-looking or more novel decoy beside the payload gets its own group; it cannot take the
  // response away from the payload.
  const plan = partitionIncident(pool.map((s) => ({ e: s.e, score: s.novelty.score })), selfViews, ctx.maxGroups ?? DEFAULT_MAX_GROUPS);
  const seeds = plan.groups[0] ?? [];
  const seedIds = new Set(plan.groups.flat().map((e) => e.id));
  summary.seeds = seeds;
  for (const s of scored) yield stamp({ type: "detected", event: s.e, novelty: s.novelty, knownBy: s.known, target: seedIds.has(s.e.id) });
  record("detected", { incident: digest, events: incident.length, unknown: unknown.length, seeds: [...seedIds], groups: plan.groups.map((g) => g.map((e) => e.id)) });

  if (allKnown) {
    for (const s of scored) yield stamp({ type: "bound", eventId: s.e.id, ruleId: s.known[0]!, by: "existing" });
    const ids = [...new Set(scored.flatMap((s) => s.known))];
    const reason = `Known. ${fmtInt(ctx.ruleset.rules.length)} existing rules already catch every event of this incident (${ids.length} rule${ids.length > 1 ? "s" : ""} fired). No duplicate deployed.`;
    if (!ctx.benchmarkKnown) {
      summary.verdict = "known";
      summary.reasons = [reason];
      summary.coverage = coverageOf(scored, [], []);
      yield stamp({ type: "gate", verdict: "known", reasons: [reason], checks: [] });
      record("gate", { verdict: "known", incident: digest });
      return summary;
    }
    yield stamp({ type: "trace", stage: "benchmark", message: `${reason} Breeding anyway for the benchmark; nothing will be deployed.` });
  }
  if (seeds.length === 0) {
    const reason = policy === "novel"
      ? `Within self. ${unknown.length} event${unknown.length === 1 ? "" : "s"} missed by the existing rules, none above the novelty threshold.`
      : "No event to respond to.";
    summary.reasons = [reason];
    summary.coverage = coverageOf(scored, [], []);
    yield stamp({ type: "gate", verdict: "reject", reasons: [reason], checks: [] });
    return summary;
  }
  if (plan.groups.length > 1) {
    yield stamp({
      type: "trace",
      stage: "targets",
      message: `${plan.groups.length} antigen groups in this incident (different programs, or the same program without a shared behaviour). Each is bred as its own response.`,
      data: plan.groups.map((g) => g.map((e) => e.id)),
    });
  }
  if (plan.uncovered.length > 0) {
    yield stamp({
      type: "trace",
      stage: "targets",
      message: `${plan.uncovered.length} other unknown event${plan.uncovered.length > 1 ? "s" : ""} were not bred in this response (at most ${ctx.maxGroups ?? DEFAULT_MAX_GROUPS} groups per response). They are listed as uncovered and need a response of their own.`,
      data: plan.uncovered.map((e) => e.id),
    });
  }

  const results: ResponseSummary[] = [];
  const released: CompiledRule[] = [];
  const skipped: { group: number; eventIds: string[]; boundBy: string[] }[] = [];
  for (let k = 0; k < plan.groups.length; k++) {
    const groupSeeds = plan.groups[k]!;
    // A later group whose every event a rule released earlier in this response already binds is not bred again.
    if (k > 0) {
      const by = groupSeeds.map((e) => released.filter((r) => r.test(e)).map((r) => r.id));
      if (by.every((ids) => ids.length > 0)) {
        const ids = [...new Set(by.flat())];
        skipped.push({ group: k, eventIds: groupSeeds.map((e) => e.id), boundBy: ids });
        yield stamp({ type: "trace", stage: "targets", group: k, message: `Group ${k + 1}: already bound by ${ids.join(", ")}, released earlier in this response. Not bred again.`, data: groupSeeds.map((e) => e.id) });
        continue;
      }
    }
    const gs = emptySummary();
    gs.group = k;
    gs.novelty = summary.novelty;
    gs.seeds = groupSeeds;
    const gstamp = (b: ImmuneEventBody): ImmuneEvent => stamp({ ...b, group: k } as ImmuneEventBody);
    yield* breedGroup({
      ctx, cache, stamp: gstamp, record: (kind, data) => record(kind, { group: k, ...(data as object) }), clock, gateCfg, summary: gs, seeds: groupSeeds,
      incident, findings, selfViews, allKnown, digest, policy, // Each group starts from the same seeded stream, so a group is bred exactly as it would be alone.
      rng: k === 0 ? rng : new Rng(ctx.seed, "respond"), group: k,
    });
    results.push(gs);
    if (gs.verdict === "shadow" && gs.rule) {
      released.push(gs.rule);
      // Other incident events this released rule binds, beyond its own seeds.
      const own = new Set(groupSeeds.map((e) => e.id));
      for (const s of scored) if (!own.has(s.e.id) && s.known.length === 0 && gs.rule.test(s.e)) yield gstamp({ type: "bound", eventId: s.e.id, ruleId: gs.rule.id, by: "candidate" });
    }
  }
  const primary = results[0]!;
  Object.assign(summary, { ...primary, novelty: summary.novelty, group: 0 });
  summary.groups = results;
  summary.skippedGroups = skipped;
  summary.uncovered = plan.uncovered.map((e) => e.id);
  summary.coverage = coverageOf(scored, results, plan.groups);
  if (results.length > 1) {
    const counts = results.map((r) => `group ${(r.group ?? 0) + 1} ${r.verdict}${r.ruleId ? ` (${r.ruleId})` : ""}`).join("; ");
    yield stamp({ type: "trace", stage: "groups", message: `Bred ${results.length} groups: ${counts}.`, data: summary.coverage });
  }
  return summary;
}

export const SELF_PROVENANCE_UNSTATED =
  "Not stated. Self is the benign events given to the engine; nothing says they are this organisation's own recent telemetry, so zero self hits say nothing about software self never saw.";

/** Certificate facts about self (N10): its size, its sources and its stated provenance. */
export function selfFacts(ctx: ImmuneContext): NonNullable<CertificateBody["corpus"]["self"]> {
  const by = new Map<string, number>();
  for (const e of ctx.self) by.set(e._source, (by.get(e._source) ?? 0) + 1);
  const sources = [...by].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, 12).map(([source, events]) => ({ source, events }));
  return { events: ctx.self.length, sources, provenance: ctx.selfProvenance ?? SELF_PROVENANCE_UNSTATED };
}

/** Per-family recall on the fresh variants, and the families the rule is blind to (variants tested, none caught). */
export function familyRecallOf(metrics: ExperimentMetrics): NonNullable<CertificateBody["familyRecall"]> {
  const perFamily = metrics.mutants.perFamily.filter((f) => f.tested > 0).map((f) => ({ family: f.family, heldOut: f.heldOut, tested: f.tested, caught: f.caught, recall: f.recall }));
  const blind = perFamily.filter((f) => f.caught === 0);
  return {
    perFamily,
    blindFamilies: blind.map((f) => f.family),
    warnings: blind.map((f) => `blind family: ${f.family} (0 of ${f.tested} fresh variants caught${f.heldOut ? ", the held-out family" : ""})`),
  };
}

const raw = (e: ProcEvent) => (typeof e._count === "number" && e._count > 0 ? e._count : 1);
const hostsOf = (events: readonly ProcEvent[]) => [...new Set(events.map((e) => e.Computer).filter((c): c is string => !!c))].sort();

/** What the certificate was measured on, from this run's own events (see CertificateBody.scope). */
export function scopeOf(ctx: ImmuneContext, metrics: ExperimentMetrics, holdoutHosts: string[]): NonNullable<CertificateBody["scope"]> {
  return {
    telemetry: { source: "Sysmon EID 1", platform: "Windows" },
    baseline: {
      train: { events: ctx.self.length, rawOccurrences: ctx.self.reduce((n, e) => n + raw(e), 0), hosts: hostsOf(ctx.self) },
      holdout: { events: metrics.holdout.events, rawOccurrences: metrics.holdout.weighted.events, hosts: holdoutHosts },
    },
    familiesTested: metrics.mutants.perFamily.filter((f) => f.tested > 0).map((f) => f.family),
    familiesNotApplicable: metrics.mutants.perFamily.filter((f) => f.tested === 0).map((f) => f.family),
  };
}

/** Default cap on antigen groups bred in one response; the rest are reported as uncovered. */
export const DEFAULT_MAX_GROUPS = 8;

/**
 * Splits the events a response may breed for into antigen groups (round 4, N1). Starting from the
 * most novel event not yet grouped, chooseSeeds gathers the events of the same program that share
 * a distinctive behaviour with it; the next group starts from the most novel event left. Order is
 * deterministic (score, then input order). Groups past maxGroups are returned as uncovered.
 */
export function partitionIncident(pool: readonly { e: ProcEvent; score: number }[], selfViews: readonly EventView[], maxGroups = DEFAULT_MAX_GROUPS): { groups: ProcEvent[][]; uncovered: ProcEvent[] } {
  let remaining = pool.slice();
  const groups: ProcEvent[][] = [];
  while (remaining.length > 0 && groups.length < Math.max(1, maxGroups)) {
    let index = remaining[0]!;
    for (const s of remaining) if (s.score > index.score) index = s;
    const sameProgram = remaining
      .filter((s) => identity(s.e) === identity(index.e))
      .sort((a, b) => b.score - a.score || (a.e.id < b.e.id ? -1 : 1))
      .map((s) => s.e);
    const seeds = chooseSeeds(index.e, sameProgram, selfViews);
    groups.push(seeds);
    const taken = new Set(seeds.map((e) => e.id));
    remaining = remaining.filter((s) => !taken.has(s.e.id));
  }
  return { groups, uncovered: remaining.map((s) => s.e) };
}

/** Per-event outcome of a response: which group seeded it and which released rules bind it. */
export interface CoverageEntry {
  eventId: string;
  /** Existing (SigmaHQ) rules that fire on it. */
  knownBy: string[];
  /** Index of the antigen group that seeded it, or null when it seeded none. */
  group: number | null;
  /** Verdict of that group, or null. */
  verdict: ResponseSummary["verdict"] | null;
  /** Rules released to shadow by this response that fire on it (its own group's or another's). */
  boundBy: string[];
}

function coverageOf(scored: readonly { e: ProcEvent; known: string[] }[], results: readonly ResponseSummary[], groups: readonly ProcEvent[][]): CoverageEntry[] {
  const groupOf = new Map<string, number>();
  groups.forEach((g, k) => g.forEach((e) => groupOf.set(e.id, k)));
  const verdictOf = new Map(results.map((r) => [r.group ?? 0, r.verdict] as const));
  const releasedRules = results.filter((r) => r.verdict === "shadow" && r.rule).map((r) => r.rule!);
  return scored.map((s) => {
    const g = groupOf.get(s.e.id);
    return {
      eventId: s.e.id,
      knownBy: [...s.known],
      group: g ?? null,
      verdict: g === undefined ? null : (verdictOf.get(g) ?? null),
      boundBy: [...new Set(releasedRules.filter((r) => r.test(s.e)).map((r) => r.id))],
    };
  });
}

function emptySummary(): ResponseSummary {
  return {
    verdict: "reject", reasons: [], seeds: [], ruleId: null, yaml: null, rule: null, genome: null, certificate: null,
    body: null, metrics: null, mutantsB: null, mutantOutcomes: [], novelty: [],
  };
}

interface GroupInput {
  ctx: ImmuneContext;
  cache: ContextCache;
  stamp: (b: ImmuneEventBody) => ImmuneEvent;
  record: (kind: string, data: unknown) => void;
  clock: () => Date;
  gateCfg: GateConfig;
  summary: ResponseSummary;
  seeds: ProcEvent[];
  incident: readonly ProcEvent[];
  findings: ReturnType<typeof scanInjection>;
  selfViews: readonly EventView[];
  allKnown: boolean;
  digest: string;
  policy: "reported" | "novel";
  rng: Rng;
  group: number;
}

/** Steps 2 to 8 of a response for one antigen group: antigen, mutants, germinal centre, winner, then finishResponse. */
async function* breedGroup(a: GroupInput): AsyncGenerator<ImmuneEvent, void> {
  const { ctx, cache, stamp, record, clock, gateCfg, summary, seeds, incident, findings, selfViews, allKnown, digest, policy, rng } = a;
  const seedIds = new Set(seeds.map((e) => e.id));
  // 2. Antigen.
  const antigen = extractAntigen({ seeds, self: selfViews, injection: findings.filter((f) => seedIds.has(f.eventId)) });
  yield stamp({ type: "antigen", atoms: antigen.atoms, seedEventIds: [...seedIds] });
  if (antigen.lint.length > 0) {
    yield stamp({ type: "trace", stage: "antigen", message: `${antigen.lint.length} atom${antigen.lint.length > 1 ? "s" : ""} dropped because they would tie the rule to one host or run.`, data: antigen.lint });
  }

  const attack = attackTags(seeds, ctx.ruleset, ctx.attackTechniques ? { techniques: ctx.attackTechniques } : null);

  // 3. Mutants: training set A without the held-out family, certificate set B across all families.
  const probe = range(4).map((k) => hash32(`${ctx.seed}:probe:${k}`));
  const applicable = MUTATION_FAMILIES.filter((f) => seeds.some((e) => probe.some((sd) => mutate(e, f, sd).applicable)));
  const heldOut: MutationFamily | null = applicable.length >= 2 ? rng.fork("held-out").pick(applicable) : null;
  const trainingFamilies = applicable.filter((f) => f !== heldOut);
  const seedsA = range(16).map((i) => hash32(`${ctx.seed}:A:${i}`));
  const seedsB = range(48).map((i) => hash32(`${ctx.seed}:B:${i}`));
  const training = generateMutants(seeds, trainingFamilies, seedsA, ctx.mutants?.trainingPerFamily ?? 8);
  const trainingSigs = new Set(training.mutants.map((m) => eventSignature(m.event)));
  // At least 12 fresh variants per family, more when few families apply, so the certificate can
  // reach the 30-variant floor; a family with few distinct variants simply yields fewer.
  const perFamilyB = ctx.mutants?.certificatePerFamily ?? Math.max(12, Math.ceil(40 / Math.max(1, applicable.length)));
  const certificateSet = generateMutants(seeds, MUTATION_FAMILIES, seedsB, perFamilyB, trainingSigs);
  summary.mutantsB = certificateSet;
  yield stamp({
    type: "trace",
    stage: "mutants",
    message: `${training.mutants.length} training variants in ${trainingFamilies.length} families (seed set A); ${certificateSet.mutants.length} fresh variants for the certificate (seed set B). Held out: ${heldOut ?? "none"}.`,
    data: { applicable, heldOut, trainingFamilies },
  });

  // 4. Germinal centre.
  const proposers = ctx.proposers ?? [immuneProposer()];
  const gc = germinalCentre({
    seeds,
    atoms: antigen.atoms,
    selfViews,
    training,
    trainingFamilies,
    proposers,
    injection: findings,
    rng: rng.fork("germinal-centre"),
    meta: ruleMeta(seeds, digest, ctx.seed, attack),
    config: { ...DEFAULT_GC, ...ctx.selection },
  });
  let result: GCResult;
  for (;;) {
    const r = await gc.next();
    if (r.done) {
      result = r.value;
      break;
    }
    yield stamp(r.value);
  }
  let w = result.winner;
  if (!w || w.seedHits < seeds.length) {
    const why = !w
      ? result.born === 0
        ? "No behaviour to anchor a rule: the seed events' command lines carry no switch, verb, script call or registry target that is specific and silent on self. Program names, parent processes, generic syntax and this run's own strings cannot anchor a rule."
        : `No candidate survived. ${result.destroyedSelf} touched self, ${result.destroyedInvalid} were invalid.`
      : `No survivor binds every seed event; the best caught ${w.seedHits} of ${seeds.length}.`;
    // A known incident stays known: the existing rules cover it whatever the comparison breeding found.
    const verdict = allKnown ? "known" : "reject";
    const reasons = allKnown ? ["Known. The existing rules already catch the original incident; nothing is deployed.", `For comparison: ${why}`] : [why];
    summary.verdict = verdict;
    summary.reasons = reasons;
    yield stamp({ type: "gate", verdict, reasons, checks: [] });
    record("gate", { verdict, incident: digest, reason: why });
    return;
  }
  if (ctx.identityWidening !== false) {
    const wide = widenWinner(w, antigen.atoms, selfViews, ruleMeta(seeds, digest, ctx.seed, attack));
    if (wide) {
      yield stamp({ type: "candidate_born", id: wide.cand.id, yaml: wide.cand.yaml, parentId: w.cand.id, proposer: "immune", operator: "widen_identity", generation: wide.cand.generation });
      result.born++;
      w = wide;
    }
  }
  const ruleId = w.rule.id;
  yield stamp({ type: "winner", id: w.cand.id, ruleId, yaml: w.cand.yaml, conditions: winnerConditions(w.cand.genome), fitness: Number(w.fitness.toFixed(4)) });
  record("winner", { incident: digest, ruleId, ruleSha256: sha256Hex(w.cand.yaml), candidate: w.cand.id });
  summary.ruleId = ruleId;
  summary.yaml = w.cand.yaml;
  summary.rule = w.rule;
  summary.genome = w.cand.genome;

  yield* finishResponse({
    ctx, cache, stamp, record, clock, gateCfg, summary, w, result, seeds, incident, certificateSet, heldOut, trainingFamilies,
    allKnown, digest, seedIds, policy, seedsA, seedsB, proposers, attack,
  });
}

/**
 * The winner with its program identity widened (widenIdentity), when that changes it and the
 * widened rule still fires on no self event. Every seed and variant the winner bound stays bound
 * (the edit only adds alternatives); training recall is recomputed by the experiment.
 */
export function widenWinner(w: NonNullable<GCResult["winner"]>, atoms: readonly Atom[], selfViews: readonly EventView[], meta: (g: Genome) => RuleMeta): NonNullable<GCResult["winner"]> | null {
  const g = widenIdentity(w.cand.genome, atoms);
  if (!g) return null;
  const genome = normalizeGenome(g);
  let rule: CompiledRule;
  let yaml: string;
  try {
    yaml = renderRule(meta(genome), genome);
    rule = compileRule(parseSigma(yaml));
  } catch {
    return null;
  }
  for (const v of selfViews) if (rule.testView(v)) return null;
  return {
    ...w,
    cand: { ...w.cand, id: `${w.cand.id}-wide`, genome, yaml, parentId: w.cand.id, operator: "widen_identity" },
    rule,
    complexity: genomeComplexity(genome).complexity,
  };
}

/** What finishResponse needs from a response that has a winner binding every seed. */
export interface FinishInput {
  ctx: ImmuneContext;
  cache: ContextCache;
  stamp: (b: ImmuneEventBody) => ImmuneEvent;
  record: (kind: string, data: unknown) => void;
  clock: () => Date;
  gateCfg: GateConfig;
  summary: ResponseSummary;
  w: NonNullable<GCResult["winner"]>;
  result: GCResult;
  seeds: readonly ProcEvent[];
  incident: readonly ProcEvent[];
  certificateSet: MutantSet;
  heldOut: MutationFamily | null;
  trainingFamilies: readonly MutationFamily[];
  allKnown: boolean;
  digest: string;
  seedIds: ReadonlySet<string>;
  policy: "reported" | "novel";
  seedsA: number[];
  seedsB: number[];
  proposers: readonly Proposer[];
  /** Secondary responses record the memory antibody they matured from. */
  lineage?: CertificateBody["lineage"];
  /** Reason lines used instead of the default "known" wording when allKnown. */
  knownReasons?: string[];
  /** extension (round 6): where the rule's ATT&CK tags came from (attackTags), recorded in the certificate. */
  attack?: AttackTags | null;
}

/**
 * Steps 5 to 8 of a response, shared by respond() and respondSecondary(): the experiment (the only
 * stage that reads the holdout), the gate, the certificate, and release to shadow when allowed.
 */
export async function* finishResponse(a: FinishInput): AsyncGenerator<ImmuneEvent, void> {
  const { ctx, cache, stamp, record, clock, gateCfg, summary, w, result, seeds, incident, certificateSet, heldOut, trainingFamilies, allKnown, digest, seedIds, policy, seedsA, seedsB, proposers } = a;
  const ruleId = w.rule.id;
  // 5. Experiment (the only stage that reads the holdout).
  const { metrics, extras } = runExperiment({
    rule: w.rule,
    complexity: { complexity: w.complexity, genes: w.cand.genome.clauses.reduce((a, c) => a + c.genes.length, 0), values: w.cand.genome.clauses.reduce((a, c) => a + c.genes.reduce((b, g) => b + g.values.length, 0), 0) },
    seeds,
    incident,
    mutantsB: certificateSet,
    heldOutFamily: heldOut,
    trainingFamilies,
    holdout: ctx.holdout,
    ruleset: ctx.ruleset,
    facts: () => cache.facts ?? (cache.facts = measureRuleset(ctx.ruleset, ctx.holdout.read("experiment"))),
  });
  summary.metrics = metrics;
  summary.mutantOutcomes = extras.mutantOutcomes;
  yield stamp({ type: "experiment", metrics });

  // 6. Gate.
  let gate = evaluateGate(metrics, gateCfg);
  if (allKnown) {
    gate = {
      verdict: "known",
      reasons: [...(a.knownReasons ?? ["Known. The existing rules already catch the original incident, so this rule was bred for the benchmark only and is not deployed."]), ...gate.reasons.map((r) => `For comparison: ${r}`)],
      checks: gate.checks,
    };
  }

  // 7. Certificate.
  const familyRecall = familyRecallOf(metrics);
  const modelProposer = proposers.find((p) => p.name === "model");
  const body: CertificateBody = {
    schema: "mithridate.certificate/1",
    engine: { name: ENGINE_NAME, version: ENGINE_VERSION },
    rule: { id: ruleId, title: w.rule.title, sha256: sha256Hex(w.cand.yaml), yaml: w.cand.yaml },
    incident: {
      sha256: digest,
      events: incident.length,
      seedEventIds: [...seedIds],
      technique: seeds.find((e) => e._technique)?._technique ?? null,
      source: seeds[0]?._source ?? null,
      derivedFrom: incident.filter((e) => e._mutation).map((e) => ({ eventId: e.id, parentId: e._mutation!.parentId, family: e._mutation!.family, seed: e._mutation!.seed })),
      policy,
      ...(incident.some((e) => e._visitor) ? { visitorDerived: incident.filter((e) => e._visitor).map((e) => ({ eventId: e.id, sourceId: e._visitor!.sourceId, fields: [...e._visitor!.fields] })) } : {}),
    },
    corpus: { files: ctx.corpus ?? [], rulesetSha256: ctx.ruleset.sha256, rulesetRules: ctx.ruleset.rules.length, baselineDigest: ctx.baseline.trainDigest, self: selfFacts(ctx) },
    seeds: { response: ctx.seed, trainingSeeds: seedsA, certificateSeeds: seedsB, heldOutFamily: heldOut, trainingFamilies: [...trainingFamilies] },
    selection: { generations: result.generations, populationSize: (ctx.selection?.populationSize ?? DEFAULT_GC.populationSize), candidatesBorn: result.born, destroyedSelf: result.destroyedSelf, destroyedInvalid: result.destroyedInvalid },
    ...(a.attack ? { attack: { techniques: a.attack.techniques, source: a.attack.source, ...(a.attack.viaRules ? { viaRules: a.attack.viaRules } : {}) } } : {}),
    familyRecall,
    stp: scoreStp(parseSigma(w.cand.yaml)),
    baseRate: baseRateOf(metrics.holdout),
    scope: scopeOf(ctx, metrics, extras.holdoutHosts),
    model: { id: modelProposer ? modelProposer.id : "none", promptSha256: modelProposer?.promptSha256 ?? null },
    metrics,
    gate: { ...gate, configSha256: gateConfigSha256(gateCfg) },
    time: clock().toISOString(),
    ...(a.lineage ? { lineage: a.lineage } : {}),
  };
  const bodySha256 = sha256Hex(canonicalJson(body));
  // Only a rule the gate releases is signed (round 3). A rejected or comparison-only ("known")
  // rule keeps its computed, hashed body, so the experiment stays auditable, but carries no
  // signature anyone could mistake for a release.
  const certificate = ctx.signingKey && gate.verdict === "shadow" ? signCertificate(body, ctx.signingKey) : null;
  summary.certificate = certificate;
  summary.body = body;
  const unsignedReason = certificate
    ? undefined
    : gate.verdict !== "shadow"
      ? `Not signed: only rules the gate releases to shadow are signed, and this verdict is ${gate.verdict}.`
      : "Not signed: no signing key was supplied.";
  yield stamp(certificate ? { type: "certificate", certificate, bodySha256 } : { type: "certificate", certificate: null, unsignedBody: body, bodySha256, unsignedReason: unsignedReason! });
  record("certificate", { ruleId, ruleSha256: body.rule.sha256, bodySha256, signed: certificate !== null, verdict: gate.verdict });

  yield stamp({ type: "gate", verdict: gate.verdict, reasons: gate.reasons, checks: gate.checks });
  record("gate", { ruleId, verdict: gate.verdict });
  summary.verdict = gate.verdict;
  summary.reasons = gate.reasons;

  // 8. Release to shadow (alerting off) when the gate allows it; containment is only recommended.
  if (gate.verdict === "shadow") {
    const t = promote(newRingState(ruleId, { sha256: body.rule.sha256, yaml: w.cand.yaml, certificateSha256: bodySha256 }), { by: "engine", gateVerdict: "shadow", now: clock() });
    yield stamp({ type: "ring", ruleId, from: t.from, to: t.to, needsHuman: t.needsHuman });
    record("ring", { ruleId, from: t.from, to: t.to });
    for (const e of seeds) if (w.rule.test(e)) yield stamp({ type: "bound", eventId: e.id, ruleId, by: "candidate" });
    yield stamp({
      type: "trace",
      stage: "containment",
      message: "Containment is recommended, never automatic. A human approves each action.",
      data: recommendContainment(seeds[0]!, ctx.self, 0),
    });
  }
}
