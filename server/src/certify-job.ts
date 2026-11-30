/**
 * Certification of a proposed Sigma rule, run inside the sandboxed response worker (procworker.ts), so the certificate is signed with
 * the service's certificate-only key like every other certificate, and no feature process ever loads a signing key.
 *
 * Nothing here relaxes a gate: it builds the same context the response worker already holds (the corpus, ruleset, baseline and
 * default gate) and runs the engine's own finishResponse (experiment on the benign holdout, evaluateGate, certificate, signature).
 * What it adds is the step respond() does by breeding: negative selection of THIS rule text against the benign training events
 * (a hit destroys it, as in the germinal centre).
 *
 * Engine internals are imported by path from the engine's own source directory (the worker may read it, and the seam's scan only
 * covers feature folders); a fixture engine without them makes certification refuse, never pass.
 */
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import type { ProcEvent } from "./engine-adapter.ts";
import type { WorkerInit } from "./worker.ts";

export interface CertifyJob {
  yaml: string;
  /** Events the rule must catch (the parent version's certified seeds). */
  required: ProcEvent[];
  /** Stored events to look through when `discover` is set. */
  candidates: ProcEvent[];
  discover: boolean;
  seed: number;
}

export interface CertifyResult {
  verdict: string;
  reasons: string[];
  checks: unknown[];
  metrics: Record<string, unknown> | null;
  certificate: Record<string, unknown> | null;
  body_sha256?: string | null;
  seeds?: { required: number; discovered: number; total: number };
  signed?: boolean;
  negative_selection?: { benign_training_hits: number; event_ids: string[] };
}

type Any = any; // eslint-disable-line @typescript-eslint/no-explicit-any -- engine internals, validated by their output

function readJsonl(file: string): ProcEvent[] {
  const out: ProcEvent[] = [];
  for (const line of fs.readFileSync(file, "utf8").split("\n")) if (line.trim()) out.push(JSON.parse(line) as ProcEvent);
  return out;
}

const fail = (reasons: string[], verdict = "reject", extra: Partial<CertifyResult> = {}): CertifyResult => ({ verdict, reasons, checks: [], metrics: null, certificate: null, ...extra });

export async function certifyProposedRule(init: WorkerInit, ctx: Any, job: CertifyJob): Promise<CertifyResult> {
  const dir = path.dirname(path.resolve(init.engineEntry));
  const imp = (p: string): Promise<Any> => import(pathToFileURL(path.join(dir, p)).href);
  let sigma: Any, respondMod: Any, gateMod: Any, types: Any, mut: Any, prng: Any, hashMod: Any, genomeMod: Any, renderMod: Any;
  try {
    [sigma, respondMod, gateMod, types, mut, prng, hashMod, genomeMod, renderMod] = await Promise.all([
      imp("sigma/index.ts"), imp("respond.ts"), imp("gate.ts"), imp("types.ts"), imp("mutate/index.ts"), imp("util/prng.ts"), imp("util/hash.ts"), imp("sigma/genome.ts"), imp("sigma/render.ts"),
    ]);
  } catch (e) {
    return fail([`The engine in this deployment cannot certify a proposed rule: ${String((e as Error).message).split("\n")[0]!.slice(0, 200)}.`], "unavailable");
  }
  if (typeof respondMod.finishResponse !== "function" || typeof gateMod.evaluateGate !== "function") return fail(["The engine in this deployment has no certification entry point."], "unavailable");
  const { parseSigma, compileRule } = sigma;
  const { Rng, hash32 } = prng;
  const { canonicalJson, sha256Hex } = hashMod;
  const { mutate, generateMutants, eventSignature } = mut;
  const { MUTATION_FAMILIES } = types;

  let rule: Any;
  try {
    rule = compileRule(parseSigma(job.yaml));
  } catch (e) {
    return { verdict: "invalid", reasons: [String((e as Error)?.message ?? e).split("\n")[0]!.slice(0, 300)], checks: [], metrics: null, certificate: null };
  }

  // Negative selection: a rule that fires on self (benign training events) is destroyed.
  const selfHits: string[] = [];
  for (const e of ctx.self as ProcEvent[]) {
    if (rule.test(e)) {
      selfHits.push(e.id);
      if (selfHits.length >= 20) break;
    }
  }
  if (selfHits.length) {
    return fail([`Not deployed: negative selection. The rule fires on ${selfHits.length >= 20 ? "at least 20" : selfHits.length} benign training event${selfHits.length === 1 ? "" : "s"} (self), for example ${selfHits.slice(0, 3).join(", ")}.`], "reject", { negative_selection: { benign_training_hits: selfHits.length, event_ids: selfHits.slice(0, 20) } });
  }

  // Seeds: the events the rule must catch. `required` (the parent version's certified seeds) must all be caught, and the gate's seed
  // recall check enforces it. With `discover`, events the rule catches among the attack recordings and the stored history are added.
  const byId = new Map<string, ProcEvent>();
  for (const e of job.required) byId.set(e.id, e);
  let discovered = 0;
  if (job.discover) {
    const pool = [...job.candidates];
    if (init.source.kind === "files") {
      const attacks = path.join(init.source.corpusDir, "attacks");
      try {
        for (const f of fs.readdirSync(attacks).filter((x) => x.endsWith(".jsonl")).sort()) pool.push(...readJsonl(path.join(attacks, f)));
      } catch { /* no recordings: stored events only */ }
    }
    for (const e of pool) {
      if (discovered >= 24) break;
      if (!byId.has(e.id) && rule.test(e)) { byId.set(e.id, e); discovered++; }
    }
  }
  const seeds = [...byId.values()];
  if (seeds.length === 0) return fail(["Not deployed: no seed events. The rule catches no known attack recording and no stored event, so there is nothing to measure recall or variants on. Give events it must catch, or the rule is unproven."]);

  // Mutants, exactly as respond() makes them for a group: held-out family drawn from the applicable ones, certificate set B.
  const seed = job.seed ?? 1;
  const rng = new Rng(seed, "respond");
  const probe = [0, 1, 2, 3].map((k) => hash32(`${seed}:probe:${k}`));
  const applicable = MUTATION_FAMILIES.filter((f: string) => seeds.some((e) => probe.some((sd: number) => mutate(e, f, sd).applicable)));
  const heldOut = applicable.length >= 2 ? rng.fork("held-out").pick(applicable) : null;
  const trainingFamilies = applicable.filter((f: string) => f !== heldOut);
  const seedsA = Array.from({ length: 16 }, (_, i) => hash32(`${seed}:A:${i}`));
  const seedsB = Array.from({ length: 48 }, (_, i) => hash32(`${seed}:B:${i}`));
  const training = generateMutants(seeds, trainingFamilies, seedsA, 8);
  const trainingSigs = new Set(training.mutants.map((m: Any) => eventSignature(m.event)));
  const perFamilyB = Math.max(12, Math.ceil(40 / Math.max(1, applicable.length)));
  const certificateSet = generateMutants(seeds, MUTATION_FAMILIES, seedsB, perFamilyB, trainingSigs);

  let genome: Any;
  try { genome = genomeMod.genomeFromYaml(job.yaml); } catch { genome = { clauses: [] }; }
  let complexity = { complexity: 0, genes: 0, values: 0 };
  try { if (genome.clauses.length) complexity = renderMod.genomeComplexity(genome); } catch { /* an imported rule has no genome */ }
  const w = { cand: { id: `library-${sha256Hex(job.yaml).slice(0, 12)}`, genome, yaml: job.yaml, parentId: null, proposer: "immune", operator: "library", generation: 0 }, rule, complexity: complexity.complexity, fitness: 0 };
  const summary: Any = { verdict: "reject", reasons: [], seeds, ruleId: null, yaml: null, rule: null, genome: null, certificate: null, body: null, metrics: null, mutantsB: null, mutantOutcomes: [], novelty: [] };
  const digest = sha256Hex(canonicalJson(seeds.map((e) => ({ ...e }))));
  const rctx = { ...ctx, seed };
  const gen = respondMod.finishResponse({
    ctx: rctx, cache: rctx.cache ?? (rctx.cache = {}), stamp: (b: unknown) => b, record: () => {}, clock: () => new Date(), gateCfg: rctx.gate ?? gateMod.DEFAULT_GATE, summary, w,
    result: { winner: null, born: 1, destroyedSelf: 0, destroyedInvalid: 0, generations: 0 }, seeds, incident: seeds, certificateSet, heldOut, trainingFamilies,
    allKnown: false, digest, seedIds: new Set(seeds.map((e) => e.id)), policy: "reported", seedsA, seedsB, proposers: [],
  });
  let gate: Any = null;
  for (;;) {
    const r = await gen.next();
    if (r.done) break;
    if (r.value.type === "gate") gate = r.value;
  }
  const m = summary.metrics;
  const compact = m && {
    seed_recall: m.seedEvents.recall, seeds: m.seedEvents.total,
    mutants_tested: m.mutants.all.tested, mutants_caught: m.mutants.all.caught, mutant_recall: m.mutants.all.recall,
    held_out_family: m.mutants.heldOutFamily, held_out_tested: m.mutants.heldOut.tested, held_out_caught: m.mutants.heldOut.caught, held_out_recall: m.mutants.heldOut.recall,
    holdout_events: m.holdout.events, holdout_hits: m.holdout.hits, holdout_upper95: m.holdout.upper95,
    sigmahq_coverage_delta: m.sigmahq.coverageDelta, runtime_share: m.cost.share,
  };
  return JSON.parse(JSON.stringify({
    verdict: summary.verdict, reasons: summary.reasons, checks: gate ? gate.checks : [], metrics: compact, certificate: summary.certificate,
    body_sha256: summary.certificate ? summary.certificate.bodySha256 : null,
    seeds: { required: job.required.length, discovered, total: seeds.length },
    signed: summary.certificate !== null,
  })) as CertifyResult;
}
