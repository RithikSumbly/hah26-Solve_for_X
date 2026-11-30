// bench: treat every attack file as unseen and run the full response. For each file it records
// the certificate metrics and compares the bred rule with SigmaHQ on the same fresh variants.
// When SigmaHQ already catches the original incident, the verdict is "known" (nothing would be
// deployed) and the rule is bred for comparison only; then a fresh variant that slips past every
// SigmaHQ rule is run as its own incident, with the real event it came from recorded.
import { mkdirSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { createContext } from "../context.ts";
import { levelGroup } from "../experiment.ts";
import { respond, type ImmuneContext, type ResponseSummary } from "../respond.ts";
import { EventView } from "../sigma/view.ts";
import type { ProcEvent } from "../types.ts";
import { exeName, fmtPct } from "../util/text.ts";
import { DEFAULT_ATTACKS, LAB_SELF_PROVENANCE, loadCorpus, loadSigningKey, OUT_DIR } from "./corpus.ts";
import { flagStr, readJsonl, sha256File } from "./io.ts";
import { evaluateInnate, techniqueHalves, type InnateEval } from "./innate.ts";
import { generalisationByHalf, policySection, reviewAttacks, treeSection, type HalfGeneralisation, type PolicySection, type ReviewAttacks, type TreeRow, type TreeSummary } from "./bench3.ts";
import { qualityPass } from "../secondary.ts";
import { compareSecondary, doseLatency, exposureCurves, generalisation, type ExposureCurve, type GeneralisationTable } from "./bench2.ts";
import type { CompiledRule } from "../sigma/compile.ts";
import { ENGINE_NAME, ENGINE_VERSION } from "../version.ts";
import { stpBench, stpMarkdown } from "./benchstp.ts";
import { prepareRule } from "../algebra/relate.ts";
import { algebraMarkdown, benchCandidates, runAlgebraBench } from "./algebrabench.ts";

interface Side {
  tested: number;
  caught: number;
  recall: number | null;
}

interface BenchRow {
  file: string;
  technique: string | null;
  events: number;
  sigmahqOriginals: { any: number; mediumPlus: number };
  innateFlagged: number;
  verdict: string;
  reasons: string[];
  seeds: number;
  seedProgram: string | null;
  rule: string | null;
  ruleId: string | null;
  certificate: string | null;
  seedRecall: number | null;
  freshVariants: number;
  ours: Side;
  sigmahqAny: Side;
  sigmahqMediumPlus: Side;
  heldOutFamily: string | null;
  heldOutOurs: Side;
  heldOutSigmahq: Side;
  perFamily: { family: string; tested: number; ours: number; sigmahq: number; heldOut: boolean }[];
  /** Families tested on the fresh variants of which our rule caught none. */
  blindFamilies: string[];
  holdoutOurs: { hits: number; events: number; upper95: number | null; method: string; weightedHits: number; weightedEvents: number };
  holdoutSigmahqFiringRules: { lowGroup: number; mediumPlus: number; lowRules: number; mediumRules: number };
  secondSample: { files: number; events: number; caught: number; sameProgramEvents: number; sameProgramCaught: number };
  sigmahqMissedVariants: number;
  result: "ours better" | "tie" | "SigmaHQ better" | "n/a";
  ms: number;
  variant?: VariantRow;
  /** Round 3: coverage per process tree (ProcessGuid and ParentProcessGuid). */
  trees?: { total: number; sigmahq: number; ours: number | null; union: number; sigmahqMissed: number; sigmahqMissedWithCaughtDescendant: number; sigmahqMissesCoveredLater: boolean };
  /** Round 3: every gate check passed except new coverage over SigmaHQ. */
  qualityPass?: boolean;
  /**
   * Round 4 (N1): every antigen group respond() bred for this file. Group 0 is the row above (all
   * per-file comparisons use it, as before); later groups are other programs of the same file.
   */
  groups?: { group: number; verdict: string; seeds: number; seedProgram: string | null; ruleId: string | null; rule: string | null; holdoutHits: number | null; holdoutEvents: number | null; freshVariants: Side | null }[];
  /** Round 4: unknown events past the group cap (none bred for them). */
  uncovered?: number;
}

interface VariantRow {
  derivedFrom: string;
  family: string;
  mutantId: string;
  commandLine: string;
  verdict: string;
  reasons: string[];
  rule: string | null;
  certificate: string | null;
  ours: Side;
  sigmahqAny: Side;
  holdoutHits: number | null;
  holdoutUpper95: number | null;
  result: "ours better" | "tie" | "SigmaHQ better" | "n/a";
  ms: number;
}

const side = (tested: number, caught: number): Side => ({ tested, caught, recall: tested > 0 ? caught / tested : null });

function compare(ours: Side, theirs: Side): BenchRow["result"] {
  if (ours.recall === null || theirs.recall === null) return "n/a";
  if (ours.caught === theirs.caught) return "tie";
  return ours.caught > theirs.caught ? "ours better" : "SigmaHQ better";
}

async function run(incident: ProcEvent[], ctx: ImmuneContext): Promise<ResponseSummary> {
  const gen = respond(incident, ctx);
  for (;;) {
    const r = await gen.next();
    if (r.done) return r.value;
  }
}

export async function runBench(flags: Record<string, string | true>): Promise<number> {
  const seed = Number(flagStr(flags, "seed", "1"));
  const outDir = flagStr(flags, "out", OUT_DIR)!;
  const attacksDir = flagStr(flags, "attacks", DEFAULT_ATTACKS)!;
  const only = flagStr(flags, "only");
  const t0 = performance.now();
  const corpus = loadCorpus();
  const signingKey = loadSigningKey();
  const base = createContext({ seed, benignTrain: corpus.train, benignHoldout: corpus.holdout, rules: corpus.ruleset, signingKey, corpus: corpus.refs, policy: "reported", selfProvenance: LAB_SELF_PROVENANCE });
  const tCtx = performance.now() - t0;
  const files = readdirSync(attacksDir).filter((f) => f.endsWith(".jsonl") && (!only || f.includes(only))).sort();
  const all = new Map(files.map((f) => [f, readJsonl(join(attacksDir, f))]));
  const certDir = join(outDir, "bench", "certificates");
  // Certificates of an earlier run are removed first: only this run's signed (shadow) rules may sit here.
  // Without a signing key (a fresh clone) nothing new can be signed, so the committed certificates are kept.
  if (!only && signingKey) rmSync(certDir, { recursive: true, force: true });
  if (!signingKey) console.error("bench: no signing key, so no certificate is signed and the existing bench/certificates are left as they are.");
  mkdirSync(certDir, { recursive: true });
  const levelOf = new Map(corpus.ruleset.rules.map((r) => [r.id, levelGroup(r.level)]));
  const rows: BenchRow[] = [];
  const perFile: { file: string; summary: ResponseSummary }[] = [];
  const rulesByFile = new Map<string, CompiledRule | null>();

  for (const file of files) {
    const incident = all.get(file)!;
    const technique = incident.find((e) => e._technique)?._technique ?? null;
    const t1 = performance.now();
    const ctx: ImmuneContext = { ...base, seed, benchmarkKnown: true };
    const s = await run(incident, ctx);
    const ms = performance.now() - t1;
    perFile.push({ file, summary: s });
    rulesByFile.set(file, s.rule);
    const sigOrig = incident.map((e) => corpus.ruleset.matchAll(e));
    const m = s.metrics;
    const row: BenchRow = {
      file,
      technique,
      events: incident.length,
      sigmahqOriginals: { any: sigOrig.filter((x) => x.length > 0).length, mediumPlus: sigOrig.filter((x) => x.some((id) => levelOf.get(id) === "medium/high/critical")).length },
      innateFlagged: s.novelty.filter((n) => n.novelty.novel).length,
      verdict: s.verdict,
      reasons: s.reasons,
      seeds: s.seeds.length,
      seedProgram: s.seeds[0] ? exeName(s.seeds[0].Image) : null,
      rule: s.yaml,
      ruleId: s.ruleId,
      certificate: null,
      seedRecall: m?.seedEvents.recall ?? null,
      freshVariants: m?.mutants.all.tested ?? 0,
      ours: m ? side(m.mutants.all.tested, m.mutants.all.caught) : side(0, 0),
      sigmahqAny: m ? side(m.sigmahq.mutantsTested, m.sigmahq.mutantsCaught) : side(0, 0),
      sigmahqMediumPlus: side(0, 0),
      heldOutFamily: m?.mutants.heldOutFamily ?? null,
      heldOutOurs: m ? side(m.mutants.heldOut.tested, m.mutants.heldOut.caught) : side(0, 0),
      heldOutSigmahq: side(0, 0),
      perFamily: m ? m.mutants.perFamily.map((f) => ({ family: f.family, tested: f.tested, ours: f.caught, sigmahq: f.sigmahqCaught, heldOut: f.heldOut })) : [],
      blindFamilies: m ? m.mutants.perFamily.filter((f) => f.tested > 0 && f.caught === 0).map((f) => f.family) : [],
      holdoutOurs: m
        ? { hits: m.holdout.hits, events: m.holdout.events, upper95: m.holdout.upper95, method: m.holdout.upper95Method, weightedHits: m.holdout.weighted.hits, weightedEvents: m.holdout.weighted.events }
        : { hits: 0, events: 0, upper95: null, method: "none", weightedHits: 0, weightedEvents: 0 },
      holdoutSigmahqFiringRules: { lowGroup: 0, mediumPlus: 0, lowRules: 0, mediumRules: 0 },
      secondSample: { files: 0, events: 0, caught: 0, sameProgramEvents: 0, sameProgramCaught: 0 },
      sigmahqMissedVariants: s.mutantOutcomes.filter((o) => o.sigmahq.length === 0).length,
      result: "n/a",
      ms: Math.round(ms),
      qualityPass: qualityPass(s),
      groups: (s.groups ?? [s]).map((g) => ({
        group: g.group ?? 0,
        verdict: g.verdict,
        seeds: g.seeds.length,
        seedProgram: g.seeds[0] ? exeName(g.seeds[0].Image) : null,
        ruleId: g.ruleId,
        rule: g.yaml,
        holdoutHits: g.metrics?.holdout.hits ?? null,
        holdoutEvents: g.metrics?.holdout.events ?? null,
        freshVariants: g.metrics ? side(g.metrics.mutants.all.tested, g.metrics.mutants.all.caught) : null,
      })),
      uncovered: s.uncovered?.length ?? 0,
    };
    if (m) {
      const med = m.sigmahq.byLevel.find((l) => l.group === "medium/high/critical");
      const low = m.sigmahq.byLevel.find((l) => l.group === "informational/low");
      row.sigmahqMediumPlus = side(m.sigmahq.mutantsTested, med?.mutantsCaught ?? 0);
      row.holdoutSigmahqFiringRules = { lowGroup: low?.holdoutHits ?? 0, mediumPlus: med?.holdoutHits ?? 0, lowRules: low?.firingRules.length ?? 0, mediumRules: med?.firingRules.length ?? 0 };
      const heldOut = s.mutantOutcomes.filter((o) => o.family === m.mutants.heldOutFamily);
      row.heldOutSigmahq = side(heldOut.length, heldOut.filter((o) => o.sigmahq.length > 0).length);
      row.result = compare(row.ours, row.sigmahqAny);
    }
    if (s.certificate && s.ruleId) {
      const p = join(certDir, `${file.replace(/\.jsonl$/, "")}.json`);
      writeFileSync(p, JSON.stringify(s.certificate, null, 2) + "\n");
      row.certificate = p.slice(outDir.length - "out".length);
    }
    // Second sample: other files with the same technique (the research harness's generalisation check).
    // A file without a rule still counts its other files in the denominator (round 3).
    if (!s.rule && technique) {
      for (const [other, evs] of all) {
        if (other === file || evs[0]?._technique !== technique) continue;
        row.secondSample.files++;
        row.secondSample.events += evs.length;
        row.secondSample.sameProgramEvents += evs.filter((e) => exeName(e.Image) === row.seedProgram || (!!s.seeds[0]?.OriginalFileName && (e.OriginalFileName ?? "").toLowerCase() === s.seeds[0].OriginalFileName.toLowerCase())).length;
      }
    }
    if (s.rule && technique) {
      const prog = row.seedProgram;
      for (const [other, evs] of all) {
        if (other === file || evs[0]?._technique !== technique) continue;
        row.secondSample.files++;
        for (const e of evs) {
          const hit = s.rule.testView(new EventView(e));
          row.secondSample.events++;
          if (hit) row.secondSample.caught++;
          if (exeName(e.Image) === prog || (e.OriginalFileName ?? "").toLowerCase() === (s.seeds[0]?.OriginalFileName ?? "").toLowerCase()) {
            row.secondSample.sameProgramEvents++;
            if (hit) row.secondSample.sameProgramCaught++;
          }
        }
      }
    }
    // Variant case: SigmaHQ caught the original; does a fresh, behaviour-preserving variant slip past it?
    if (s.verdict === "known" && s.mutantsB) {
      const evader = s.mutantOutcomes.find((o) => o.sigmahq.length === 0);
      const mutant = evader ? s.mutantsB.mutants.find((x) => x.id === evader.id) : undefined;
      if (mutant) {
        const t2 = performance.now();
        const vs = await run([mutant.event], { ...base, seed, benchmarkKnown: false });
        const vm = vs.metrics;
        const v: VariantRow = {
          derivedFrom: mutant.parentId,
          family: mutant.family,
          mutantId: mutant.id,
          commandLine: mutant.event.CommandLine.slice(0, 160),
          verdict: vs.verdict,
          reasons: vs.reasons,
          rule: vs.yaml,
          certificate: null,
          ours: vm ? side(vm.mutants.all.tested, vm.mutants.all.caught) : side(0, 0),
          sigmahqAny: vm ? side(vm.sigmahq.mutantsTested, vm.sigmahq.mutantsCaught) : side(0, 0),
          holdoutHits: vm ? vm.holdout.hits : null,
          holdoutUpper95: vm ? vm.holdout.upper95 : null,
          result: "n/a",
          ms: Math.round(performance.now() - t2),
        };
        v.result = vm ? compare(v.ours, v.sigmahqAny) : "n/a";
        if (vs.certificate) {
          const p = join(certDir, `${file.replace(/\.jsonl$/, "")}__variant.json`);
          writeFileSync(p, JSON.stringify(vs.certificate, null, 2) + "\n");
          v.certificate = p.slice(outDir.length - "out".length);
        }
        row.variant = v;
      }
    }
    rows.push(row);
    console.error(`${file}: ${row.verdict}; ours ${fmtPct(row.ours.recall)} vs SigmaHQ ${fmtPct(row.sigmahqAny.recall)} on ${row.freshVariants} variants (${row.result}); holdout ${row.holdoutOurs.hits}/${row.holdoutOurs.events}${row.variant ? `; variant ${row.variant.family}: ${row.variant.verdict}` : ""} [${row.ms} ms]`);
  }

  // Ruleset-level false positives on the holdout, for context.
  const facts = base.cache?.facts;
  const anyHit = new Set<string>();
  const medHit = new Set<string>();
  if (facts) {
    for (const [id, hits] of facts.hits) {
      for (const h of hits) {
        anyHit.add(h);
        if (levelOf.get(id) === "medium/high/critical") medHit.add(h);
      }
    }
  }
  const responded = rows.filter((r) => r.ruleId);
  const levelRules = { medium: corpus.ruleset.rules.filter((r) => levelOf.get(r.id) === "medium/high/critical").length, all: corpus.ruleset.rules.length };
  const firing = { medium: 0, all: 0 };
  if (facts) for (const [id, hits] of facts.hits) if (hits.length > 0) {
    firing.all++;
    if (levelOf.get(id) === "medium/high/critical") firing.medium++;
  }
  // noRule (round 3): files of that kind whose response bred no rule to compare (no behaviour anchor), so
  // better + ties + worse + noRule = files.
  const tally = (rs: { result: string }[]) => ({
    oursBetter: rs.filter((r) => r.result === "ours better").length,
    ties: rs.filter((r) => r.result === "tie").length,
    sigmahqBetter: rs.filter((r) => r.result === "SigmaHQ better").length,
    noRule: rs.filter((r) => r.result === "n/a").length,
  });
  const variants = rows.flatMap((r) => (r.variant ? [r.variant] : []));
  const sumSide = (xs: Side[]) => side(xs.reduce((a, x) => a + x.tested, 0), xs.reduce((a, x) => a + x.caught, 0));
  // Round 2 sections: innate curve, immune memory over exposures, secondary vs primary control,
  // cross-procedure generalisation, and the visitor's dose latency.
  const tInnate = performance.now();
  const innate = evaluateInnate({ seed, train: corpus.train, holdout: corpus.holdout, attacks: files.map((f) => ({ file: f, events: all.get(f)! })), ruleset: corpus.ruleset });
  const innateMs = Math.round(performance.now() - tInnate);
  const tExp = performance.now();
  const curves = only ? [] : await exposureCurves(base, seed, all, (m) => console.error(m));
  const exposureMs = Math.round(performance.now() - tExp);
  const secondaryCmp = compareSecondary(curves);
  const genTables = generalisation(all, rulesByFile);
  const dose = doseLatency(perFile, base);
  // Round 3 sections.
  const verdictOf = new Map(rows.map((r) => [r.file, r.verdict]));
  const trees = treeSection(files, all, corpus.ruleset, rulesByFile, verdictOf);
  for (const t of trees.rows) {
    const r = rows.find((x) => x.file === t.file)!;
    r.trees = { total: t.sigmahq.trees, sigmahq: t.sigmahq.treesCovered, ours: t.ours ? t.ours.treesCovered : null, union: t.unionTreesCovered, sigmahqMissed: t.sigmahq.events - t.sigmahq.caught, sigmahqMissedWithCaughtDescendant: t.sigmahq.missedWithCaughtDescendant, sigmahqMissesCoveredLater: t.sigmahqMissesCoveredLater };
  }
  const halves = techniqueHalves(files.map((f) => all.get(f)![0]?._technique ?? f.split("__")[0]!));
  const genByHalf = generalisationByHalf(genTables, halves, all, rulesByFile, new Map(rows.map((r) => [r.file, r.qualityPass === true])));
  const policy = policySection(perFile, base.cache?.selfViews ?? corpus.train.map((e) => new EventView(e)));
  const tReview = performance.now();
  const review = only ? null : await reviewAttacks(base, perFile, seed);
  const reviewMs = Math.round(performance.now() - tReview);
  // Backend v2 (additive): the rule algebra relates every rule this run bred, learned from a dose or
  // remembered to all of SigmaHQ, exactly, with engine-checked witnesses (--no-algebra skips it).
  const tAlgebra = performance.now();
  const algebra = only || flags["no-algebra"] === true
    ? null
    : runAlgebraBench(
        benchCandidates({ summary: { reviewAttacks: review, exposureCurves: curves }, rows }, all),
        corpus.ruleset.rules.map((c) => prepareRule(c.rule, {}, c)),
        [...corpus.train, ...corpus.holdout, ...files.flatMap((f) => all.get(f)!)],
        (m) => console.error(m),
      );
  const algebraMs = Math.round(performance.now() - tAlgebra);
  const stp = stpBench(rows, files, all, corpus.ruleset);
  const summary = {
    seed,
    engine: `${ENGINE_NAME} ${ENGINE_VERSION}`,
    generatedAt: new Date().toISOString(),
    corpus: [...corpus.refs, ...files.map((f) => ({ name: `data/corpus/attacks/${f}`, sha256: sha256File(join(attacksDir, f)), events: all.get(f)!.length }))],
    files: rows.length,
    attackEvents: rows.reduce((a, r) => a + r.events, 0),
    innateFlagged: rows.reduce((a, r) => a + r.innateFlagged, 0),
    sigmahqOriginalsCaught: { any: rows.reduce((a, r) => a + r.sigmahqOriginals.any, 0), mediumPlus: rows.reduce((a, r) => a + r.sigmahqOriginals.mediumPlus, 0) },
    verdicts: { known: rows.filter((r) => r.verdict === "known").length, shadow: rows.filter((r) => r.verdict === "shadow").length, reject: rows.filter((r) => r.verdict === "reject").length },
    freshVariants: { ours: sumSide(responded.map((r) => r.ours)), sigmahqAny: sumSide(responded.map((r) => r.sigmahqAny)), sigmahqMediumPlus: sumSide(responded.map((r) => r.sigmahqMediumPlus)) },
    heldOutFamily: { ours: sumSide(responded.map((r) => r.heldOutOurs)), sigmahqAny: sumSide(responded.map((r) => r.heldOutSigmahq)) },
    // Like-for-like only where SigmaHQ caught the original; on gap rows its low variant recall is structural.
    perFileComparison: { knownRows: tally(rows.filter((r) => r.verdict === "known")), gapRows: tally(rows.filter((r) => r.verdict !== "known")) },
    freshVariantsKnownRows: { ours: sumSide(responded.filter((r) => r.verdict === "known").map((r) => r.ours)), sigmahqAny: sumSide(responded.filter((r) => r.verdict === "known").map((r) => r.sigmahqAny)), sigmahqMediumPlus: sumSide(responded.filter((r) => r.verdict === "known").map((r) => r.sigmahqMediumPlus)) },
    blindFamilies: {
      filesWithBlind: rows.filter((r) => r.blindFamilies.length > 0).length,
      total: rows.reduce((a, r) => a + r.blindFamilies.length, 0),
      perFile: rows.filter((r) => r.blindFamilies.length > 0).map((r) => ({ file: r.file, families: r.blindFamilies })),
    },
    holdout: {
      events: corpus.holdout.length,
      oursTotalHits: responded.reduce((a, r) => a + r.holdoutOurs.hits, 0),
      oursRulesWithHits: responded.filter((r) => r.holdoutOurs.hits > 0).length,
      sigmahqAnyRuleUniqueEventsHit: anyHit.size,
      sigmahqMediumPlusUniqueEventsHit: medHit.size,
    },
    variants: { run: variants.length, shadow: variants.filter((v) => v.verdict === "shadow").length, comparison: tally(variants) },
    // Every row counts, including files whose response bred no rule (they catch nothing elsewhere).
    secondSample: {
      rows: rows.filter((r) => r.secondSample.files > 0).length,
      events: rows.reduce((a, r) => a + r.secondSample.events, 0),
      caught: rows.reduce((a, r) => a + r.secondSample.caught, 0),
      sameProgramEvents: rows.reduce((a, r) => a + r.secondSample.sameProgramEvents, 0),
      sameProgramCaught: rows.reduce((a, r) => a + r.secondSample.sameProgramCaught, 0),
    },
    timing: { contextMs: Math.round(tCtx), totalMs: Math.round(performance.now() - t0), medianResponseMs: rows.map((r) => r.ms).sort((a, b) => a - b)[Math.floor(rows.length / 2)] ?? 0, innateEvalMs: innateMs, exposureCurveMs: exposureMs },
    // Round 2 (additive keys).
    innate,
    secondaryResponse: secondaryCmp,
    exposureCurves: curves,
    exposureSummary: curves.map((c) => ({
      technique: c.technique,
      files: c.files.length,
      exposuresToDetectAll: c.exposuresToDetectAll,
      finalFilesDetected: c.steps[c.steps.length - 1]?.filesDetected ?? 0,
      finalEventCoverage: c.steps[c.steps.length - 1]?.techniqueCoverage ?? { caught: 0, total: 0 },
      selfHitsMax: Math.max(0, ...c.steps.map((x) => x.selfHits)),
      outOfSample: c.outOfSample,
    })),
    generalisation: {
      tables: genTables,
      crossFile: { caught: genTables.reduce((a, t) => a + t.crossFile.caught, 0), total: genTables.reduce((a, t) => a + t.crossFile.total, 0) },
    },
    dose,
    // Round 3 (additive keys). The headline never blends like-for-like files with coverage-gap files.
    headline: {
      likeForLike: {
        files: rows.filter((r) => r.verdict === "known").length,
        ours: sumSide(responded.filter((r) => r.verdict === "known").map((r) => r.ours)),
        sigmahqAny: sumSide(responded.filter((r) => r.verdict === "known").map((r) => r.sigmahqAny)),
        sigmahqMediumPlus: sumSide(responded.filter((r) => r.verdict === "known").map((r) => r.sigmahqMediumPlus)),
        perFile: tally(rows.filter((r) => r.verdict === "known")),
      },
      gaps: {
        files: rows.filter((r) => r.verdict !== "known").length,
        shadow: rows.filter((r) => r.verdict === "shadow").length,
        reject: rows.filter((r) => r.verdict === "reject").length,
        sigmahqOriginalsMissed: rows.filter((r) => r.verdict !== "known").reduce((a, r) => a + (r.events - r.sigmahqOriginals.any), 0),
        ours: sumSide(responded.filter((r) => r.verdict !== "known").map((r) => r.ours)),
        sigmahqAny: sumSide(responded.filter((r) => r.verdict !== "known").map((r) => r.sigmahqAny)),
        perFile: tally(rows.filter((r) => r.verdict !== "known")),
        note: "On these files SigmaHQ missed at least one original event, so its recall on variants of those events is low by construction. Read them for coverage gained, and with the process-tree figures: many misses are covered one process later.",
      },
      holdout: {
        events: corpus.holdout.length,
        oursReleased: { rules: rows.filter((r) => r.verdict === "shadow").length, hits: rows.filter((r) => r.verdict === "shadow").reduce((a, r) => a + r.holdoutOurs.hits, 0) },
        oursAllBred: { rules: responded.length, hits: responded.reduce((a, r) => a + r.holdoutOurs.hits, 0) },
        sigmahqMediumPlus: { rules: levelRules.medium, rulesFiring: firing.medium, uniqueEventsHit: medHit.size },
        sigmahqAll: { rules: levelRules.all, rulesFiring: firing.all, uniqueEventsHit: anyHit.size },
        note: "The fair comparison is against SigmaHQ's medium, high and critical rules: informational and low rules are mostly hunting rules not deployed as alerts. Our released rules passed a gate that allows no holdout hit, so their zero is by construction; the bred-rule total includes rejected rules.",
      },
      blendedNote: "freshVariants blends like-for-like files with coverage-gap files, where SigmaHQ missed the original by construction. It is not a fair comparison and is kept only so earlier runs can be compared.",
    },
    trees: trees.summary,
    groups: groupSummary(rows),
    generalisationByHalf: genByHalf,
    policy,
    reviewAttacks: review,
    // Backend v2 (additive key): per-rule detail is in algebra.bench.json next to bench.json.
    algebra: algebra ? algebra.summary : null,
    // Round 7 (additive key): Summiting the Pyramid robustness levels.
    stp,
  };
  summary.timing = { ...summary.timing, reviewAttacksMs: reviewMs, algebraMs } as typeof summary.timing;
  mkdirSync(outDir, { recursive: true });
  writeFileSync(join(outDir, "bench.json"), JSON.stringify({ summary, rows }, null, 1) + "\n");
  writeFileSync(join(outDir, "bench.md"), renderMarkdown(summary, rows) + stpMarkdown(stp) + (algebra ? algebraMarkdown(algebra) : ""));
  // Per-rule detail of the bench's own rules; `algebra --bench` writes algebra.json (every rule under out/, intel included).
  if (algebra) writeFileSync(join(outDir, "algebra.bench.json"), JSON.stringify({ benchJson: "bench.json (this run)", ...algebra }, null, 1) + "\n");
  console.error(`bench: ${rows.length} files in ${Math.round(performance.now() - t0)} ms. Wrote ${join(outDir, "bench.json")} and bench.md`);
  return 0;
}

/** Round 4 (N1): what breeding every antigen group adds beyond group 0, which the per-file tables use. */
function groupSummary(rows: BenchRow[]) {
  const later = rows.flatMap((r) => (r.groups ?? []).filter((g) => g.group > 0).map((g) => ({ ...g, file: r.file })));
  const released = later.filter((g) => g.verdict === "shadow");
  return {
    filesWithMoreThanOneGroup: rows.filter((r) => (r.groups?.length ?? 0) > 1).length,
    laterGroups: later.length,
    laterShadow: released.length,
    laterReject: later.filter((g) => g.verdict === "reject").length,
    laterKnown: later.filter((g) => g.verdict === "known").length,
    laterReleasedHoldoutHits: released.reduce((a, g) => a + (g.holdoutHits ?? 0), 0),
    laterBredHoldoutHits: later.reduce((a, g) => a + (g.holdoutHits ?? 0), 0),
    uncoveredEvents: rows.reduce((a, r) => a + (r.uncovered ?? 0), 0),
    note: "Group 0 is the most novel antigen group of a file and is what every per-file comparison uses, as in earlier rounds. Later groups are other programs of the same file (or the same program without a shared behaviour), bred since round 4 so a co-travelling event cannot take the response from the payload. Their certificates are not written to bench/certificates. In the benchmark every file is bred even when SigmaHQ catches it, so a later group of a known file is verdict known.",
  };
}

const p = (x: number | null) => fmtPct(x, 0);
const frac = (s: Side) => (s.tested > 0 ? `${s.caught}/${s.tested} (${p(s.recall)})` : "n/a");

function renderMarkdown(summary: Record<string, unknown> & { [k: string]: any }, rows: BenchRow[]): string {
  const extra = renderRound2(summary.innate as InnateEval, summary.secondaryResponse, summary.exposureCurves as ExposureCurve[], summary.generalisation.tables as GeneralisationTable[], summary.dose);
  const extra3 = renderRound3(summary, rows);
  const L: string[] = [];
  L.push("# Mithridate bench", "");
  L.push(`Seed ${summary.seed}. Generated ${summary.generatedAt} by ${summary.engine}. Every attack file is treated as unseen: the baseline and self are benign.train only, the holdout is read only by the experiment, and SigmaHQ is the existing ruleset (${summary.corpus[2].events} rule files).`, "");
  L.push("Fresh variants are seed set B, generated after selection, with exact duplicates of training variants removed. \"Ours\" and \"SigmaHQ\" are scored on the same variants. Ties are reported as ties.", "");
  const H = summary.headline;
  L.push("## Headline (never blended)", "");
  L.push(`- Like-for-like: on the ${H.likeForLike.files} files where SigmaHQ already catches every original event (nothing deployed, our rule bred for comparison only), fresh variants caught: ours ${frac(H.likeForLike.ours)}, SigmaHQ any rule ${frac(H.likeForLike.sigmahqAny)}, SigmaHQ medium+ ${frac(H.likeForLike.sigmahqMediumPlus)}. Per file: ${H.likeForLike.perFile.oursBetter} ours better, ${H.likeForLike.perFile.ties} ties, ${H.likeForLike.perFile.sigmahqBetter} SigmaHQ better${H.likeForLike.perFile.noRule ? `, ${H.likeForLike.perFile.noRule} with no rule to compare (no command-line behaviour to anchor one)` : ""}.`);
  L.push(`- Coverage gaps: on the ${H.gaps.files} files where SigmaHQ missed ${H.gaps.sigmahqOriginalsMissed} original events, ${H.gaps.shadow} bred rules passed the gate (shadow) and ${H.gaps.reject} were rejected. Fresh variants caught: ours ${frac(H.gaps.ours)}, SigmaHQ ${frac(H.gaps.sigmahqAny)} (low by construction: it missed the originals). Per file: ${H.gaps.perFile.oursBetter} ours better, ${H.gaps.perFile.ties} ties, ${H.gaps.perFile.sigmahqBetter} SigmaHQ better${H.gaps.perFile.noRule ? `, ${H.gaps.perFile.noRule} with no rule (rejected: no command-line behaviour to anchor one)` : ""}.`);
  L.push(`- Process trees: ${summary.trees.sigmahqMissedWithCaughtDescendant} of the ${summary.trees.sigmahqMissedEvents} attack events SigmaHQ misses have a descendant process that SigmaHQ catches. On ${summary.trees.gapFilesMissesCoveredLater.length} of the ${summary.trees.gapFiles} gap files every miss is covered one process later; on ${summary.trees.gapFilesEveryTreeCovered.length} every process tree has a SigmaHQ-caught event. Gap-file trees with a caught event: SigmaHQ ${summary.trees.gapTrees.sigmahq}/${summary.trees.gapTrees.total}, SigmaHQ or our released rules ${summary.trees.gapTrees.union}/${summary.trees.gapTrees.total}.`);
  L.push(`- Benign holdout (${H.holdout.events} unique events from hosts not in training): our ${H.holdout.oursReleased.rules} released rules hit ${H.holdout.oursReleased.hits} (zero is required by the gate); all ${H.holdout.oursAllBred.rules} bred rules, rejected ones included, hit ${H.holdout.oursAllBred.hits}. SigmaHQ medium+ (the fair comparison): ${H.holdout.sigmahqMediumPlus.rulesFiring} of ${H.holdout.sigmahqMediumPlus.rules} rules fire, on ${H.holdout.sigmahqMediumPlus.uniqueEventsHit} events. SigmaHQ all rules: ${H.holdout.sigmahqAll.rulesFiring} of ${H.holdout.sigmahqAll.rules} fire, on ${H.holdout.sigmahqAll.uniqueEventsHit} events.`);
  const gb = summary.generalisationByHalf as HalfGeneralisation[];
  const gB = gb.find((g) => g.half === "B");
  const gA = gb.find((g) => g.half === "A");
  if (gA && gB) L.push(`- Cross-procedure (a rule bred on one file, tested on the other files of its technique), report half B: ${ctB(gB.allRules)} with every bred rule, ${ctB(gB.qualityRules)} with only the ${gB.qualityRules.rules} rules that passed the gate's quality checks. Tuning half A: ${ctB(gA.allRules)}; ${ctB(gA.qualityRules)}.`);
  L.push("");
  L.push("## Summary (continuity with earlier runs)", "");
  L.push(`- Attack files: ${summary.files} (${summary.attackEvents} events). SigmaHQ already catches ${summary.sigmahqOriginalsCaught.any} original events with any rule, ${summary.sigmahqOriginalsCaught.mediumPlus} with medium/high/critical rules.`);
  L.push(`- Innate layer (novelty, 1% out-of-fold benign rate): flagged ${summary.innateFlagged} of ${summary.attackEvents} attack events.`);
  L.push(`- Verdicts: ${summary.verdicts.known} known (nothing deployed), ${summary.verdicts.shadow} shadow, ${summary.verdicts.reject} reject.`);
  L.push(`- Fresh variants, all files with a bred rule, blended (not a fair comparison: it mixes the like-for-like files with gap files where SigmaHQ missed the original by construction; kept for continuity): ours ${frac(summary.freshVariants.ours)}; SigmaHQ any rule ${frac(summary.freshVariants.sigmahqAny)}; SigmaHQ medium+ ${frac(summary.freshVariants.sigmahqMediumPlus)}.`);
  L.push(`- Blind families (a mutation family tested on a file's fresh variants where our rule caught none): ${summary.blindFamilies.total} in total, across ${summary.blindFamilies.filesWithBlind} of ${rows.filter((r) => r.ruleId).length} files with a bred rule.`);
  L.push(`- Held-out mutation family only: ours ${frac(summary.heldOutFamily.ours)}; SigmaHQ ${frac(summary.heldOutFamily.sigmahqAny)}.`);
  L.push(`- Like-for-like (files SigmaHQ already catches, so the rule is bred for comparison only): ours ${frac(summary.freshVariantsKnownRows.ours)} vs SigmaHQ any rule ${frac(summary.freshVariantsKnownRows.sigmahqAny)} (medium+ ${frac(summary.freshVariantsKnownRows.sigmahqMediumPlus)}); per file ${summary.perFileComparison.knownRows.oursBetter} ours better, ${summary.perFileComparison.knownRows.ties} ties, ${summary.perFileComparison.knownRows.sigmahqBetter} SigmaHQ better.`);
  L.push(`- Coverage gaps (files where SigmaHQ missed at least one original event): per file ${summary.perFileComparison.gapRows.oursBetter} ours better, ${summary.perFileComparison.gapRows.ties} ties, ${summary.perFileComparison.gapRows.sigmahqBetter} SigmaHQ better. SigmaHQ's low recall here is expected, since it missed the originals.`);
  L.push(`- Benign holdout (${summary.holdout.events} unique events): our bred rules hit ${summary.holdout.oursTotalHits} events in total (${summary.holdout.oursRulesWithHits} rules with any hit). The SigmaHQ ruleset hits ${summary.holdout.sigmahqAnyRuleUniqueEventsHit} unique holdout events with any rule, ${summary.holdout.sigmahqMediumPlusUniqueEventsHit} with medium+ rules.`);
  L.push(`- Second sample (other files of the same technique): our rules caught ${summary.secondSample.caught} of ${summary.secondSample.events} events; ${summary.secondSample.sameProgramCaught} of ${summary.secondSample.sameProgramEvents} events of the same program.`);
  L.push(`- Variants of caught incidents that slipped past every SigmaHQ rule, run as their own incident: ${summary.variants.run}; ${summary.variants.shadow} reached shadow.`);
  if (summary.groups) {
    const G = summary.groups;
    L.push(`- Antigen groups (round 4): ${G.filesWithMoreThanOneGroup} files have more than one group. Beyond group 0, ${G.laterGroups} groups were bred: ${G.laterShadow} shadow, ${G.laterReject} reject, ${G.laterKnown} known. Released later-group rules hit ${G.laterReleasedHoldoutHits} holdout events (all bred later groups: ${G.laterBredHoldoutHits}). ${G.uncoveredEvents} events were past the group cap. Every per-file figure in this report uses group 0.`);
  }
  L.push(`- Timing: context ${summary.timing.contextMs} ms (baseline fit and ruleset compile), median response ${summary.timing.medianResponseMs} ms, whole bench ${summary.timing.totalMs} ms.`, "");
  L.push("## Per file", "");
  L.push("| File | Events | SigmaHQ on originals (any / med+) | Innate | Verdict | Seeds | Ours on fresh variants | SigmaHQ any / med+ on same | Held-out family: ours / SigmaHQ | Quote family: ours / SigmaHQ | Blind families | Ours on holdout (95% upper) | SigmaHQ firing rules on holdout (low / med+) | Second sample (same program) | Process trees caught: SigmaHQ / ours / either | SigmaHQ misses with a caught descendant | Result |");
  L.push("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|");
  for (const r of rows) {
    const ub = r.holdoutOurs.upper95 === null ? "" : ` (${(r.holdoutOurs.upper95 * 10000).toFixed(1)}/10k)`;
    const q = r.perFamily.find((f) => f.family === "quote");
    const t = r.trees;
    L.push(
      `| ${r.file.replace(/\.jsonl$/, "")} | ${r.events} | ${r.sigmahqOriginals.any} / ${r.sigmahqOriginals.mediumPlus} | ${r.innateFlagged} | ${r.verdict} | ${r.seeds} ${r.seedProgram ?? ""} | ${frac(r.ours)} | ${frac(r.sigmahqAny)} / ${frac(r.sigmahqMediumPlus)} | ${r.heldOutFamily ?? "none"}: ${frac(r.heldOutOurs)} / ${frac(r.heldOutSigmahq)} | ${q && q.tested > 0 ? `${q.ours}/${q.tested} / ${q.sigmahq}/${q.tested}${q.heldOut ? " (held out)" : ""}` : "does not apply"} | ${r.blindFamilies.length > 0 ? `${r.blindFamilies.length}: ${r.blindFamilies.join(", ")}` : r.ruleId ? "0" : "n/a"} | ${r.ruleId ? `${r.holdoutOurs.hits}/${r.holdoutOurs.events}${ub}` : "n/a"} | ${r.ruleId ? `${r.holdoutSigmahqFiringRules.lowGroup} / ${r.holdoutSigmahqFiringRules.mediumPlus}` : "n/a"} | ${r.secondSample.files > 0 ? `${r.secondSample.caught}/${r.secondSample.events} (${r.secondSample.sameProgramCaught}/${r.secondSample.sameProgramEvents})` : "none"} | ${t ? `${t.sigmahq}/${t.total} / ${t.ours === null ? "no rule" : `${t.ours}/${t.total}`} / ${t.union}/${t.total}` : "n/a"} | ${t ? (t.sigmahqMissed === 0 ? "none missed" : `${t.sigmahqMissedWithCaughtDescendant} of ${t.sigmahqMissed}${t.sigmahqMissesCoveredLater ? " (all covered one process later)" : ""}`) : "n/a"} | ${r.result} |`,
    );
  }
  const vrows = rows.filter((r) => r.variant);
  if (vrows.length > 0) {
    L.push("", "## Variants that slipped past SigmaHQ", "");
    L.push("SigmaHQ caught the original incident, but this fresh, behaviour-preserving variant fired no SigmaHQ rule. It was run as a new incident; the certificate records the real event it was derived from.", "");
    L.push("| File | Family | Derived from | Variant command line | Verdict | Ours on its fresh variants | SigmaHQ on same | Ours on holdout | Result |");
    L.push("|---|---|---|---|---|---|---|---|---|");
    for (const r of vrows) {
      const v = r.variant!;
      L.push(`| ${r.file.replace(/\.jsonl$/, "")} | ${v.family} | ${v.derivedFrom} | \`${v.commandLine.replace(/\|/g, "\\|").replace(/`/g, "'")}\` | ${v.verdict} | ${frac(v.ours)} | ${frac(v.sigmahqAny)} | ${v.holdoutHits ?? "n/a"} | ${v.result} |`);
    }
  }
  L.push("", "## Reading this table", "");
  L.push("- \"known\" means SigmaHQ already catches every original event: nothing is deployed, and the bred rule is shown only for comparison. These rows are the like-for-like comparison.");
  L.push("- On shadow and reject rows SigmaHQ missed the original event, so its recall on that event's variants is low by construction; read those rows for coverage gained, not as a contest.");
  L.push("- A zero on the holdout is printed with its rule-of-three bound (3/n at 95%). The holdout is lab captures from hosts different from training; it is not a production false-positive rate.");
  L.push("- SigmaHQ medium+ means rules at level medium, high or critical; informational and low rules are often hunting rules not deployed as alerts.");
  L.push("- Second sample: events of other attack files with the same ATT&CK label. A rule bred on one sample that misses the other sample generalises poorly; that is reported, not hidden.");
  return L.join("\n") + "\n" + extra3 + extra;
}

const ctB = (x: { caught: number; total: number }) => `${x.caught}/${x.total} (${x.total > 0 ? ((x.caught / x.total) * 100).toFixed(1) : "n/a"}%)`;

function renderRound3(summary: Record<string, unknown> & { [k: string]: any }, rows: BenchRow[]): string {
  const L: string[] = [""];
  const T = summary.trees as TreeSummary;
  L.push("## Coverage per process tree", "");
  L.push("An incident is a tree of processes: Sysmon links each process to its parent by ProcessGuid and ParentProcessGuid. A rule that misses a cmd.exe /c wrapper but catches the program the wrapper starts has seen the incident one process later, so coverage is also counted per tree, for SigmaHQ and for our rules (our rule of each file, released or not; \"released\" counts only shadow rules).", "");
  L.push(`- SigmaHQ misses ${T.sigmahqMissedEvents} attack events; ${T.sigmahqMissedWithCaughtDescendant} of them have a descendant process SigmaHQ catches (${T.sigmahqMissedWithCaughtChildOrGrandchild} a child or grandchild).`);
  L.push(`- Gap files where every SigmaHQ miss has a caught descendant (covered one process later): ${T.gapFilesMissesCoveredLater.length} of ${T.gapFiles}: ${T.gapFilesMissesCoveredLater.map((f) => f.replace(/\.jsonl$/, "")).join(", ") || "none"}.`);
  L.push(`- Gap files where every process tree has a SigmaHQ-caught event: ${T.gapFilesEveryTreeCovered.length} of ${T.gapFiles}: ${T.gapFilesEveryTreeCovered.map((f) => f.replace(/\.jsonl$/, "")).join(", ") || "none"}.`);
  L.push(`- Trees with a caught event, all files: SigmaHQ ${T.trees.sigmahq}/${T.trees.total}; ours ${T.trees.ours}/${T.trees.total} (released only ${T.trees.oursReleased}); either ${T.trees.union}/${T.trees.total}. Gap files only: SigmaHQ ${T.gapTrees.sigmahq}/${T.gapTrees.total}; ours ${T.gapTrees.ours}/${T.gapTrees.total} (released only ${T.gapTrees.oursReleased}); either ${T.gapTrees.union}/${T.gapTrees.total}.`, "");
  L.push("| Gap file | Verdict | Trees | SigmaHQ trees | Our trees | Either | SigmaHQ misses with a caught descendant |");
  L.push("|---|---|---|---|---|---|---|");
  for (const r of rows) {
    const t = r.trees;
    if (!t || t.sigmahqMissed === 0) continue;
    L.push(`| ${r.file.replace(/\.jsonl$/, "")} | ${r.verdict} | ${t.total} | ${t.sigmahq} | ${t.ours ?? "no rule"} | ${t.union} | ${t.sigmahqMissedWithCaughtDescendant} of ${t.sigmahqMissed}${t.sigmahqMissesCoveredLater ? " (all)" : ""} |`);
  }

  const gb = summary.generalisationByHalf as HalfGeneralisation[];
  L.push("", "## Cross-procedure generalisation by technique half", "");
  L.push("The ATT&CK techniques are split by the salted hash fixed in round 2 (mithridate-split:). Choices that needed measurement on attack data were made on half A; half B is the report half. The round-3 atom policy (below) was written from the product review's named failures and from reading bred rules of every file, so it is not blind to half B; no numeric setting was chosen by measuring recall on half B.", "");
  L.push("| Half | Techniques | Every bred rule (round-2 measure) | Only rules that passed the gate's quality checks |");
  L.push("|---|---|---|---|");
  for (const g of gb) L.push(`| ${g.half === "A" ? "A (tuning)" : "B (report)"} | ${g.techniques.join(", ")} | ${ctB(g.allRules)} | ${ctB(g.qualityRules)} from ${g.qualityRules.rules} rules |`);

  const P = summary.policy as PolicySection;
  L.push("", "## Atom policy (what may never become a rule condition, and why)", "");
  L.push(`Applied to every atom before selection (src/policy.ts). Shadow rules containing a harness string: ${P.harnessRules}. Atoms of this bench's seeds affected per entry (excluded, or for generic and context entries kept but never allowed to anchor a rule), with examples:`, "");
  L.push("| Entry | Kind | Action | Atoms affected here | Examples | Reason |");
  L.push("|---|---|---|---|---|---|");
  for (const e of P.entries) L.push(`| ${e.id} | ${e.kind} | ${e.action} | ${P.excluded[e.id] ?? 0} | ${(P.examples[e.id] ?? []).map((x) => "`" + x.replace(/\|/g, "\\|").replace(/`/g, "'") + "`").join(", ")} | ${e.reason.replace(/\|/g, "\\|")} |`);

  const R = summary.reviewAttacks as ReviewAttacks | null;
  if (R) {
    L.push("", "## The review's attacks on the dose scene, re-run", "");
    L.push(`Incident: ${R.incident.derivedFrom ? `the ${R.incident.family} variant ${R.incident.id} of real event ${R.incident.derivedFrom}` : `real event ${R.incident.id}`}, \`${R.incident.commandLine.replace(/\|/g, "\\|").replace(/`/g, "'").slice(0, 200)}\`. Antibody v1 (primary response): ${R.v1.verdict}${R.v1.counts ? "" : ", does not count (not released)"}.`, "");
    if (R.v1.yaml) L.push("```yaml", R.v1.yaml.slice(R.v1.yaml.indexOf("detection:"), R.v1.yaml.indexOf("falsepositives")).trimEnd(), "```", "");
    if (R.dose) {
      L.push(`Dosed with \`${R.dose.commandLine.replace(/`/g, "'").slice(0, 200)}\`: ${R.dose.outcome}. Evasion named: ${R.dose.evasion.join(", ") || "none"}; families learned: ${R.dose.learnedFamilies.join(", ") || "none"} (${R.dose.learnedTrainingVariants} training variants). ${R.dose.message}`, "");
      if (R.dose.yaml) L.push("```yaml", R.dose.yaml.slice(R.dose.yaml.indexOf("detection:"), R.dose.yaml.indexOf("falsepositives")).trimEnd(), "```", "");
    } else L.push("No attempt slipped past v1, so no dose was needed.", "");
    L.push("| Attempt | Still the attack? | Caught by v1 | Caught by v2 | SigmaHQ rules firing |");
    L.push("|---|---|---|---|---|");
    for (const a of R.attempts) L.push(`| ${a.name.replace(/\|/g, "\\|")} | ${a.related ? "yes" : "no: " + a.relationReason.replace(/\|/g, "\\|")} | ${a.v1 ? "yes" : "no"} | ${a.v2 === null ? "no dose" : a.v2 ? "yes" : "no"} | ${a.sigmahq} |`);
    L.push("", "| Sibling class | Variants | v1 | v2 | SigmaHQ (any rule) |");
    L.push("|---|---|---|---|---|");
    for (const sb of R.siblings) L.push(`| ${sb.label} | ${sb.variants} | ${sb.v1}/${sb.variants} | ${sb.v2 === null ? "no dose" : `${sb.v2}/${sb.variants}`} | ${sb.sigmahq}/${sb.variants} |`);
    L.push("", R.note, "");
  }
  return L.join("\n") + "\n";
}

// ------------------------------------------------------------------ round 2 sections

const pct1 = (c: number, t: number) => (t > 0 ? `${((c / t) * 100).toFixed(c / t < 0.1 && c > 0 ? 1 : 0)}%` : "n/a");
const ct = (x: { caught: number; total: number }) => `${x.caught}/${x.total} (${pct1(x.caught, x.total)})`;
const short = (f: string) => f.replace(/\.jsonl$/, "").replace(/^T[\d.]+__/, "");

function renderRound2(innate: InnateEval, cmp: any, curves: ExposureCurve[], gen: GeneralisationTable[], dose: any): string {
  const L: string[] = [""];
  // Innate layer.
  const v2 = innate.curves.find((c) => c.label.startsWith("v2"))!;
  const v3 = innate.curves.find((c) => c.label === innate.chosen)!;
  L.push("## Innate layer: detection against the benign flag rate", "");
  L.push(`The novelty threshold is the (1 - a) quantile of out-of-fold scores of the ${innate.curves.length > 0 ? "6,141" : ""} benign training events, so a is the benign flag rate to expect on events like them. Model v3 (default) adds program identity with OriginalFileName, Witten-Bell smoothed pair and argument rarity judged against each program's own history, the folder a binary ran from, an indicator set (URL, encoded content, obfuscation characters, hidden PowerShell) and privilege context (account class and integrity, never the account name). Model v2 is the engine 0.1.0 baseline.`, "");
  L.push(`Tuning discipline: techniques are split by a salted hash fixed before any result (${innate.split.salt}). Every choice that needed attack data (combination rule and pair form, table below) was made on half A only (${innate.split.A.join(", ")}; ${innate.split.eventsA} events). Half B (${innate.split.B.join(", ")}; ${innate.split.eventsB} events) is the report half. The benign holdout (other hosts) was read only after the configuration was frozen. The person who designed the features had seen the attack file names, so the feature vocabulary is not blind; the numeric choices are.`, "");
  L.push("| Out-of-fold benign rate | v2: all | v2: half B | v2: SigmaHQ-missed | v3: all | v3: half B | v3: SigmaHQ-missed | v3: per-technique mean | Holdout flag rate v2 / v3 |");
  L.push("|---|---|---|---|---|---|---|---|---|");
  v3.points.forEach((p, i) => {
    const q = v2.points[i]!;
    L.push(`| ${(p.alpha * 100).toFixed(p.alpha < 0.01 ? 2 : 0)}% (measured ${(p.oofRate * 100).toFixed(2)}%) | ${ct(q.all)} | ${ct(q.halfB)} | ${ct(q.sigmahqMissed)} | ${ct(p.all)} | ${ct(p.halfB)} | ${ct(p.sigmahqMissed)} | ${(p.macroTechnique * 100).toFixed(1)}% | ${pct1(q.holdout.caught, q.holdout.total)} / ${pct1(p.holdout.caught, p.holdout.total)} |`);
  });
  const at = (c: typeof v3) => c.points.find((p) => p.alpha === 0.01)!;
  L.push("", `At the default operating point (1%): v3 flags ${ct(at(v3).all)} of attack events (half B ${ct(at(v3).halfB)}), v2 ${ct(at(v2).all)} (half B ${ct(at(v2).halfB)}). Holdout flag rate (hosts never seen): v3 ${pct1(at(v3).holdout.caught, at(v3).holdout.total)}, v2 ${pct1(at(v2).holdout.caught, at(v2).holdout.total)}. Of the ${at(v3).sigmahqMissed.total} attack events no SigmaHQ rule catches, v3 flags ${at(v3).sigmahqMissed.caught} at 1% and ${v3.points.find((p) => p.alpha === 0.05)!.sigmahqMissed.caught} at 5%: the innate layer is not what finds them, which is why respond() defaults to the "reported" policy. Fit ${v3.fitMs} ms, ${v3.scoreUsPerEvent} microseconds per event.`, "");
  const better = innate.curves.filter((c) => c.label.startsWith("v3 without") && at(c).halfA.caught > at(v3).halfA.caught && at(c).halfB.caught > at(v3).halfB.caught).map((c) => c.label.replace("v3 without ", "without "));
  L.push(`Ablations at 1%, reported for information; none was used to choose. ${better.length > 0 ? `${better.length === 1 ? "One scores" : `${better.length} score`} higher than the default on both halves (${better.join("; ")}), which suggests the Fisher sum pays for noisy components; switching now would be choosing on the report half, so the frozen default stays.` : "None scores higher than the default on both halves."}`, "");
  L.push("| Configuration | All | Half A | Half B | SigmaHQ-missed | Holdout flag rate |");
  L.push("|---|---|---|---|---|---|");
  for (const c of innate.curves) {
    const p = at(c);
    L.push(`| ${c.label} | ${ct(p.all)} | ${ct(p.halfA)} | ${ct(p.halfB)} | ${ct(p.sigmahqMissed)} | ${pct1(p.holdout.caught, p.holdout.total)} |`);
  }
  L.push("", "Selection on half A (every configuration compared, half-A events only; criterion fixed in advance: recall at 1%, then the mean over the operating points):", "");
  L.push(`| Configuration | ${innate.selection[0]!.halfA.map((x) => `${(x.alpha * 100).toFixed(x.alpha < 0.01 ? 2 : 0)}%`).join(" | ")} |`);
  L.push(`|---|${innate.selection[0]!.halfA.map(() => "---").join("|")}|`);
  for (const s of innate.selection) L.push(`| ${s.label} | ${s.halfA.map((x) => `${x.caught}/${x.total}`).join(" | ")} |`);
  for (const ex of innate.examples) {
    L.push("", `Reasons for ${ex.novel ? "a flagged" : "an unflagged"} half-B event (${short(ex.file)}, ${ex.eventId}, ${ex.score} bits against ${ex.threshold}):`, "");
    for (const r of ex.reasons) L.push(`- ${r}`);
  }

  // Secondary response.
  L.push("", "## Secondary immune response against its primary control", "");
  L.push("Each secondary step re-enters selection from the current memory antibody to cover a new file of the same technique: generation 0 is the memory antibody and copies of it repaired to bind the new seeds, and naive proposals join only as later immigrants. The control is a primary response to exactly the same seeds, mutants and selection budget, from the naive repertoire only. Both stop at the first generation whose best candidate binds every seed and every training variant. \"From memory\" means the winner's lineage starts at the memory antibody. (Memory-first was adopted after a first run in which naive proposals, mixed into generation 0, won 5 of 8 steps; that run is described in BUILD_LOG.)", "");
  L.push(`- Steps: ${cmp.steps}. Both matured: ${cmp.bothMatured}; only the secondary: ${cmp.secondaryOnly}; only the control: ${cmp.naiveOnly}; neither: ${cmp.neither}.`);
  L.push(`- Generations to a complete antibody, where both matured: secondary fewer ${cmp.generations.secondaryFewer}, tie ${cmp.generations.tie}, control fewer ${cmp.generations.naiveFewer}. Candidates born up to it: secondary fewer ${cmp.candidates.secondaryFewer}, tie ${cmp.candidates.tie}, control fewer ${cmp.candidates.naiveFewer}.`);
  L.push(`- Median selection time where both matured: secondary ${cmp.selectionMs.secondaryMedian ?? "n/a"} ms, control ${cmp.selectionMs.naiveMedian ?? "n/a"} ms. Median whole response: secondary ${cmp.totalMs.secondaryMedian ?? "n/a"} ms, control ${cmp.totalMs.naiveMedian ?? "n/a"} ms (includes the experiment, measured on this machine).`);
  L.push(`- Winner descends from the memory antibody: ${cmp.fromMemory} of ${cmp.steps}. Passed the gate's quality checks: secondary ${cmp.qualityPass.secondary}, control ${cmp.qualityPass.naive}.`, "");
  L.push("| Technique | New file | Secondary: verdict, from memory, generations to complete, born, selection ms | Control: verdict, generations to complete, born, selection ms | Faster |");
  L.push("|---|---|---|---|---|");
  for (const c of curves) {
    for (const s of c.steps) {
      if (s.kind !== "secondary" || !s.naive) continue;
      const a = s.run;
      const b = s.naive;
      const g = (r: typeof a) => (r.firstCompleteGeneration === null ? "never" : String(r.firstCompleteGeneration + 1));
      const faster = !a.matured && !b.matured ? "neither matured" : a.matured && !b.matured ? "only secondary matured" : !a.matured ? "only control matured" : (a.firstCompleteGeneration ?? 99) < (b.firstCompleteGeneration ?? 99) ? "secondary" : (a.firstCompleteGeneration ?? 99) > (b.firstCompleteGeneration ?? 99) ? "control" : "tie";
      L.push(`| ${c.technique} | ${short(s.file)} (${a.newSeeds} new seed${a.newSeeds === 1 ? "" : "s"}) | ${a.verdict}, ${a.fromMemory === null ? "n/a" : a.fromMemory ? "yes" : "no"}, ${g(a)}, ${a.born}, ${a.selectionMs} | ${b.verdict}, ${g(b)}, ${b.born}, ${b.selectionMs} | ${faster} |`);
    }
  }

  // Exposure curve.
  L.push("", "## Immune memory over exposures", "");
  L.push("Protocol: files of a technique in name order; until a memory exists each file is a primary response, then each further file is a secondary response from the memory. An antibody becomes or replaces the memory only if it binds every seed and passes the gate's quality checks (every check except new coverage over SigmaHQ). After every exposure the current antibody is tested on every file of the technique; a file marked * has not been an exposure yet, so its coverage is out of sample. Self hits are benign training events the antibody fires on (negative selection keeps this at zero by construction; counted anyway). Holdout hits are from that step's experiment.", "");
  const reached = curves.filter((c) => c.exposuresToDetectAll !== null).length;
  const oos = curves.reduce((a, c) => a + c.outOfSample.detected, 0);
  const oosTotal = curves.reduce((a, c) => a + c.outOfSample.files, 0);
  L.push("Read the antibodies, not only the counts: each step's YAML is in bench.json (exposureCurves[].steps[].yaml). A matured antibody accumulates alternatives. Since round 3 the atom policy removes harness strings, test strings and one run's values before selection, so round 2's example (an alternative \"Hello\", printed by one test) can no longer occur; with 6,141 benign events neither negative selection nor the holdout can rule out every remaining instance string, so they are penalised and listed. Where the holdout did catch a too-broad version, the memory was kept and the step shows reject.", "");
  L.push(`Every file detected: ${reached} of ${curves.length} techniques. Out of sample (a file's coverage just before its own exposure, by the memory of the files before it): ${oos} of ${oosTotal} files already had an event bound. Self hits: ${Math.max(0, ...curves.flatMap((c) => c.steps.map((x) => x.selfHits)))} at every step.`, "");
  for (const c of curves) {
    L.push(`### ${c.technique} (${c.files.length} files): ${c.exposuresToDetectAll === null ? "never detected every file" : `every file detected after ${c.exposuresToDetectAll} exposure${c.exposuresToDetectAll === 1 ? "" : "s"}`}`, "");
    L.push(`| Exposure | File | Response | Verdict | Memory | ${c.files.map((f) => short(f)).join(" | ")} | All events | Self hits | Holdout hits |`);
    L.push(`|---|---|---|---|---|${c.files.map(() => "---").join("|")}|---|---|---|`);
    for (const s of c.steps) {
      L.push(`| ${s.exposure} | ${short(s.file)} | ${s.kind} | ${s.run.verdict} | ${s.memoryUpdated ? "updated" : s.ruleId ? "kept" : "none"} | ${s.coverage.map((x) => `${x.caught}/${x.total}${x.exposed ? "" : "*"}`).join(" | ")} | ${ct(s.techniqueCoverage)} | ${s.selfHits}/${s.selfEvents} | ${s.run.holdoutHits ?? "n/a"} |`);
    }
    L.push("");
  }

  // Generalisation.
  const tot = gen.reduce((a, t) => ({ caught: a.caught + t.crossFile.caught, total: a.total + t.crossFile.total }), { caught: 0, total: 0 });
  L.push("## Generalisation across procedures (primary rules only)", "");
  L.push(`Each primary rule bred on one file (row), tested on every other file of the same technique (column), as caught/events. This is the honest cross-procedure number before any secondary response: ${ct(tot)} overall. Ties are ties and misses are shown.`, "");
  for (const t of gen) {
    L.push(`**${t.technique}** (rule bred on the row's file; ${ct(t.crossFile)} across files)`, "");
    L.push(`| Rule from | ${t.files.map((f) => short(f)).join(" | ")} |`);
    L.push(`|---|${t.files.map(() => "---").join("|")}|`);
    t.files.forEach((f, i) => L.push(`| ${short(f)} | ${t.cells[i]!.map((x, j) => (i === j ? "(own)" : x === null ? "no rule" : `${x.caught}/${x.total}`)).join(" | ")} |`));
    L.push("");
  }

  // Dose.
  L.push("## The visitor's dose (evaluate path)", "");
  L.push(`Every fresh certificate variant that changed only the command line (${dose.variants}) was replayed through evaluateVariant: the real source event with the variant's command line, tested clause by clause, plus all SigmaHQ rules, the injection scan and the novelty score. It agreed with the rule on the variant itself ${dose.agreement} of ${dose.variants} times; ${dose.bound} were bound. Warm latency: median ${dose.warmMs.median} ms, 95th percentile ${dose.warmMs.p95} ms, max ${dose.warmMs.max} ms. Cold (first call per antibody, which compiles it): median ${dose.coldMs.median} ms, max ${dose.coldMs.max} ms. Measured on this machine.`, "");
  return L.join("\n") + "\n";
}
