// intel to proven rules: report text to observables, TDOs, synthetic events, coverage and
// robustness against the existing ruleset, then a bred rule (through respond(), exactly as a sensor
// incident is handled) for every gap and every brittle TDO, with a real-recording cross-check kept
// apart from the synthetic numbers.
import { type Baseline, fitBaseline } from "../baseline/index.ts";
import { createContext } from "../context.ts";
import { assertNoSynthetic } from "../synthetic.ts";
import { immuneProposer } from "../proposers/immune.ts";
import { type ImmuneContext, type ResponseSummary, respond } from "../respond.ts";
import { compileRule, loadRuleset, parseSigma, type Ruleset } from "../sigma/index.ts";
import { EventView } from "../sigma/view.ts";
import type { Certificate, CorpusFileRef, ProcEvent } from "../types.ts";
import type { GateConfig } from "../gate.ts";
import { baseName } from "./exes.ts";
import { sha256Hex } from "../util/hash.ts";
import { type CoverageResult, measureCoverage } from "./coverage.ts";
import { buildBenignIndex, simulateTdo } from "./simulate.ts";
import { groupTdos } from "./tdo.ts";
import { parseReport, PLACEHOLDER_RX } from "./parse.ts";
import { modelObservables } from "./model.ts";
import type { ModelProvider } from "../proposers/model.ts";
import type { Observable, ReportSource, ReportText, Tdo } from "./types.ts";

export interface AttackRecording {
  file: string;
  technique: string;
  events: ProcEvent[];
}

export interface IntelInputs {
  source: ReportSource;
  report: ReportText;
  exes: ReadonlySet<string>;
  benignTrain: readonly ProcEvent[];
  benignHoldout: readonly ProcEvent[];
  ruleFiles: { path: string; text: string }[];
  attacks?: readonly AttackRecording[];
  corpusRefs?: CorpusFileRef[];
  signingKey?: string | Uint8Array | null;
  seed?: number;
  gate?: GateConfig;
  selfProvenance?: string;
  /** Optional model step; absent in default runs and in tests. */
  model?: ModelProvider | null;
  baseline?: Baseline;
  onProgress?: (msg: string) => void;
}

/** A report placeholder (<filename>, {REDACTED}) inside the detection part of a bred rule, or null. */
export function placeholderInRule(yaml: string): string | null {
  const at = yaml.indexOf("\ndetection:");
  if (at < 0) return null;
  const end = yaml.indexOf("\n  condition:", at);
  return PLACEHOLDER_RX.exec(yaml.slice(at, end < 0 ? undefined : end))?.[0] ?? null;
}

export interface BredRule {
  group: number;
  ruleId: string | null;
  verdict: "shadow" | "reject" | "known";
  reasons: string[];
  yaml: string | null;
  certificate: Certificate | null;
  /** Metrics, taken from the certificate body (all on synthetic seeds and their variants, plus real benign holdout). */
  seedRecall: { caught: number; total: number } | null;
  freshVariants: { caught: number; tested: number } | null;
  heldOutFamily: { family: string | null; caught: number; tested: number } | null;
  /** Real benign held-out events: the false-positive measurement. Never synthetic. */
  holdout: { events: number; hits: number; upper95: number | null; method: string } | null;
  /** The same fresh variants run against the rules that covered the TDO before (brittle) or all of SigmaHQ (gap). */
  existingOnSameVariants: { who: "covering-rules" | "sigmahq-all"; caught: number; tested: number } | null;
  realCrossCheck: { label: "real-recording cross-check (not synthetic)"; files: { file: string; technique: string; sameProgram: boolean; events: number; hits: number }[]; events: number; hits: number } | null;
}

export interface TdoResult {
  tdo: Tdo;
  events: ProcEvent[];
  coverage: CoverageResult;
  /** Brittle TDOs are bred against the ruleset without these covering rules (said in the certificate's corpus list). */
  excludedRules: string[];
  bred: BredRule[];
}

export interface IntelResult {
  source: ReportSource;
  observables: Observable[];
  modelRejected: { value: string; reason: string }[];
  tdos: TdoResult[];
  summary: {
    observables: number;
    tdos: number;
    covered: number;
    brittle: number;
    gaps: number;
    rulesBred: number;
    /** Over the bred rules. */
    verdicts: { shadow: number; reject: number; known: number };
    /** Responses where nothing could be bred (no command-line behaviour to anchor on), so no rule and no certificate exist. */
    noRule: number;
    /** Hits on the real benign holdout: by rules released to shadow, and by every bred rule including the rejected ones. */
    holdoutFalsePositives: { released: number; allBred: number };
    holdoutEvents: number;
    crossCheck: { rules: number; events: number; hits: number };
  };
}

export function techniquesMatch(a: string, b: string): boolean {
  return a === b || a.startsWith(b + ".") || b.startsWith(a + ".");
}

function ruleIdOfText(text: string): string | null {
  return /^id:\s*([0-9a-fA-F-]{36})\s*$/m.exec(text)?.[1] ?? null;
}

async function drain(gen: AsyncGenerator<unknown, ResponseSummary>): Promise<ResponseSummary> {
  for (;;) {
    const r = await gen.next();
    if (r.done) return r.value;
  }
}

function breedRecord(g: ResponseSummary, ctxRuleset: Ruleset, coveringRules: Ruleset | null, tdo: Tdo, attacks: readonly AttackRecording[]): BredRule {
  const b = g.body;
  const m = b?.metrics;
  let existing: BredRule["existingOnSameVariants"] = null;
  if (g.mutantsB && m) {
    const evs = g.mutantsB.mutants.map((x) => x.event);
    if (coveringRules) {
      let caught = 0;
      for (const e of evs) {
        const v = new EventView(e);
        if (coveringRules.rules.some((r) => r.testView(v))) caught++;
      }
      existing = { who: "covering-rules", caught, tested: evs.length };
    } else {
      existing = { who: "sigmahq-all", caught: m.sigmahq.mutantsCaught, tested: m.sigmahq.mutantsTested };
    }
  }
  void ctxRuleset;
  let cross: BredRule["realCrossCheck"] = null;
  if (g.yaml && g.verdict !== "known") {
    const rule = compileRule(parseSigma(g.yaml));
    const files = attacks
      .filter((a) => tdo.techniques.some((t) => techniquesMatch(t, a.technique)))
      .map((a) => {
        assertNoSynthetic(a.events, `attack recording ${a.file}`);
        const hits = a.events.filter((e) => rule.test(e)).length;
        const sameProgram = a.events.some((e) => baseName(e.Image) === tdo.exe);
        return { file: a.file, technique: a.technique, sameProgram, events: a.events.length, hits };
      });
    if (files.length > 0) {
      cross = { label: "real-recording cross-check (not synthetic)", files, events: files.reduce((s, f) => s + f.events, 0), hits: files.reduce((s, f) => s + f.hits, 0) };
    }
  }
  // Code decides: a rule that only fires on a literal report placeholder cannot match real telemetry, so
  // its proof is void whatever the variants say. It is demoted to reject and its certificate is dropped.
  const ph = g.yaml ? placeholderInRule(g.yaml) : null;
  const demoted = ph !== null && g.verdict === "shadow";
  return {
    group: g.group ?? 0,
    ruleId: g.ruleId,
    verdict: demoted ? "reject" : g.verdict,
    reasons: demoted ? [`Not deployed: the rule depends on the report placeholder ${JSON.stringify(ph)}, which never appears in real telemetry, so its measured recall on the simulated events proves nothing. The signed certificate was discarded.`, ...g.reasons] : g.reasons,
    yaml: g.yaml,
    certificate: demoted ? null : g.certificate,
    seedRecall: m ? { caught: m.seedEvents.caught, total: m.seedEvents.total } : null,
    freshVariants: m ? { caught: m.mutants.all.caught, tested: m.mutants.all.tested } : null,
    heldOutFamily: m ? { family: m.mutants.heldOutFamily, caught: m.mutants.heldOut.caught, tested: m.mutants.heldOut.tested } : null,
    holdout: m ? { events: m.holdout.events, hits: m.holdout.hits, upper95: m.holdout.upper95, method: m.holdout.upper95Method } : null,
    existingOnSameVariants: existing,
    realCrossCheck: cross,
  };
}

export async function runIntel(inp: IntelInputs): Promise<IntelResult> {
  const log = inp.onProgress ?? (() => {});
  assertNoSynthetic(inp.benignTrain, "benignTrain");

  // 1. Observables (deterministic), plus the optional model step.
  let observables = parseReport(inp.report, inp.exes);
  let modelRejected: { value: string; reason: string }[] = [];
  if (inp.model) {
    const r = await modelObservables(inp.report, observables, inp.model, inp.exes);
    observables = [...observables, ...r.accepted].sort((a, b) => a.offset - b.offset);
    modelRejected = r.rejected;
    log(`model step: ${r.accepted.length} observables accepted, ${r.rejected.length} rejected`);
  }
  log(`${observables.length} observables`);

  // 2. TDOs and 3. synthetic events (benign training events only inform the simulation).
  const tdos = groupTdos(observables, inp.source, inp.report);
  const index = buildBenignIndex(inp.benignTrain);
  let ordinal = 0;
  const staged = tdos.map((tdo) => {
    const events = simulateTdo(tdo, { index, url: inp.source.url, retrievedAt: inp.source.retrievedAt, ordinalStart: ordinal });
    ordinal += events.length;
    return { tdo, events };
  });
  log(`${tdos.length} TDOs, ${ordinal} synthetic events`);

  // 4. Coverage and robustness.
  const ruleset = loadRuleset(inp.ruleFiles);
  log(`ruleset: ${ruleset.rules.length} rules compiled of ${ruleset.total}`);
  const idToPath = new Map<string, string>();
  for (const f of inp.ruleFiles) {
    const id = ruleIdOfText(f.text);
    if (id) idToPath.set(id, f.path);
  }
  const results: TdoResult[] = staged.map(({ tdo, events }) => ({
    tdo,
    events,
    coverage: measureCoverage(events, ruleset.rules),
    excludedRules: [],
    bred: [],
  }));
  log(`coverage: ${results.filter((r) => r.coverage.class === "covered").length} covered, ${results.filter((r) => r.coverage.class === "brittle").length} brittle, ${results.filter((r) => r.coverage.class === "gap").length} gap`);

  // 5. Breed through respond().
  const baseline = inp.baseline ?? fitBaseline(inp.benignTrain, { seed: 1 });
  const reportRef: CorpusFileRef = { name: `synthetic seed: events simulated from the report at ${inp.source.url} (sha256 is the extracted report text; not real telemetry)`, sha256: inp.source.textSha256, events: ordinal };
  const mkCtx = (rs: Ruleset, extra: CorpusFileRef[]): ImmuneContext =>
    createContext({
      seed: inp.seed ?? 1,
      benignTrain: inp.benignTrain,
      benignHoldout: inp.benignHoldout,
      rules: rs,
      baseline,
      signingKey: inp.signingKey ?? null,
      corpus: [...(inp.corpusRefs ?? []), reportRef, ...extra],
      proposers: [immuneProposer()],
      policy: "reported",
      ...(inp.gate ? { gate: inp.gate } : {}),
      ...(inp.selfProvenance ? { selfProvenance: inp.selfProvenance } : {}),
    });
  const mainCtx = mkCtx(ruleset, []);
  for (const r of results) {
    if (r.coverage.class === "covered") continue;
    let incident: ProcEvent[];
    let ctx = mainCtx;
    let covering: Ruleset | null = null;
    if (r.coverage.class === "gap") {
      const miss = new Set(r.coverage.uncoveredEventIds);
      incident = r.events.filter((e) => miss.has(e.id));
    } else {
      incident = r.events;
      r.excludedRules = r.coverage.coveringRules.map((c) => c.ruleId).sort();
      const drop = new Set(r.excludedRules.map((id) => idToPath.get(id)).filter((p): p is string => !!p));
      const reduced = loadRuleset(inp.ruleFiles.filter((f) => !drop.has(f.path)));
      covering = loadRuleset(inp.ruleFiles.filter((f) => drop.has(f.path)));
      const note: CorpusFileRef = { name: `ruleset without the ${drop.size} brittle covering rule(s) for this TDO: ${r.excludedRules.join(", ")}`, sha256: sha256Hex(r.excludedRules.join(",")), events: drop.size };
      ctx = mkCtx(reduced, [note]);
    }
    assertNoSynthetic(ctx.self, "self");
    // The report's own technique ids for this TDO tag the bred rule (source "intel-tdo").
    const summary = await drain(respond(incident, { ...ctx, attackTechniques: r.tdo.techniques }));
    const groups = summary.groups ?? [summary];
    r.bred = groups.map((g) => breedRecord(g, ctx.ruleset, covering, r.tdo, inp.attacks ?? []));
    log(`TDO ${r.tdo.id} ${r.tdo.title} (${r.coverage.class}): ${r.bred.map((b) => b.verdict).join(", ") || "nothing bred"}`);
  }

  const bredAll = results.flatMap((r) => r.bred);
  const withRule = bredAll.filter((b) => b.yaml);
  const cross = withRule.filter((b) => b.realCrossCheck);
  return {
    source: inp.source,
    observables,
    modelRejected,
    tdos: results,
    summary: {
      observables: observables.length,
      tdos: results.length,
      covered: results.filter((r) => r.coverage.class === "covered").length,
      brittle: results.filter((r) => r.coverage.class === "brittle").length,
      gaps: results.filter((r) => r.coverage.class === "gap").length,
      rulesBred: withRule.length,
      verdicts: {
        shadow: withRule.filter((b) => b.verdict === "shadow").length,
        reject: withRule.filter((b) => b.verdict === "reject").length,
        known: withRule.filter((b) => b.verdict === "known").length,
      },
      noRule: bredAll.length - withRule.length,
      holdoutFalsePositives: {
        released: withRule.filter((b) => b.verdict === "shadow").reduce((s, b) => s + (b.holdout?.hits ?? 0), 0),
        allBred: withRule.reduce((s, b) => s + (b.holdout?.hits ?? 0), 0),
      },
      holdoutEvents: withRule[0]?.holdout?.events ?? 0,
      crossCheck: { rules: cross.length, events: cross.reduce((s, b) => s + b.realCrossCheck!.events, 0), hits: cross.reduce((s, b) => s + b.realCrossCheck!.hits, 0) },
    },
  };
}
