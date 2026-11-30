// tdo.json and intel.md from a pipeline result. Pure: the CLI writes the files and says where.
import { baseRateOf } from "../baserate.ts";
import { parseSigma } from "../sigma/parse.ts";
import { scoreStp, stpSummary } from "../stp.ts";
import { fmtInt, fmtPct } from "../util/text.ts";
import type { BredRule, IntelResult, TdoResult } from "./pipeline.ts";
import { assumedFields } from "./simulate.ts";

export interface OutputPaths {
  /** Paths relative to the output directory, keyed by rule id. */
  rule: (id: string) => string;
  certificate: (id: string) => string;
  ads: (id: string) => string;
}

const pct = (c: number, n: number) => (n > 0 ? `${c}/${n} (${fmtPct(c / n)})` : "n/a");

export function toTdoJson(r: IntelResult, generatedAt: string, engine: { name: string; version: string }, paths: OutputPaths, extras: Record<string, unknown> = {}): unknown {
  return {
    schema: "mithridate.intel/1",
    generatedAt,
    engine,
    report: r.source,
    ...extras,
    summary: r.summary,
    modelStep: { rejected: r.modelRejected },
    observables: r.observables,
    tdos: r.tdos.map((t) => ({
      id: t.tdo.id,
      title: t.tdo.title,
      exe: t.tdo.exe,
      skeleton: t.tdo.skeleton,
      techniques: t.tdo.techniques,
      techniqueEvidence: t.tdo.techniqueEvidence,
      priority: t.tdo.priority,
      source: t.tdo.source,
      observables: t.tdo.observables.map((o) => o.id),
      syntheticEventIds: t.events.map((e) => e.id),
      coverage: {
        class: t.coverage.class,
        events: t.coverage.events,
        eventsCaught: t.coverage.eventsCaught,
        uncoveredEventIds: t.coverage.uncoveredEventIds,
        coveringRules: t.coverage.coveringRules,
        note: t.coverage.note,
      },
      robustness: t.coverage.variants,
      excludedRulesForBreeding: t.excludedRules,
      bred: t.bred.map((b) => ({
        ruleId: b.ruleId,
        group: b.group,
        verdict: b.verdict,
        reasons: b.reasons,
        rulePath: b.ruleId && b.yaml ? paths.rule(b.ruleId) : null,
        certificatePath: b.ruleId && b.yaml ? paths.certificate(b.ruleId) : null,
        certificateSigned: b.certificate !== null,
        syntheticSeed: { seedRecall: b.seedRecall, freshVariants: b.freshVariants, heldOutFamily: b.heldOutFamily, existingOnSameVariants: b.existingOnSameVariants },
        realBenignHoldout: b.holdout,
        stpRobustness: b.yaml ? scoreStp(parseSigma(b.yaml)) : null,
        baseRate: b.holdout ? baseRateOf(b.holdout) : null,
        realRecordingCrossCheck: b.realCrossCheck,
      })),
    })),
  };
}

const perDayText = (x: number | null) => (x === null ? "no bound" : x >= 100 ? fmtInt(Math.round(x)) : x.toFixed(2));

function eventBlock(t: TdoResult): string {
  const e = t.events[0]!;
  const keep = ["id", "UtcTime", "Computer", "Image", "OriginalFileName", "Company", "Description", "CommandLine", "User", "ParentImage", "_source", "_label", "_technique", "_synthetic", "_tdo"];
  const o: Record<string, unknown> = {};
  for (const k of keep) if ((e as unknown as Record<string, unknown>)[k] !== undefined) o[k] = (e as unknown as Record<string, unknown>)[k];
  return JSON.stringify(o, null, 2) + `\n\nAssumed fields (not stated by the report): ${assumedFields(e).join(", ")}.`;
}

function bredBlock(b: BredRule, paths: OutputPaths): string {
  const L: string[] = [];
  L.push(`**Verdict: ${b.verdict}.** ${b.reasons.join(" ")}`);
  if (!b.yaml || !b.ruleId) {
    L.push("", "No rule was released for this group: nothing in it gave the breeder a command-line behaviour to anchor on.");
    return L.join("\n");
  }
  L.push("", `Rule \`${b.ruleId}\` (${paths.rule(b.ruleId)}), certificate ${b.certificate ? `signed, ${paths.certificate(b.ruleId)}` : `not signed (${paths.certificate(b.ruleId)} holds the unsigned body; only rules released to shadow are signed)`}.`);
  L.push("", "```yaml", b.yaml.trimEnd(), "```", "");
  L.push("Metrics (synthetic seed and its variants, then real benign data, never blended):", "");
  L.push("| Measure | Result |", "|---|---|");
  if (b.seedRecall) L.push(`| Synthetic seed events caught | ${pct(b.seedRecall.caught, b.seedRecall.total)} |`);
  if (b.freshVariants) L.push(`| Fresh held-out variants of the synthetic seeds (seed set B, all families) | ${pct(b.freshVariants.caught, b.freshVariants.tested)} |`);
  if (b.heldOutFamily) L.push(`| Held-out mutation family (${b.heldOutFamily.family ?? "none"}) | ${pct(b.heldOutFamily.caught, b.heldOutFamily.tested)} |`);
  if (b.existingOnSameVariants) L.push(`| ${b.existingOnSameVariants.who === "covering-rules" ? "The brittle rules that covered this TDO, on the same variants" : "All SigmaHQ rules on the same variants"} | ${pct(b.existingOnSameVariants.caught, b.existingOnSameVariants.tested)} |`);
  if (b.holdout) L.push(`| False positives on real benign held-out events | ${b.holdout.hits} of ${b.holdout.events}${b.holdout.upper95 !== null ? ` (95% upper bound ${(b.holdout.upper95 * 10000).toFixed(2)} per 10k, ${b.holdout.method})` : ""} |`);
  if (b.yaml) L.push(`| Summiting the Pyramid robustness | ${stpSummary(scoreStp(parseSigma(b.yaml)))} (1 easiest to evade, 5 hardest; method and sources in engine/src/stp.ts) |`);
  if (b.holdout && b.holdout.upper95 !== null) {
    const br = baseRateOf(b.holdout);
    L.push(`| False alerts per day, 95% upper bound from lab data | ${br.projections.map((p) => `${perDayText(p.falseAlertsPerDayUpper)} at ${fmtInt(p.eventsPerDay)} events per day`).join("; ")} |`);
  }
  if (b.realCrossCheck) {
    L.push("", "Real-recording cross-check (events recorded from real lab runs of the same technique; not synthetic, reported apart):", "");
    for (const f of b.realCrossCheck.files) L.push(`- ${f.file}: ${f.hits} of ${f.events} events hit${f.sameProgram ? "" : " (the recording does not run this executable)"}`);
  }
  return L.join("\n");
}

export function toIntelMd(r: IntelResult, generatedAt: string, paths: OutputPaths): string {
  const s = r.summary;
  const L: string[] = [];
  L.push(`# Intel to proven rules: ${r.source.id.toUpperCase()}`, "");
  L.push(`Report: ${r.source.url}${r.source.retrievedAt ? ` (retrieved ${r.source.retrievedAt})` : ""}. Generated ${generatedAt}.`, "");
  L.push("Every event below was simulated from the report. Only the CommandLine is the report's own words; the other fields are assumed and marked. Synthetic events are never benign evidence: false positives are measured on real held-out benign events only, and the real-recording cross-check is reported apart.", "");
  L.push("## Summary", "");
  L.push("| Measure | Count |", "|---|---|");
  L.push(`| Observables (command lines) | ${s.observables} |`, `| Threat detection opportunities | ${s.tdos} |`, `| Covered by existing rules | ${s.covered} |`, `| Covered but brittle | ${s.brittle} |`, `| Gaps | ${s.gaps} |`, `| Rules bred | ${s.rulesBred} |`);
  L.push(`| Verdicts | shadow ${s.verdicts.shadow}, reject ${s.verdicts.reject}, known ${s.verdicts.known}; ${s.noRule} further responses bred no rule |`, `| False positives on real held-out events | ${s.holdoutFalsePositives.released} by rules released to shadow, ${s.holdoutFalsePositives.allBred} by all bred rules including rejected ones (each rule measured on ${s.holdoutEvents} events) |`);
  L.push(`| Real-recording cross-check | ${s.crossCheck.hits} hits on ${s.crossCheck.events} real events, from ${s.crossCheck.rules} rules |`, "");
  r.tdos.forEach((t, i) => {
    const c = t.coverage;
    L.push(`## ${i + 1}. ${t.tdo.title} (${c.class}, priority ${t.tdo.priority})`, "");
    L.push(`TDO \`${t.tdo.id}\`. Techniques: ${t.tdo.techniques.length ? t.tdo.techniques.map((x) => `${x} (${t.tdo.techniqueEvidence[x]})`).join(", ") : "none printed in the report"}. ${t.tdo.observables.length} observable${t.tdo.observables.length === 1 ? "" : "s"}.`, "");
    L.push(`Source (${t.tdo.source.url}, character ${t.tdo.source.offset}): "${t.tdo.source.quote}"`, "");
    L.push("Simulated event:", "", "```json", eventBlock(t), "```", "");
    L.push(`Coverage: ${c.eventsCaught} of ${c.events} simulated events caught by ${c.coveringRules.length} existing SigmaHQ rule${c.coveringRules.length === 1 ? "" : "s"}.${c.note ? " " + c.note : ""}`);
    for (const cr of c.coveringRules.slice(0, 6)) L.push(`- ${cr.title} (${cr.level ?? "no level"}, \`${cr.ruleId}\`): catches ${cr.originalsCaught} original event${cr.originalsCaught === 1 ? "" : "s"}, ${cr.recall === null ? "variants not measured" : `${pct(cr.variantsCaught, cr.variantsTested)} of variants`}`);
    if (c.coveringRules.length > 6) L.push(`- and ${c.coveringRules.length - 6} more (tdo.json)`);
    const v = c.variants;
    L.push("", `Robustness: ${v.tested === 0 ? "no applicable variants" : `the covering rules together catch ${pct(v.caughtByCovering, v.tested)} of ${v.tested} behaviour-preserving variants; the whole ruleset catches ${pct(v.caughtByAny, v.tested)}`}.`, "");
    if (c.class === "covered") {
      L.push("Nothing bred: the existing coverage survives variants.", "");
      return;
    }
    if (t.excludedRules.length) L.push(`Bred against the ruleset without the ${t.excludedRules.length} brittle covering rule${t.excludedRules.length === 1 ? "" : "s"} (recorded in the certificate's corpus list).`, "");
    if (t.bred.length === 0) L.push("No response was produced.", "");
    for (const b of t.bred) L.push(bredBlock(b, paths), "");
  });
  return L.join("\n");
}
