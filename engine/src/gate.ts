// The deployment gate. Deterministic code over measured metrics; it returns shadow or reject
// with a reason for every check. "known" is decided earlier, by respond(), when the existing
// ruleset already catches the incident.
import type { ExperimentMetrics, GateCheck, GateResult } from "./types.ts";
import { MUTATION_FAMILIES } from "./types.ts";
import { canonicalJson, sha256Hex } from "./util/hash.ts";
import { fmtInt, fmtPct } from "./util/text.ts";

export interface GateConfig {
  seedRecallMin: number;
  mutantRecallMin: number;
  minMutantsTested: number;
  requireEveryFamilyReported: boolean;
  holdoutHitsMax: number;
  holdoutMinEvents: number;
  requireNewCoverage: boolean;
  runtimeShareMax: number;
}

/** Mirrors engine/gate.config.json (a test keeps the two identical). */
export const DEFAULT_GATE: GateConfig = {
  seedRecallMin: 1,
  mutantRecallMin: 0.7,
  minMutantsTested: 30,
  requireEveryFamilyReported: true,
  holdoutHitsMax: 0,
  holdoutMinEvents: 1000,
  requireNewCoverage: true,
  runtimeShareMax: 0.05,
};

export function gateConfigSha256(c: GateConfig): string {
  return sha256Hex(canonicalJson(c));
}

export function evaluateGate(m: ExperimentMetrics, c: GateConfig = DEFAULT_GATE): GateResult {
  const checks: GateCheck[] = [];
  const add = (name: string, pass: boolean, value: string, threshold: string, detail: string) => checks.push({ name, pass, value, threshold, detail });

  const sr = m.seedEvents.recall ?? 0;
  add("seed recall", sr >= c.seedRecallMin, fmtPct(m.seedEvents.recall), `>= ${fmtPct(c.seedRecallMin)}`, `Caught ${m.seedEvents.caught} of ${m.seedEvents.total} seed events.`);

  const mr = m.mutants.all.recall;
  add("mutant recall", mr !== null && mr >= c.mutantRecallMin, fmtPct(mr), `>= ${fmtPct(c.mutantRecallMin)}`, `Dosed with ${m.mutants.all.tested} fresh variants (seed set B). Survived ${m.mutants.all.caught}.`);
  add("mutant count", m.mutants.all.tested >= c.minMutantsTested, String(m.mutants.all.tested), `>= ${c.minMutantsTested}`, m.mutants.all.tested >= c.minMutantsTested ? "Enough variants to report." : "Too few variants to trust yet. Dose it again.");

  const reported = m.mutants.perFamily.every((f) => f.tested > 0 || (f.note ?? "") !== "");
  if (c.requireEveryFamilyReported) {
    const zero = m.mutants.perFamily.filter((f) => f.tested > 0 && f.caught === 0).map((f) => f.family);
    add("every family reported", reported, `${m.mutants.perFamily.length} families`, `all ${MUTATION_FAMILIES.length} shown`, zero.length > 0 ? `Families at 0: ${zero.join(", ")}.` : "No family at 0.");
  }

  const h = m.holdout;
  const bound = h.upper95 === null ? "no bound" : `${(h.upper95 * 10000).toFixed(2)} per 10k (95% upper, ${h.upper95Method})`;
  add("holdout false positives", h.hits <= c.holdoutHitsMax, `${h.hits} of ${fmtInt(h.events)}`, `<= ${c.holdoutHitsMax}`, `${h.hits} hits on ${fmtInt(h.events)} unique benign holdout events; ${bound}.`);
  add("holdout size", h.events >= c.holdoutMinEvents, fmtInt(h.events), `>= ${fmtInt(c.holdoutMinEvents)}`, h.events >= c.holdoutMinEvents ? "Holdout large enough for shadow." : "This sample is too small to trust. Dose it again.");

  if (c.requireNewCoverage) {
    add("new coverage over SigmaHQ", m.sigmahq.coverageDelta > 0, String(m.sigmahq.coverageDelta), "> 0", `${m.sigmahq.coverageDelta} events caught that no SigmaHQ rule catches (seeds plus fresh variants).`);
  }

  const share = m.cost.share;
  add("runtime", share !== null && share <= c.runtimeShareMax, share === null ? "not measured" : fmtPct(share, 3), `<= ${fmtPct(c.runtimeShareMax)}`, `${m.cost.ruleMsPer100k.toFixed(2)} ms per 100k events against ${m.cost.rulesetMsPer100k === null ? "an unmeasured" : m.cost.rulesetMsPer100k.toFixed(0) + " ms for the"} ruleset.`);

  const failed = checks.filter((x) => !x.pass);
  const verdict = failed.length === 0 ? "shadow" : "reject";
  const reasons = failed.length === 0
    ? [`Passed all ${checks.length} checks. Released to shadow: recorded, alerting off.`]
    : failed.map((x) => `Not deployed: ${x.name} ${x.value}, needs ${x.threshold}. ${x.detail}`);
  return { verdict, reasons, checks };
}
