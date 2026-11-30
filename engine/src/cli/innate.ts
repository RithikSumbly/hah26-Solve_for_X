// Innate-layer evaluation for the bench: recall on attack events against the out-of-fold benign
// flag rate at several operating points, for the old (v2) and new (v3) baselines, plus ablations.
//
// Tuning discipline. Every design choice of model v3 that needed attack data (the combination
// rule and the pair form) was made on half A of the ATT&CK techniques only. The split is fixed by
// a salted hash of the technique id, decided before any result was seen (TECHNIQUE_SPLIT below).
// Half B is the report half. The benign holdout is read here only to report the flag rate on
// hosts the baseline never saw, after the configuration was frozen; it chose nothing.
import { fitBaseline, noveltyScore, type Baseline, type BaselineOptions } from "../baseline/index.ts";
import type { Ruleset } from "../sigma/ruleset.ts";
import type { ProcEvent } from "../types.ts";
import { sha256Hex } from "../util/hash.ts";
import { quantile } from "../util/stats.ts";

/** Salt of the technique split. Techniques are sorted by sha256(salt + id); even ranks form half A (tuning), odd ranks half B (report). */
export const SPLIT_SALT = "mithridate-split:";

export function techniqueHalves(techniques: Iterable<string>): { A: string[]; B: string[] } {
  const ts = [...new Set(techniques)].sort((a, b) => {
    const ha = sha256Hex(SPLIT_SALT + a);
    const hb = sha256Hex(SPLIT_SALT + b);
    return ha < hb ? -1 : ha > hb ? 1 : 0;
  });
  return { A: ts.filter((_, i) => i % 2 === 0), B: ts.filter((_, i) => i % 2 === 1) };
}

export const OPERATING_POINTS = [0.001, 0.0025, 0.005, 0.01, 0.02, 0.05];

export interface Count {
  caught: number;
  total: number;
}

export interface CurvePoint {
  alpha: number;
  threshold: number;
  /** Measured share of out-of-fold benign training scores above the threshold. */
  oofRate: number;
  all: Count;
  halfA: Count;
  halfB: Count;
  /** Attack events that no SigmaHQ rule catches: the events the innate layer exists for. */
  sigmahqMissed: Count;
  /** Mean over techniques of the per-technique recall (each technique counts once). */
  macroTechnique: number;
  holdout: Count;
}

export interface CurveResult {
  label: string;
  options: BaselineOptions;
  fitMs: number;
  scoreUsPerEvent: number;
  points: CurvePoint[];
}

export interface InnateEval {
  split: { salt: string; A: string[]; B: string[]; eventsA: number; eventsB: number };
  /** Every configuration compared on half A while choosing v3's defaults, with its half-A recall only. */
  selection: { label: string; options: BaselineOptions; halfA: { alpha: number; caught: number; total: number }[] }[];
  curves: CurveResult[];
  chosen: string;
  examples: { file: string; eventId: string; novel: boolean; score: number; threshold: number; reasons: string[] }[];
}

interface Attack {
  e: ProcEvent;
  file: string;
  technique: string;
  missed: boolean;
}

const count = (xs: boolean[]): Count => ({ caught: xs.filter(Boolean).length, total: xs.length });

function curve(label: string, options: BaselineOptions, train: readonly ProcEvent[], attacks: Attack[], holdout: readonly ProcEvent[], half: { A: Set<string>; B: Set<string> }): CurveResult {
  const t0 = performance.now();
  const b: Baseline = fitBaseline(train, options);
  const fitMs = performance.now() - t0;
  const t1 = performance.now();
  const atk = attacks.map((a) => noveltyScore(b, a.e).score);
  const scoreUsPerEvent = ((performance.now() - t1) * 1000) / Math.max(1, attacks.length);
  const hold = holdout.map((e) => noveltyScore(b, e).score);
  const techs = [...new Set(attacks.map((a) => a.technique))].sort();
  const points = OPERATING_POINTS.map((alpha) => {
    const th = quantile(b.oof.total, 1 - alpha);
    const hit = atk.map((s) => s > th);
    const sel = (pred: (a: Attack) => boolean) => count(attacks.flatMap((a, i) => (pred(a) ? [hit[i]!] : [])));
    const perTech = techs.map((t) => {
      const c = sel((a) => a.technique === t);
      return c.total > 0 ? c.caught / c.total : 0;
    });
    return {
      alpha,
      threshold: th,
      oofRate: b.oof.total.filter((x) => x > th).length / b.oof.total.length,
      all: count(hit),
      halfA: sel((a) => half.A.has(a.technique)),
      halfB: sel((a) => half.B.has(a.technique)),
      sigmahqMissed: sel((a) => a.missed),
      macroTechnique: perTech.reduce((x, y) => x + y, 0) / Math.max(1, perTech.length),
      holdout: count(hold.map((s) => s > th)),
    };
  });
  return { label, options, fitMs: Math.round(fitMs), scoreUsPerEvent: Math.round(scoreUsPerEvent), points };
}

/** The configurations compared on half A while choosing v3's defaults (all are reported). */
export const SELECTION_CONFIGS: { label: string; options: BaselineOptions }[] = [
  { label: "v2 (engine 0.1.0)", options: { model: "v2" } },
  { label: "v3, conditional pair, fisher", options: { model: "v3", pair: "conditional", combine: "fisher" } },
  { label: "v3, conditional pair, cauchy", options: { model: "v3", pair: "conditional", combine: "cauchy" } },
  { label: "v3, conditional pair, tippett", options: { model: "v3", pair: "conditional", combine: "tippett" } },
  { label: "v3, conditional pair, surprisal", options: { model: "v3", pair: "conditional", combine: "surprisal" } },
  { label: "v3, pmi pair, fisher (chosen)", options: { model: "v3", pair: "pmi", combine: "fisher" } },
  { label: "v3, pmi pair, cauchy", options: { model: "v3", pair: "pmi", combine: "cauchy" } },
  { label: "v3, pmi pair, tippett", options: { model: "v3", pair: "pmi", combine: "tippett" } },
  { label: "v3, pmi pair, surprisal", options: { model: "v3", pair: "pmi", combine: "surprisal" } },
];

export function evaluateInnate(input: {
  seed: number;
  train: readonly ProcEvent[];
  holdout: readonly ProcEvent[];
  attacks: { file: string; events: readonly ProcEvent[] }[];
  ruleset: Ruleset;
}): InnateEval {
  const attacks: Attack[] = input.attacks.flatMap(({ file, events }) =>
    events.map((e) => ({ e, file, technique: e._technique ?? file.split("__")[0]!, missed: input.ruleset.matchAll(e).length === 0 })),
  );
  const halves = techniqueHalves(attacks.map((a) => a.technique));
  const half = { A: new Set(halves.A), B: new Set(halves.B) };
  const seed = input.seed;

  // Selection table: half-A recall only, for every configuration that was compared.
  const selection = SELECTION_CONFIGS.map(({ label, options }) => {
    const b = fitBaseline(input.train, { seed, ...options });
    const a = attacks.filter((x) => half.A.has(x.technique));
    const s = a.map((x) => noveltyScore(b, x.e).score);
    return {
      label,
      options,
      halfA: OPERATING_POINTS.map((alpha) => {
        const th = quantile(b.oof.total, 1 - alpha);
        return { alpha, caught: s.filter((x) => x > th).length, total: a.length };
      }),
    };
  });

  const chosenOpts: BaselineOptions = { seed, model: "v3" };
  const curves = [
    curve("v2 (engine 0.1.0)", { seed, model: "v2" }, input.train, attacks, input.holdout, half),
    curve("v3 (default)", chosenOpts, input.train, attacks, input.holdout, half),
    curve("v3 without context (account and integrity)", { ...chosenOpts, components: ["image", "pair", "tokens", "shape", "location", "indicators"] }, input.train, attacks, input.holdout, half),
    curve("v3 without indicators", { ...chosenOpts, components: ["image", "pair", "tokens", "shape", "location", "context"] }, input.train, attacks, input.holdout, half),
    curve("v3 without location", { ...chosenOpts, components: ["image", "pair", "tokens", "shape", "indicators", "context"] }, input.train, attacks, input.holdout, half),
  ];

  // Two reason lists for the record: the first flagged and the first unflagged event of half B.
  const b = fitBaseline(input.train, chosenOpts);
  const examples: InnateEval["examples"] = [];
  for (const want of [true, false]) {
    const hit = attacks.find((a) => half.B.has(a.technique) && noveltyScore(b, a.e).novel === want);
    if (hit) {
      const n = noveltyScore(b, hit.e);
      examples.push({ file: hit.file, eventId: hit.e.id, novel: n.novel, score: Number(n.score.toFixed(2)), threshold: Number(n.threshold.toFixed(2)), reasons: n.reasons });
    }
  }
  const evA = attacks.filter((a) => half.A.has(a.technique)).length;
  return {
    split: { salt: SPLIT_SALT, A: halves.A, B: halves.B, eventsA: evA, eventsB: attacks.length - evA },
    selection,
    curves,
    chosen: "v3 (default)",
    examples,
  };
}
