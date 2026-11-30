// The innate layer: a baseline of "self" fitted on benign training events only, and a novelty
// score with reasons. Two models share this entry point:
//
// v3 (default, src/baseline/v3.ts): seven components (image identity with OriginalFileName,
// parent/child pair, arguments judged against the program's own history, isolation-forest shape,
// folder the binary ran from, indicator set, privilege context), Witten-Bell smoothing, and a
// Cauchy combination that stays valid when components are dependent.
//
// v2 (opts.model = "v2", kept for comparison and for baselines fitted before v3): four components
//   image  = -log2 P(image)                  (Laplace-smoothed frequency of the program)
//   pair   = -log2 P(image | parent)         (Dirichlet-smoothed toward P(image))
//   tokens = mean surprisal of the three rarest normalised command-line tokens
//   shape  = isolation forest score over seven numeric features of the command line
// Each component is turned into a conformal p-value against the out-of-fold values of the
// benign training events, and the v2 novelty score is the sum of -log2 p over the components
// (a Fisher-style combination, in bits). The threshold is the (1 - alpha) quantile of the same
// score over the out-of-fold training events, so alpha is the benign flag rate to expect.
//
// Calibration rule (both models): every event is scored by one of the K fold models, chosen by a
// hash of its id. A training event is therefore scored by the model that never saw it, and a new
// event is scored the same way, so new scores and the calibration scores sit on the same scale.
// The holdout is never read here; fitBaseline throws if a holdout event is passed in.
import type { Novelty, NoveltyComponent, NoveltyComponentName, ProcEvent } from "../types.ts";
import { sha256Hex } from "../util/hash.ts";
import { hash32 } from "../util/prng.ts";
import { quantile } from "../util/stats.ts";
import { exeName, fmtInt } from "../util/text.ts";
import { cmdTokens, featureVector, shapeFacts } from "./features.ts";
import { type Forest, fitForest, isolationScore } from "./iforest.ts";
import { type BaselineV3, type CombineRule, type PairMode, V3_COMPONENTS, fitBaselineV3, noveltyScoreV3 } from "./v3.ts";

export type { BaselineV3, CombineRule, PairMode } from "./v3.ts";
export { V3_COMPONENTS, combineP } from "./v3.ts";

/** The rule v3 uses when opts.combine is not given (chosen on the tuning half of techniques; see BUILD_LOG). */
export const DEFAULT_COMBINE: CombineRule = "fisher";
/** The pair form v3 uses when opts.pair is not given (chosen on the tuning half of techniques; see BUILD_LOG). */
export const DEFAULT_PAIR: PairMode = "pmi";

export interface BaselineOptions {
  seed?: number;
  folds?: number;
  /** Expected benign flag rate: the threshold is the (1 - alpha) out-of-fold quantile. */
  alpha?: number;
  trees?: number;
  psi?: number;
  /** extension: "v3" (default) or "v2" (the four-component model of engine 0.1.0). */
  model?: "v2" | "v3";
  /** extension, v3 only: how component p-values are combined. */
  combine?: CombineRule;
  /** extension, v3 only: components that count toward the score (all seven by default). */
  components?: NoveltyComponentName[];
  /** extension, v3 only: pair component form ("pmi" or "conditional"). */
  pair?: PairMode;
}

type Counts = Record<string, number>;

interface CountTables {
  n: number;
  child: Counts;
  parent: Counts;
  pair: Counts;
  token: Counts;
}

export interface FoldModel {
  /** Counts contributed by the events in this fold; fold tables = full tables minus these. */
  removed: CountTables;
  childVocab: number;
  forest: Forest;
}

type V2Name = "image" | "pair" | "tokens" | "shape";

export interface BaselineV2 {
  version: 2;
  seed: number;
  n: number;
  full: CountTables;
  parentChildren: Counts;
  folds: FoldModel[];
  /** Out-of-fold component values and total scores of every training event, sorted ascending. */
  oof: Record<V2Name, number[]> & { total: number[] };
  alpha: number;
  threshold: number;
  /** sha256 over the sorted ids of the events the baseline was fitted on. */
  trainDigest: string;
}

/** A fitted baseline: model v3 (default) or v2. Both carry seed, n, alpha, threshold, oof.total and trainDigest. */
export type Baseline = BaselineV2 | BaselineV3;

const COMPONENTS: V2Name[] = ["image", "pair", "tokens", "shape"];
const ALPHA_PRIOR = 1;

function emptyTables(): CountTables {
  return { n: 0, child: {}, parent: {}, pair: {}, token: {} };
}

const has = Object.prototype.hasOwnProperty;
const getc = (o: Counts, k: string): number => (has.call(o, k) ? o[k]! : 0);

function bump(o: Counts, k: string): void {
  o[k] = getc(o, k) + 1;
}

interface Row {
  child: string;
  parent: string;
  tokens: string[];
  x: number[];
  fold: number;
}

function toRow(e: ProcEvent, folds: number): Row {
  return {
    child: exeName(e.Image),
    parent: exeName(e.ParentImage),
    tokens: cmdTokens(e.CommandLine ?? ""),
    x: featureVector(shapeFacts(e)),
    fold: hash32(e.id) % folds,
  };
}

function addRow(t: CountTables, r: Row): void {
  t.n++;
  bump(t.child, r.child);
  bump(t.parent, r.parent);
  bump(t.pair, `${r.parent}>${r.child}`);
  for (const tok of r.tokens) bump(t.token, tok);
}

/** A view of the full tables minus one fold's contribution. */
class FoldView {
  readonly n: number;
  readonly vocab: number;
  private readonly full: CountTables;
  private readonly removed: CountTables;
  constructor(full: CountTables, fold: FoldModel) {
    this.full = full;
    this.removed = fold.removed;
    this.n = full.n - fold.removed.n;
    this.vocab = fold.childVocab;
  }
  child(k: string): number {
    return getc(this.full.child, k) - getc(this.removed.child, k);
  }
  parent(k: string): number {
    return getc(this.full.parent, k) - getc(this.removed.parent, k);
  }
  pair(k: string): number {
    return getc(this.full.pair, k) - getc(this.removed.pair, k);
  }
  token(k: string): number {
    return getc(this.full.token, k) - getc(this.removed.token, k);
  }
}

function componentValues(v: FoldView, forest: Forest, r: Row): Record<V2Name, number> {
  const cChild = v.child(r.child);
  const pChild = (cChild + 1) / (v.n + v.vocab + 1);
  const cParent = v.parent(r.parent);
  const cPair = v.pair(`${r.parent}>${r.child}`);
  const pPair = (cPair + ALPHA_PRIOR * pChild) / (cParent + ALPHA_PRIOR);
  let tokens = 0;
  if (r.tokens.length > 0) {
    const bits = r.tokens.map((t) => -Math.log2((v.token(t) + 1) / (v.n + 2))).sort((a, b) => b - a).slice(0, 3);
    tokens = bits.reduce((a, b) => a + b, 0) / bits.length;
  }
  return { image: -Math.log2(pChild), pair: -Math.log2(pPair), tokens, shape: isolationScore(forest, r.x) };
}

/** Count of values >= x in an ascending array. */
function countAtLeast(sorted: readonly number[], x: number): number {
  let lo = 0;
  let hi = sorted.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (sorted[mid]! < x) lo = mid + 1;
    else hi = mid;
  }
  return sorted.length - lo;
}

/** Conformal p-value of x against out-of-fold benign values: (1 + #{v >= x}) / (1 + n). */
export function conformalP(sorted: readonly number[], x: number): number {
  return (1 + countAtLeast(sorted, x)) / (1 + sorted.length);
}

function combine(oof: BaselineV2["oof"], vals: Record<V2Name, number>): { total: number; p: Record<V2Name, number> } {
  const p = {} as Record<V2Name, number>;
  let total = 0;
  for (const c of COMPONENTS) {
    p[c] = conformalP(oof[c], vals[c]);
    total += -Math.log2(p[c]);
  }
  return { total, p };
}

/** CONTRACT section 4: fitBaseline. Deterministic given opts.seed. Throws if a holdout event is passed. */
export function fitBaseline(benign: Iterable<ProcEvent>, opts: BaselineOptions = {}): Baseline {
  const seed = opts.seed ?? 1;
  const K = opts.folds ?? 5;
  const alpha = opts.alpha ?? 0.01;
  const events: ProcEvent[] = [];
  for (const e of benign) {
    if (e._split === "holdout") {
      throw new Error(`fitBaseline: holdout event ${e.id} was passed to the baseline; the holdout is reserved for the final experiment`);
    }
    events.push(e);
  }
  if (events.length < K * 10) throw new Error(`fitBaseline: need at least ${K * 10} benign events, got ${events.length}`);
  const trainDigest = sha256Hex(events.map((e) => e.id).sort().join("\n"));
  if ((opts.model ?? "v3") === "v3") {
    const components = opts.components ?? V3_COMPONENTS;
    for (const c of components) if (!V3_COMPONENTS.includes(c)) throw new Error(`fitBaseline: unknown component ${c}`);
    if (components.length === 0) throw new Error("fitBaseline: at least one component must count toward the score");
    const b = fitBaselineV3(events, { seed, folds: K, alpha, trees: opts.trees, psi: opts.psi, combine: opts.combine ?? DEFAULT_COMBINE, components, pair: opts.pair ?? DEFAULT_PAIR });
    return { ...b, trainDigest };
  }
  return fitBaselineV2(events, { seed, K, alpha, trees: opts.trees, psi: opts.psi, trainDigest });
}

function fitBaselineV2(events: ProcEvent[], o: { seed: number; K: number; alpha: number; trees?: number; psi?: number; trainDigest: string }): BaselineV2 {
  const { seed, K, alpha } = o;
  const opts = { trees: o.trees, psi: o.psi };
  const rows = events.map((e) => toRow(e, K));
  const full = emptyTables();
  for (const r of rows) addRow(full, r);

  const folds: FoldModel[] = [];
  for (let k = 0; k < K; k++) {
    const removed = emptyTables();
    for (const r of rows) if (r.fold === k) addRow(removed, r);
    let vocab = 0;
    for (const c of Object.keys(full.child)) if (getc(full.child, c) - getc(removed.child, c) > 0) vocab++;
    const trainX = rows.filter((r) => r.fold !== k).map((r) => r.x);
    folds.push({ removed, childVocab: vocab, forest: fitForest(trainX, { seed, label: `fold-${k}`, trees: opts.trees, psi: opts.psi }) });
  }

  const raw: Record<V2Name, number[]> = { image: [], pair: [], tokens: [], shape: [] };
  for (const r of rows) {
    const f = folds[r.fold]!;
    const vals = componentValues(new FoldView(full, f), f.forest, r);
    for (const c of COMPONENTS) raw[c].push(vals[c]);
  }
  const sorted = (a: number[]) => a.slice().sort((x, y) => x - y);
  const oofPartial = { image: sorted(raw.image), pair: sorted(raw.pair), tokens: sorted(raw.tokens), shape: sorted(raw.shape), total: [] as number[] };
  const totals = rows.map((_, i) => combine(oofPartial, { image: raw.image[i]!, pair: raw.pair[i]!, tokens: raw.tokens[i]!, shape: raw.shape[i]! }).total);
  oofPartial.total = sorted(totals);
  const threshold = quantile(oofPartial.total, 1 - alpha);

  const parentChildren: Counts = {};
  const seenPair = new Set<string>();
  for (const r of rows) {
    const k = `${r.parent}>${r.child}`;
    if (!seenPair.has(k)) {
      seenPair.add(k);
      bump(parentChildren, r.parent);
    }
  }
  return {
    version: 2,
    seed,
    n: rows.length,
    full,
    parentChildren,
    folds,
    oof: oofPartial,
    alpha,
    threshold,
    trainDigest: o.trainDigest,
  };
}

/** CONTRACT section 4: noveltyScore with human-readable reasons. */
export function noveltyScore(b: Baseline, e: ProcEvent): Novelty {
  if (b.version === 3) return noveltyScoreV3(b, e);
  return noveltyScoreV2(b, e);
}

function noveltyScoreV2(b: BaselineV2, e: ProcEvent): Novelty {
  const K = b.folds.length;
  const r = toRow(e, K);
  const fold = b.folds[r.fold]!;
  const vals = componentValues(new FoldView(b.full, fold), fold.forest, r);
  const { total, p } = combine(b.oof, vals);

  // Reasons quote facts about the whole training set (not the fold), in plain sentences.
  const n = fmtInt(b.n);
  const child = r.child || "(no image)";
  const parent = r.parent || "(no parent)";
  const cChild = getc(b.full.child, r.child);
  const cParent = getc(b.full.parent, r.parent);
  const cPair = getc(b.full.pair, `${r.parent}>${r.child}`);
  const facts = shapeFacts(e);
  const unseen = r.tokens.filter((t) => getc(b.full.token, t) === 0);

  const imageDetail = cChild === 0 ? `${child} never ran in ${n} benign training events.` : `${child} ran ${fmtInt(cChild)} times in ${n} benign training events.`;
  let pairDetail: string;
  if (cParent === 0) pairDetail = `${parent} never appeared as a parent in benign training.`;
  else if (cPair === 0) pairDetail = `${parent} never started ${child}; it started ${fmtInt(getc(b.parentChildren, r.parent))} other programs ${fmtInt(cParent)} times.`;
  else pairDetail = `${parent} started ${child} ${fmtInt(cPair)} of ${fmtInt(cParent)} times.`;
  const tokDetail = unseen.length > 0
    ? `${unseen.length} command-line token${unseen.length > 1 ? "s" : ""} never seen in benign training: ${unseen.slice(0, 3).map((t) => JSON.stringify(t.length > 40 ? t.slice(0, 40) + "..." : t)).join(", ")}.`
    : "Every command-line token appeared in benign training.";
  const shapeDetail = `Command line of ${fmtInt(facts.length)} characters, entropy ${facts.entropy.toFixed(2)} bits per character, longest Base64-like run ${fmtInt(facts.base64Run)}; isolation score ${vals.shape.toFixed(3)}.`;

  const details: Record<V2Name, string> = { image: imageDetail, pair: pairDetail, tokens: tokDetail, shape: shapeDetail };
  const components: NoveltyComponent[] = COMPONENTS.map((c) => ({ name: c, value: vals[c], p: p[c], detail: details[c] }));
  const reasons: string[] = [];
  for (const c of COMPONENTS) {
    if (p[c] <= 0.05) {
      const share = p[c] * 100;
      reasons.push(`${details[c]} (${share < 0.1 ? "<0.1" : share.toFixed(1)}% of benign events are as unusual.)`);
    }
  }
  const novel = total > b.threshold;
  const pct = (b.alpha * 100).toFixed(b.alpha < 0.01 ? 1 : 0);
  reasons.push(
    novel
      ? `Foreign: ${total.toFixed(1)} bits against a threshold of ${b.threshold.toFixed(1)} bits, which ${pct}% of benign training events exceed out of fold.`
      : `Within self: ${total.toFixed(1)} bits against a threshold of ${b.threshold.toFixed(1)} bits.`,
  );
  return { score: total, threshold: b.threshold, novel, components, reasons, model: "v2" };
}
